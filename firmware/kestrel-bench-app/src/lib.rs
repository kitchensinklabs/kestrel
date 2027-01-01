// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Shared `#![no_std]` `#![forbid(unsafe_code)]` interactive Kestrel v1 RF bench application.
//!
//! Runs identically across Xtensa (ESP32-S3) and RISC-V (ESP32-P4) boards over
//! any [`Sx126xBus`], [`SerialConsole`], [`CryptoRng`], and [`MonotonicClock`].

#![no_std]
#![forbid(unsafe_code)]

pub mod companion_srv;
pub mod fault_record;
pub mod open_sos;
pub mod splash;

#[cfg(all(feature = "debug-plaintext-cli", not(feature = "slim-bench-cli")))]
#[inline(never)]
#[allow(clippy::panic)]
fn trigger_panic_test() -> ! {
    panic!("kestrel_panic_test");
}
pub mod storage;
pub mod tdeck_input;
pub mod ubx;
pub mod ui_modal;

pub use ubx::{GnssHealth, JammingState, SpoofState};

/// Fixed-point 2-decimal formatter for `snr_db` (`f32`), avoiding `core::fmt::float`
/// (`dragon`/`grisu` ~14.5 KiB FLASH) while matching `format!("{v:.2}")` across all 256 SX126x
/// quarter-dB inputs.
struct FmtDec2(f32);

impl core::fmt::Display for FmtDec2 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let v = if self.0.is_finite() {
            self.0.clamp(-100_000.0, 100_000.0)
        } else {
            0.0
        };
        let scaled = if v < 0.0 {
            (v * 100.0 - 0.5) as i64
        } else {
            (v * 100.0 + 0.5) as i64
        };
        let neg = scaled < 0;
        let abs = scaled.unsigned_abs();
        if neg {
            f.write_str("-")?;
        }
        write!(f, "{}.{:02}", abs / 100, abs % 100)
    }
}

/// Exact IEEE-754 integer-decomposition 4-decimal formatter for `lat`/`lon` (`f64`), avoiding
/// `core::fmt::float` (`dragon`/`grisu`) and `<u128 as Display>` / `__udivmodti4` while matching
/// `format!("{v:.4}")` bit-for-bit (exact round-half-to-even at `10^-4`, plus `NaN`, `inf`,
/// `-inf`, `-0.0`, and subnormals).
#[cfg(any(
    all(feature = "debug-plaintext-cli", not(feature = "slim-bench-cli")),
    test
))]
struct FmtDec4(f64);

#[cfg(any(
    all(feature = "debug-plaintext-cli", not(feature = "slim-bench-cli")),
    test
))]
fn write_u128_dec_no_div(f: &mut core::fmt::Formatter<'_>, v: u128) -> core::fmt::Result {
    // Pure base-2 -> base-10 shift-add conversion (0 `u128` division, 0 `<u128 as Display>`).
    let mut digits = [0u8; 40];
    let mut len = 1usize;
    for bit_idx in (0..128).rev() {
        let mut carry = ((v >> bit_idx) & 1) as u8;
        for d in digits.iter_mut().take(len) {
            let val = (*d << 1) + carry;
            if val >= 10 {
                *d = val - 10;
                carry = 1;
            } else {
                *d = val;
                carry = 0;
            }
        }
        if carry != 0 {
            if let Some(slot) = digits.get_mut(len) {
                *slot = carry;
                len += 1;
            }
        }
    }
    let mut buf = [0u8; 40];
    for i in 0..len {
        if let (Some(&d), Some(out)) = (digits.get(len - 1 - i), buf.get_mut(i)) {
            *out = b'0' + d;
        }
    }
    let s = buf
        .get(..len)
        .and_then(|b| core::str::from_utf8(b).ok())
        .unwrap_or("0");
    f.write_str(s)
}

#[cfg(any(
    all(feature = "debug-plaintext-cli", not(feature = "slim-bench-cli")),
    test
))]
impl core::fmt::Display for FmtDec4 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.0.is_nan() {
            return f.write_str("NaN");
        }
        let bits = self.0.to_bits();
        let neg = (bits >> 63) != 0;
        let exp_raw = ((bits >> 52) & 0x7FF) as i32;
        if exp_raw == 0x7FF {
            return f.write_str(if neg { "-inf" } else { "inf" });
        }
        if neg {
            f.write_str("-")?;
        }
        let frac = bits & ((1u64 << 52) - 1);
        if exp_raw == 0 {
            // Zero or subnormal: |v| < 2^-1022 << 0.5e-4, always rounds to 0.0000.
            return f.write_str("0.0000");
        }
        let exp = exp_raw - 1023;
        // Exact magnitude = m * 2^(exp - 52) with 2^52 <= m < 2^53.
        let m = (1u64 << 52) | frac;
        if exp <= 49 {
            // `shift >= 3`, so `quot <= (2^53 - 1) * 10_000 / 8 + 1 < 1.13e19 < u64::MAX`.
            let shift = (52 - exp) as u32;
            let quot: u64 = if shift >= 128 {
                0
            } else {
                // Exact round-half-to-even of (m * 10_000) / 2^shift (`m * 10_000 < 2^67`).
                let num = u128::from(m) * 10_000;
                let q = num >> shift;
                let mask = (1u128 << shift) - 1;
                let rem = num & mask;
                let half = 1u128 << (shift - 1);
                let rounded = if rem > half || (rem == half && (q & 1) == 1) {
                    q + 1
                } else {
                    q
                };
                rounded as u64
            };
            return write!(f, "{}.{:04}", quot / 10_000, quot % 10_000);
        }
        if exp == 50 {
            let frac_s = match m & 3 {
                1 => "2500",
                2 => "5000",
                3 => "7500",
                _ => "0000",
            };
            return write!(f, "{}.{frac_s}", m >> 2);
        }
        if exp == 51 {
            let frac_s = if (m & 1) != 0 { "5000" } else { "0000" };
            return write!(f, "{}.{frac_s}", m >> 1);
        }
        if exp <= 63 {
            let whole = m << ((exp - 52) as u32);
            return write!(f, "{whole}.0000");
        }
        let sh = (exp - 52) as u32;
        let whole = if sh < 75 {
            u128::from(m) << sh
        } else {
            u128::MAX
        };
        write_u128_dec_no_div(f, whole)?;
        f.write_str(".0000")
    }
}

/// Minimal decimal-degree `f64` parser (`[+-]?(\d+(\.\d*)?|\.\d+)`) for the `debug-plaintext-cli`
/// `"loc"` command, avoiding `core::num::dec2flt` (`POWER_OF_FIVE_128` + `<f64 as FromStr>`,
/// ~15–17 KiB FLASH on nRF52840 `bench-dev`).
#[cfg(any(
    all(feature = "debug-plaintext-cli", not(feature = "slim-bench-cli")),
    test
))]
fn parse_decimal_f64(s: &str) -> Option<f64> {
    let bytes = s.as_bytes();
    let (neg, rest) = match bytes.first() {
        Some(b'-') => (true, bytes.get(1..)?),
        Some(b'+') => (false, bytes.get(1..)?),
        Some(_) => (false, bytes),
        None => return None,
    };
    let mut int_part: u64 = 0;
    let mut frac_part: u64 = 0;
    let mut frac_scale: u64 = 1;
    let mut seen_dot = false;
    let mut seen_digit = false;
    for &b in rest {
        if b == b'.' {
            if seen_dot {
                return None;
            }
            seen_dot = true;
        } else if b.is_ascii_digit() {
            seen_digit = true;
            let d = u64::from(b - b'0');
            if !seen_dot {
                int_part = int_part.checked_mul(10)?.checked_add(d)?;
            } else if frac_scale < 1_000_000_000 {
                frac_part = frac_part * 10 + d;
                frac_scale *= 10;
            }
        } else {
            return None;
        }
    }
    if !seen_digit {
        return None;
    }
    let val = (int_part as f64) + (frac_part as f64) / (frac_scale as f64);
    Some(if neg { -val } else { val })
}

/// Fixed-point LoRa bandwidth formatter (`500`, `250`, `125`, `62.5`) matching `f32` `Display`
/// without pulling in `core::fmt::float`.
struct FmtBwKhz(f32);

impl core::fmt::Display for FmtBwKhz {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let tenths = if self.0.is_finite() && self.0 >= 0.0 {
            (self.0 * 10.0 + 0.5) as u32
        } else {
            0
        };
        if tenths.is_multiple_of(10) {
            write!(f, "{}", tenths / 10)
        } else {
            write!(f, "{}.{}", tenths / 10, tenths % 10)
        }
    }
}

/// nRF52840 USB-CDC TX ring capacity (`8 KiB`, `M1` SRAM trim; sized to hold the largest
/// `@KS` companion reply plus a burst of diagnostic log lines without truncation).
pub const NRF_USB_TX_RING_CAP: usize = 8192;

/// Fixed-capacity single-producer/single-consumer byte ring used by firmware USB-CDC / UART
/// console drivers (`firmware/nrf52840`).
pub struct ByteRing<const N: usize> {
    buf: [u8; N],
    head: usize,
    tail: usize,
}

impl<const N: usize> ByteRing<N> {
    /// Construct an empty ring buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buf: [0u8; N],
            head: 0,
            tail: 0,
        }
    }

    /// Append one byte if free space exists (drops on full rather than overwriting unread bytes).
    /// Delegates to [`Self::push_bytes`] so single-byte producers (`firmware/nrf52840`) share the
    /// exact tested ring write path (`U3`).
    pub fn push(&mut self, b: u8) {
        let _ = self.push_bytes(&[b]);
    }

    /// Append a slice of bytes, returning how many bytes were enqueued before the ring filled.
    pub fn push_bytes(&mut self, data: &[u8]) -> usize {
        if N == 0 {
            return 0;
        }
        let mut pushed = 0usize;
        for &b in data {
            let next = (self.head + 1) % N;
            if next == self.tail {
                break;
            }
            if let Some(slot) = self.buf.get_mut(self.head) {
                *slot = b;
            }
            self.head = next;
            pushed += 1;
        }
        pushed
    }

    /// Pop one byte if available.
    pub fn pop(&mut self) -> Option<u8> {
        if N == 0 || self.tail == self.head {
            return None;
        }
        let b = *self.buf.get(self.tail)?;
        self.tail = (self.tail + 1) % N;
        Some(b)
    }

    /// Pop up to `dst.len()` bytes into `dst`, returning the number of bytes popped.
    pub fn pop_chunk(&mut self, dst: &mut [u8]) -> usize {
        let mut n = 0;
        for slot in dst.iter_mut() {
            match self.pop() {
                Some(b) => {
                    *slot = b;
                    n += 1;
                }
                None => break,
            }
        }
        n
    }

    /// Current unread byte count in the ring.
    #[must_use]
    pub const fn len(&self) -> usize {
        (self.head + N - self.tail) % N
    }

    /// Returns `true` if the ring currently contains no unread bytes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.head == self.tail
    }
}

impl<const N: usize> Default for ByteRing<N> {
    fn default() -> Self {
        Self::new()
    }
}

use core::fmt::{self, Write};

use kestrel_core::cbor::{CborReader, CborWriter};
use kestrel_core::crypto::{hkdf_expand_32, x25519_public, NodeIdentity};
use kestrel_core::gateway::{
    net_family, GatewayEnvelope, TrustTier, MAX_BRIDGE_RULES, MAX_GW_POLICY_BLOB_BYTES,
};
#[cfg(all(feature = "debug-plaintext-cli", not(feature = "slim-bench-cli")))]
use kestrel_core::gateway::{
    BridgePolicyRule, GatewayDir, GatewayPayloadKind, MAX_GATEWAY_PAYLOAD_LEN, MAX_NET_TAG_LEN,
    MAX_ORIGIN_ADDR_LEN, MAX_ORIGIN_LABEL_LEN, MAX_ORIGIN_MSG_ID_LEN,
};
use kestrel_core::group::{
    GroupChannel, GroupMode, SosGroupNotice, SosGroupNoticeKind,
    DEFAULT_SOS_GROUP_NOTICE_EXPIRY_SECS, MAX_SOS_GROUP_NOTICE_CBOR_LEN,
};
use kestrel_core::noise::NoiseHandshake;
use kestrel_core::open::{
    parse_open_pre_verify, DistressBuildOutcome, OpenFrameParams, OpenIdentity, OpenPosition,
    SavedRecoveryKeyRecord, OPEN_KIND_INTERROGATE, OPEN_KIND_TEXT, OPEN_KIND_URGENT,
    OPEN_REC_FLAG_USED_ROTATE_PENDING, OPEN_REC_LEN, OPEN_REC_STORAGE_KEY, OPEN_TEXT_POW_MIN_BITS,
    POS_SRC_GNSS, POS_SRC_MANUAL,
};
use kestrel_core::ota::MAX_OTA_MANIFEST_LEN;
use kestrel_core::piconet::{
    derive_ble_mesh_id, derive_rf_mesh_id, is_ble_auth_frame, verify_ble_link_confirm_and_derive,
    verify_ble_link_resp_and_derive, BleAuthFrameMeta, BleLinkAuthMsg, BleLinkHello,
    PiconetInfoRecord, PiconetRateLimiter, PiconetSeenRing, BLE_AUTH_MAX_FRAME_LEN,
    BLE_LINK_FLAG_RADIO_LESS, MAX_PICONET_FRAMES_PER_SEC, MAX_PICONET_PEERS, PICONET_SEEN_TTL_MS,
};
use kestrel_core::recovery::{
    is_valid_slot_label, verify_recovery_pop, CompanionLock, CompanionSlot, CompanionSlots,
    EnrollMeta, RecoveryAnchor, TrustDigestHasher, COMPANION_LOCK_STORAGE_KEY,
    COMPANION_SLOTS_STORAGE_KEY, ENROLL_META_STORAGE_KEY, KCL1_LEN, KCS1_MAX_LEN, KEM1_LEN,
    KRA1_LEN, MAX_COMPANION_SLOTS, MAX_SLOT_LABEL_LEN, RECOVERY_ANCHOR_STORAGE_KEY,
};
use kestrel_core::routing::{HwBand, SosRendezvousPreset};
use kestrel_core::routing::{NodeRole, RegionId, RegionProfile, RelayGrant, RelaySeenRing};
use kestrel_core::wire::{
    node_handle, FrameHeader, FrameType, BLE_MAX_FRAME_LEN, HEADER_LEN, LORA_MAX_FRAME_LEN,
};
#[cfg(feature = "debug-plaintext-cli")]
use kestrel_geotz::format_utc_offset;
use kestrel_geotz::GeoTzResolver;
use kestrel_hal::{CryptoRng, LoRaConfig, MonotonicClock, PacketRadio, RadioError, StorageError};
#[cfg(all(feature = "debug-plaintext-cli", not(feature = "slim-bench-cli")))]
use kestrel_node::admin::{encode_admin_command, AdminCommand};
use kestrel_node::admin::{AdminController, AuthorizedAdminAction, APP_PORT_ADMIN};
use kestrel_node::bridge::{OpaqueBridge, DEFAULT_BRIDGE_MAX_HOPS};
use kestrel_node::open_sos::{
    distress_relay_budget_allows, interrogate_answer_budget_allows, AssumedRegionSource,
    InterrogateAction, OpenRelayTier, OpenRxOutcome, OpenSosEngine,
};
use kestrel_node::piconet::PiconetManager;
#[cfg(feature = "insecure-bench-group")]
use kestrel_node::DropReason;
use kestrel_node::{
    DmSessionKind, KestrelNode, LoRaAirtimeParams, NodeError, RxEvent, SecurityCounters,
};
use kestrel_radio_sx126x::{Sx126xBus, Sx126xHardwareConfig, Sx126xRadio};
use open_sos::{
    dio1_light_sleep_window_ms, evaluate_distress_cascade, strip_bidi_controls,
    DistressCascadeInput, DistressRfResolution, OpenComposeMode, OpenInboxRing, RescueState,
    SosArmState,
};
use zeroize::Zeroize;

use crate::companion_srv::{
    decode_hex, encode_hex, is_enrolling_cmd_allowed, is_ephemeral_cmd_allowed,
    CompanionGateContext, CompanionReply, CompanionServer, PinRequestKind, SessionMode,
    TentativeKind, MAX_COMPANION_BYTES, MAX_COMPANION_HEX,
};
use crate::storage::{EphemeralStorage, PersistentStorage};

const IDENTITY_STORAGE_KEY: &str = "identity.bin";
const OPEN_REC_STATE_READY: u8 = 0x01;
const OPEN_REC_STATE_NEEDS_MINT: u8 = 0x02;
const OPEN_REC_STATE_AIRED: u8 = 0x04;
const OPEN_REC_STATE_INIT_DONE: u8 = 0x08;
const OPEN_REC_MINT_STEPS_PER_TICK: u32 = 2;
const ROLE_STORAGE_KEY: &str = "role.bin";
const REGION_STORAGE_KEY: &str = "region.bin";
const FLAVOUR_STORAGE_KEY: &str = "flavour.bin";
const COMPANION_CLIENT_STORAGE_KEY: &str = "companion_pub.bin";
const GW_PEERS_STORAGE_KEY: &str = "gw_peers.bin";
const BENCH_NODE_PEER_CAP: usize = 16;
const BENCH_NODE_SESSION_CAP: usize = 8;
const BENCH_NODE_GROUP_CAP: usize = 2;
const BENCH_NODE_OBSERVED_CAP: usize = kestrel_node::DEFAULT_MAX_OBSERVED_KEYS;
const BENCH_NODE_OPAQUE_CAP: usize = kestrel_node::DEFAULT_MAX_OPAQUE_SOURCES;
const BENCH_NODE_ROUTE_CAP: usize = kestrel_node::DEFAULT_MAX_ROUTES;
const BENCH_ADMIN_CAP: usize = 4;
const BENCH_ADMIN_NONCE_CAP: usize = 2;
const BENCH_GW_PEER_CAP: usize = 4;
const UI_PREFS_STORAGE_KEY: &str = "ui_prefs.bin";
const BLE_CFG_STORAGE_KEY: &str = "ble_cfg.bin";
const BLE_CFG_MAGIC_V1: [u8; 4] = *b"KBC1";
const BLE_CFG_LEN_V1: usize = 16;
const BLE_CFG_MAGIC_V2: [u8; 4] = *b"KBC2";
const BLE_CFG_MAGIC_V3: [u8; 4] = *b"KBC3";
const MAX_BLE_BRIDGE_ALLOWLIST: usize = 16;
const BLE_CFG_HDR_V2: usize = 18; // magic(4) + flags(1) + target_id(8) + mesh_id(4) + allow_len(1)
const BLE_CFG_HDR_V3: usize = 18; // magic(4) + flags(1) + target_id(8) + mesh_id(4) + allow_len(1)
const BLE_CFG_ENTRY_LEN_V3: usize = 10; // kind(1) + flags(1) + id(8)
const BLE_ALLOW_KIND_NODE: u8 = 1; // kind=2 reserved for opt-in group entries (PR 1c)
const BLE_ALLOW_FLAG_MIGRATED_REVIEW: u8 = 0x01;
const BLE_CFG_MAX_LEN: usize = BLE_CFG_HDR_V3 + MAX_BLE_BRIDGE_ALLOWLIST * BLE_CFG_ENTRY_LEN_V3;
const BLE_UPLINK_SLOT: usize = 3;
const BLE_LINK_BEACON_COOLDOWN_MS: u64 = 15_000;

/// Explicit owner allow-list entry for BLE->LoRa bridging (`KBC3` record in `ble_cfg.bin`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BleBridgeAllowEntry {
    id: [u8; 8],
    migrated_review: bool,
}

impl BleBridgeAllowEntry {
    const EMPTY: Self = Self {
        id: [0u8; 8],
        migrated_review: false,
    };
}

const FLAVOUR_TAG_PROD: &[u8; 4] = b"PROD";
const FLAVOUR_TAG_BDEV: &[u8; 4] = b"BDEV";

/// Short git commit hash embedded at build time (with `-dirty` suffix if modified, `KA-56`).
pub const BUILD_COMMIT: &str = env!("KESTREL_BUILD_COMMIT");
/// Firmware build flavour embedded at build time (`"prod"` or `"bench-dev"`, `KA-56`).
pub const BUILD_FLAVOUR: &str = env!("KESTREL_BUILD_FLAVOUR");
/// Compiled Cargo feature list embedded at build time (`KA-56`).
pub const BUILD_FEATURES: &str = env!("KESTREL_BUILD_FEATURES");

/// Per-board RF front-end power geometry (`KA-55`).
///
/// Choosing operating TX power is the operator's responsibility (no regulatory cap is imposed in
/// firmware). `max_drive_dbm` is a hardware protection ceiling for the board's RF front-end / PA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoardRfPower {
    /// External PA gain in tenths of a dB (`0` for bare SX1262, `185` for Station G2 +18.5 dB PA).
    pub pa_gain_tenths_db: i16,
    /// Hardware maximum safe SX1262 chip drive in dBm (`14` default; `<= 19` on Station G2 PA).
    pub max_drive_dbm: i8,
    /// Safe startup SX1262 chip drive in dBm applied at boot (`8` bare SX1262, `2` Station G2).
    pub initial_drive_dbm: i8,
}

impl BoardRfPower {
    /// Standard bare SX1262 board (0 dB external PA gain, +8 dBm startup drive, +14 dBm max drive).
    pub const BARE_SX1262: Self = Self {
        pa_gain_tenths_db: 0,
        max_drive_dbm: 14,
        initial_drive_dbm: 8,
    };

    /// B&Q Consulting Station G2 (+18.5 dB external PA, +2 dBm startup drive -> 20.5 dBm connector
    /// output, hardware max drive +14 dBm today and strictly <= 19 dBm PA input rating).
    pub const STATION_G2: Self = Self {
        pa_gain_tenths_db: 185,
        max_drive_dbm: 14,
        initial_drive_dbm: 2,
    };

    /// Estimated RF connector output power in tenths of a dBm (`drive_dbm * 10 + pa_gain_tenths_db`).
    #[must_use]
    pub const fn output_tenths_dbm(self, drive_dbm: i8) -> i16 {
        (drive_dbm as i16) * 10 + self.pa_gain_tenths_db
    }

    /// Highest safe SX1262 chip drive (`-9..=self.max_drive_dbm`) whose connector output
    /// (`drive_dbm * 10 + pa_gain_tenths_db`) never exceeds `max_eirp_dbm` (floor toward -∞).
    #[must_use]
    pub const fn clamp_drive_for_max_tx_dbm(self, max_eirp_dbm: i8) -> i8 {
        let max_tenths = (max_eirp_dbm as i16) * 10 - self.pa_gain_tenths_db;
        let drive_cap = max_tenths.div_euclid(10);
        if drive_cap < -9 {
            -9
        } else if drive_cap > self.max_drive_dbm as i16 {
            self.max_drive_dbm
        } else {
            drive_cap as i8
        }
    }
}

/// Volatile RAM-only RF target snapshotted when deliberate `cancel_sos_incident` clears
/// `persisted.assumed_region`, ensuring all 3 `DISTRESS_CANCEL` repeats transmit on the exact
/// rendezvous preset without ever re-persisting `assumed_region` to `open_sos.bin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CancelRfTarget {
    Region(RegionId),
    Native433,
}

const SOS_TARGET_NONE: u8 = 0;
const SOS_TARGET_NATIVE_433: u8 = 0xFF;

const fn encode_sos_target(res: DistressRfResolution) -> u8 {
    match res {
        DistressRfResolution::BleOnly => SOS_TARGET_NONE,
        DistressRfResolution::RegionRendezvous { region, .. } => region_id_to_u8(region) + 1,
        DistressRfResolution::CrossBandNativeFallback { .. } => SOS_TARGET_NATIVE_433,
    }
}

fn decode_sos_preset(code: u8) -> Option<SosRendezvousPreset> {
    if code == SOS_TARGET_NONE {
        return None;
    }
    if code == SOS_TARGET_NATIVE_433 {
        return Some(SosRendezvousPreset::for_433_native());
    }
    region_id_from_u8(code - 1).map(|r| RegionProfile::for_region(r).sos_rendezvous())
}

fn format_tenths_dbm(tenths: i16) -> FixedStr<12> {
    let mut s = FixedStr::<12>::new();
    let sign = if tenths < 0 { "-" } else { "" };
    let abs = tenths.unsigned_abs();
    let _ = write!(s, "{}{}.{}", sign, abs / 10, abs % 10);
    s
}

const fn region_id_to_u8(id: RegionId) -> u8 {
    match id {
        RegionId::BenchUnlicensed => 0,
        RegionId::Us915Wide500k => 1,
        RegionId::Eu868SubG3 => 2,
        RegionId::Eu868SubG1 => 3,
        RegionId::Au915Wide500k => 4,
    }
}

const fn region_id_from_u8(code: u8) -> Option<RegionId> {
    match code {
        0 => Some(RegionId::BenchUnlicensed),
        1 => Some(RegionId::Us915Wide500k),
        2 => Some(RegionId::Eu868SubG3),
        3 => Some(RegionId::Eu868SubG1),
        4 => Some(RegionId::Au915Wide500k),
        _ => None,
    }
}

/// Total number of on-device UI pages (`0=DASH, 1=CHAT, 2=PEERS, 3=BRIDGE, 4=RADIO`).
pub const UI_PAGE_COUNT: u8 = 5;

/// User-selectable color theme for color AMOLED/TFT device displays & companion UIs.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UiTheme {
    /// Obsidian high-contrast dark theme (ideal for AMOLED & low-light use).
    Dark = 0,
    /// Daylight high-contrast light theme (ideal for outdoor sunlight readability).
    Light = 1,
}

impl UiTheme {
    /// Short uppercase label for display headers and status bars.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Dark => "DARK",
            Self::Light => "LIGHT",
        }
    }

    /// Lowercase wire/JSON label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dark => "dark",
            Self::Light => "light",
        }
    }
}

/// On-device chat feed filter (`ALL` / `KS` / `EXT` / `BLE`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChatFilter {
    /// Show all messages across native Kestrel, external gateways, and BLE piconet.
    All = 0,
    /// Show native Kestrel messages only (`src_net_family == 0`).
    Kestrel = 1,
    /// Show external bridged gateway messages only (`src_net_family != 0`).
    External = 2,
    /// Show messages received/sent over the BLE piconet only.
    Ble = 3,
}

impl ChatFilter {
    /// Short uppercase pill label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "ALL",
            Self::Kestrel => "KS",
            Self::External => "EXT",
            Self::Ble => "BLE",
        }
    }

    /// Lowercase wire/JSON label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Kestrel => "ks",
            Self::External => "ext",
            Self::Ble => "ble",
        }
    }

    /// Next filter in cycle (`ALL -> KS -> EXT -> BLE -> ALL`).
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::All => Self::Kestrel,
            Self::Kestrel => Self::External,
            Self::External => Self::Ble,
            Self::Ble => Self::All,
        }
    }

    /// Whether a [`ChatEntry`] passes this filter.
    #[must_use]
    pub const fn matches(self, entry: &ChatEntry) -> bool {
        match self {
            Self::All => true,
            Self::Kestrel => entry.src_net_family == net_family::KESTREL,
            Self::External => entry.src_net_family != net_family::KESTREL,
            Self::Ble => entry.via_ble,
        }
    }
}

/// Default US 915 MHz bench LoRa configuration (Kestrel ch 29 = 917.250 MHz, safe low bench TX power).
pub const BENCH_LORA_CONFIG: LoRaConfig = LoRaConfig {
    frequency_hz: kestrel_core::routing::KESTREL_US915_DEFAULT_FREQ_HZ,
    bandwidth_khz: 250.0,
    spreading_factor: 9,
    coding_rate_denom: 5,
    sync_word_16: 0x5464,
    preamble_syms: 16,
    tx_power_dbm: 8,
};

/// Shared 32-byte lab-only bench group identifier (Mode A: Ed25519-Signed Sender Keys).
/// Security (`KA-33`, `KA-56`): installed ONLY under `insecure-bench-group` lab builds; kept
/// visible in production builds solely to detect and reject carried-over dev flash state!
const BENCH_GROUP_ID: [u8; 32] = *b"KESTREL-V1-HARDWARE-BENCH-GROUP1";

/// Bench-only root seed used to derive each beacon-verified member's Mode A sender chain key.
/// Security (KST-03): gated behind opt-in `insecure-bench-group` feature; default builds use CSPRNG keys.
#[cfg(feature = "insecure-bench-group")]
const BENCH_GROUP_MASTER: [u8; 32] = *b"KESTREL-BENCH-SENDER-CHAIN-ROOT1";

const HS_STAGE_MSG1: u8 = 0x01;
const HS_STAGE_MSG2: u8 = 0x02;

const MAX_PENDING_TX: usize = 16;
const RESERVED_LOCAL_TX: usize = 4;
const MAX_CAD_DEFERRALS: u8 = 4;
const CMD_BUF_LEN: usize = 1128;
const COMPANION_REPLY_BUF_LEN: usize = kestrel_core::companion::COMPANION_MAX_PLAINTEXT_LEN;
/// Machine timer (`RFC-0005 §2.2` `G8`): max wait between emitting `@KS XX2V2` and receiving
/// `@KS XX3V2` before expiring and zeroizing the pending responder handshake.
const COMPANION_XX2_XX3_TIMEOUT_MS: u64 = 10_000;
/// Machine timer (`RFC-0005 §2.2` `G8`): max wait between `@KS AUTH_OK` and host `@KS PINNED`
/// commit before rolling back the tentative bond without touching flash.
const COMPANION_TENTATIVE_PIN_TIMEOUT_MS: u64 = 10_000;
/// Machine timer (`RFC-0005 §2.4` `E10`): max wait between `@KS RECOVER_CHAL` and
/// `@KS RECOVER_PROOF` (client collects code before `RECOVER_INIT`).
const COMPANION_RECOVER_CHAL_TIMEOUT_MS: u64 = 15_000;
/// Human timer (`RFC-0005 §2.2` `G8`): physical SAS + `KEY` comparison and confirm window (`90 s`).
const COMPANION_PAIR_CONFIRM_TIMEOUT_MS: u64 = 90_000;
/// Human hold-straddle grace (`90 s + 5 s`) when a physical hold armed before timeout is in flight.
const COMPANION_PAIR_CONFIRM_GRACE_MS: u64 = 95_000;
/// Human timer (`RFC-0005 §2.3` `E1`): physical `3 s` hold / UI menu enrollment window (`120 s`).
const COMPANION_ENROLL_WINDOW_MS: u64 = 120_000;
/// Human timer (`RFC-0005 §2.4` `E10`): post-`RECOVER_OK` target pairing window (`120 s`).
const COMPANION_RECOVERY_TARGET_MS: u64 = 120_000;
/// Human timer (`RFC-0005 §2.3` `E10`): post-`BOND_ADD_OK` / `SESSION_ADD_OK` target window (`120 s`).
const COMPANION_BOND_ADD_TARGET_MS: u64 = 120_000;
/// Human timer (`RFC-0005 §2.3` `E3`): RAM-only `ENROLLING` session idle timeout (`10 min`).
const COMPANION_ENROLLING_IDLE_MS: u64 = 600_000;
/// Cooldown after explicit reject, 2 consecutive confirm timeouts, or 2 invalid recovery proofs (`30 s`).
const COMPANION_PAIR_COOLDOWN_MS: u64 = 30_000;
const _: () = assert!(
    MAX_COMPANION_BYTES >= COMPANION_REPLY_BUF_LEN + 16
        && MAX_COMPANION_BYTES * 2 + 8 <= CMD_BUF_LEN
);
/// RFC-0004 §2.5 steady-state periodic 1-hop discovery beacon interval (10 min + CSPRNG jitter, `KA-08`).
const PERIODIC_BEACON_INTERVAL_MS: u64 = 600_000;
/// Fast follow-up interval for the 2nd boot-burst beacon (`KA-08`).
const BOOT_BURST_BEACON_INTERVAL_MS: u64 = 20_000;

/// Non-blocking serial console abstraction (USB-Serial/JTAG or UART0).
pub trait SerialConsole {
    /// Write UTF-8 string bytes to the console.
    fn write_str(&mut self, s: &str);
    /// Non-blocking single-byte read from host serial.
    fn try_read_byte(&mut self) -> Option<u8>;
}

/// Board status LED / visual indicator abstraction.
pub trait StatusLed {
    /// Turn status LED on (`true`) or off (`false`).
    fn set(&mut self, on: bool);
}

#[derive(Clone, Copy)]
struct ChatDmMeta {
    active: bool,
    peer_id: [u8; 8],
    epoch: u16,
    seq: u32,
}

impl ChatDmMeta {
    const fn empty() -> Self {
        Self {
            active: false,
            peer_id: [0u8; 8],
            epoch: 0,
            seq: 0,
        }
    }
}

/// Single compact chat/event history entry with full mesh provenance & link metadata.
#[derive(Clone, Copy)]
pub struct ChatEntry {
    /// 4-byte ASCII badge (e.g. `b"KS  "`, `b"DM  "`, `b"TX  "`, `b"DM> "`, `b"GW+ "`, `b"GW~ "`, `b"GW! "`).
    pub tag: [u8; 4],
    /// Origin network family (`0 = Kestrel`, `1 = EXT_LORA_PSK`, `2 = EXT_LORA_REPEATER`, etc.).
    pub src_net_family: u8,
    /// Short origin network tag (`"KS"`, `"LORA-PSK"`, `"LORA-RPT"`, etc.).
    pub src_net_tag: [u8; 8],
    /// Valid byte count in `src_net_tag`.
    pub src_net_tag_len: u8,
    /// RFC-0006 trust tier (`0 = Native *`, `1 = Signed +`, `2 = Shared ~`, `3 = Unauth !`).
    pub trust_tier: u8,
    /// `true` if carried over BLE piconet, `false` if LoRa RF.
    pub via_ble: bool,
    /// Hop count observed on reception (`0` for direct/TX).
    pub hops: u8,
    /// Last signal RSSI in dBm (`0` for local TX).
    pub rssi: i16,
    /// Last signal SNR * 10 (`0` for local TX / BLE).
    pub snr_tenths: i16,
    /// Delivery state (`0 = RX`, `1 = TX sent`, `2 = authenticated ACK_RECEIPT verified`).
    pub ack_state: u8,
    /// Optional local wall-clock `(hour, minute)` resolved via `kestrel-geotz`.
    pub local_hhmm: Option<(u8, u8)>,
    /// 4-char uppercase hex short-ID of sender (or `b"SELF"`).
    pub src_short: [u8; 4],
    /// Message text payload (`32` ASCII bytes).
    pub text: [u8; 32],
    /// Valid byte count in `text`.
    pub text_len: usize,
}

impl ChatEntry {
    /// Empty placeholder entry.
    pub const fn empty() -> Self {
        Self {
            tag: *b"    ",
            src_net_family: net_family::KESTREL,
            src_net_tag: *b"KS      ",
            src_net_tag_len: 2,
            trust_tier: 0,
            via_ble: false,
            hops: 0,
            rssi: 0,
            snr_tenths: 0,
            ack_state: 0,
            local_hhmm: None,
            src_short: *b"    ",
            text: [0u8; 32],
            text_len: 0,
        }
    }

    /// Borrow `src_net_tag` as a `&str`.
    #[must_use]
    pub fn net_tag_str(&self) -> &str {
        core::str::from_utf8(
            self.src_net_tag
                .get(..usize::from(self.src_net_tag_len))
                .unwrap_or(&[]),
        )
        .unwrap_or("KS")
    }
}

/// Compact summary of an installed RFC-0006 `BridgePolicyRule` for on-device display.
#[derive(Clone, Copy)]
pub struct BridgeRuleSummary {
    /// Rule ID (`0..=7`).
    pub rule_id: u8,
    /// Active flag.
    pub enabled: bool,
    /// Source network family (`0..=4`).
    pub src_fam: u8,
    /// Destination network family (`0..=4`).
    pub dst_fam: u8,
    /// Short source tag.
    pub src_tag: [u8; 8],
    /// Active byte count in `src_tag`.
    pub src_tag_len: u8,
    /// Short destination tag.
    pub dst_tag: [u8; 8],
    /// Active byte count in `dst_tag`.
    pub dst_tag_len: u8,
    /// Maximum trust tier (`1..=3`).
    pub max_trust_tier: u8,
    /// Maximum rate in msgs/min.
    pub max_msgs_per_min: u16,
}

impl BridgeRuleSummary {
    /// Empty placeholder rule slot.
    pub const fn empty() -> Self {
        Self {
            rule_id: 0,
            enabled: false,
            src_fam: 0,
            dst_fam: 0,
            src_tag: [0u8; 8],
            src_tag_len: 0,
            dst_tag: [0u8; 8],
            dst_tag_len: 0,
            max_trust_tier: 3,
            max_msgs_per_min: 0,
        }
    }
}

/// Compact SX1262 continuous-RX watchdog telemetry snapshot for on-device display.
#[derive(Clone, Copy, Default)]
pub struct WatchdogDisplayStats {
    /// Quietest steady noise floor in half-dB (`-184` = `-92.0 dBm`), if measured.
    pub baseline_half_db: Option<i16>,
    /// Most recent instantaneous RSSI in half-dB, if measured.
    pub inst_rssi_half_db: Option<i16>,
    /// Floor-lockup restarts.
    pub restarts_floor: u32,
    /// Preamble-stall restarts.
    pub restarts_preamble: u32,
    /// Cumulative milliseconds spent deaf before restart.
    pub deaf_ms: u32,
}

/// Compact embedded `kestrel-geotz` local clock & timezone summary for on-device display.
#[derive(Clone, Copy, Default)]
pub struct GeoTzDisplayState {
    /// Whether geographic coordinates are known (GPS or companion/SPA sync).
    pub has_coords: bool,
    /// Latitude in `1e-5` degrees.
    pub lat_e5: i32,
    /// Longitude in `1e-5` degrees.
    pub lon_e5: i32,
    /// Resolved UTC offset in minutes (e.g. `-480` for UTC-8).
    pub offset_min: i16,
    /// Whether daylight-saving time is currently active.
    pub dst_active: bool,
    /// Whether manual timezone override is active.
    pub manual: bool,
    /// Local wall-clock `(hour, minute)` when UTC time is anchored.
    pub local_hhmm: Option<(u8, u8)>,
}

/// Compact verified peer summary for multi-page `PEERS` screen.
#[derive(Clone, Copy)]
pub struct PeerSummary {
    /// Raw 8-byte `NodeId`.
    pub node_id: [u8; 8],
    /// 16-char lowercase hex `NodeId`.
    pub id_hex: [u8; 16],
    /// Last verified beacon boot epoch.
    pub epoch: u16,
    /// Learned 16-bit `NextHopTable` relay handle (`0` = direct/unlearned).
    pub next_hop: u16,
    /// `true` if peer is in the non-evictable `Pinned` partition.
    pub pinned: bool,
    /// `true` if a `Noise_IK` forward-secret DM session is currently established.
    pub dm_ready: bool,
    /// 6-digit `Noise_IK` SAS code for this peer when `dm_ready == true`.
    pub dm_sas: Option<u32>,
    /// `true` if this peer is currently directly connected over BLE piconet (`RFC-0006`).
    pub via_ble: bool,
}

impl PeerSummary {
    /// Empty placeholder peer slot.
    pub const fn empty() -> Self {
        Self {
            node_id: [0u8; 8],
            id_hex: [b'0'; 16],
            epoch: 0,
            next_hop: 0,
            pinned: false,
            dm_ready: false,
            dm_sas: None,
            via_ble: false,
        }
    }
}

/// Compact BLE piconet transport status for on-device status pills.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BleLinkUiState {
    /// BLE transport inactive or unavailable.
    Idle = 0,
    /// Actively scanning for Kestrel `KS-BLE-1` piconet peers.
    Scanning = 1,
    /// Initiating GATT connection and reading `KS_PICONET_INFO`.
    Connecting = 2,
    /// At least one encrypted `KS-BLE-1` piconet link is up.
    Connected = 3,
}

/// Snapshot of live Kestrel node state pushed to attached OLED/TFT displays.
#[derive(Clone, Copy)]
pub struct DisplayState {
    /// Board display name (e.g. `"T3-S3"` or `"T-DECK"`).
    pub board: &'static str,
    /// Node forwarding role string (`"client"`, `"backbone"`, `"leaf"`).
    pub role: &'static str,
    /// 16-char lowercase hex NodeId.
    pub node_id_hex: [u8; 16],
    /// 16-char lowercase hex prefix (first 8 bytes) of this radio's Noise_XX companion static key.
    pub companion_fp_hex: [u8; 16],
    /// Monotonic persisted boot epoch (`RFC-0004 §1.1`).
    pub epoch: u16,
    /// Whether `KENC` v1 flash persistence is active.
    pub persisted: bool,
    /// Whether SX1262 initialized cleanly.
    pub radio_ok: bool,
    /// Carrier frequency in Hz.
    pub freq_hz: u32,
    /// Configured LoRa bandwidth in kHz (e.g., `125`, `250`, `500`).
    pub bw_khz: u16,
    /// Configured LoRa coding-rate denominator (`5..=8`, e.g. `5` for `CR 4/5`).
    pub cr_denom: u8,
    /// Spreading factor.
    pub sf: u8,
    /// 16-bit Kestrel sync word.
    pub sync_word: u16,
    /// Total TX packets.
    pub tx_count: u32,
    /// Total RX packets.
    pub rx_count: u32,
    /// Total relayed frames.
    pub relay_count: u32,
    /// Total PHY CRC errors.
    pub crc_errors: u32,
    /// Last received RSSI in dBm.
    pub last_rssi: i16,
    /// Last received SNR * 10 (e.g. `112` = `+11.2 dB`).
    pub last_snr_tenths: i16,
    /// Most recent 6-digit Noise_IK SAS code (`Some(sas)` once DM established).
    pub last_sas: Option<u32>,
    /// Short single-line status headline (`32` ASCII bytes).
    pub headline: [u8; 32],
    /// Valid byte count in `headline`.
    pub headline_len: usize,
    /// Last received plaintext/event message (`48` ASCII bytes).
    pub last_msg: [u8; 48],
    /// Valid byte count in `last_msg`.
    pub last_msg_len: usize,
    /// Optional interactive compose buffer (e.g. T-Deck / P4 keyboard input, `64` ASCII bytes).
    pub compose: [u8; 64],
    /// Valid byte count in `compose`.
    pub compose_len: usize,
    /// Whether an on-screen touchscreen keyboard overlay is currently open (e.g. T-Display P4).
    pub kb_open: bool,
    /// Active on-screen keyboard layer (`0=lower, 1=shift, 2=caps, 3=123, 4=sym`).
    pub kb_layer: u8,
    /// Currently pressed on-screen key `(row, col)` for instant touch highlight feedback.
    pub kb_pressed: Option<(u8, u8)>,
    /// Current display brightness percentage (`1..=100`, used by AMOLED/touch UIs).
    pub brightness_pct: u8,
    /// User-selected visual color theme (`Dark` or `Light`).
    pub theme: UiTheme,
    /// Active UI page (`0=DASH, 1=CHAT, 2=PEERS, 3=BRIDGE, 4=RADIO`).
    pub ui_page: u8,
    /// Active on-device chat filter (`All`, `Kestrel`, `External`, `Ble`).
    pub chat_filter: ChatFilter,
    /// Rolling 6-entry chat/event log (newest last).
    pub chat_log: [ChatEntry; 6],
    /// Valid entries in `chat_log` (`0..=6`).
    pub chat_count: usize,
    /// Snapshot of verified peers from `KeyStore` (`0..=6`).
    pub peer_list: [PeerSummary; 6],
    /// Valid entries in `peer_list` (`0..=6`).
    pub peer_count: usize,
    /// Active learned routes in `NextHopTable`.
    pub route_count: usize,
    /// Currently selected direct-DM target peer (`None` = Mode A Group broadcast).
    pub selected_peer: Option<[u8; 8]>,
    /// 16-char hex of `selected_peer` (valid when `selected_peer.is_some()`).
    pub selected_peer_hex: [u8; 16],
    /// Whether `selected_peer` has an established `Noise_IK` DM session.
    pub selected_peer_dm_ready: bool,
    /// 6-digit SAS code for `selected_peer` when `selected_peer_dm_ready == true`.
    pub selected_peer_sas: Option<u32>,
    /// `true` when at least one encrypted BLE piconet peer is connected (`RFC-0006`).
    pub ble_connected: bool,
    /// Fine-grained BLE transport state (`Idle`, `Scanning`, `Connecting`, `Connected`).
    pub ble_ui_state: BleLinkUiState,
    /// Total Kestrel frames received over BLE piconet (`RFC-0006`).
    pub ble_rx_count: u32,
    /// Total Kestrel frames transmitted over BLE piconet (`RFC-0006`).
    pub ble_tx_count: u32,
    /// Whether RFC-0006 selective cross-mesh bridge master switch is enabled.
    pub gw_bridge_master: bool,
    /// Whether RFC-0005 opaque bridge uplink is enabled.
    pub opaque_bridge_enabled: bool,
    /// Count of installed selective bridge rules (`0..=8`).
    pub gw_rule_count: u8,
    /// Up to 4 installed bridge rules for on-device display.
    pub gw_rules: [BridgeRuleSummary; 4],
    /// Total frames approved by selective bridge policy.
    pub gw_allow_count: u32,
    /// Total frames denied by selective bridge policy.
    pub gw_drop_count: u32,
    /// SX1262 continuous-RX deafness watchdog telemetry.
    pub watchdog: WatchdogDisplayStats,
    /// Embedded `kestrel-geotz` local clock & timezone state.
    pub geotz: GeoTzDisplayState,
    /// Compact advisory GNSS telemetry health (UBX `NAV-PVT` / `NAV-STATUS` / `MON-RF`).
    pub gnss: GnssHealth,
    /// SX1262 chip TX drive power in dBm.
    pub tx_power_dbm: i8,
    /// Estimated connector TX output power in tenths of a dBm (`drive * 10 + pa_gain_tenths_db`, `KA-55`).
    pub tx_output_tenths_dbm: i16,
    /// External PA gain in tenths of a dB (`0` for bare SX1262, `185` for Station G2, `KA-55`).
    pub pa_gain_tenths_db: i16,
    /// Active regulatory region code (`"BENCH"`, `"US915"`, `"EU868_G3"`, etc., `KA-40`).
    pub region_code: &'static str,
    /// Active boot/storage/entropy fault reason (`Some(...)` means TX is disabled, `KA-14`/`KA-15`/`KA-19`).
    pub fault_reason: Option<&'static str>,
    /// Pending companion `Noise_XX` pairing SAS (strictly separated from DM SAS, `KA-30`, `KA-54`).
    pub pair_sas: Option<u32>,
    /// True when an unapproved companion pairing awaits explicit local accept/reject (`KA-30`).
    pub pending_pairing: bool,
    /// True when an on-device physical action confirm (`ENROLL`/`RECOVER`/`BOND_ADD`/etc.) is armed.
    pub pending_confirm: bool,
    /// Short companion security badge (`"LOCKED"`, `"BONDED"`, `"ENROLL"`, `"TEMP"`, `"UNBONDED"`).
    pub companion_badge: &'static str,
    /// True when built with insecure lab-only `bench-dev` features (`KA-31`, `KA-54`).
    pub dev_mode: bool,
    /// Cumulative security and reliability telemetry counters (`KA-53`).
    pub security_counters: SecurityCounters,
    /// Pure state-classified full-screen UI focus modal (`D-1`, `B1-F1`, `A1`–`A8`).
    ///
    /// Derived strictly from typed fault/confirm/pairing/enroll state and firmware deadlines
    /// (never from `headline` or `last_msg`). Display drivers MUST render this modal whenever
    /// `modal.is_modal()` is true, ignoring `headline`, `last_msg`, and `ui_page`.
    pub modal: ui_modal::UiModal,
    /// Transient tentative-pinning state (`B4-F1`, `A1` rev 3, `M10`): `true` strictly between
    /// physical SAS approval (`@KS AUTH_OK`) and host `@KS PINNED` commit/rollback.
    /// Drawn from state rather than `last_msg` so stale `"Awaiting CLI pin"` text can never linger.
    pub tentative_pin: bool,
}

/// Uniform non-blocking boot splash hold duration across e-paper, OLED, and TFT/AMOLED displays
/// (owner logo rulings 1–3 + never-blocking addendum).
pub const BOOT_SPLASH_HOLD_MS: u64 = 1_000;
/// Upper bound on splash hold extension while `DisplaySink::is_refreshing()` stays true
/// (prevents a stuck e-paper BUSY pin from holding the logo forever).
pub const BOOT_SPLASH_MAX_HOLD_MS: u64 = 6_000;
/// Bounded flush window (`250 ms`) after a successful Condition 4 / recovery wipe before the
/// firmware triggers a clean software reboot so `@KS WIPE_OK` and display state flush cleanly
/// to the host before USB/UART resets (`W-1`, `W-4`).
pub const WIPE_AUTO_REBOOT_DELAY_MS: u64 = 250;
/// Hard upper bound (`6_000 ms`) a scheduled post-wipe reboot may wait for an asynchronous
/// display (e.g. SSD1681 / JD79656 / ED047TC1 e-paper) to accept and complete painting the
/// `FACTORY RESET` / `WIPE INCOMPLETE` banner before resetting anyway so a stuck BUSY pin can
/// never stall reboot.
pub const WIPE_REBOOT_DISPLAY_MAX_WAIT_MS: u64 = 6_000;
/// Maximum time (`10 s`) to wait for an asynchronous mirrored flash backend (e.g. nRF52840 MPSL
/// timeslot flash) to finish physical erase + `0xFF` read-back verification before declaring the
/// wipe non-durable (`W-6`).
pub const WIPE_FLUSH_TIMEOUT_MS: u64 = 10_000;

/// Typed intent for a firmware-initiated software reboot (`W-1`, `W-4`, `W-6`, failed-erase ruling).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RebootReason {
    /// Physical flash erase completed and verified (`0xFF` read-back on nRF52840); reboot cleanly
    /// into fresh factory state (`GPREGRET = 0`, `WIPE_INCOMPLETE` retention cleared).
    CleanFactory,
    /// An initial wipe command failed or timed out; reboot ONCE with the board's `WIPE_INCOMPLETE`
    /// retention flag set so boot immediately enters the on-device `STORAGE FAULT` recovery screen
    /// (skipping KENC load and BLE radio so the 5 s hold runs uncontended). NEVER scheduled on a
    /// second failure during physical recovery (`trigger_factory_reset_recovery`).
    FaultRecovery,
}

/// Boot-retained `WIPE INCOMPLETE` state machine for nRF52840 (`dongle-nordic` Nordic PCA10059
/// Open USB Bootloader + `techo`/`techo-lite` Adafruit nRF52 Bootloader).
///
/// The Nordic PCA10059 Open USB Bootloader masks `POWER.GPREGRET2` with `~0xA8`
/// (`BOOTLOADER_DFU_GPREGRET2 = 0xA8`, clearing bits 7, 5, 3). Therefore `WIPE INCOMPLETE`
/// retention uses a retained `.uninit` RAM [`WipeIncompleteRecord`] (96-bit magic + guard +
/// checksum) corroborated by a 4-bit non-`0xA8` `POWER.GPREGRET2` sentinel (`0x56`), and
/// sticky-re-arms on every `WIPE INCOMPLETE` boot until `RebootReason::CleanFactory` clears it.
pub mod wipe_retention {
    /// Bits cleared by the Nordic PCA10059 Open USB Bootloader (`BOOTLOADER_DFU_GPREGRET2`).
    pub const NRF_GPREGRET2_NORDIC_CLEARED_MASK: u8 = 0xA8;

    /// 4-bit corroborating sentinel (`0b0101_0110`: bits 6, 4, 2, 1) with zero overlap with
    /// [`NRF_GPREGRET2_NORDIC_CLEARED_MASK`] (`0xA8`) and zero overlap with bit 0
    /// (`CLEAN_RESET_DONE`). Requiring 4 bits prevents any single fault flag (such as bit 6
    /// `DEFAULT_IRQ_FLAG = 0x40` alone) from ever matching.
    pub const NRF_GPREGRET2_WIPE_SENTINEL: u8 = (1 << 6) | (1 << 4) | (1 << 2) | (1 << 1);

    /// Primary `.uninit` RAM magic word (`"KSWI"`).
    pub const WIPE_INCOMPLETE_MAGIC: u32 = 0x4B53_5749;
    /// Secondary `.uninit` RAM guard word.
    pub const WIPE_INCOMPLETE_GUARD: u32 = 0xA5C3_961E;

    /// Retained `.uninit` RAM record for `WIPE INCOMPLETE` recovery across resets.
    #[repr(C)]
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct WipeIncompleteRecord {
        pub magic: u32,
        pub guard: u32,
        pub boots: u32,
        pub checksum: u32,
    }

    impl WipeIncompleteRecord {
        /// Deterministic 32-bit integrity tag over `(magic, guard, boots)`.
        #[must_use]
        pub const fn compute_checksum(magic: u32, guard: u32, boots: u32) -> u32 {
            (magic ^ guard ^ boots).wrapping_add(0x9E37_79B9)
        }

        /// Construct an armed record for `boots` (clamped to `>= 1`).
        #[must_use]
        pub const fn armed(boots: u32) -> Self {
            let b = if boots == 0 { 1 } else { boots };
            Self {
                magic: WIPE_INCOMPLETE_MAGIC,
                guard: WIPE_INCOMPLETE_GUARD,
                boots: b,
                checksum: Self::compute_checksum(WIPE_INCOMPLETE_MAGIC, WIPE_INCOMPLETE_GUARD, b),
            }
        }

        /// Construct an explicitly cleared record (used on `CleanFactory` and normal boots).
        #[must_use]
        pub const fn cleared() -> Self {
            Self {
                magic: 0,
                guard: 0,
                boots: 0,
                checksum: 0,
            }
        }

        /// Returns `true` iff magic, guard, non-zero boot counter, and checksum all match.
        #[must_use]
        pub const fn is_valid(&self) -> bool {
            self.magic == WIPE_INCOMPLETE_MAGIC
                && self.guard == WIPE_INCOMPLETE_GUARD
                && self.boots >= 1
                && self.checksum == Self::compute_checksum(self.magic, self.guard, self.boots)
        }
    }

    /// Evaluate nRF52840 boot-time `WIPE INCOMPLETE` retention from both `.uninit` RAM and
    /// `POWER.GPREGRET2`.
    ///
    /// Returns `(boot_wipe_incomplete, next_record, next_gpregret2)`:
    /// - When BOTH `ram_rec.is_valid()` AND `(gpregret2_raw & 0x56) == 0x56` hold, returns
    ///   `true` with a sticky-re-armed record (`boots + 1`) and `NRF_GPREGRET2_WIPE_SENTINEL`
    ///   so any subsequent `RESET`, watchdog, crash, or console `reboot` stays in
    ///   `WIPE INCOMPLETE` until an on-device recovery hold completes `CleanFactory`.
    /// - Otherwise returns `(false, cleared, 0)`.
    #[must_use]
    pub const fn eval_nrf_wipe_incomplete_boot(
        ram_rec: WipeIncompleteRecord,
        gpregret2_raw: u8,
    ) -> (bool, WipeIncompleteRecord, u8) {
        let ram_ok = ram_rec.is_valid();
        let gpreg_ok = (gpregret2_raw & NRF_GPREGRET2_WIPE_SENTINEL) == NRF_GPREGRET2_WIPE_SENTINEL;
        if ram_ok && gpreg_ok {
            (
                true,
                WipeIncompleteRecord::armed(ram_rec.boots.saturating_add(1)),
                NRF_GPREGRET2_WIPE_SENTINEL,
            )
        } else {
            (false, WipeIncompleteRecord::cleared(), 0)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PendingWipeKind {
    Companion,
    Recovery,
    #[cfg(feature = "debug-plaintext-cli")]
    DebugCli,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WipeOutcome {
    Durable,
    EraseErr,
    NotDurable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PendingWipeFlush {
    kind: PendingWipeKind,
    deadline_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PendingReboot {
    earliest_at_ms: u64,
    max_at_ms: u64,
    reason: RebootReason,
}

/// Bit 2 of `ui_prefs.bin` flags byte (`flags & 0x04`): owner opt-in for showing the K-wing brand
/// mark once true soft power-off lands (Logo Ruling 4; defaults to `false` = blank off-state).
const UI_PREF_FLAG_OFF_BRANDING: u8 = 0x04;
/// Hourly flash-write cap on `off_branding` preference commits (prevents scripted toggle loops
/// from bypassing the KENC wear budget).
const OFF_BRANDING_MAX_SAVES_PER_HOUR: u8 = 4;

/// Non-blocking boot splash initiation result returned by [`DisplaySink::render_boot_splash`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplashOutcome {
    /// Display has no splash artwork (e.g., headless `NoopDisplay` or blocking HV e-paper);
    /// render live status immediately.
    Unsupported,
    /// Boot splash was painted or triggered asynchronously without blocking startup.
    Shown,
    /// Panel is currently busy; engine must retry on a subsequent `poll()` tick.
    Busy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BootSplashState {
    Pending,
    Holding { until_ms: u64, max_until_ms: u64 },
    Done,
}

fn fnv1a_update(mut h: u32, bytes: &[u8]) -> u32 {
    for &b in bytes {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// Shared routine status refresh cooldown floor across all e-paper drivers (`epd213`, `epaper`,
/// `epd47`) to prevent unnecessary high-voltage booster cycling during quiet BLE/RF chatter.
/// User page/theme switches, modal transitions, pairing prompts, and fault changes bypass this
/// cooldown immediately.
pub const EPAPER_STATUS_REFRESH_COOLDOWN_MS: u64 = 120_000;

/// Pure dashboard pixel-hash skip gate shared across all e-paper drivers (`epd213`, `epaper`,
/// `epd47`).
///
/// Returns `true` ONLY when:
/// - at least one prior frame has been flushed (`has_prior_refresh`),
/// - the rendered framebuffer hash matches the last flushed hash (`hash == last_hash`), AND
/// - none of the immediate-update transitions occurred (`user_switched`, `modal_changed`,
///   `pairing_changed`, `fault_changed`).
///
/// Full-screen modal render paths flush unconditionally before reaching this gate; keeping
/// `modal_changed` exempt here also guarantees modal-exit transitions onto a matching dashboard
/// framebuffer can never be suppressed.
#[must_use]
pub const fn should_skip_epaper_pixel_flush(
    has_prior_refresh: bool,
    hash: u32,
    last_hash: u32,
    user_switched: bool,
    modal_changed: bool,
    pairing_changed: bool,
    fault_changed: bool,
) -> bool {
    has_prior_refresh
        && hash == last_hash
        && !user_switched
        && !modal_changed
        && !pairing_changed
        && !fault_changed
}

/// Non-zero FNV-1a signature identifying the active fault banner shown on screen (`0` = healthy).
///
/// Used by e-paper drivers to bypass refresh cooldown **only** when a fault first appears or
/// changes, never on every subsequent status update while the same fault remains active.
#[must_use]
pub fn display_fault_key(s: &DisplayState) -> u32 {
    let label = if let Some(reason) = s.fault_reason {
        reason
    } else if !s.radio_ok {
        "RADIO FAULT"
    } else {
        return 0;
    };
    let h = fnv1a_update(0x811C_9DC5, label.as_bytes());
    if h == 0 {
        1
    } else {
        h
    }
}

/// Content-significance hash for e-paper dirty detection.
///
/// Intentionally excludes bare `tx_count`, `rx_count`, `relay_count`, `crc_errors`, and
/// `last_rssi` increments on Page 0 so routine beacons/chatter do not trigger full e-paper
/// refreshes (preserving the 2-refresh healthy boot and extending panel life). Those counters
/// catch up automatically whenever any real event (peer/message/headline/fault/page/theme/
/// pairing/BLE/GW/RF-profile/GeoTZ change) triggers a redraw.
#[must_use]
pub fn epaper_significant_hash(s: &DisplayState) -> u32 {
    // A1 / A8: while any focus modal is active, e-paper dirtiness depends ONLY on the pure
    // modal fingerprint (which hashes modal variant, typed fields, and upper-bound milestone
    // bucket — never `headline`, `last_msg`, `chat_count`, or RF chatter).
    if s.modal.is_modal() {
        return s.modal.epaper_hash_fingerprint();
    }
    let mut h = 0x811C_9DC5u32;
    h = fnv1a_update(h, &s.modal.epaper_hash_fingerprint().to_le_bytes());
    h = fnv1a_update(h, &[s.ui_page, s.theme as u8]);
    h = fnv1a_update(
        h,
        &[
            u8::from(s.radio_ok),
            u8::from(s.persisted),
            u8::from(s.pending_pairing),
            u8::from(s.pending_confirm),
            u8::from(s.tentative_pin),
            u8::from(s.dev_mode),
            u8::from(s.ble_connected),
            u8::from(s.gw_bridge_master),
            s.sf,
        ],
    );
    h = fnv1a_update(h, s.board.as_bytes());
    h = fnv1a_update(h, s.role.as_bytes());
    h = fnv1a_update(h, &s.node_id_hex);
    h = fnv1a_update(h, &s.companion_fp_hex);
    h = fnv1a_update(h, &s.epoch.to_le_bytes());
    h = fnv1a_update(h, &s.freq_hz.to_le_bytes());
    h = fnv1a_update(h, &[s.tx_power_dbm as u8]);
    h = fnv1a_update(h, &s.tx_output_tenths_dbm.to_le_bytes());
    h = fnv1a_update(h, s.region_code.as_bytes());
    h = fnv1a_update(h, &(s.peer_count as u32).to_le_bytes());
    h = fnv1a_update(h, &(s.route_count as u32).to_le_bytes());
    h = fnv1a_update(h, &(s.chat_count as u32).to_le_bytes());
    if let Some(fault) = s.fault_reason {
        h = fnv1a_update(h, fault.as_bytes());
    }
    if let Some(sas) = s.pair_sas {
        h = fnv1a_update(h, &sas.to_le_bytes());
    }
    if let Some(sas) = s.last_sas {
        h = fnv1a_update(h, &sas.to_le_bytes());
    }
    h = fnv1a_update(h, s.headline.get(..s.headline_len).unwrap_or(&[]));
    h = fnv1a_update(h, s.last_msg.get(..s.last_msg_len).unwrap_or(&[]));
    h = fnv1a_update(h, &s.geotz.offset_min.to_le_bytes());
    h = fnv1a_update(
        h,
        &[
            u8::from(s.geotz.dst_active),
            u8::from(s.geotz.has_coords),
            u8::from(s.gnss.ubx_active),
            u8::from(s.gnss.fix_ok),
            s.gnss.fix_type,
            s.gnss.spoof_state as u8,
            s.gnss.jamming_state as u8,
        ],
    );
    // Intentionally exclude `s.geotz.local_hhmm` so a quiet e-paper display never triggers
    // minute-by-minute HV refreshes; the displayed clock catches up on the next real event.
    match s.ui_page {
        1 => {
            for e in s.chat_log.iter().take(s.chat_count) {
                h = fnv1a_update(h, &e.src_short);
                h = fnv1a_update(h, e.text.get(..e.text_len).unwrap_or(&[]));
            }
        }
        2 => {
            for p in s.peer_list.iter().take(s.peer_count) {
                h = fnv1a_update(h, &p.id_hex);
                h = fnv1a_update(h, &p.epoch.to_le_bytes());
                h = fnv1a_update(h, &p.next_hop.to_le_bytes());
                if let Some(sas) = p.dm_sas {
                    h = fnv1a_update(h, &sas.to_le_bytes());
                }
            }
        }
        3 => {
            h = fnv1a_update(h, &[u8::from(s.opaque_bridge_enabled), s.gw_rule_count]);
            h = fnv1a_update(h, &s.gw_allow_count.to_le_bytes());
            h = fnv1a_update(h, &s.gw_drop_count.to_le_bytes());
            h = fnv1a_update(h, &s.ble_rx_count.to_le_bytes());
            h = fnv1a_update(h, &s.ble_tx_count.to_le_bytes());
        }
        4 => {
            h = fnv1a_update(h, &s.crc_errors.to_le_bytes());
            h = fnv1a_update(h, &s.last_rssi.to_le_bytes());
            h = fnv1a_update(h, &s.watchdog.restarts_floor.to_le_bytes());
            h = fnv1a_update(h, &s.watchdog.restarts_preamble.to_le_bytes());
        }
        _ => {}
    }
    h
}

/// Optional board display sink (OLED, TFT, AMOLED, or e-paper).
pub trait DisplaySink {
    /// Render an updated Kestrel telemetry snapshot onto the screen.
    ///
    /// Returns `true` when the frame was accepted/displayed (or already matches the current
    /// framebuffer), or `false` when the panel refused the write (e.g., an e-paper controller is
    /// busy refreshing or cooling down) and the engine MUST keep `display_dirty` set and retry on
    /// subsequent `poll()` ticks until accepted.
    fn render(&mut self, state: &DisplayState) -> bool;

    /// Trigger the non-blocking K-wing boot splash on the first healthy render (`fault_reason` is
    /// `None` and radio is ready or board is `ble_only`). Implementations MUST NOT block startup
    /// waiting for slow refreshes.
    fn render_boot_splash(&mut self) -> SplashOutcome {
        SplashOutcome::Unsupported
    }

    /// Returns `true` while the panel is still asynchronously drawing the last accepted frame
    /// (e.g., an e-paper controller's BUSY line is asserted). Used to begin the 1.0 s splash hold
    /// after the splash image finishes painting on screen.
    fn is_refreshing(&mut self) -> bool {
        false
    }

    /// Report the 6-digit pairing SAS code currently finished and visible on the physical display.
    ///
    /// - `None`: headless board or test harness without a physical display (no screen visibility gate).
    /// - `Some(None)`: physical display is expected (or failed detection) and has not finished
    ///   rendering any pairing SAS code on the glass yet.
    /// - `Some(Some(sas))`: physical display has completed rendering `sas` on the glass.
    fn visible_pair_sas(&mut self) -> Option<Option<u32>> {
        None
    }

    /// Report the non-SAS confirmation modal sequence number currently finished and visible on
    /// the physical display (`A7`, `M9`).
    ///
    /// **Fails closed by default (`Some(None)`)** so any display driver that omits drawn-sequence
    /// reporting cannot silently bypass the `A7` visibility gate. Only genuinely headless boards
    /// ([`NoopDisplay`]) explicitly override this to return `None`.
    fn visible_confirm_seq(&mut self) -> Option<Option<u32>> {
        ui_modal::DEFAULT_VISIBLE_CONFIRM_SEQ
    }

    /// Optional hardware diagnostics & lossless framebuffer snapshot over serial console.
    fn dump_diagnostics(&mut self, _include_fb: bool, _emit: &mut dyn FnMut(&str)) {}
}

/// No-op display implementation for headless boards.
pub struct NoopDisplay;

impl DisplaySink for NoopDisplay {
    fn render(&mut self, _state: &DisplayState) -> bool {
        true
    }

    fn visible_confirm_seq(&mut self) -> Option<Option<u32>> {
        None
    }
}

struct ConsoleWriter<'a, C: SerialConsole>(&'a mut C);

impl<C: SerialConsole> Write for ConsoleWriter<'_, C> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.0.write_str(s);
        Ok(())
    }
}

/// Explicit TX queue traffic class preventing boolean-flag collisions across PRs
/// (`Local`, `SosEmergency`, `Relay`, `Bridge`, `Recovery`, `RecoveryReply`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TxClass {
    Local,
    /// Active SOS rendezvous emergency frame (`DISTRESS`, `DISTRESS_KEY`, `DISTRESS_CANCEL`,
    /// Active `DISTRESS` / `DISTRESS_KEY` / `DISTRESS_CANCEL` emergency TX (ranked strictly first
    /// in TX queue priority, preemption, and rendezvous hourly duty budget under `RFC-0004 §4.0a`).
    SosEmergency,
    /// Active incident two-way rescue DM TX (`SOS_DM_MSG2`, `SOS_DM_DATA`, `SOS_ACK`,
    /// `SOS_DM_RETRY`) under `RFC-0004 §4.0a` / `RFC-0003 §6.4` (`R-01`), bounded to 80% of the
    /// rendezvous hourly duty cap so rescue DM frames can never starve or displace `DISTRESS`.
    SosRescueDm,
    Relay,
    Bridge,
    Recovery,
    RecoveryReply,
}

impl TxClass {
    #[inline]
    const fn is_local(self) -> bool {
        matches!(
            self,
            Self::Local
                | Self::SosEmergency
                | Self::SosRescueDm
                | Self::Recovery
                | Self::RecoveryReply
        )
    }

    #[inline]
    const fn is_sos_emergency(self) -> bool {
        matches!(self, Self::SosEmergency)
    }

    #[inline]
    const fn is_sos_rescue_dm(self) -> bool {
        matches!(self, Self::SosRescueDm)
    }

    #[inline]
    const fn is_sos_any(self) -> bool {
        matches!(self, Self::SosEmergency | Self::SosRescueDm)
    }

    #[inline]
    const fn is_bridge(self) -> bool {
        matches!(self, Self::Bridge)
    }

    #[inline]
    const fn is_recovery(self) -> bool {
        matches!(self, Self::Recovery | Self::RecoveryReply)
    }

    #[inline]
    const fn is_recovery_reply(self) -> bool {
        matches!(self, Self::RecoveryReply)
    }
}

/// `SA-R02` (`A4 = QS`): Returns `true` iff a TX queue slot holds an own `DISTRESS` or companion
/// `DISTRESS_KEY` frame (`SOS_TX` / `SOS_KEY`) governed by queue-with-supersede. Relayed
/// `DISTRESS`, `DISTRESS_CANCEL`, interrogate replies, rescue DMs, and ordinary traffic are
/// strictly excluded.
#[inline]
fn is_own_distress_qs_slot(tx_class: TxClass, tag: &str) -> bool {
    tx_class.is_sos_emergency() && matches!(tag, "SOS_TX" | "SOS_KEY")
}

/// `SA-R02` (`A4 = QS`): Returns `true` iff a queued own `DISTRESS` (`SOS_TX` / `SOS_KEY`) has
/// already exhausted its initial `MAX_CAD_DEFERRALS` window and entered long-hold QS.
#[inline]
fn is_qs_long_held(slot: &PendingTx) -> bool {
    is_own_distress_qs_slot(slot.tx_class, slot.tag) && slot.cad_retries >= MAX_CAD_DEFERRALS
}

/// `SA-R02` (`A4 = QS`): Returns `true` iff an incoming frame must supersede an existing queued
/// slot so only the newest own `DISTRESS` build holds a queue slot.
/// - A newer `SOS_TX` supersedes any older queued `SOS_TX` and any stale companion `SOS_KEY`.
/// - A newer `SOS_KEY` supersedes any older queued `SOS_KEY` (preserving its paired `SOS_TX`).
/// - Relayed `DISTRESS` (`TxClass::Relay`), `SOS_CANCEL`, `SOS_INTERR`, rescue DMs, and ordinary
///   traffic are never superseded.
#[inline]
fn qs_supersedes_slot(
    incoming_class: TxClass,
    incoming_tag: &str,
    existing_class: TxClass,
    existing_tag: &str,
) -> bool {
    if !incoming_class.is_sos_emergency() || !existing_class.is_sos_emergency() {
        return false;
    }
    match incoming_tag {
        "SOS_TX" => matches!(existing_tag, "SOS_TX" | "SOS_KEY"),
        "SOS_KEY" => existing_tag == "SOS_KEY",
        _ => false,
    }
}

/// `SA-R02` (`A4 = QS`): Compute CAD `ChannelBusy` deferral delay in milliseconds.
/// - Initial retries (`cad_retries < MAX_CAD_DEFERRALS`): `120 + jitter_ms` (`120..359 ms`).
/// - Long-hold QS retries (`cad_retries >= MAX_CAD_DEFERRALS`, own `SOS_TX` / `SOS_KEY` only):
///   bounded exponential backoff `min(250 << (cad_retries - 4), 2_000) + jitter_ms`
///   (`250..2_239 ms`) so persistent congestion avoids tight retune spin while airing promptly
///   once the channel clears.
#[inline]
const fn cad_defer_ms(cad_retries: u8, jitter_ms: u64) -> u64 {
    if cad_retries < MAX_CAD_DEFERRALS {
        120u64.saturating_add(jitter_ms)
    } else {
        let shift = cad_retries.saturating_sub(MAX_CAD_DEFERRALS);
        let clamped = if shift > 3 { 3 } else { shift };
        (250u64 << clamped).saturating_add(jitter_ms)
    }
}

/// Select the next ready TX slot from `tx_queue` (`F-13` + `SA-R02`):
/// 1. Urgent / fresh `SosEmergency` (`SOS_CANCEL`, `SOS_INTERR`, `SOS_INTERR_KEY`, or own
///    `SOS_TX`/`SOS_KEY` with `cad_retries < MAX_CAD_DEFERRALS`), first ready queue slot (matching
///    `main`'s scan order).
/// 2. Ready `SosRescueDm`, first ready queue slot (so a long-held `QS` beacon never starves a live
///    rescue DM exchange behind it).
/// 3. When a long-held `QS` own `DISTRESS` (`cad_retries >= MAX_CAD_DEFERRALS`) is ready alongside
///    ready non-SOS frames (`allow_non_sos`), compare the earliest `send_at_ms` of each and pick
///    the older one (ties go to `QS` own `DISTRESS`). Every busy deferral advances the `QS` slot's
///    `send_at_ms`, so trailing frames always make progress without starving the held `DISTRESS`.
///    When no `QS` slot is in long-hold, returns the first ready non-SOS slot (matching `main`).
#[cfg(test)]
fn select_ready_tx_slot(
    tx_queue: &[PendingTx; MAX_PENDING_TX],
    now: u64,
    allow_non_sos: bool,
) -> Option<usize> {
    select_ready_tx_slot_opts(tx_queue, now, allow_non_sos, true)
}

fn select_ready_tx_slot_opts(
    tx_queue: &[PendingTx; MAX_PENDING_TX],
    now: u64,
    allow_non_sos: bool,
    allow_sos: bool,
) -> Option<usize> {
    let mut first_urgent: Option<usize> = None;
    let mut best_qs_held: Option<(usize, u64)> = None;
    let mut first_rescue_dm: Option<usize> = None;
    let mut first_other: Option<usize> = None;
    let mut oldest_other: Option<(usize, u64)> = None;

    for (i, slot) in tx_queue.iter().enumerate() {
        if !slot.used || now < slot.send_at_ms {
            continue;
        }
        if slot.tx_class.is_sos_emergency() {
            if !allow_sos {
                continue;
            }
            if is_qs_long_held(slot) {
                if best_qs_held.is_none_or(|(_, t)| slot.send_at_ms < t) {
                    best_qs_held = Some((i, slot.send_at_ms));
                }
            } else if first_urgent.is_none() {
                first_urgent = Some(i);
            }
        } else if slot.tx_class.is_sos_rescue_dm() {
            if !allow_sos {
                continue;
            }
            if first_rescue_dm.is_none() {
                first_rescue_dm = Some(i);
            }
        } else if allow_non_sos || slot.sos_target != SOS_TARGET_NONE {
            if first_other.is_none() {
                first_other = Some(i);
            }
            if oldest_other.is_none_or(|(_, t)| slot.send_at_ms < t) {
                oldest_other = Some((i, slot.send_at_ms));
            }
        }
    }

    if first_urgent.is_some() {
        return first_urgent;
    }
    if first_rescue_dm.is_some() {
        return first_rescue_dm;
    }
    match (best_qs_held, oldest_other) {
        (Some((q_idx, q_at)), Some((o_idx, o_at))) => {
            if o_at < q_at {
                Some(o_idx)
            } else {
                Some(q_idx)
            }
        }
        (Some((q_idx, _)), None) => Some(q_idx),
        (None, _) => first_other,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HsStartResult {
    Sent,
    Reused,
    Failed,
}

#[derive(Clone, Copy)]
struct PendingTx {
    used: bool,
    tx_class: TxClass,
    cad_retries: u8,
    reply_group_idx: u8,
    reply_want_ack: bool,
    /// Encoded §4.0a rendezvous target (`F-11`: `0` = none, `1..=5` = `region_id_to_u8 + 1`,
    /// `0xFF` = `Native433`). Fits inside existing struct alignment padding (0 extra bytes).
    sos_target: u8,
    dst_peer_id: [u8; 8],
    send_at_ms: u64,
    len: usize,
    tag: &'static str,
    relay_grant: RelayGrant,
    buf: [u8; LORA_MAX_FRAME_LEN],
}

impl PendingTx {
    const fn empty() -> Self {
        Self {
            used: false,
            tx_class: TxClass::Local,
            cad_retries: 0,
            reply_group_idx: 0,
            reply_want_ack: false,
            sos_target: SOS_TARGET_NONE,
            dst_peer_id: [0u8; 8],
            send_at_ms: 0,
            len: 0,
            tag: "",
            relay_grant: RelayGrant::None,
            buf: [0u8; LORA_MAX_FRAME_LEN],
        }
    }
}

// Max KSLA v2 wire frame is `Resp` (163 B); 168 B gives 5 B headroom while trimming 96 B
// from `BenchApp`'s 4-slot control queue (`nrf52840 [techo,ble-peripheral]` stack budget).
const KSLA_TX_BUF_LEN: usize = 168;

#[derive(Clone, Copy)]
struct KslaPendingTx {
    used: bool,
    len: u8,
    target_slot: u8,
    buf: [u8; KSLA_TX_BUF_LEN],
}

impl KslaPendingTx {
    const fn empty() -> Self {
        Self {
            used: false,
            len: 0,
            target_slot: 0,
            buf: [0u8; KSLA_TX_BUF_LEN],
        }
    }
}

const BLE_SLOT_NONE: u8 = u8::MAX;

#[derive(Clone, Copy)]
struct BlePendingTx {
    used: bool,
    origin_slot: u8,
    target_slot: u8,
    len: u16,
    buf: [u8; BLE_AUTH_MAX_FRAME_LEN],
}

impl BlePendingTx {
    const fn empty() -> Self {
        Self {
            used: false,
            origin_slot: BLE_SLOT_NONE,
            target_slot: BLE_SLOT_NONE,
            len: 0,
            buf: [0u8; BLE_AUTH_MAX_FRAME_LEN],
        }
    }

    const fn decode_slot(raw: u8) -> Option<usize> {
        if raw == BLE_SLOT_NONE {
            None
        } else {
            Some(raw as usize)
        }
    }

    const fn encode_slot(slot: Option<usize>) -> u8 {
        match slot {
            Some(s) if s < (BLE_SLOT_NONE as usize) => s as u8,
            _ => BLE_SLOT_NONE,
        }
    }
}

struct PendingHandshake {
    peer_id: [u8; 8],
    hs: NoiseHandshake,
    initiated_ms: u64,
}

/// Single active on-device physical confirmation action (`RFC-0005 §2.3–§2.4`, `90 s` / `95 s` grace).
/// Strictly one physical confirm (either SAS or one of these actions) may be armed at a time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PendingPhysicalConfirm {
    EnrollCommit {
        anchor: Option<[u8; 32]>,
        peer_static: [u8; 32],
    },
    EnrollWipe,
    BondedWipe,
    RecoverySet {
        new_r_pub: [u8; 32],
    },
    RecoveryClear,
    RecoverUnpair {
        new_s_pub: [u8; 32],
    },
    BondAdd {
        new_s_pub: [u8; 32],
        label: [u8; MAX_SLOT_LABEL_LEN],
        label_len: u8,
    },
    BondRevoke {
        slot_id: u8,
    },
    SessionAdd {
        temp_s_pub: [u8; 32],
    },
    CompanionLock,
    EnrollLockStandalone,
}

/// Returns `true` ONLY for self-sufficient local-UI boards (`T-Deck`, `T-Display-P4`) where
/// `companion_locked` may be unlocked through local on-device UI (`RFC-0005 §2.3` `E2`).
fn board_supports_local_ui_unlock(board_name: &str) -> bool {
    fn contains_ci(hay: &[u8], needle: &[u8]) -> bool {
        if needle.is_empty() || needle.len() > hay.len() {
            return false;
        }
        hay.windows(needle.len()).any(|w| {
            w.iter()
                .zip(needle.iter())
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
        })
    }
    let b = board_name.as_bytes();
    contains_ci(b, b"t-deck") || contains_ci(b, b"p4")
}

struct BootPrep {
    identity: NodeIdentity,
    active_role: NodeRole,
    role_configured: bool,
    epoch: u16,
    storage_ok: bool,
    fault_mode: Option<&'static str>,
    flavour_matched: bool,
    companion_s_priv: [u8; 32],
    companion_slots: CompanionSlots,
    recovery_anchor: Option<RecoveryAnchor>,
    enrolled_before: bool,
    companion_locked: bool,
}

/// Storage-medium endurance profile governing the ordinary-traffic KENC flash budget (`KC-53`).
///
/// Derived from a 5-year 24/7 continuous service-life target across two alternating KENC slots:
/// - `Nor100k` (100,000 min P/E cycles — confirmed on ESP32-S3/P4 GigaDevice/module NOR):
///   `<= 4` ordinary commits/h and `<= 96` commits/24h (`<= 4.0/h`, below the 4.6/h ceiling).
/// - `Nvmc10k` (10,000 min P/E cycles — nRF52840 internal NVMC & conservative default for
///   unconfirmed parts): `<= 11` ordinary commits/24h (`~0.46/h`) with a 2-commit/h burst
///   allowance paid back across the 24h window.
///
/// User-initiated settings/pairing/group commands are outside this budget; remotely-triggered
/// structural writes (`SenderKeyInstalled`) use their own separate tight cap (`KC-16`, `KC-54`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlashWearProfile {
    /// 100,000-cycle SPI NOR (ESP32-S3 / ESP32-P4 confirmed fleet).
    Nor100k,
    /// 10,000-cycle internal NVMC (nRF52840) or conservative unconfirmed medium.
    Nvmc10k,
}

impl FlashWearProfile {
    const fn max_ordinary_per_day(self) -> u16 {
        match self {
            Self::Nor100k => 96,
            Self::Nvmc10k => 11,
        }
    }

    const fn max_ordinary_per_hour(self) -> u8 {
        match self {
            Self::Nor100k => 4,
            Self::Nvmc10k => 2,
        }
    }

    const fn max_per_file_per_hour(self) -> u8 {
        match self {
            Self::Nor100k => 2,
            Self::Nvmc10k => 1,
        }
    }

    const fn debounce_ms(self) -> u64 {
        match self {
            Self::Nor100k => 900_000,   // 15 minutes
            Self::Nvmc10k => 7_800_000, // 130 minutes
        }
    }
}

/// Per-`(group_idx, peer_id)` sender-key persistence tracker (`KC-54`, `KC-16`).
///
/// Installing a new or first-in-hour changed sender key for a peer is a structural write that
/// commits immediately outside the ordinary traffic wear budget, while remotely-triggered repeat
/// rotations from the same peer are bounded by a separate small hourly repeat cap (`<= 4/h`,
/// `>= 60 s` per-peer spacing after the first rotation).
#[derive(Clone, Copy)]
struct SkdPeerSaveRate {
    used: bool,
    group_idx: u8,
    saves_this_hour: u8,
    peer_id: [u8; 8],
    last_save_s: u32,
}

impl SkdPeerSaveRate {
    const fn empty() -> Self {
        Self {
            used: false,
            group_idx: 0,
            saves_this_hour: 0,
            peer_id: [0u8; 8],
            last_save_s: 0,
        }
    }
}

/// Compact per-`(group_idx, peer_id)` cooldown entry (seconds resolution) used for SKD
/// reciprocation (`KC-103`).
#[derive(Clone, Copy)]
struct SkdPeerCooldown {
    used: bool,
    group_idx: u8,
    peer_id: [u8; 8],
    last_s: u32,
}

impl SkdPeerCooldown {
    const fn empty() -> Self {
        Self {
            used: false,
            group_idx: 0,
            peer_id: [0u8; 8],
            last_s: 0,
        }
    }
}

/// Per-`(group_idx, peer_id)` `SenderKeyReq` reply cooldown entry (`KC-98`, `KA-10`).
#[derive(Clone, Copy)]
struct SkdReplyRate {
    used: bool,
    group_idx: u8,
    streak: u8,
    peer_id: [u8; 8],
    last_s: u32,
}

impl SkdReplyRate {
    const fn empty() -> Self {
        Self {
            used: false,
            group_idx: 0,
            streak: 0,
            peer_id: [0u8; 8],
            last_s: 0,
        }
    }
}

/// Number of exact-timestamp sliding-window event slots retained per requester in
/// [`SkdPeerReplyLedger`]. When all slots are non-expired (high-duty regions), the two oldest
/// non-inflight slots are conservatively coalesced into the newer timestamp so spend is never
/// under-counted.
const SKD_PEER_LEDGER_SLOTS: usize = 8;
/// Sliding window duration (1 hour, exact 1-second resolution) for per-requester reply airtime.
const SKD_PEER_LEDGER_WINDOW_S: u32 = 3_600;

/// Single per-peer (`peer_id: [u8; 8]`) sliding 3,600 s reply ledger and `unacked_reply` tracker
/// shared across all groups (`KC-98`, `KA-10`).
///
/// - Tracks transmitted `RecoveryReply` airtime in an exact-second sliding 3,600 s ring keyed on
///   the full 8-byte `peer_id` (no 4-byte `dst_tag` collisions and no tumbling-window reset edge).
/// - Reliable replies (`want_ack = true`) are admitted while `spent <= cap` (allowing at most one
///   final in-flight copy to cross `cap` by `< 1` frame, `<= 4,265 ms` on EU 1%, so honest
///   two-group and repeat post-outage recoveries complete promptly without stranding); single-shot
///   replies (`want_ack = false`) require `spent + air <= cap`.
/// - `unacked_reply` downgrades replies to single-shot (`want_ack = false`) across groups after a
///   reliable reply exhausts unACKed, expiring automatically after
///   `SKD_REQ_REPLY_STREAK_RESET_S` (30 min) or clearing on a verified `ACK_RECEIPT`, non-SKD
///   authenticated `DM_DATA`, completed responder-side Noise `DM_HS_MSG1`, or own key rotation of
///   an allow-listed group the peer belongs to.
#[derive(Clone, Copy)]
struct SkdPeerReplyLedger {
    used: bool,
    unacked_reply: bool,
    inflight_valid: bool,
    inflight_group: u8,
    peer_id: [u8; 8],
    mark_s: u32,
    last_s: u32,
    inflight_epoch: u16,
    inflight_seq: u32,
    ev_ts_s: [u32; SKD_PEER_LEDGER_SLOTS],
    ev_air_ms: [u32; SKD_PEER_LEDGER_SLOTS],
}

impl SkdPeerReplyLedger {
    const fn empty() -> Self {
        Self {
            used: false,
            unacked_reply: false,
            inflight_valid: false,
            inflight_group: 0,
            peer_id: [0u8; 8],
            mark_s: 0,
            last_s: 0,
            inflight_epoch: 0,
            inflight_seq: 0,
            ev_ts_s: [0u32; SKD_PEER_LEDGER_SLOTS],
            ev_air_ms: [0u32; SKD_PEER_LEDGER_SLOTS],
        }
    }
}

/// Per-`(group_idx, peer_id)` sender-key recovery state (`KC-98`, `KA-10`):
/// - Exponential backoff (`75 s -> 150 s -> 300 s -> 600 s`) strictly above the responder's `60 s`
///   reply cooldown, entering a stopped/trickle state at `SKD_RECOVERY_MAX_ATTEMPTS = 5` that
///   re-arms at `1 h` and backs off exponentially up to `24 h` for persistently unanswered or
///   never-synced (e.g. removed) pairs.
/// - Tracks consecutive unanswered `SenderKeyReq` messages sent on an existing DM session; after
///   `SKD_RECOVERY_DEAD_DM_REQS = 2` unanswered requests, initiates a fresh recovery `Noise_IK`
///   handshake in a dedicated recovery slot without prematurely destroying any live DM session.
#[derive(Clone, Copy)]
struct SkdRecoveryState {
    used: bool,
    group_idx: u8,
    attempts: u8,
    unanswered_reqs: u8,
    /// `true` once a genuinely new sender key or post-trigger group message has synced for this pair.
    ever_synced: bool,
    /// Number of stopped-state trickle re-arms executed without installing a new key.
    stop_rearms: u8,
    peer_id: [u8; 8],
    next_allowed_s: u32,
    /// Monotonic timestamp (seconds, `>= 1` when set, `0` = never pulled since last sync/reset) of
    /// the last authenticated-traffic pull-in for this stopped entry, enforcing at most one pull
    /// per escalating stop period (`1 h -> 2 h -> 4 h -> 8 h -> 24 h`) without resetting `stop_rearms`.
    last_pull_s: u32,
    /// Monotonic timestamp (seconds) of the last transmitted recovery attempt for this pair,
    /// used to preserve minimum per-pair spacing (`SKD_RECOVERY_MIN_SPACING_S`) across resets.
    last_attempt_s: u32,
    /// `(epoch, seq)` of the newest undecryptable frame that triggered recovery for this pair;
    /// a delivered `GROUP_DATA` cancels pending recovery ONLY when strictly above this watermark.
    last_trigger_epoch: u16,
    last_trigger_seq: u32,
}

impl SkdRecoveryState {
    const fn empty() -> Self {
        Self {
            used: false,
            group_idx: 0,
            attempts: 0,
            unanswered_reqs: 0,
            ever_synced: false,
            stop_rearms: 0,
            peer_id: [0u8; 8],
            next_allowed_s: 0,
            last_pull_s: 0,
            last_attempt_s: 0,
            last_trigger_epoch: 0,
            last_trigger_seq: 0,
        }
    }
}

/// Queued automatic Mode A sender-key recovery work item (`KC-98`, `KA-10`).
#[derive(Clone, Copy)]
struct PendingSkdRecovery {
    used: bool,
    group_idx: u8,
    via_ble: bool,
    hs_started: bool,
    /// `true` once `DM_HS_MSG2` has authenticated and installed the new recovery DM session.
    hs_established: bool,
    peer_id: [u8; 8],
    trigger_epoch: u16,
    trigger_seq: u32,
    next_action_ms: u64,
    expires_ms: u64,
}

impl PendingSkdRecovery {
    const fn empty() -> Self {
        Self {
            used: false,
            group_idx: 0,
            via_ble: false,
            hs_started: false,
            hs_established: false,
            peer_id: [0u8; 8],
            trigger_epoch: 0,
            trigger_seq: 0,
            next_action_ms: 0,
            expires_ms: 0,
        }
    }
}

const SKD_RECOVERY_COOLDOWN_S: u32 = 60;
/// First backoff (`75 s`) is strictly greater than `SKD_RECOVERY_COOLDOWN_S` (`60 s`) so a single
/// lost SKD reply never collides with the responder's per-pair reply cooldown.
const SKD_RECOVERY_BASE_BACKOFF_S: u32 = 75;
/// Minimum per-pair spacing preserved across delivery/sync resets (`>= 65 s`) so neither replayed
/// readable frames nor a modified peer alternating readable + undecryptable frames can spam requests.
const SKD_RECOVERY_MIN_SPACING_S: u32 = 65;
/// Hourly re-arm interval after `SKD_RECOVERY_MAX_ATTEMPTS` (5) so removed members stay quiet
/// (`<= 1` probe/h) while edge-of-range or temporarily partitioned members still self-heal.
const SKD_RECOVERY_STOP_REARM_S: u32 = 3_600;
const SKD_RECOVERY_STOP_MAX_REARM_S: u32 = 86_400;
const SKD_RECOVERY_MAX_ATTEMPTS: u8 = 5;
const SKD_RECOVERY_DEAD_DM_REQS: u8 = 2;
const SKD_RECOVERY_GLOBAL_PACE_MS: u64 = 1_500;
const SKD_RECOVERY_TTL_MS: u64 = 120_000;
/// Bounded expiry for an unanswered owner-initiated `Noise_IK` handshake (`dm_init`, compose,
/// or automatic re-handshake): long enough for slow 60 s multi-hop Msg2 replies while guaranteeing
/// an absent contact cannot hold `pending_hs` forever.
const OWNER_PENDING_HS_TTL_MS: u64 = 120_000;
const RECOVERY_PENDING_HS_TTL_MS: u64 = 25_000;
/// DE-01 v1.5 §2.2 / §2.3 & v1.6 §1 rescuer-side timing and retry bounds.
const RESCUER_MAX_MSG1_ATTEMPTS: u8 = 5;
const RESCUER_MSG1_MIN_GAP_MS: u64 = 10_000;
const RESCUER_MSG1_JITTER_MIN_MS: u64 = 500;
const RESCUER_MSG1_JITTER_MAX_MS: u64 = 5_000;
const RESCUER_MSG2_WAIT_MS: u64 = 60_000;
/// DE-01 v1.6 §1 (approved by John): keep starting new reliable DMs for the rescuer's first
/// `DM_DATA` until `90 s` after that DM's first send (floor alone, no cap).
const RESCUER_FIRST_DM_FLOOR_MS: u64 = 90_000;
/// Default R-07 Part 2 RX-only rendezvous listen-scan window (`5 s` dwell on `869.525 MHz` when
/// configured home differs from rendezvous, e.g. `EU868_G1`).
pub const DEFAULT_RENDEZVOUS_SCAN_WINDOW_MS: u32 = 5_000;
/// Default R-07 Part 2 RX-only rendezvous listen-scan period (`22 s`, coprime to `30 s` DISTRESS
/// burst cadence).
pub const DEFAULT_RENDEZVOUS_SCAN_PERIOD_MS: u32 = 22_000;
/// Post-home-TX hold-off window (`2.5 s`) before entering an off-home rendezvous listen-scan so
/// the local G1 node stays on home long enough to receive `ACK_RECEIPT` and `DM_HS_MSG2` replies.
const RENDEZVOUS_SCAN_POST_TX_HOLDOFF_MS: u64 = 2_500;
/// Maximum post-Msg1 hold-off (`5 s`) while `pending_hs` is open so an unanswered handshake to an
/// offline peer (`OWNER_PENDING_HS_TTL_MS = 120 s`) never silences G1 SOS scanning for 2 minutes.
const RENDEZVOUS_SCAN_PENDING_HS_HOLDOFF_MS: u64 = 5_000;
/// Bounded maximum RX-in-progress deferral (`1.4 s`, > full 255 B EU868 G3 `1,283 ms` frame) on
/// scan entry and exit so in-flight LoRa packets complete without letting noise pin the radio.
const RENDEZVOUS_SCAN_RX_DEFER_MAX_MS: u64 = 1_400;
/// Maximum number of scan periods (`3 * period_ms` = `66 s` default) that busy home traffic may
/// defer or preempt off-home rendezvous listen-scanning before a forced full `window_ms` scan runs.
const RENDEZVOUS_SCAN_MAX_STARVE_PERIODS: u64 = 3;
const RENDEZVOUS_SCAN_INACTIVE: u8 = 0;
const RENDEZVOUS_SCAN_ACTIVE: u8 = 1;
const RENDEZVOUS_SCAN_FORCED: u8 = 2;

/// Single configurable timing setting for R-07 Part 2 off-home RX-only rendezvous listen-scan.
///
/// Setting `window_ms == 0` or `period_ms <= window_ms` disables the periodic scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RendezvousScanTiming {
    /// Duration (ms) spent listening RX-only on the region's SOS rendezvous preset per cycle.
    pub window_ms: u32,
    /// Full cycle period (ms) between consecutive listen-scan window starts.
    pub period_ms: u32,
}

impl RendezvousScanTiming {
    /// Default R-07 Part 2 listen-scan schedule (`5 s` every `22 s`).
    #[must_use]
    pub const fn default_schedule() -> Self {
        Self {
            window_ms: DEFAULT_RENDEZVOUS_SCAN_WINDOW_MS,
            period_ms: DEFAULT_RENDEZVOUS_SCAN_PERIOD_MS,
        }
    }

    /// Returns `true` iff periodic listen-scanning is enabled (`0 < window_ms < period_ms`).
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        self.window_ms > 0 && self.period_ms > self.window_ms
    }
}
const RESCUER_COOLDOWN_MS: u64 = 300_000;
const RESCUER_LIVE_MAX_FAILED_DMS: u8 = 2;
const RESCUER_FIRST_DM_TEXT: &str = "SAR RESPONDING";

/// Single active rescuer attempt state (`DE-01 v1.6 §4`: held once on `BenchApp`, not per inbox
/// entry, so the 90 s floor timestamp and RF-stay state cost minimal static RAM).
#[derive(Clone, Copy)]
struct ActiveRescueAttempt {
    active: bool,
    rf_stay_off_home: bool,
    live_dm_failures: u8,
    peer_id: [u8; 8],
    /// Monotonic timestamp (ms) of the first `DM_DATA` send in `ConnectedUnconfirmed` (`0` = none).
    first_dm_sent_ms: u64,
    /// Scheduled monotonic timestamp (ms) for the next Msg1 attempt (`0` = waiting for direct RX).
    next_msg1_ms: u64,
    /// Monotonic timestamp (ms) of the previous Msg1 attempt (enforces `>= 10 s` min gap).
    last_msg1_ms: u64,
    /// Saved home `LoRaConfig` while `rf_stay_off_home == true` (restored on `Left` or `Lost`).
    saved_home_lora: Option<LoRaConfig>,
}

impl ActiveRescueAttempt {
    const fn empty() -> Self {
        Self {
            active: false,
            rf_stay_off_home: false,
            live_dm_failures: 0,
            peer_id: [0u8; 8],
            first_dm_sent_ms: 0,
            next_msg1_ms: 0,
            last_msg1_ms: 0,
            saved_home_lora: None,
        }
    }
}

/// R-07 v2.1 §8 wrap-safe `u32` deadline check (`49.7`-day millisecond wrap safe).
#[inline]
#[must_use]
pub(crate) const fn wrap_u32_reached(now_ms: u32, deadline_ms: u32) -> bool {
    (now_ms.wrapping_sub(deadline_ms) as i32) >= 0
}

const SOS_GROUP_PHASE_IDLE: u8 = 0;
const SOS_GROUP_PHASE_ANNOUNCING: u8 = 1;
const SOS_GROUP_PHASE_ON_RENDEZVOUS: u8 = 2;
const SOS_GROUP_PHASE_HB_LISTEN: u8 = 3;
const SOS_GROUP_PHASE_STAND_DOWN: u8 = 4;

const SOS_GROUP_ANNOUNCE_CAP_MS: u32 = 5_000;
const SOS_GROUP_ANNOUNCE_RETRY_GAP_MS: u32 = 2_200;
const SOS_GROUP_HB_FIRST_MS: u32 = 180_000;
const SOS_GROUP_HB_HOUR1_MS: u32 = 900_000;
const SOS_GROUP_HB_STEADY_MS: u32 = 1_800_000;
const SOS_GROUP_HB_LISTEN_MS: u32 = 10_000;
const SOS_GROUP_RESCUE_YIELD_MS: u32 = 60_000;
const SOS_GROUP_R4_LISTEN_MS: u32 = 302_000;
const SOS_GROUP_R4_MAX_LISTENS_PER_HOUR: u8 = 3;
const SOS_GROUP_MAX_HOLD_ENTRIES: usize = 2;
const SOS_GROUP_R4_NONE: u8 = 0xFF;

const HOLD_FLAG_ACTIVE: u8 = 1 << 0;
const HOLD_FLAG_TOMBSTONE: u8 = 1 << 1;
const HOLD_FLAG_ALARMED: u8 = 1 << 2;
const HOLD_FLAG_OFF_HOME: u8 = 1 << 3;
const HOLD_FLAG_RESHARED: u8 = 1 << 4;
const HOLD_FLAG_HB_SEEN: u8 = 1 << 5;

/// Compact 32-byte member hold-table entry (`R-07 v2.1 §3.5 & §8`, `M6`).
/// Deduplicated across shared private groups by `(sender_id, incident_id)`.
#[derive(Clone, Copy)]
struct SosGroupHoldEntry {
    sender_id: [u8; 8],
    incident_id: [u8; 8],
    open_src_id: [u8; 8],
    expiry_ms: u32,
    listen_hour_start_s: u16,
    flags: u8,
    /// Bits 0..2: `listens_in_hour` (`0..=3`); bits 2..8: `last_hb_seq & 0x3F` (valid when `HOLD_FLAG_HB_SEEN`).
    listens_and_hb_seq: u8,
}

impl SosGroupHoldEntry {
    const fn empty() -> Self {
        Self {
            sender_id: [0u8; 8],
            incident_id: [0u8; 8],
            open_src_id: [0u8; 8],
            expiry_ms: 0,
            listen_hour_start_s: 0,
            flags: 0,
            listens_and_hb_seq: 0,
        }
    }

    const fn is_active(&self) -> bool {
        (self.flags & HOLD_FLAG_ACTIVE) != 0
    }

    const fn is_tombstone(&self) -> bool {
        (self.flags & HOLD_FLAG_TOMBSTONE) != 0
    }

    const fn is_off_home(&self) -> bool {
        (self.flags & HOLD_FLAG_OFF_HOME) != 0
    }

    const fn has_hb_seen(&self) -> bool {
        (self.flags & HOLD_FLAG_HB_SEEN) != 0
    }

    const fn listens_in_hour(&self) -> u8 {
        self.listens_and_hb_seq & 0x03
    }

    fn set_listens_in_hour(&mut self, listens: u8) {
        self.listens_and_hb_seq = (self.listens_and_hb_seq & 0xFC) | (listens.min(3) & 0x03);
    }

    const fn last_hb_seq6(&self) -> u8 {
        self.listens_and_hb_seq >> 2
    }

    fn set_hb_seq6(&mut self, seq6: u8) {
        self.flags |= HOLD_FLAG_HB_SEEN;
        self.listens_and_hb_seq = (self.listens_and_hb_seq & 0x03) | ((seq6 & 0x3F) << 2);
    }
}

/// Compact 96-byte combined victim + member state for R-07 Part 1 (`v2.1–v2.3` + DE-08 Option B).
#[derive(Clone, Copy)]
struct SosGroupState {
    active_incident_id: [u8; 8],
    deadline_ms: u32,
    next_try_ms: u32,
    last_rescue_rx_ms: u32,
    r4_until_ms: u32,
    seq: u16,
    phase: u8,
    hb_index: u8,
    /// Packed victim controls: bits 0..2 `tries_left`, bits 2..4 `stand_down_left`,
    /// bits 4..6 `group_mask`, bit 6 `off_home`, bit 7 `has_rescue_rx`.
    packed_ctrl: u8,
    /// Active R4 targeted-listen hold-entry index (`0..2`), or `0xFF` when inactive.
    r4_entry_idx: u8,
    /// Pending R4 listen trigger index (`0..2`) awaiting pass-on drain, or `0xFF`.
    r4_pending_idx: u8,
    /// Monotonic count of first-notice group SOS alarms raised (`R-07 v2.1 §6`).
    alarm_count: u8,
    holds: [SosGroupHoldEntry; SOS_GROUP_MAX_HOLD_ENTRIES],
}

impl SosGroupState {
    const fn empty() -> Self {
        Self {
            active_incident_id: [0u8; 8],
            deadline_ms: 0,
            next_try_ms: 0,
            last_rescue_rx_ms: 0,
            r4_until_ms: 0,
            seq: 0,
            phase: SOS_GROUP_PHASE_IDLE,
            hb_index: 0,
            packed_ctrl: 0,
            r4_entry_idx: SOS_GROUP_R4_NONE,
            r4_pending_idx: SOS_GROUP_R4_NONE,
            alarm_count: 0,
            holds: [SosGroupHoldEntry::empty(); SOS_GROUP_MAX_HOLD_ENTRIES],
        }
    }

    const fn tries_left(&self) -> u8 {
        self.packed_ctrl & 0x03
    }

    fn set_tries_left(&mut self, v: u8) {
        self.packed_ctrl = (self.packed_ctrl & !0x03) | (v & 0x03);
    }

    const fn stand_down_left(&self) -> u8 {
        (self.packed_ctrl >> 2) & 0x03
    }

    fn set_stand_down_left(&mut self, v: u8) {
        self.packed_ctrl = (self.packed_ctrl & !0x0C) | ((v & 0x03) << 2);
    }

    const fn group_mask(&self) -> u8 {
        (self.packed_ctrl >> 4) & 0x03
    }

    fn set_group_mask(&mut self, v: u8) {
        self.packed_ctrl = (self.packed_ctrl & !0x30) | ((v & 0x03) << 4);
    }

    const fn is_off_home(&self) -> bool {
        (self.packed_ctrl & (1 << 6)) != 0
    }

    fn set_off_home(&mut self, v: bool) {
        if v {
            self.packed_ctrl |= 1 << 6;
        } else {
            self.packed_ctrl &= !(1 << 6);
        }
    }

    const fn has_rescue_rx(&self) -> bool {
        (self.packed_ctrl & (1 << 7)) != 0
    }

    fn note_rescue_rx(&mut self, now: u64) {
        self.last_rescue_rx_ms = now as u32;
        self.packed_ctrl |= 1 << 7;
    }

    const fn is_announcing_off_home(&self) -> bool {
        self.phase == SOS_GROUP_PHASE_ANNOUNCING && self.is_off_home()
    }

    const fn is_victim_on_rendezvous_stay(&self) -> bool {
        self.phase == SOS_GROUP_PHASE_ON_RENDEZVOUS && self.is_off_home()
    }

    const fn is_hb_listen_off_home(&self) -> bool {
        self.phase == SOS_GROUP_PHASE_HB_LISTEN && self.is_off_home()
    }

    const fn is_r4_listen_active(&self) -> bool {
        self.r4_entry_idx != SOS_GROUP_R4_NONE
    }

    const fn next_hb_interval_ms(hb_index: u8) -> u32 {
        if hb_index == 0 {
            SOS_GROUP_HB_FIRST_MS
        } else if hb_index <= 3 {
            SOS_GROUP_HB_HOUR1_MS
        } else {
            SOS_GROUP_HB_STEADY_MS
        }
    }

    fn has_active_off_home_hold_for(&self, peer_id: &[u8; 8], now: u64) -> bool {
        let now_u32 = now as u32;
        self.holds.iter().any(|e| {
            e.is_active()
                && !e.is_tombstone()
                && e.is_off_home()
                && &e.sender_id == peer_id
                && !wrap_u32_reached(now_u32, e.expiry_ms)
        })
    }
}
const SKD_BURST_COALESCE_MS: u64 = 4_000;
/// Longer coalescing window anchored ONLY to installs triggered by a recovery work item so a
/// multi-sender recovery round (where replies arrive ~10 s apart) collapses into one flash commit
/// without delaying ordinary formation installs.
const SKD_RECOVERY_COALESCE_MS: u64 = 18_000;

fn skd_recovery_can_schedule(
    table: &[SkdRecoveryState],
    g_idx: usize,
    peer_id: [u8; 8],
    now_s: u32,
) -> bool {
    let g_u8 = g_idx.min(usize::from(u8::MAX)) as u8;
    if let Some(e) = table
        .iter()
        .find(|e| e.used && e.group_idx == g_u8 && e.peer_id == peer_id)
    {
        return now_s >= e.next_allowed_s;
    }
    true
}

fn skd_recovery_unanswered(table: &[SkdRecoveryState], g_idx: usize, peer_id: [u8; 8]) -> u8 {
    let g_u8 = g_idx.min(usize::from(u8::MAX)) as u8;
    table
        .iter()
        .find(|e| e.used && e.group_idx == g_u8 && e.peer_id == peer_id)
        .map_or(0, |e| e.unanswered_reqs)
}

fn skd_recovery_slot_mut(
    table: &mut [SkdRecoveryState],
    g_idx: usize,
    peer_id: [u8; 8],
) -> Option<&mut SkdRecoveryState> {
    if table.is_empty() {
        return None;
    }
    let g_u8 = g_idx.min(usize::from(u8::MAX)) as u8;
    if let Some(pos) = table
        .iter()
        .position(|e| e.used && e.group_idx == g_u8 && e.peer_id == peer_id)
    {
        return table.get_mut(pos);
    }
    let target = if let Some(pos) = table.iter().position(|e| !e.used) {
        pos
    } else {
        // Prefer evicting the earliest-expiring non-stopped entry so stopped entries for
        // removed members (`attempts >= SKD_RECOVERY_MAX_ATTEMPTS`) are retained.
        let mut victim = 0usize;
        for (idx, cand) in table.iter().enumerate().skip(1) {
            let Some(cur) = table.get(victim) else {
                break;
            };
            let v_stopped = cur.attempts >= SKD_RECOVERY_MAX_ATTEMPTS;
            let i_stopped = cand.attempts >= SKD_RECOVERY_MAX_ATTEMPTS;
            if (!i_stopped && v_stopped)
                || (i_stopped == v_stopped && cand.next_allowed_s < cur.next_allowed_s)
            {
                victim = idx;
            }
        }
        victim
    };
    let slot = table.get_mut(target)?;
    *slot = SkdRecoveryState {
        used: true,
        group_idx: g_u8,
        attempts: 0,
        unanswered_reqs: 0,
        ever_synced: false,
        stop_rearms: 0,
        peer_id,
        next_allowed_s: 0,
        last_pull_s: 0,
        last_attempt_s: 0,
        last_trigger_epoch: 0,
        last_trigger_seq: 0,
    };
    Some(slot)
}

fn skd_recovery_stop_period_s(ever_synced: bool, stop_rearms: u8) -> u32 {
    if ever_synced {
        match stop_rearms {
            0 | 1 => SKD_RECOVERY_STOP_REARM_S,
            2 => SKD_RECOVERY_STOP_REARM_S.saturating_mul(2),
            3 => SKD_RECOVERY_STOP_REARM_S.saturating_mul(4),
            4 => SKD_RECOVERY_STOP_REARM_S.saturating_mul(8),
            _ => SKD_RECOVERY_STOP_MAX_REARM_S,
        }
    } else {
        let pow = u32::from(stop_rearms.min(5));
        SKD_RECOVERY_STOP_REARM_S
            .saturating_mul(1u32 << pow)
            .min(SKD_RECOVERY_STOP_MAX_REARM_S)
    }
}

#[cfg(test)]
fn skd_recovery_record_attempt(
    table: &mut [SkdRecoveryState],
    g_idx: usize,
    peer_id: [u8; 8],
    now_s: u32,
    sent_req_on_dm: bool,
    trig_epoch: u16,
    trig_seq: u32,
) {
    skd_recovery_record_attempt_opts(
        table,
        g_idx,
        peer_id,
        now_s,
        sent_req_on_dm,
        trig_epoch,
        trig_seq,
        false,
    );
}

#[allow(clippy::too_many_arguments)]
fn skd_recovery_record_attempt_opts(
    table: &mut [SkdRecoveryState],
    g_idx: usize,
    peer_id: [u8; 8],
    now_s: u32,
    sent_req_on_dm: bool,
    trig_epoch: u16,
    trig_seq: u32,
    known_member_chain: bool,
) {
    if let Some(slot) = skd_recovery_slot_mut(table, g_idx, peer_id) {
        if known_member_chain {
            slot.ever_synced = true;
        }
        let was_stopped = slot.attempts >= SKD_RECOVERY_MAX_ATTEMPTS;
        let shift = u32::from(slot.attempts.min(3));
        if slot.attempts < SKD_RECOVERY_MAX_ATTEMPTS {
            slot.attempts = slot.attempts.saturating_add(1);
        }
        slot.last_attempt_s = now_s;
        if (trig_epoch, trig_seq) > (slot.last_trigger_epoch, slot.last_trigger_seq) {
            slot.last_trigger_epoch = trig_epoch;
            slot.last_trigger_seq = trig_seq;
        }
        if sent_req_on_dm {
            slot.unanswered_reqs = slot.unanswered_reqs.saturating_add(1);
        } else {
            slot.unanswered_reqs = 0;
        }
        if slot.attempts >= SKD_RECOVERY_MAX_ATTEMPTS {
            let rearm_s = if !was_stopped {
                slot.stop_rearms = 0;
                SKD_RECOVERY_STOP_REARM_S
            } else {
                slot.stop_rearms = slot.stop_rearms.saturating_add(1);
                skd_recovery_stop_period_s(slot.ever_synced, slot.stop_rearms)
            };
            slot.next_allowed_s = now_s.saturating_add(rearm_s);
        } else {
            let backoff = SKD_RECOVERY_BASE_BACKOFF_S.saturating_mul(1u32 << shift);
            slot.next_allowed_s = now_s.saturating_add(backoff);
        }
    }
}

fn skd_recovery_note_post_hs_req(table: &mut [SkdRecoveryState], g_idx: usize, peer_id: [u8; 8]) {
    if let Some(slot) = skd_recovery_slot_mut(table, g_idx, peer_id) {
        slot.unanswered_reqs = slot.unanswered_reqs.saturating_add(1);
    }
}

/// Hard reset on explicit owner action (`group_add`, `rekey`, `skd`, `re_pair`).
fn skd_recovery_reset(table: &mut [SkdRecoveryState], g_idx: usize, peer_id: [u8; 8]) {
    let g_u8 = g_idx.min(usize::from(u8::MAX)) as u8;
    for e in table.iter_mut() {
        if e.used && e.group_idx == g_u8 && e.peer_id == peer_id {
            *e = SkdRecoveryState::empty();
        }
    }
}

/// Soft reset on `SenderKeyInstalled` (a genuinely NEW sender key installed): clears attempts,
/// stop state, and trigger watermark while preserving minimum per-pair spacing (`SKD_RECOVERY_MIN_SPACING_S`).
fn skd_recovery_on_synced(table: &mut [SkdRecoveryState], g_idx: usize, peer_id: [u8; 8]) {
    let g_u8 = g_idx.min(usize::from(u8::MAX)) as u8;
    for e in table.iter_mut() {
        if e.used && e.group_idx == g_u8 && e.peer_id == peer_id {
            e.attempts = 0;
            e.unanswered_reqs = 0;
            e.ever_synced = true;
            e.last_pull_s = 0;
            e.stop_rearms = 0;
            e.last_trigger_epoch = 0;
            e.last_trigger_seq = 0;
            e.next_allowed_s = e.last_attempt_s.saturating_add(SKD_RECOVERY_MIN_SPACING_S);
        }
    }
}

/// Handling for `SenderKeyUnchanged`: proves the DM session is alive (clears `unanswered_reqs` so
/// we do not thrash recovery handshakes), while deliberately preserving `attempts` and exponential
/// backoff so a hostile member returning its unchanged key cannot pin victims at the 65 s floor.
fn skd_recovery_on_unchanged(table: &mut [SkdRecoveryState], g_idx: usize, peer_id: [u8; 8]) {
    let g_u8 = g_idx.min(usize::from(u8::MAX)) as u8;
    for e in table.iter_mut() {
        if e.used && e.group_idx == g_u8 && e.peer_id == peer_id {
            e.unanswered_reqs = 0;
        }
    }
}

/// Handling for `GroupDelivered`: ONLY when `(deliv_epoch, deliv_seq)` is strictly above the
/// triggering frame's `(last_trigger_epoch, last_trigger_seq)`, cancels pending recovery and clears
/// `unanswered_reqs` / trigger watermark while preserving `attempts` so a hostile member
/// interleaving genuine and undecryptable frames still escalates out of the 65 s floor.
fn skd_recovery_on_group_delivered(
    table: &mut [SkdRecoveryState],
    g_idx: usize,
    peer_id: [u8; 8],
    deliv_epoch: u16,
    deliv_seq: u32,
) -> bool {
    let g_u8 = g_idx.min(usize::from(u8::MAX)) as u8;
    let mut cleared = false;
    for e in table.iter_mut() {
        if e.used
            && e.group_idx == g_u8
            && e.peer_id == peer_id
            && (deliv_epoch, deliv_seq) > (e.last_trigger_epoch, e.last_trigger_seq)
        {
            e.unanswered_reqs = 0;
            e.ever_synced = true;
            e.last_trigger_epoch = 0;
            e.last_trigger_seq = 0;
            cleared = true;
        }
    }
    cleared
}

fn skd_recovery_stopped_count(table: &[SkdRecoveryState]) -> usize {
    table
        .iter()
        .filter(|e| e.used && e.attempts >= SKD_RECOVERY_MAX_ATTEMPTS)
        .count()
}

fn skd_recovery_reset_peer(table: &mut [SkdRecoveryState], peer_id: [u8; 8]) {
    for e in table.iter_mut() {
        if e.used && e.peer_id == peer_id {
            *e = SkdRecoveryState::empty();
        }
    }
}

fn skd_recovery_reset_group(table: &mut [SkdRecoveryState], g_idx: usize) {
    let g_u8 = g_idx.min(usize::from(u8::MAX)) as u8;
    for e in table.iter_mut() {
        if e.used && e.group_idx == g_u8 {
            *e = SkdRecoveryState::empty();
        }
    }
}

/// Clear only `unanswered_reqs` on `DM_HS_MSG2` (a removed member still receives Msg2 from
/// remaining peers, so Msg2 alone MUST NOT shorten stopped-state hourly/daily re-arm backoff).
fn skd_recovery_clear_unanswered_for_peer(table: &mut [SkdRecoveryState], peer_id: [u8; 8]) {
    for e in table.iter_mut() {
        if e.used && e.peer_id == peer_id {
            e.unanswered_reqs = 0;
        }
    }
}

/// Clear unanswered-request streak AND pull a stopped re-arm back in to `now_s + 65 s` on
/// authenticated unicast traffic from `peer_id` (authenticated `DM_DATA` or verified `ACK_RECEIPT`),
/// rate-limited to at most once per escalating stop period (`last_pull_s`, NEVER resetting
/// `stop_rearms`) so a removed member spamming DMs stays bounded while a recovering one-way outage
/// heals promptly without waiting 24 h.
fn skd_recovery_on_peer_auth_traffic(table: &mut [SkdRecoveryState], peer_id: [u8; 8], now_s: u32) {
    for e in table.iter_mut() {
        if e.used && e.peer_id == peer_id {
            e.unanswered_reqs = 0;
            if e.attempts >= SKD_RECOVERY_MAX_ATTEMPTS {
                let period_s = skd_recovery_stop_period_s(e.ever_synced, e.stop_rearms);
                let pull_allowed =
                    e.last_pull_s == 0 || now_s.saturating_sub(e.last_pull_s) >= period_s;
                if pull_allowed {
                    let soon = now_s.saturating_add(SKD_RECOVERY_MIN_SPACING_S);
                    if e.next_allowed_s > soon {
                        e.last_pull_s = now_s.max(1);
                        e.next_allowed_s = soon;
                    }
                }
            }
        }
    }
}

fn skd_cooldown_active(
    table: &[SkdPeerCooldown],
    g_idx: usize,
    peer_id: [u8; 8],
    now_s: u32,
) -> bool {
    let g_u8 = g_idx.min(usize::from(u8::MAX)) as u8;
    table.iter().any(|e| {
        e.used
            && e.group_idx == g_u8
            && e.peer_id == peer_id
            && now_s.saturating_sub(e.last_s) < SKD_RECOVERY_COOLDOWN_S
    })
}

/// Maximum backed-off responder cooldown per `(group_idx, peer_id)` for repeated `SenderKeyReq`s
/// when our own sender key has not rotated (`60 s -> 120 s -> 240 s -> 480 s -> 900 s`).
const SKD_REQ_REPLY_MAX_COOLDOWN_S: u32 = 900;
/// Quiet window (30 min) after which a peer's `SenderKeyReq` reply backoff streak resets.
const SKD_REQ_REPLY_STREAK_RESET_S: u32 = 1_800;

fn skd_req_reply_cooldown_active(
    table: &[SkdReplyRate],
    g_idx: usize,
    peer_id: [u8; 8],
    now_s: u32,
) -> bool {
    let g_u8 = g_idx.min(usize::from(u8::MAX)) as u8;
    table.iter().any(|e| {
        if !(e.used && e.group_idx == g_u8 && e.peer_id == peer_id) {
            return false;
        }
        let elapsed = now_s.saturating_sub(e.last_s);
        if elapsed >= SKD_REQ_REPLY_STREAK_RESET_S {
            return false;
        }
        let shift = u32::from(e.streak.saturating_sub(1).min(4));
        let wait = SKD_RECOVERY_COOLDOWN_S
            .saturating_mul(1u32 << shift)
            .min(SKD_REQ_REPLY_MAX_COOLDOWN_S);
        elapsed < wait
    })
}

fn skd_reply_ledger_entry_spent_ms(e: &SkdPeerReplyLedger, now_s: u32) -> u32 {
    let mut sum = 0u32;
    for (&air, &ts) in e.ev_air_ms.iter().zip(e.ev_ts_s.iter()) {
        // Conservative `<=` at 1-second resolution prevents sub-second rounding from forgetting
        // an event 0.001..0.999 s before a full 3,600 s has elapsed (closes `I7-SLOP`).
        if air > 0 && now_s.saturating_sub(ts) <= SKD_PEER_LEDGER_WINDOW_S {
            sum = sum.saturating_add(air);
        }
    }
    sum
}

fn skd_reply_ledger_spent_ms(table: &[SkdPeerReplyLedger], peer_id: [u8; 8], now_s: u32) -> u32 {
    table
        .iter()
        .find(|e| e.used && e.peer_id == peer_id)
        .map_or(0, |e| skd_reply_ledger_entry_spent_ms(e, now_s))
}

fn skd_reply_ledger_is_unacked(table: &[SkdPeerReplyLedger], peer_id: [u8; 8], now_s: u32) -> bool {
    table.iter().any(|e| {
        e.used
            && e.peer_id == peer_id
            && e.unacked_reply
            && now_s.saturating_sub(e.mark_s) < SKD_REQ_REPLY_STREAK_RESET_S
    })
}

#[cfg(all(test, not(feature = "insecure-bench-group")))]
fn skd_reply_ledger_inflight_group(
    table: &[SkdPeerReplyLedger],
    peer_id: [u8; 8],
) -> Option<usize> {
    table
        .iter()
        .find(|e| e.used && e.peer_id == peer_id && e.inflight_valid)
        .map(|e| usize::from(e.inflight_group))
}

fn skd_reply_ledger_can_spend(
    table: &[SkdPeerReplyLedger],
    peer_id: [u8; 8],
    now_s: u32,
    airtime_ms: u32,
    cap_ms: u32,
    want_ack: bool,
) -> bool {
    let spent = skd_reply_ledger_spent_ms(table, peer_id, now_s);
    if want_ack {
        spent <= cap_ms
    } else {
        spent.saturating_add(airtime_ms) <= cap_ms
    }
}

fn skd_reply_ledger_slot_mut(
    table: &mut [SkdPeerReplyLedger],
    peer_id: [u8; 8],
    now_s: u32,
) -> Option<&mut SkdPeerReplyLedger> {
    if table.is_empty() {
        return None;
    }
    if let Some(pos) = table.iter().position(|e| e.used && e.peer_id == peer_id) {
        return table.get_mut(pos);
    }
    if let Some(pos) = table.iter().position(|e| !e.used) {
        let slot = table.get_mut(pos)?;
        *slot = SkdPeerReplyLedger::empty();
        slot.used = true;
        slot.peer_id = peer_id;
        slot.last_s = now_s;
        return Some(slot);
    }
    let mut victim = 0usize;
    for (idx, cand) in table.iter().enumerate().skip(1) {
        let Some(cur) = table.get(victim) else {
            break;
        };
        let v_unacked =
            cur.unacked_reply && now_s.saturating_sub(cur.mark_s) < SKD_REQ_REPLY_STREAK_RESET_S;
        let v_active = v_unacked || skd_reply_ledger_entry_spent_ms(cur, now_s) > 0;
        let i_unacked =
            cand.unacked_reply && now_s.saturating_sub(cand.mark_s) < SKD_REQ_REPLY_STREAK_RESET_S;
        let i_active = i_unacked || skd_reply_ledger_entry_spent_ms(cand, now_s) > 0;
        if (!i_active && v_active) || (i_active == v_active && cand.last_s < cur.last_s) {
            victim = idx;
        }
    }
    let slot = table.get_mut(victim)?;
    *slot = SkdPeerReplyLedger::empty();
    slot.used = true;
    slot.peer_id = peer_id;
    slot.last_s = now_s;
    Some(slot)
}

#[allow(clippy::too_many_arguments)]
fn skd_reply_ledger_record_tx(
    table: &mut [SkdPeerReplyLedger],
    peer_id: [u8; 8],
    group_idx: u8,
    epoch: u16,
    seq: u32,
    now_s: u32,
    airtime_ms: u32,
    want_ack: bool,
    is_initial_copy: bool,
) {
    let Some(slot) = skd_reply_ledger_slot_mut(table, peer_id, now_s) else {
        return;
    };
    slot.last_s = now_s;
    // Prune expired events first (strictly older than `SKD_PEER_LEDGER_WINDOW_S` whole seconds).
    for (air, ts) in slot.ev_air_ms.iter_mut().zip(slot.ev_ts_s.iter_mut()) {
        if *air > 0 && now_s.saturating_sub(*ts) > SKD_PEER_LEDGER_WINDOW_S {
            *air = 0;
            *ts = 0;
        }
    }
    let target_idx = if let Some(pos) = slot.ev_air_ms.iter().position(|&a| a == 0) {
        pos
    } else {
        // Conservatively coalesce the two oldest slots into the newer timestamp so spend is never
        // under-counted when all 8 exact slots are occupied in high-duty regions.
        let mut oldest = 0usize;
        let mut second = 1usize;
        if slot.ev_ts_s.get(second) < slot.ev_ts_s.get(oldest) {
            core::mem::swap(&mut oldest, &mut second);
        }
        for (i, &ts) in slot.ev_ts_s.iter().enumerate().skip(2) {
            let old_ts = slot.ev_ts_s.get(oldest).copied().unwrap_or(u32::MAX);
            let sec_ts = slot.ev_ts_s.get(second).copied().unwrap_or(u32::MAX);
            if ts < old_ts {
                second = oldest;
                oldest = i;
            } else if ts < sec_ts {
                second = i;
            }
        }
        let old_air = slot.ev_air_ms.get(oldest).copied().unwrap_or(0);
        if let Some(sec_air) = slot.ev_air_ms.get_mut(second) {
            *sec_air = sec_air.saturating_add(old_air);
        }
        if let Some(a) = slot.ev_air_ms.get_mut(oldest) {
            *a = 0;
        }
        if let Some(t) = slot.ev_ts_s.get_mut(oldest) {
            *t = 0;
        }
        oldest
    };
    if let Some(t) = slot.ev_ts_s.get_mut(target_idx) {
        *t = now_s;
    }
    if let Some(a) = slot.ev_air_ms.get_mut(target_idx) {
        *a = airtime_ms;
    }
    if want_ack {
        slot.inflight_valid = true;
        slot.inflight_epoch = epoch;
        slot.inflight_seq = seq;
        if is_initial_copy {
            slot.inflight_group = group_idx;
        }
    }
}

fn skd_reply_ledger_on_ack(
    table: &mut [SkdPeerReplyLedger],
    peer_id: [u8; 8],
    v_ack: &kestrel_core::noise::VerifiedAck,
) {
    for e in table.iter_mut() {
        if e.used && e.peer_id == peer_id {
            e.unacked_reply = false;
            e.mark_s = 0;
            if e.inflight_valid && v_ack.acknowledges(e.inflight_epoch, e.inflight_seq) {
                e.inflight_valid = false;
            }
        }
    }
}

fn skd_reply_ledger_mark_unacked(table: &mut [SkdPeerReplyLedger], peer_id: [u8; 8], now_s: u32) {
    if let Some(slot) = skd_reply_ledger_slot_mut(table, peer_id, now_s) {
        slot.unacked_reply = true;
        slot.mark_s = now_s.max(1);
        slot.last_s = now_s;
        slot.inflight_valid = false;
    }
}

fn skd_reply_ledger_clear_unacked(table: &mut [SkdPeerReplyLedger], peer_id: [u8; 8]) {
    for e in table.iter_mut() {
        if e.used && e.peer_id == peer_id {
            e.unacked_reply = false;
            e.mark_s = 0;
        }
    }
}

fn skd_reply_ledger_on_cancel(
    table: &mut [SkdPeerReplyLedger],
    peer_id: [u8; 8],
    match_group: Option<u8>,
) -> bool {
    for e in table.iter_mut() {
        if e.used
            && e.peer_id == peer_id
            && e.inflight_valid
            && match_group.is_none_or(|g| e.inflight_group == g)
        {
            e.inflight_valid = false;
            return true;
        }
    }
    false
}

fn skd_req_reply_reset_group(table: &mut [SkdReplyRate], g_idx: usize) {
    let g_u8 = g_idx.min(usize::from(u8::MAX)) as u8;
    for e in table.iter_mut() {
        if e.used && e.group_idx == g_u8 {
            e.streak = 0;
        }
    }
}

fn skd_req_reply_record(table: &mut [SkdReplyRate], g_idx: usize, peer_id: [u8; 8], now_s: u32) {
    let g_u8 = g_idx.min(usize::from(u8::MAX)) as u8;
    if let Some(slot) = table
        .iter_mut()
        .find(|e| e.used && e.group_idx == g_u8 && e.peer_id == peer_id)
    {
        if now_s.saturating_sub(slot.last_s) >= SKD_REQ_REPLY_STREAK_RESET_S {
            slot.streak = 1;
        } else {
            slot.streak = slot.streak.saturating_add(1).min(8);
        }
        slot.last_s = now_s;
        return;
    }
    if let Some(slot) = table.iter_mut().find(|e| !e.used) {
        *slot = SkdReplyRate {
            used: true,
            group_idx: g_u8,
            streak: 1,
            peer_id,
            last_s: now_s,
        };
        return;
    }
    let mut victim = 0usize;
    for (idx, cand) in table.iter().enumerate().skip(1) {
        if table.get(victim).is_some_and(|v| cand.last_s < v.last_s) {
            victim = idx;
        }
    }
    if let Some(slot) = table.get_mut(victim) {
        *slot = SkdReplyRate {
            used: true,
            group_idx: g_u8,
            streak: 1,
            peer_id,
            last_s: now_s,
        };
    }
}

fn skd_cooldown_record(table: &mut [SkdPeerCooldown], g_idx: usize, peer_id: [u8; 8], now_s: u32) {
    let g_u8 = g_idx.min(usize::from(u8::MAX)) as u8;
    if let Some(slot) = table
        .iter_mut()
        .find(|e| e.used && e.group_idx == g_u8 && e.peer_id == peer_id)
    {
        slot.last_s = now_s;
        return;
    }
    if let Some(slot) = table.iter_mut().find(|e| !e.used) {
        *slot = SkdPeerCooldown {
            used: true,
            group_idx: g_u8,
            peer_id,
            last_s: now_s,
        };
        return;
    }
    let mut oldest = 0usize;
    for (idx, cand) in table.iter().enumerate().skip(1) {
        if table.get(oldest).is_some_and(|o| cand.last_s < o.last_s) {
            oldest = idx;
        }
    }
    if let Some(slot) = table.get_mut(oldest) {
        *slot = SkdPeerCooldown {
            used: true,
            group_idx: g_u8,
            peer_id,
            last_s: now_s,
        };
    }
}

/// Interactive Kestrel v1 RF hardware bench controller.
pub struct BenchApp<
    B: Sx126xBus,
    C: SerialConsole,
    G: CryptoRng,
    T: MonotonicClock,
    L: StatusLed,
    D: DisplaySink = NoopDisplay,
    S: PersistentStorage = EphemeralStorage,
> {
    board_name: &'static str,
    radio: Sx126xRadio<B>,
    console: C,
    rng: G,
    clock: T,
    led: L,
    display: D,
    storage: S,
    storage_ok: bool,
    boot_flavour_matched: bool,
    lora_cfg: LoRaConfig,
    rf_power: BoardRfPower,
    region: RegionProfile,
    /// `true` once an explicit regulatory region has been selected & persisted (or set in-session
    /// on ephemeral storage). While `false` on a LoRa-equipped board, the radio listens in RX-only
    /// mode and ALL LoRa RF transmissions are refused (`RFC-0004 §4`).
    region_configured: bool,
    /// `true` once `role.bin` was explicitly persisted/changed from virgin build default (`E4` / `R2`).
    role_configured: bool,
    node: KestrelNode<
        BENCH_NODE_PEER_CAP,
        BENCH_NODE_SESSION_CAP,
        BENCH_NODE_GROUP_CAP,
        BENCH_NODE_OBSERVED_CAP,
        BENCH_NODE_OPAQUE_CAP,
        BENCH_NODE_ROUTE_CAP,
    >,
    companion: CompanionServer,
    /// Cached 16-char lowercase hex prefix (first 8 bytes) of this radio's Noise_XX static pubkey
    /// (computed once at boot to avoid X25519 scalar multiplies on every `flush_display`).
    companion_fp_hex: [u8; 16],
    /// Persistent `KEM1` flag (`enroll_meta.bin`): true once radio has ever committed an enrollment.
    enrolled_before: bool,
    /// Persistent `KCL1` flag (`companion_lock.bin`): blocks `ENROLL_WINDOW`, unbonded `XX1V2`, & `RECOVER_INIT`.
    companion_locked: bool,
    /// Monotonic deadline (`ms`) for physical `ENROLL_WINDOW` (`0` = closed, NEVER open at boot).
    enroll_window_until_ms: u64,
    /// Monotonic start (`ms`) of RAM-only `ENROLLING` session (`T_ENROLLING_IDLE = 600 s`).
    enrolling_started_ms: u64,
    /// Monotonic start (`ms`) of pending 1-use `RECOVER_CHAL` (`T_RECOVER_CHAL = 15 s`).
    recover_chal_started_ms: u64,
    /// Monotonic deadline (`ms`) for post-`RECOVER_OK` `recovery_target` (`120 s`).
    recovery_target_until_ms: u64,
    /// Monotonic deadline (`ms`) for pre-authorized `bond_add` target (`120 s`).
    bond_add_target_until_ms: u64,
    /// Monotonic deadline (`ms`) for pre-authorized delegated `D2` `temp_session_target` (`120 s`).
    temp_session_target_until_ms: u64,
    /// Consecutive invalid `RECOVER_PROOF` signature counter (2 -> `30 s` cooldown).
    recover_fail_streak: u8,
    /// Active non-SAS physical confirmation action (`90 s` / `95 s` grace).
    pending_confirm: Option<PendingPhysicalConfirm>,
    /// Monotonic generation token for `pending_confirm` so only a physical press that began
    /// AFTER this exact confirmation prompt appeared can approve or reject it (`S-2`).
    pending_confirm_seq: u32,
    /// Monotonic start (`ms`) of `pending_confirm`.
    pending_confirm_started_ms: u64,
    /// True while a physical hold armed on `pending_confirm` before 90 s is still in flight.
    pending_confirm_hold_armed: bool,
    /// Monotonic timestamp when `display.visible_confirm_seq()` first confirmed the active
    /// non-SAS confirm modal on-glass (`A7`, mirrors `pairing_sas_visible_since`).
    pending_confirm_visible_since: Option<(u32, u64)>,
    /// Latched sequence token once `display.visible_confirm_seq()` has confirmed drawing the
    /// active confirm modal at least once (`S-3`: allows an already-armed hold that spans an
    /// e-paper 30 s bucket refresh BUSY window to complete on release while still failing closed
    /// for any confirm that was never drawn).
    pending_confirm_ever_drawn: Option<u32>,
    /// Last `UiModal::epaper_hash_fingerprint()` flushed or observed in `poll()` (`A8`).
    last_modal_epaper_fp: u32,
    /// Monotonic timestamp when `@KS XX2V2` was emitted (expired after `10 s` if `@KS XX3V2` does
    /// not arrive, `RFC-0005 §2.2` `T_XX2_XX3`).
    pending_xx_started_ms: u64,
    pairing_requested_ms: u64,
    pairing_timeout_streak: u8,
    pairing_cooldown_until_ms: u64,
    /// Monotonic timestamp when `display.visible_pair_sas()` first confirmed the active SAS
    /// on-glass (used to enforce a >= 500 ms visual dwell before touch confirmation on P4).
    pairing_sas_visible_since: Option<(u32, u64)>,
    /// Active SAS captured on button/touch press-down while a physical confirmation hold is in
    /// progress; defers the 90 s auto-reject by up to 5 s grace so a hold straddling 90 s completes.
    pairing_hold_armed: Option<u32>,
    /// Monotonic timestamp when physical confirmation moved pairing into tentative state awaiting
    /// host `@KS PINNED` (auto-rolls back after 10 s so half-bonds can never happen).
    pairing_tentative_since_ms: u64,
    pending_hs: Option<PendingHandshake>,
    /// Dedicated pending-handshake slot for background Mode A SKD recovery (`KC-98`), completely
    /// isolated from owner-initiated `pending_hs` so an unanswered DM handshake to an absent
    /// contact can never stall group key recovery.
    pending_recovery_hs: Option<PendingHandshake>,
    /// Dedicated pending-handshake slot for DE-01 v1.5 §2.4 open-rescue Msg1/Msg2 exchanges,
    /// strictly isolated from owner `pending_hs` and `pending_recovery_hs` (capacity: one victim
    /// at a time, TTL = `RESCUER_MSG2_WAIT_MS`).
    pending_rescue_hs: Option<PendingHandshake>,
    /// Single active DE-01 rescuer attempt state (90 s first-DM floor timestamp, Msg1 pacing,
    /// live failure counter, and home-vs-rendezvous RF stay).
    rescue_attempt: ActiveRescueAttempt,
    tx_queue: [PendingTx; MAX_PENDING_TX],
    cmd_buf: [u8; CMD_BUF_LEN],
    cmd_len: usize,
    require_relayed: bool,
    next_beacon_ms: u64,
    boot_beacons_sent: u8,
    periodic_beacons_sent: u32,
    last_keystore_save_ms: u64,
    keystore_saves_hour_start_ms: u64,
    keystore_saves_this_hour: u8,
    keystore_save_backoff_until_ms: u64,
    keystore_save_fail_streak: u8,
    skd_recip_log: [SkdPeerCooldown; 16],
    skd_recovery_states: [SkdRecoveryState; 16],
    skd_req_reply_rates: [SkdReplyRate; 16],
    skd_reply_ledgers: [SkdPeerReplyLedger; 16],
    pending_skd_recovery: [PendingSkdRecovery; 8],
    last_skd_recovery_tx_ms: u64,
    skd_save_fail_streak: u8,
    led_activity_until_ms: u64,
    silicon_ver: [u8; 6],
    radio_ready: bool,
    ble_only: bool,
    relay_count: u32,
    last_rssi: i16,
    last_snr_tenths: i16,
    /// Most recent DM Noise_IK SAS code (`KA-54`: strictly separated from companion pairing SAS).
    last_sas: Option<u32>,
    /// Most recent companion Noise_XX pairing SAS code (`KA-54`).
    pair_sas: Option<u32>,
    /// Authorized pinned gateway peers permitted to inject `GatewayEnvelope` badges (`KA-34`, `KC-31`).
    gateway_peers: [Option<[u8; 8]>; 4],
    /// Deadline to finalize admin `FactoryReset` (wipe RAM + latch fault) after the reply transmits (`KC-24`).
    pending_factory_reset_halt_ms: Option<u64>,
    /// Whether the queued admin `FactoryReset` flash erase succeeded durably (`W-1`, `W-6`).
    pending_factory_reset_erased: bool,
    /// Deferred admin `FactoryReset` reply awaiting asynchronous physical flash durability (`W-6`).
    pending_admin_wipe_flush: Option<([u8; 8], u64)>,
    /// Deferred companion/recovery/debug wipe awaiting asynchronous physical flash durability (`W-6`).
    pending_wipe_flush: Option<PendingWipeFlush>,
    /// Scheduled monotonic timestamps (`earliest_at_ms` / `max_at_ms`) and typed reason at which
    /// board firmware must perform a software reboot after flushing `@KS WIPE_OK` / error status
    /// and finishing any in-flight asynchronous display refresh (`W-1`, `W-4`, `W-6`).
    pending_reboot: Option<PendingReboot>,
    last_replay_save_ms: u64,
    replay_saves_hour_start_ms: u64,
    replay_saves_this_hour: u8,
    replay_save_backoff_until_ms: u64,
    replay_save_fail_streak: u8,
    last_groups_save_ms: u64,
    groups_saves_hour_start_ms: u64,
    groups_saves_this_hour: u8,
    groups_save_backoff_until_ms: u64,
    groups_save_fail_streak: u8,
    groups_ever_saved: bool,
    skd_saves_hour_start_ms: u64,
    skd_first_saves_this_hour: u8,
    skd_repeat_saves_this_hour: u8,
    skd_deferred_save_due_ms: Option<u64>,
    skd_burst_coalesce_pending: bool,
    last_skd_save_ms: u64,
    skd_peer_rates: [SkdPeerSaveRate; 16],
    flash_wear_profile: FlashWearProfile,
    ordinary_commits_day_start_ms: u64,
    ordinary_commits_this_day: u16,
    headline: [u8; 32],
    headline_len: usize,
    last_msg: [u8; 48],
    last_msg_len: usize,
    compose: [u8; 64],
    compose_len: usize,
    kb_open: bool,
    kb_layer: u8,
    kb_pressed: Option<(u8, u8)>,
    brightness_pct: u8,
    ui_theme: UiTheme,
    ui_page: u8,
    chat_filter: ChatFilter,
    selected_peer: Option<[u8; 8]>,
    chat_log: [ChatEntry; 6],
    /// Per-slot outbound DM `(peer_id, epoch, seq)` metadata parallel to `chat_log`
    /// (kept off `DisplayState` so display renders incur zero extra stack bytes).
    chat_dm_meta: [ChatDmMeta; 6],
    chat_count: usize,
    geotz: GeoTzResolver,
    gnss_health: GnssHealth,
    /// Monotonic timestamp (ms) of the latest live GNSS or manual position update (`0` = unknown),
    /// paired with `last_pos_is_gnss` so `current_open_position` reports honest `src` and real
    /// `fix_age_s` rather than hard-coding `0` or claiming `POS_SRC_GNSS` on manual coordinates.
    last_pos_fix_ms: u64,
    last_pos_is_gnss: bool,
    last_clock_minute: Option<u8>,
    last_saved_ui_prefs: Option<[u8; 12]>,
    /// Standard (non-DST) offset and region ID of the last persisted `ui_prefs` fix (`KC-111`),
    /// so DST active/inactive transitions across reboots do not trigger redundant flash writes.
    last_saved_tz_key: Option<(i16, u8)>,
    /// Monotonic timestamp (ms) of the last periodic GPS-driven `ui_prefs` save attempt (`KC-111`)
    /// used to enforce the minimum interval cap (and backoff on storage failure).
    last_gps_save_attempt_ms: Option<u64>,
    peer_chain_epochs: [([u8; 8], u16); 16],
    /// Tracks peers that explicitly delivered a custom Mode A `SenderKeyDist` in this session
    /// so bench-dev beacon/epoch refresh never overwrites a live custom SKD for the same epoch.
    peer_custom_skd: [bool; 16],
    admin_gate: AdminController<BENCH_ADMIN_CAP, BENCH_ADMIN_NONCE_CAP>,
    last_admin_challenge: Option<([u8; 8], [u8; 16])>,
    bridge: OpaqueBridge<8>,
    bridge_enabled: bool,
    bridge_dn_window_ms: u64,
    bridge_dn_airtime_ms: u32,
    fault_mode: Option<&'static str>,
    /// Firmware BLE tasks (`nrf52840`, `esp32s3`, `esp32p4`) reassemble `KS-BLE-1` chunks
    /// inside their own BLE task before calling `on_ble_rx_frame`, so `BenchApp` omits the
    /// duplicate 4-slot chunk reassembler array (`~2.2 KiB` static SRAM saved).
    piconet: PiconetManager<0>,
    ble_ui_state: BleLinkUiState,
    ble_hub_mode: bool,
    ble_lora_bridge_enabled: bool,
    ble_bridge_allowlist: [BleBridgeAllowEntry; MAX_BLE_BRIDGE_ALLOWLIST],
    ble_bridge_allow_len: usize,
    ble_bridge_dropped_duty: u32,
    ble_bridge_dropped_policy: u32,
    configured_mesh_id: Option<u32>,
    ble_link_beacon_last_ms: [u64; MAX_PICONET_PEERS],
    ble_uplink_enabled: bool,
    ble_uplink_connected: bool,
    ble_uplink_verified: bool,
    ble_uplink_dirty: bool,
    ble_uplink_target_id: Option<[u8; 8]>,
    ksla_tx_queue: [KslaPendingTx; 4],
    ksla_tx_q_head: u8,
    ksla_tx_q_len: u8,
    ble_tx_queue: [BlePendingTx; 8],
    ble_tx_q_head: u8,
    ble_tx_q_len: u8,
    ble_disconnect_pending: [bool; MAX_PICONET_PEERS],
    piconet_limiter: PiconetRateLimiter,
    piconet_seen: PiconetSeenRing<64>,
    dual_rx_seen: [([u8; 12], u32); 32],
    dual_rx_base_ms: u64,
    dual_rx_cursor: u8,
    ble_rx_count: u32,
    ble_tx_count: u32,
    display_dirty: bool,
    /// Most recent `DisplaySink::is_refreshing()` observation (updated by `flush_display()` and
    /// `poll()`) so `reboot_requested_reason(&self)` can wait for asynchronous e-paper refreshes
    /// of wipe banners without needing `&mut self`.
    display_refreshing: bool,
    last_display_ms: u64,
    boot_splash: BootSplashState,
    off_branding: bool,
    off_branding_dirty: bool,
    off_branding_save_ts: [Option<u64>; OFF_BRANDING_MAX_SAVES_PER_HOUR as usize],
    // Open / SOS (`RFC-0001 SG-9`, `RFC-0004 §4.0a`, PR 3): strictly standalone beside KestrelNode.
    hw_band: HwBand,
    sku_default_region: Option<RegionId>,
    open_sos: OpenSosEngine,
    open_identity: Option<OpenIdentity>,
    sos_arm: SosArmState,
    sos_activated_ms: u64,
    open_compose: OpenComposeMode,
    open_inbox: OpenInboxRing<4>,
    open_distress_relay_hour_start_ms: u64,
    open_distress_relay_used_ms: u64,
    open_text_relay_used_ms: u64,
    open_interrogate_hour_start_ms: u64,
    open_interrogate_used_ms: u64,
    open_rec_state: u8,
    open_rec_mint_slot: u8,
    last_open_rot_tick_ms: u64,
    cancel_rf_target: Option<CancelRfTarget>,
    pre_sos_lora_restore: Option<(i8, u16)>,
    pre_sos_role: Option<NodeRole>,
    active_sos_max_dwell_ms: u32,
    /// Compact rolling 60-minute rendezvous hourly duty ledger (`13 × 5-min` buckets = 12 closed +
    /// 1 open bucket = `60–65 min` conservative rolling window in `26 B` RAM, `10 ms` rounded-up
    /// units, never reset on SOS cancel/re-activate). Governs rendezvous SOS/rescue TX and
    /// prevents same-band (`EU868_G3` home) ordinary+SOS sum from exceeding the regulatory cap.
    sos_rendezvous_buckets_10ms: [u16; 13],
    sos_rendezvous_bucket_idx: u8,
    sos_rendezvous_last_tick_ms: u64,
    active_sos_duty_permille: u16,
    /// Monotonic second timestamp (`now_ms / 1000`) for next bounded F-09 radio self-recovery
    /// attempt after a transient SOS retune/restore `radio.configure()` failure.
    sos_radio_recovery_next_s: u32,
    last_rescue_rehs_ms: u64,
    /// R-07 Part 2 off-home RX-only rendezvous listen-scan setting & scheduler state.
    rendezvous_scan_timing: RendezvousScanTiming,
    rendezvous_scan_state: u8,
    rendezvous_scan_next_ms: u64,
    rendezvous_scan_until_ms: u64,
    /// Monotonic timestamp of the most recent completed (un-preempted) rendezvous listen-scan
    /// window, bounding anti-starvation deferral under continuous home traffic.
    rendezvous_scan_last_done_ms: u64,
    /// Timestamp of most recent home-channel LoRa TX (used to hold off scan entry for replies).
    last_home_tx_ms: u64,
    /// R-07 Part 1 (`v2.1–v2.3`, DE-08 Option B) victim announce/heartbeat/stand-down & member
    /// hold-table / R4 targeted-listen state (`96 B`).
    sos_group: SosGroupState,
}

impl<B: Sx126xBus, C: SerialConsole, G: CryptoRng, T: MonotonicClock, L: StatusLed>
    BenchApp<B, C, G, T, L, NoopDisplay, EphemeralStorage>
{
    /// Initialize a headless bench application without an attached display or flash persistence.
    #[allow(clippy::too_many_arguments)]
    pub fn init(
        board_name: &'static str,
        initial_role: NodeRole,
        bus: B,
        hw_cfg: Sx126xHardwareConfig,
        console: C,
        rng: G,
        clock: T,
        led: L,
    ) -> Self {
        Self::init_persistent(
            board_name,
            initial_role,
            bus,
            hw_cfg,
            console,
            rng,
            clock,
            led,
            NoopDisplay,
            EphemeralStorage,
        )
    }
}

impl<
        B: Sx126xBus,
        C: SerialConsole,
        G: CryptoRng,
        T: MonotonicClock,
        L: StatusLed,
        D: DisplaySink,
    > BenchApp<B, C, G, T, L, D, EphemeralStorage>
{
    /// Initialize with a display sink and ephemeral (RAM-only) storage.
    #[allow(clippy::too_many_arguments)]
    pub fn init_with_display(
        board_name: &'static str,
        initial_role: NodeRole,
        bus: B,
        hw_cfg: Sx126xHardwareConfig,
        console: C,
        rng: G,
        clock: T,
        led: L,
        display: D,
    ) -> Self {
        Self::init_persistent(
            board_name,
            initial_role,
            bus,
            hw_cfg,
            console,
            rng,
            clock,
            led,
            display,
            EphemeralStorage,
        )
    }
}

impl<
        B: Sx126xBus,
        C: SerialConsole,
        G: CryptoRng,
        T: MonotonicClock,
        L: StatusLed,
        D: DisplaySink,
        S: PersistentStorage,
    > BenchApp<B, C, G, T, L, D, S>
{
    /// Initialize hardware TRNG or persisted `KENC` v1 identity, monotonic boot epoch,
    /// SX126x radio, status LED, display, and Kestrel node engine with default bare-SX1262 RF power.
    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    pub fn init_persistent(
        board_name: &'static str,
        default_role: NodeRole,
        bus: B,
        hw_cfg: Sx126xHardwareConfig,
        console: C,
        rng: G,
        clock: T,
        led: L,
        display: D,
        storage: S,
    ) -> Self {
        Self::init_persistent_with_rf_power(
            board_name,
            default_role,
            bus,
            hw_cfg,
            BoardRfPower::BARE_SX1262,
            console,
            rng,
            clock,
            led,
            display,
            storage,
        )
    }

    /// Stage 1 of two-step low-stack persistent boot (`new_persistent_staged` +
    /// [`Self::finish_persistent_boot`]): runs boot TRNG/identity/epoch checks and returns `Self`
    /// as a pure tail expression so embedded executors (`esp32s3`, `esp32p4`, `nrf52840`) write
    /// `BenchApp` straight into their static task pool without a duplicate `~55 KiB` stack frame.
    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    pub fn new_persistent_staged(
        board_name: &'static str,
        default_role: NodeRole,
        bus: B,
        hw_cfg: Sx126xHardwareConfig,
        console: C,
        rng: G,
        clock: T,
        led: L,
        display: D,
        storage: S,
    ) -> Self {
        Self::new_persistent_staged_with_rf_power(
            board_name,
            default_role,
            bus,
            hw_cfg,
            BoardRfPower::BARE_SX1262,
            console,
            rng,
            clock,
            led,
            display,
            storage,
        )
    }

    /// Stage 1 of two-step low-stack persistent boot with board-specific RF PA configuration (`KA-55`).
    /// Call [`Self::finish_persistent_boot`] immediately after construction.
    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    pub fn new_persistent_staged_with_rf_power(
        board_name: &'static str,
        default_role: NodeRole,
        bus: B,
        hw_cfg: Sx126xHardwareConfig,
        rf_power: BoardRfPower,
        mut console: C,
        mut rng: G,
        clock: T,
        led: L,
        display: D,
        mut storage: S,
    ) -> Self {
        let (mut prep, _) = Self::prepare_boot_identity(
            board_name,
            default_role,
            &mut console,
            &mut rng,
            &mut storage,
        );
        let boot_ms = clock.now_ms();
        let companion = CompanionServer::new_with_slots(
            prep.companion_s_priv,
            prep.companion_slots,
            prep.recovery_anchor,
        );
        prep.companion_s_priv.zeroize();
        let comp_pub = companion.local_static_pub();
        let mut comp_fp8 = [0u8; 8];
        comp_fp8.copy_from_slice(&comp_pub[..8]);
        let mut companion_fp_hex = [b'0'; 16];
        encode_hex_8(&comp_fp8, &mut companion_fp_hex);
        let listen_region = RegionProfile::for_region(RegionId::Us915Wide500k);
        let listen_lora_cfg = LoRaConfig {
            frequency_hz: listen_region.frequency_hz,
            bandwidth_khz: listen_region.bandwidth_khz,
            spreading_factor: listen_region.spreading_factor,
            coding_rate_denom: listen_region.coding_rate_denom,
            ..BENCH_LORA_CONFIG
        };
        let mut boot_trng_buf = [0u8; 32];
        let mut boot_trng = if rng.fill_bytes(&mut boot_trng_buf).is_ok() {
            Some(boot_trng_buf)
        } else {
            None
        };
        boot_trng_buf.zeroize();
        let node = KestrelNode::<16, 8, 2>::new_clamped_with_boot_secret(
            prep.identity,
            prep.active_role,
            prep.epoch,
            0,
            boot_trng,
        );
        if let Some(ref mut s) = boot_trng {
            s.zeroize();
        }
        Self {
            board_name,
            radio: Sx126xRadio::new(bus, hw_cfg),
            console,
            rng,
            clock,
            led,
            display,
            storage,
            storage_ok: prep.storage_ok,
            boot_flavour_matched: prep.flavour_matched,
            lora_cfg: listen_lora_cfg,
            rf_power,
            region: listen_region,
            region_configured: false,
            role_configured: prep.role_configured,
            node,
            companion,
            companion_fp_hex,
            enrolled_before: prep.enrolled_before,
            companion_locked: prep.companion_locked,
            enroll_window_until_ms: 0,
            enrolling_started_ms: 0,
            recover_chal_started_ms: 0,
            recovery_target_until_ms: 0,
            bond_add_target_until_ms: 0,
            temp_session_target_until_ms: 0,
            recover_fail_streak: 0,
            pending_confirm: None,
            pending_confirm_seq: 0,
            pending_confirm_started_ms: 0,
            pending_confirm_hold_armed: false,
            pending_confirm_visible_since: None,
            pending_confirm_ever_drawn: None,
            last_modal_epaper_fp: 0,
            pending_xx_started_ms: 0,
            pairing_requested_ms: 0,
            pairing_timeout_streak: 0,
            pairing_cooldown_until_ms: 0,
            pairing_sas_visible_since: None,
            pairing_hold_armed: None,
            pairing_tentative_since_ms: 0,
            pending_hs: None,
            pending_recovery_hs: None,
            pending_rescue_hs: None,
            rescue_attempt: ActiveRescueAttempt::empty(),
            tx_queue: const { [PendingTx::empty(); MAX_PENDING_TX] },
            cmd_buf: const { [0u8; CMD_BUF_LEN] },
            cmd_len: 0,
            require_relayed: false,
            next_beacon_ms: boot_ms,
            boot_beacons_sent: 0,
            periodic_beacons_sent: 0,
            last_keystore_save_ms: boot_ms,
            keystore_saves_hour_start_ms: boot_ms,
            keystore_saves_this_hour: 0,
            keystore_save_backoff_until_ms: 0,
            keystore_save_fail_streak: 0,
            skd_recip_log: const { [SkdPeerCooldown::empty(); 16] },
            skd_recovery_states: const { [SkdRecoveryState::empty(); 16] },
            skd_req_reply_rates: const { [SkdReplyRate::empty(); 16] },
            skd_reply_ledgers: const { [SkdPeerReplyLedger::empty(); 16] },
            pending_skd_recovery: const { [PendingSkdRecovery::empty(); 8] },
            last_skd_recovery_tx_ms: 0,
            skd_save_fail_streak: 0,
            led_activity_until_ms: boot_ms.saturating_add(400),
            silicon_ver: [b'?'; 6],
            radio_ready: false,
            ble_only: false,
            relay_count: 0,
            last_rssi: 0,
            last_snr_tenths: 0,
            last_sas: None,
            pair_sas: None,
            gateway_peers: [None; 4],
            pending_factory_reset_halt_ms: None,
            pending_factory_reset_erased: false,
            pending_admin_wipe_flush: None,
            pending_wipe_flush: None,
            pending_reboot: None,
            last_replay_save_ms: boot_ms,
            replay_saves_hour_start_ms: boot_ms,
            replay_saves_this_hour: 0,
            replay_save_backoff_until_ms: 0,
            replay_save_fail_streak: 0,
            last_groups_save_ms: boot_ms,
            groups_saves_hour_start_ms: boot_ms,
            groups_saves_this_hour: 0,
            groups_save_backoff_until_ms: 0,
            groups_save_fail_streak: 0,
            groups_ever_saved: false,
            skd_saves_hour_start_ms: boot_ms,
            skd_first_saves_this_hour: 0,
            skd_repeat_saves_this_hour: 0,
            skd_deferred_save_due_ms: None,
            skd_burst_coalesce_pending: false,
            last_skd_save_ms: 0,
            skd_peer_rates: const { [SkdPeerSaveRate::empty(); 16] },
            flash_wear_profile: FlashWearProfile::Nor100k,
            ordinary_commits_day_start_ms: boot_ms,
            ordinary_commits_this_day: 0,
            headline: [0u8; 32],
            headline_len: 0,
            last_msg: [0u8; 48],
            last_msg_len: 0,
            compose: [0u8; 64],
            compose_len: 0,
            kb_open: false,
            kb_layer: 1,
            kb_pressed: None,
            brightness_pct: 100,
            ui_theme: UiTheme::Dark,
            ui_page: 0,
            chat_filter: ChatFilter::All,
            selected_peer: None,
            chat_log: const { [ChatEntry::empty(); 6] },
            chat_dm_meta: const { [ChatDmMeta::empty(); 6] },
            chat_count: 0,
            geotz: GeoTzResolver::new(),
            gnss_health: GnssHealth::default(),
            last_pos_fix_ms: 0,
            last_pos_is_gnss: false,
            last_clock_minute: None,
            last_saved_ui_prefs: None,
            last_saved_tz_key: None,
            last_gps_save_attempt_ms: None,
            peer_chain_epochs: [([0u8; 8], 0u16); 16],
            peer_custom_skd: [false; 16],
            admin_gate: AdminController::new(true, board_id_for_name(board_name), 13),
            last_admin_challenge: None,
            bridge: OpaqueBridge::new(DEFAULT_BRIDGE_MAX_HOPS, 32, 10_000),
            bridge_enabled: false,
            bridge_dn_window_ms: 0,
            bridge_dn_airtime_ms: 0,
            fault_mode: prep.fault_mode,
            piconet: PiconetManager::new_with_reassemblers(),
            ble_ui_state: BleLinkUiState::Idle,
            ble_hub_mode: false,
            ble_lora_bridge_enabled: false,
            ble_bridge_allowlist: [BleBridgeAllowEntry::EMPTY; MAX_BLE_BRIDGE_ALLOWLIST],
            ble_bridge_allow_len: 0,
            ble_bridge_dropped_duty: 0,
            ble_bridge_dropped_policy: 0,
            configured_mesh_id: None,
            ble_link_beacon_last_ms: [0u64; MAX_PICONET_PEERS],
            ble_uplink_enabled: false,
            ble_uplink_connected: false,
            ble_uplink_verified: false,
            ble_uplink_dirty: false,
            ble_uplink_target_id: None,
            ksla_tx_queue: const { [KslaPendingTx::empty(); 4] },
            ksla_tx_q_head: 0,
            ksla_tx_q_len: 0,
            ble_tx_queue: const { [BlePendingTx::empty(); 8] },
            ble_tx_q_head: 0,
            ble_tx_q_len: 0,
            ble_disconnect_pending: [false; MAX_PICONET_PEERS],
            piconet_limiter: PiconetRateLimiter::new(MAX_PICONET_FRAMES_PER_SEC),
            piconet_seen: PiconetSeenRing::new(PICONET_SEEN_TTL_MS),
            dual_rx_seen: [([0u8; 12], 0); 32],
            dual_rx_base_ms: 0,
            dual_rx_cursor: 0,
            ble_rx_count: 0,
            ble_tx_count: 0,
            display_dirty: true,
            display_refreshing: false,
            last_display_ms: 0,
            boot_splash: BootSplashState::Pending,
            off_branding: false,
            off_branding_dirty: false,
            off_branding_save_ts: [None; OFF_BRANDING_MAX_SAVES_PER_HOUR as usize],
            hw_band: if cfg!(feature = "band-433") {
                HwBand::SubGhz433
            } else {
                HwBand::SubGhz868_915
            },
            sku_default_region: None,
            open_sos: const { OpenSosEngine::new() },
            open_identity: None,
            sos_arm: SosArmState::Idle,
            sos_activated_ms: 0,
            open_compose: OpenComposeMode::Private,
            open_inbox: const { OpenInboxRing::new() },
            open_distress_relay_hour_start_ms: boot_ms,
            open_distress_relay_used_ms: 0,
            open_text_relay_used_ms: 0,
            open_interrogate_hour_start_ms: boot_ms,
            open_interrogate_used_ms: 0,
            open_rec_state: 0,
            open_rec_mint_slot: ((boot_ms / 100).wrapping_sub(1) & 0xFF) as u8,
            last_open_rot_tick_ms: boot_ms,
            cancel_rf_target: None,
            pre_sos_lora_restore: None,
            pre_sos_role: None,
            active_sos_max_dwell_ms: 0,
            sos_rendezvous_buckets_10ms: [0u16; 13],
            sos_rendezvous_bucket_idx: 0,
            sos_rendezvous_last_tick_ms: boot_ms,
            active_sos_duty_permille: 0,
            sos_radio_recovery_next_s: 0,
            last_rescue_rehs_ms: 0,
            rendezvous_scan_timing: RendezvousScanTiming::default_schedule(),
            rendezvous_scan_state: RENDEZVOUS_SCAN_INACTIVE,
            rendezvous_scan_next_ms: 0,
            rendezvous_scan_until_ms: 0,
            rendezvous_scan_last_done_ms: 0,
            last_home_tx_ms: 0,
            sos_group: SosGroupState::empty(),
        }
    }

    /// Initialize hardware TRNG or persisted `KENC` v1 identity, monotonic boot epoch,
    /// SX126x radio (using board-specific `rf_power` PA gain, max drive, and initial drive, `KA-55`),
    /// status LED, display, and Kestrel node engine.
    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    pub fn init_persistent_with_rf_power(
        board_name: &'static str,
        default_role: NodeRole,
        bus: B,
        hw_cfg: Sx126xHardwareConfig,
        rf_power: BoardRfPower,
        console: C,
        rng: G,
        clock: T,
        led: L,
        display: D,
        storage: S,
    ) -> Self {
        let mut app = Self::new_persistent_staged_with_rf_power(
            board_name,
            default_role,
            bus,
            hw_cfg,
            rf_power,
            console,
            rng,
            clock,
            led,
            display,
            storage,
        );
        app.finish_persistent_boot();
        app
    }

    #[inline(never)]
    fn prepare_boot_identity(
        board_name: &'static str,
        default_role: NodeRole,
        console: &mut C,
        rng: &mut G,
        storage: &mut S,
    ) -> (BootPrep, &'static [u8; 4]) {
        let mut storage_ok = storage.is_persistent();
        let mut fault_mode: Option<&'static str> = None;

        // 0a. Cross-flavour stored-state protection (`KA-56 §3.5`):
        // A production build MUST NEVER silently trust KENC state provisioned by a `bench-dev`
        // image (which can carry public `BENCH_GROUP_MASTER` chains, plaintext-approved companion
        // bonds, or plaintext-added admins).
        let current_flavour_tag: &'static [u8; 4] = if cfg!(any(
            feature = "insecure-bench-group",
            feature = "debug-plaintext-cli"
        )) {
            FLAVOUR_TAG_BDEV
        } else {
            FLAVOUR_TAG_PROD
        };
        let mut flavour_matched = false;
        if storage_ok {
            let mut fbuf = [0u8; 8];
            match storage.read(FLAVOUR_STORAGE_KEY, &mut fbuf) {
                Ok(4) if &fbuf[..4] == current_flavour_tag => {
                    flavour_matched = true;
                }
                Ok(4)
                    if &fbuf[..4] == FLAVOUR_TAG_BDEV
                        && current_flavour_tag == FLAVOUR_TAG_PROD =>
                {
                    storage_ok = false;
                    fault_mode = Some("FLAVOUR FAULT");
                    let _ = writeln!(
                        ConsoleWriter(console),
                        "[KESTREL FAULT] reason=dev_state_in_prod_build mode=tx_disabled action=erase_kenc_or_hold_btn_5s"
                    );
                }
                Ok(_) | Err(StorageError::NotFound) => {}
                Err(StorageError::Corrupt | StorageError::Io) => {
                    storage_ok = false;
                    fault_mode = Some("STORAGE FAULT");
                    let _ = writeln!(
                        ConsoleWriter(console),
                        "[KESTREL FAULT] reason=flavour_read_failed mode=tx_disabled"
                    );
                }
            }
        }

        // 0. Boot-time hardware RNG health check (`KA-14`, `KA-17`, `KC-25`):
        // Runs on EVERY boot (not only virgin boot!) so a degraded/stuck TRNG on an already
        // provisioned device fails closed immediately before any ephemeral Noise/nonce draw.
        let rng_healthy = rng_health_check(rng);
        if !rng_healthy && fault_mode.is_none() {
            storage_ok = false;
            fault_mode = Some("ENTROPY FAULT");
            let _ = writeln!(
                ConsoleWriter(console),
                "[KESTREL FAULT] reason=entropy_health_failed mode=tx_disabled"
            );
        }

        // 1. Load or generate + persist Ed25519 + X25519 identity seeds inside KENC v1 storage.
        // Security (`KA-14`, `KA-16`): NEVER fall back to a hardcoded/published identity and NEVER
        // silently overwrite a corrupt/IO-error store with a freshly minted identity!
        let mut id_buf = [0u8; 64];
        let mut identity_existed = false;
        let mut pending_new_identity: Option<([u8; 32], [u8; 32])> = None;
        let loaded_identity = if fault_mode.is_some() {
            None
        } else {
            match storage.read(IDENTITY_STORAGE_KEY, &mut id_buf) {
                Ok(64) => {
                    identity_existed = true;
                    let mut ed = [0u8; 32];
                    let mut xs = [0u8; 32];
                    ed.copy_from_slice(&id_buf[0..32]);
                    xs.copy_from_slice(&id_buf[32..64]);
                    id_buf.zeroize();
                    match NodeIdentity::from_seeds(ed, xs) {
                        Ok(id) => Some((id, xs)),
                        Err(_) => {
                            ed.zeroize();
                            xs.zeroize();
                            storage_ok = false;
                            fault_mode = Some("STORAGE FAULT");
                            let _ = writeln!(
                                ConsoleWriter(console),
                                "[KESTREL FAULT] reason=identity_corrupt mode=tx_disabled"
                            );
                            None
                        }
                    }
                }
                Ok(_) | Err(StorageError::Corrupt) | Err(StorageError::Io) => {
                    id_buf.zeroize();
                    storage_ok = false;
                    fault_mode = Some("STORAGE FAULT");
                    let _ = writeln!(
                        ConsoleWriter(console),
                        "[KESTREL FAULT] reason=storage_read_failed mode=tx_disabled"
                    );
                    None
                }
                Err(StorageError::NotFound) => {
                    if !rng_healthy {
                        storage_ok = false;
                        fault_mode = Some("ENTROPY FAULT");
                        let _ = writeln!(
                            ConsoleWriter(console),
                            "[KESTREL FAULT] reason=entropy_health_failed mode=tx_disabled"
                        );
                        None
                    } else {
                        let mut ed = [0u8; 32];
                        let mut xs = [0u8; 32];
                        let draws_ok = rng.fill_bytes(&mut ed).is_ok()
                            && rng.fill_bytes(&mut xs).is_ok()
                            && !is_degenerate_seed(&ed)
                            && !is_degenerate_seed(&xs)
                            && ed != xs;
                        if !draws_ok {
                            ed.zeroize();
                            xs.zeroize();
                            storage_ok = false;
                            fault_mode = Some("ENTROPY FAULT");
                            let _ = writeln!(
                                ConsoleWriter(console),
                                "[KESTREL FAULT] reason=rng_draw_failed mode=tx_disabled"
                            );
                            None
                        } else {
                            match NodeIdentity::from_seeds(ed, xs) {
                                Ok(id) => {
                                    // KC-10: Defer persisting `identity.bin` until `node_epoch.bin`
                                    // succeeds so a failed epoch write on virgin boot never leaves an
                                    // orphaned identity permanently bricked in `EPOCH FAULT`!
                                    if storage.is_persistent() {
                                        pending_new_identity = Some((ed, xs));
                                    }
                                    ed.zeroize();
                                    Some((id, xs))
                                }
                                Err(_) => {
                                    ed.zeroize();
                                    xs.zeroize();
                                    storage_ok = false;
                                    fault_mode = Some("ENTROPY FAULT");
                                    let _ = writeln!(
                                        ConsoleWriter(console),
                                        "[KESTREL FAULT] reason=identity_reject mode=tx_disabled"
                                    );
                                    None
                                }
                            }
                        }
                    }
                }
            }
        };

        // 2. Restore persisted role if present, else default board role.
        let mut role_buf = [0u8; 4];
        let (active_role, role_configured) = if fault_mode.is_some() {
            (default_role, false)
        } else {
            match storage.read(ROLE_STORAGE_KEY, &mut role_buf) {
                Ok(1) => match role_buf[0] {
                    0 => (NodeRole::Leaf, true),
                    1 => (NodeRole::Client, true),
                    2 => (NodeRole::RouterBackbone, true),
                    3 => (NodeRole::RouterFill, true),
                    _ => (default_role, false),
                },
                _ => (default_role, false),
            }
        };

        // 3. Boot KestrelNode with monotonic epoch increment in KENC v1 storage (`RFC-0004 §1.1`, `KA-15`).
        // Fail closed into receive-only fault mode on any epoch or dual-slot commit error rather than
        // falling back to `epoch = 1` (which causes nonce/keystream reuse and zombie replay rejection).
        let epoch = if storage_ok && fault_mode.is_none() {
            match KestrelNode::<16, 8, 2>::advance_boot_epoch_strict(storage, identity_existed) {
                Ok(ep) => {
                    if let Some((mut new_ed, mut new_xs)) = pending_new_identity.take() {
                        id_buf[0..32].copy_from_slice(&new_ed);
                        id_buf[32..64].copy_from_slice(&new_xs);
                        new_ed.zeroize();
                        new_xs.zeroize();
                        if storage.write(IDENTITY_STORAGE_KEY, &id_buf).is_err() {
                            storage_ok = false;
                            fault_mode = Some("STORAGE FAULT");
                            let _ = writeln!(
                                ConsoleWriter(console),
                                "[KESTREL FAULT] reason=identity_persist_failed mode=tx_disabled"
                            );
                        }
                        id_buf.zeroize();
                    }
                    if fault_mode.is_none() && storage.commit_dual_slot().is_err() {
                        storage_ok = false;
                        fault_mode = Some("EPOCH FAULT");
                        let _ = writeln!(
                            ConsoleWriter(console),
                            "[KESTREL FAULT] reason=epoch_dual_commit_failed mode=rx_only"
                        );
                    }
                    ep
                }
                Err(_) => {
                    if let Some((mut new_ed, mut new_xs)) = pending_new_identity.take() {
                        new_ed.zeroize();
                        new_xs.zeroize();
                    }
                    storage_ok = false;
                    fault_mode = Some("EPOCH FAULT");
                    let _ = writeln!(
                        ConsoleWriter(console),
                        "[KESTREL FAULT] reason=epoch_advance_failed mode=rx_only"
                    );
                    1
                }
            }
        } else {
            if let Some((mut new_ed, mut new_xs)) = pending_new_identity.take() {
                new_ed.zeroize();
                new_xs.zeroize();
            }
            1
        };

        // Construct inert non-transmitting placeholder ONLY when in fault_mode (never persisted,
        // never enabled for RF TX, and never using the old `[0x4B;32]/[0x53;32]` key).
        let (identity, mut x_seed) = match loaded_identity {
            Some(pair) => pair,
            None => {
                let mut inert_ed = [0x11u8; 32];
                let mut inert_xs = [0x22u8; 32];
                // Mix board name bytes so the inert placeholder is clearly distinct from any test key.
                for (i, &b) in board_name.as_bytes().iter().take(32).enumerate() {
                    if let Some(d) = inert_ed.get_mut(i) {
                        *d ^= b;
                    }
                    if let Some(d) = inert_xs.get_mut(i) {
                        *d ^= b.rotate_left(3);
                    }
                }
                let id =
                    NodeIdentity::from_seeds(inert_ed, inert_xs).unwrap_or_else(|_| unreachable!());
                inert_ed.zeroize();
                (id, inert_xs)
            }
        };

        let companion_s_priv = hkdf_expand_32(&x_seed, &[b"kestrel-v1-companion-static"]);
        x_seed.zeroize();

        // 4. Load PR 2b-i companion security state (`KCL1`, `KEM1`, `KRA1`, `KCS1`) fail-closed
        //    with crash-safe one-time legacy `companion_pub.bin` -> `KCS1` migration (`E2–E6`, `E9`).
        let mut companion_locked = false;
        let mut enrolled_before = false;
        let mut recovery_anchor: Option<RecoveryAnchor> = None;
        let mut companion_slots = CompanionSlots::new();

        if storage_ok && fault_mode.is_none() {
            // 4a. `companion_lock.bin` (`KCL1`, fail closed to `STORAGE FAULT` on corruption).
            let mut lock_buf = [0u8; KCL1_LEN + 4];
            match storage.read(COMPANION_LOCK_STORAGE_KEY, &mut lock_buf) {
                Ok(0) | Err(StorageError::NotFound) => {}
                Ok(n) => match CompanionLock::decode(lock_buf.get(..n).unwrap_or(&[])) {
                    Ok(cl) => companion_locked = cl.locked,
                    Err(_) => {
                        storage_ok = false;
                        fault_mode = Some("STORAGE FAULT");
                        let _ = writeln!(
                            ConsoleWriter(console),
                            "[KESTREL FAULT] reason=companion_lock_corrupt mode=rx_only"
                        );
                    }
                },
                Err(_) => {
                    storage_ok = false;
                    fault_mode = Some("STORAGE FAULT");
                    let _ = writeln!(
                        ConsoleWriter(console),
                        "[KESTREL FAULT] reason=companion_lock_read_err mode=rx_only"
                    );
                }
            }

            // 4b. `enroll_meta.bin` (`KEM1`, malformed fails closed to `enrolled_before = true`).
            let mut meta_buf = [0u8; KEM1_LEN + 4];
            match storage.read(ENROLL_META_STORAGE_KEY, &mut meta_buf) {
                Ok(0) | Err(StorageError::NotFound) => {}
                Ok(n) => match EnrollMeta::decode(meta_buf.get(..n).unwrap_or(&[])) {
                    Ok(em) => enrolled_before = em.enrolled_before,
                    Err(_) => {
                        enrolled_before = true;
                        let _ = writeln!(
                            ConsoleWriter(console),
                            "[KESTREL WARN] enroll_meta_corrupt defaulting=non_fresh"
                        );
                    }
                },
                Err(_) => {
                    enrolled_before = true;
                }
            }

            // 4c. `recovery_anchor.bin` (`KRA1`, single source of truth; fail closed to `STORAGE FAULT`).
            if fault_mode.is_none() {
                let mut anc_buf = [0u8; KRA1_LEN + 4];
                match storage.read(RECOVERY_ANCHOR_STORAGE_KEY, &mut anc_buf) {
                    Ok(0) | Err(StorageError::NotFound) => {}
                    Ok(n) => match RecoveryAnchor::decode(anc_buf.get(..n).unwrap_or(&[])) {
                        Ok(anc) => recovery_anchor = Some(anc),
                        Err(_) => {
                            storage_ok = false;
                            fault_mode = Some("STORAGE FAULT");
                            let _ = writeln!(
                                ConsoleWriter(console),
                                "[KESTREL FAULT] reason=recovery_anchor_corrupt mode=rx_only"
                            );
                        }
                    },
                    Err(_) => {
                        storage_ok = false;
                        fault_mode = Some("STORAGE FAULT");
                        let _ = writeln!(
                            ConsoleWriter(console),
                            "[KESTREL FAULT] reason=recovery_anchor_read_err mode=rx_only"
                        );
                    }
                }
            }

            // 4d. `companion_slots.bin` (`KCS1`) + crash-safe one-time migration from `companion_pub.bin`.
            if fault_mode.is_none() {
                let mut slots_buf = [0u8; KCS1_MAX_LEN + 4];
                match storage.read(COMPANION_SLOTS_STORAGE_KEY, &mut slots_buf) {
                    Ok(n @ 1..) => {
                        match CompanionSlots::decode(slots_buf.get(..n).unwrap_or(&[])) {
                            Ok(slots) => {
                                companion_slots = slots;
                                if !companion_slots.is_empty() {
                                    enrolled_before = true;
                                }
                                // Crash-safe migration completion (`E9`): if power failed after
                                // writing `companion_slots.bin` and before erasing legacy
                                // `companion_pub.bin`, clean up stale `companion_pub.bin` now.
                                let mut legacy_probe = [0u8; 32];
                                if matches!(
                                    storage.read(COMPANION_CLIENT_STORAGE_KEY, &mut legacy_probe),
                                    Ok(k) if k > 0
                                ) {
                                    let _ = storage.write(COMPANION_CLIENT_STORAGE_KEY, &[]);
                                }
                            }
                            Err(_) => {
                                storage_ok = false;
                                fault_mode = Some("STORAGE FAULT");
                                let _ = writeln!(
                                    ConsoleWriter(console),
                                    "[KESTREL FAULT] reason=companion_slots_corrupt mode=rx_only"
                                );
                            }
                        }
                    }
                    Ok(0) | Err(StorageError::NotFound) => {
                        let mut legacy_buf = [0u8; 36];
                        match storage.read(COMPANION_CLIENT_STORAGE_KEY, &mut legacy_buf) {
                            Ok(32) => {
                                let mut pk = [0u8; 32];
                                pk.copy_from_slice(&legacy_buf[..32]);
                                match CompanionSlot::new(0, u32::from(epoch), pk, "primary") {
                                    Ok(slot) => {
                                        let mut migrated = CompanionSlots::new();
                                        let _ = migrated.insert(slot);
                                        let mut enc = [0u8; KCS1_MAX_LEN];
                                        let enc_len = migrated.encode(&mut enc);
                                        let w_slots = storage
                                            .write(
                                                COMPANION_SLOTS_STORAGE_KEY,
                                                enc.get(..enc_len).unwrap_or(&[]),
                                            )
                                            .is_ok();
                                        let meta = EnrollMeta {
                                            enrolled_before: true,
                                        }
                                        .encode();
                                        let w_meta =
                                            storage.write(ENROLL_META_STORAGE_KEY, &meta).is_ok();
                                        if w_slots && w_meta {
                                            // ONLY erase legacy `companion_pub.bin` AFTER verified KCS1+KEM1 write (`E9`).
                                            let _ =
                                                storage.write(COMPANION_CLIENT_STORAGE_KEY, &[]);
                                            companion_slots = migrated;
                                            enrolled_before = true;
                                        } else {
                                            storage_ok = false;
                                            fault_mode = Some("STORAGE FAULT");
                                            let _ = writeln!(
                                                ConsoleWriter(console),
                                                "[KESTREL FAULT] reason=companion_migration_failed mode=rx_only"
                                            );
                                        }
                                    }
                                    Err(_) => {
                                        storage_ok = false;
                                        fault_mode = Some("STORAGE FAULT");
                                        let _ = writeln!(
                                            ConsoleWriter(console),
                                            "[KESTREL FAULT] reason=legacy_companion_pub_invalid mode=rx_only"
                                        );
                                    }
                                }
                            }
                            Ok(0) | Err(StorageError::NotFound) => {}
                            Ok(_) | Err(_) => {
                                storage_ok = false;
                                fault_mode = Some("STORAGE FAULT");
                                let _ = writeln!(
                                    ConsoleWriter(console),
                                    "[KESTREL FAULT] reason=legacy_companion_pub_corrupt mode=rx_only"
                                );
                            }
                        }
                    }
                    Err(_) => {
                        storage_ok = false;
                        fault_mode = Some("STORAGE FAULT");
                        let _ = writeln!(
                            ConsoleWriter(console),
                            "[KESTREL FAULT] reason=companion_slots_read_err mode=rx_only"
                        );
                    }
                }
            }
        }

        (
            BootPrep {
                identity,
                active_role,
                role_configured,
                epoch,
                storage_ok,
                fault_mode,
                flavour_matched,
                companion_s_priv,
                companion_slots,
                recovery_anchor,
                enrolled_before,
                companion_locked,
            },
            current_flavour_tag,
        )
    }

    /// Stage 2 of two-step low-stack persistent boot: restores persisted KENC state, stamps the
    /// active build flavour (`KA-56`), configures SX126x radio & region, prints the boot banner,
    /// and flushes the initial display frame — operating purely on `&mut self` (`0 B` `BenchApp`
    /// stack copy).
    #[inline(never)]
    pub fn finish_persistent_boot(&mut self) {
        let flavour_matched = self.boot_flavour_matched;
        let current_flavour_tag: &'static [u8; 4] = if cfg!(any(
            feature = "insecure-bench-group",
            feature = "debug-plaintext-cli"
        )) {
            FLAVOUR_TAG_BDEV
        } else {
            FLAVOUR_TAG_PROD
        };
        self.node.set_defer_tx_accounting(true);
        if self.storage_ok
            && self.fault_mode.is_none()
            && self
                .node
                .restore_persisted_state(&mut self.storage)
                .is_err()
        {
            self.storage_ok = false;
            self.fault_mode = Some("STORAGE FAULT");
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL FAULT] reason=state_restore_failed mode=rx_only"
            );
        }

        // Install or preserve Mode A (Ed25519-Signed Sender Keys) bench group:
        // - If `groups.bin` restored rotated sender chains from KENC flash, preserve them intact!
        // - Fill any missing own/peer bench chains so virgin/unrekeyed boards work out-of-the-box.
        let own_id = *self.node.identity().node_id();
        let own_epoch = self.node.epoch();
        let mut restored_peers: [([u8; 8], u16); 16] = [([0u8; 8], 0u16); 16];
        let mut restored_peer_cnt = 0usize;
        for rec in self
            .node
            .keystore()
            .pinned_iter()
            .chain(self.node.keystore().observed_iter())
        {
            if rec.last_beacon_epoch > 0 {
                if let Some(slot) = restored_peers.get_mut(restored_peer_cnt) {
                    *slot = (rec.node_id, rec.last_beacon_epoch);
                    restored_peer_cnt += 1;
                }
            }
        }
        self.peer_chain_epochs = restored_peers;
        #[cfg(feature = "insecure-bench-group")]
        {
            let has_persisted_bench_grp = self
                .node
                .group(0)
                .is_some_and(|g| g.group_id() == &BENCH_GROUP_ID);
            // Bench-dev mode: always synchronize own chain to `own_epoch` (which incremented on
            // reboot) and synchronize restored peers to their last known beacon epoch so stale
            // ratcheted chains saved in `groups.bin` never permanently desynchronize group chat.
            if has_persisted_bench_grp {
                if let Some(grp) = self.node.group_mut(0) {
                    grp.clear_auto_group_owner_flags(own_id);
                    let _ = grp.allow_member(own_id);
                    let _ =
                        grp.set_sender_chain(own_id, derive_bench_sender_chain(&own_id, own_epoch));
                    for &(pid, ep) in restored_peers.get(..restored_peer_cnt).unwrap_or(&[]) {
                        let _ = grp.allow_member_auto(pid);
                        let _ = grp.set_sender_chain(pid, derive_bench_sender_chain(&pid, ep));
                    }
                }
            } else if let Ok(mut grp) =
                GroupChannel::<16>::new(BENCH_GROUP_ID, GroupMode::SignedSenderKeys, None)
            {
                let own_chain = derive_bench_sender_chain(&own_id, own_epoch);
                let _ = grp.allow_member(own_id);
                let _ = grp.set_sender_chain(own_id, own_chain);
                for &(pid, ep) in restored_peers.get(..restored_peer_cnt).unwrap_or(&[]) {
                    let chain = derive_bench_sender_chain(&pid, ep);
                    let _ = grp.allow_member_auto(pid);
                    let _ = grp.set_sender_chain(pid, chain);
                }
                let _ = self.node.install_group(grp);
            }
        }
        #[cfg(not(feature = "insecure-bench-group"))]
        {
            // Security (`KA-33`, `KA-56 §3.5`): Production builds NEVER auto-install a public
            // shared group ID, and fail closed if legacy un-stamped `bench-dev` flash left
            // `BENCH_GROUP_ID` in `groups.bin`.
            let has_legacy_bench_grp = (0..2).any(|idx| {
                self.node
                    .group(idx)
                    .is_some_and(|g| g.group_id() == &BENCH_GROUP_ID)
            });
            if has_legacy_bench_grp && self.fault_mode.is_none() {
                self.storage_ok = false;
                self.fault_mode = Some("FLAVOUR FAULT");
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL FAULT] reason=legacy_bench_group_in_prod_build mode=tx_disabled action=erase_kenc_or_hold_btn_5s"
                );
            }
            let _ = (own_id, own_epoch, restored_peer_cnt);
        }

        // Stamp KENC storage with the active build flavour once clean boot verification passes (`KA-56`).
        if self.storage_ok
            && self.fault_mode.is_none()
            && !flavour_matched
            && self
                .storage
                .write(FLAVOUR_STORAGE_KEY, current_flavour_tag)
                .is_err()
        {
            self.storage_ok = false;
            self.fault_mode = Some("STORAGE FAULT");
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL FAULT] reason=flavour_persist_failed mode=tx_disabled"
            );
        }

        // 3b. Restore persisted regional profile (`KC-12`, `KA-40`, `KC-62`, `RFC-0004 §4`) before
        // configuring radio.
        // - BLE-only boards (`self.ble_only`) have no LoRa transceiver; skip SX1262 configuration
        //   and Receive-Only region gating while keeping `lora_tx_enabled = false`.
        // - Valid persisted `region.bin` -> configure that region and permit LoRa RF TX.
        // - Missing `region.bin` (`StorageError::NotFound`) or non-persistent storage -> boot
        //   fail-closed into LoRa **Receive-Only** mode (`region_configured = false`,
        //   `lora_tx_enabled = false`) tuned to listen-only `US915` wideband RX parameters
        //   (`917.250 MHz / BW500 / SF9`). Zero LoRa RF transmissions are emitted until the
        //   operator explicitly sets a region (`@KS region <id>` or `bench-dev` `region <id>`),
        //   while BLE (`via_ble = true`) continues operating normally on hybrid boards.
        // - Unknown or corrupt `region.bin` bytes (`KC-62`) -> fail closed into `STORAGE FAULT`.
        let mut reg_buf = [0u8; 4];
        let (active_region, region_configured) =
            if !self.ble_only && self.storage_ok && self.fault_mode.is_none() {
                match self.storage.read(REGION_STORAGE_KEY, &mut reg_buf) {
                    Ok(1) => match region_id_from_u8(reg_buf[0]) {
                        Some(rid) => (RegionProfile::for_region(rid), true),
                        None => {
                            self.storage_ok = false;
                            self.fault_mode = Some("STORAGE FAULT");
                            let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL FAULT] reason=invalid_region_code code={} mode=tx_disabled",
                            reg_buf[0]
                        );
                            (RegionProfile::for_region(RegionId::Us915Wide500k), false)
                        }
                    },
                    Err(StorageError::NotFound) => {
                        let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL REGION] state=unset mode=rx_only action=set_region_via_companion"
                    );
                        (RegionProfile::for_region(RegionId::Us915Wide500k), false)
                    }
                    _ => {
                        self.storage_ok = false;
                        self.fault_mode = Some("STORAGE FAULT");
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL FAULT] reason=corrupt_region_record mode=tx_disabled"
                        );
                        (RegionProfile::for_region(RegionId::Us915Wide500k), false)
                    }
                }
            } else {
                (RegionProfile::for_region(RegionId::Us915Wide500k), false)
            };
        self.region = active_region;
        self.region_configured = region_configured;

        self.lora_cfg.frequency_hz = active_region.frequency_hz;
        self.lora_cfg.bandwidth_khz = active_region.bandwidth_khz;
        self.lora_cfg.spreading_factor = active_region.spreading_factor;
        self.lora_cfg.coding_rate_denom = active_region.coding_rate_denom;
        // KA-55 §2.2: Apply board-specific initial chip drive BEFORE first `radio.configure()` and
        // BEFORE `print_boot_banner()` so PA boards (e.g. Station G2) never configure at drive 8.
        self.lora_cfg.tx_power_dbm = self
            .rf_power
            .initial_drive_dbm
            .clamp(-9, self.rf_power.max_drive_dbm);
        // Security (KA-01, KA-41, KC-12): synchronize node duty-cycle airtime model & limit with
        // active region, and enforce the LoRa-only Receive-Only gate inside `KestrelNode` so BLE
        // (`via_ble = true`) continues working on hybrid boards while LoRa TX is hard-blocked.
        self.node.set_lora_airtime_params(LoRaAirtimeParams {
            sf: self.lora_cfg.spreading_factor,
            bw_khz: self.lora_cfg.bandwidth_khz,
            cr_denom: self.lora_cfg.coding_rate_denom,
            preamble_syms: self.lora_cfg.preamble_syms,
        });
        let boot_duty_permille = if self.ble_only {
            1000
        } else {
            active_region.max_hourly_duty_permille
        };
        self.node.set_duty_cycle_limit(boot_duty_permille);
        self.node.set_lora_tx_enabled(
            !self.ble_only && self.region_configured && self.fault_mode.is_none(),
        );
        self.radio_ready = if self.fault_mode.is_some() || self.ble_only {
            false
        } else {
            match self.radio.configure(&self.lora_cfg) {
                Ok(()) => {
                    if let Ok(v) = self.radio.read_silicon_version() {
                        self.silicon_ver = v;
                    }
                    true
                }
                Err(_) => {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERROR] board={} sx1262_init_failed",
                        self.board_name
                    );
                    false
                }
            }
        };

        let boot_ms = self.clock.now_ms();
        let nid = *self.node.identity().node_id();
        let boot_jitter = u64::from(nid[0] ^ nid[7]) * 12;
        self.next_beacon_ms = boot_ms.saturating_add(1_500 + boot_jitter);
        self.last_keystore_save_ms = boot_ms;
        self.keystore_saves_hour_start_ms = boot_ms;
        self.led_activity_until_ms = boot_ms.saturating_add(400);
        self.last_replay_save_ms = boot_ms;
        self.replay_saves_hour_start_ms = boot_ms;
        self.last_groups_save_ms = boot_ms;
        self.groups_saves_hour_start_ms = boot_ms;
        self.skd_saves_hour_start_ms = boot_ms;
        self.ordinary_commits_day_start_ms = boot_ms;

        // Open/SOS boot restore (`RFC-0001 SG-9`, `RFC-0004 §4.0a`):
        // Isolated in an `#[inline(never)]` helper so `OpenSosEngine`'s temporary return value
        // never inflates `finish_persistent_boot`'s static stack frame on nRF52840 / ESP32-S3!
        if self.fault_mode.is_none() {
            self.restore_open_sos_from_storage(boot_ms);
            if self.open_identity.is_none() {
                let _ = self.refresh_open_identity_from_storage();
            }
            self.open_distress_relay_hour_start_ms = boot_ms;
            self.open_interrogate_hour_start_ms = boot_ms;
            self.last_open_rot_tick_ms = boot_ms;
        }

        // Welcome boot indicator pulse: 3 crisp flashes if radio initialized cleanly.
        if self.radio_ready {
            for _ in 0..3 {
                self.led.set(true);
                self.radio.bus_mut().delay_ms(70);
                self.led.set(false);
                self.radio.bus_mut().delay_ms(70);
            }
        } else {
            self.led.set(true);
        }

        if self.storage_ok {
            let _ = self.admin_gate.load_state(&self.storage);
            let _ = self.piconet.load_policy(&self.storage);
            // Load persisted BLE bridge, allow-list, mesh_id & Slot 3 uplink config (`ble_cfg.bin`).
            // Fresh boot defaults strictly OFF for BLE->LoRa bridging, allow-list empty, Slot 3 uplink OFF.
            let mut bbuf = [0u8; BLE_CFG_MAX_LEN];
            match self.storage.read(BLE_CFG_STORAGE_KEY, &mut bbuf) {
                Ok(BLE_CFG_LEN_V1) if bbuf[0..4] == BLE_CFG_MAGIC_V1 => {
                    let flags = bbuf[4];
                    self.ble_lora_bridge_enabled = (flags & 0x01) != 0;
                    let has_target = (flags & 0x04) != 0;
                    let mut tid = [0u8; 8];
                    tid.copy_from_slice(&bbuf[5..13]);
                    if has_target && !tid.iter().all(|&b| b == 0) {
                        self.ble_uplink_target_id = Some(tid);
                        self.ble_uplink_enabled = (flags & 0x02) != 0;
                    } else {
                        self.ble_uplink_target_id = None;
                        self.ble_uplink_enabled = false;
                    }
                    if self.ble_uplink_enabled {
                        self.ble_uplink_dirty = true;
                    }
                    if self.ble_lora_bridge_enabled {
                        self.migrate_pinned_ble_allowlist();
                    }
                    if self.fault_mode.is_none() && !self.save_ble_cfg() {
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL WARN] ble_cfg_migration_save_failed"
                        );
                    }
                }
                Ok(len) if len >= BLE_CFG_HDR_V2 && bbuf[0..4] == BLE_CFG_MAGIC_V2 => {
                    let allow_len = usize::from(bbuf[17]);
                    let expected_len = BLE_CFG_HDR_V2 + allow_len.saturating_mul(8);
                    if allow_len <= MAX_BLE_BRIDGE_ALLOWLIST && len == expected_len {
                        let flags = bbuf[4];
                        self.ble_lora_bridge_enabled = (flags & 0x01) != 0;
                        let has_target = (flags & 0x04) != 0;
                        let mut tid = [0u8; 8];
                        tid.copy_from_slice(&bbuf[5..13]);
                        if has_target && !tid.iter().all(|&b| b == 0) {
                            self.ble_uplink_target_id = Some(tid);
                            self.ble_uplink_enabled = (flags & 0x02) != 0;
                        } else {
                            self.ble_uplink_target_id = None;
                            self.ble_uplink_enabled = false;
                        }
                        let mid = u32::from_le_bytes([bbuf[13], bbuf[14], bbuf[15], bbuf[16]]);
                        self.configured_mesh_id = if (flags & 0x08) != 0 && mid != 0 {
                            Some(mid)
                        } else {
                            None
                        };
                        self.ble_bridge_allow_len = 0;
                        for i in 0..allow_len {
                            let off = BLE_CFG_HDR_V2 + i * 8;
                            if let Some(chunk) = bbuf.get(off..off + 8) {
                                let mut aid = [0u8; 8];
                                aid.copy_from_slice(chunk);
                                if !aid.iter().all(|&b| b == 0)
                                    && !self.is_explicit_ble_bridge_allowed(&aid)
                                {
                                    if let Some(dst) =
                                        self.ble_bridge_allowlist.get_mut(self.ble_bridge_allow_len)
                                    {
                                        *dst = BleBridgeAllowEntry {
                                            id: aid,
                                            migrated_review: false,
                                        };
                                        self.ble_bridge_allow_len += 1;
                                    }
                                }
                            }
                        }
                        if self.ble_uplink_enabled {
                            self.ble_uplink_dirty = true;
                        }
                        if self.ble_lora_bridge_enabled {
                            self.migrate_pinned_ble_allowlist();
                        }
                        if self.fault_mode.is_none() && !self.save_ble_cfg() {
                            let _ = writeln!(
                                ConsoleWriter(&mut self.console),
                                "[KESTREL WARN] ble_cfg_migration_save_failed"
                            );
                        }
                    } else {
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL WARN] ble_cfg_corrupt mode=fail_closed_off"
                        );
                    }
                }
                Ok(len) if len >= BLE_CFG_HDR_V3 && bbuf[0..4] == BLE_CFG_MAGIC_V3 => {
                    let allow_len = usize::from(bbuf[17]);
                    let expected_len =
                        BLE_CFG_HDR_V3 + allow_len.saturating_mul(BLE_CFG_ENTRY_LEN_V3);
                    let mut parsed = [BleBridgeAllowEntry::EMPTY; MAX_BLE_BRIDGE_ALLOWLIST];
                    let mut parsed_len = 0usize;
                    let mut valid = allow_len <= MAX_BLE_BRIDGE_ALLOWLIST && len == expected_len;
                    if valid {
                        for i in 0..allow_len {
                            let off = BLE_CFG_HDR_V3 + i * BLE_CFG_ENTRY_LEN_V3;
                            let Some(entry_arr): Option<[u8; BLE_CFG_ENTRY_LEN_V3]> = bbuf
                                .get(off..off + BLE_CFG_ENTRY_LEN_V3)
                                .and_then(|s| s.try_into().ok())
                            else {
                                valid = false;
                                break;
                            };
                            let [kind, eflags, a0, a1, a2, a3, a4, a5, a6, a7] = entry_arr;
                            let aid = [a0, a1, a2, a3, a4, a5, a6, a7];
                            if kind != BLE_ALLOW_KIND_NODE
                                || (eflags & !BLE_ALLOW_FLAG_MIGRATED_REVIEW) != 0
                                || aid.iter().all(|&b| b == 0)
                                || parsed
                                    .get(..parsed_len)
                                    .is_some_and(|list| list.iter().any(|e| e.id == aid))
                            {
                                valid = false;
                                break;
                            }
                            if let Some(dst) = parsed.get_mut(parsed_len) {
                                *dst = BleBridgeAllowEntry {
                                    id: aid,
                                    migrated_review: (eflags & BLE_ALLOW_FLAG_MIGRATED_REVIEW) != 0,
                                };
                                parsed_len += 1;
                            } else {
                                valid = false;
                                break;
                            }
                        }
                    }
                    if valid {
                        let flags = bbuf[4];
                        self.ble_lora_bridge_enabled = (flags & 0x01) != 0;
                        let has_target = (flags & 0x04) != 0;
                        let mut tid = [0u8; 8];
                        tid.copy_from_slice(&bbuf[5..13]);
                        if has_target && !tid.iter().all(|&b| b == 0) {
                            self.ble_uplink_target_id = Some(tid);
                            self.ble_uplink_enabled = (flags & 0x02) != 0;
                        } else {
                            self.ble_uplink_target_id = None;
                            self.ble_uplink_enabled = false;
                        }
                        let mid = u32::from_le_bytes([bbuf[13], bbuf[14], bbuf[15], bbuf[16]]);
                        self.configured_mesh_id = if (flags & 0x08) != 0 && mid != 0 {
                            Some(mid)
                        } else {
                            None
                        };
                        self.ble_bridge_allowlist = parsed;
                        self.ble_bridge_allow_len = parsed_len;
                        if self.ble_uplink_enabled {
                            self.ble_uplink_dirty = true;
                        }
                    } else {
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL WARN] ble_cfg_corrupt mode=fail_closed_off"
                        );
                    }
                }
                Err(StorageError::NotFound) => {}
                _ => {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL WARN] ble_cfg_corrupt mode=fail_closed_off"
                    );
                }
            }
        }

        if self.storage_ok && self.fault_mode.is_none() {
            let mut gbuf = [0u8; 32];
            if let Ok(glen) = self.storage.read(GW_PEERS_STORAGE_KEY, &mut gbuf) {
                let count = (glen / 8).min(self.gateway_peers.len());
                for (i, slot) in self.gateway_peers.iter_mut().take(count).enumerate() {
                    if let Some(chunk) = gbuf.get(i * 8..(i + 1) * 8) {
                        let mut pid = [0u8; 8];
                        pid.copy_from_slice(chunk);
                        if !pid.iter().all(|&b| b == 0) {
                            *slot = Some(pid);
                        }
                    }
                }
            }
        }

        // Load persisted UI preferences (`ui_prefs.bin`: [theme, flags, tz_min_le(2), lat_e5_le(4), lon_e5_le(4)] = 12 B)
        if self.storage_ok {
            let mut pbuf = [0u8; 12];
            if self.storage.read(UI_PREFS_STORAGE_KEY, &mut pbuf) == Ok(12) {
                match pbuf[0] {
                    0 => self.ui_theme = UiTheme::Dark,
                    1 => self.ui_theme = UiTheme::Light,
                    _ => {}
                }
                let flags = pbuf[1];
                if (flags & 0x02) != 0 {
                    let lat_e5 = i32::from_le_bytes([pbuf[4], pbuf[5], pbuf[6], pbuf[7]]);
                    let lon_e5 = i32::from_le_bytes([pbuf[8], pbuf[9], pbuf[10], pbuf[11]]);
                    let _ = self.geotz.set_coords(
                        f64::from(lat_e5) / 100_000.0,
                        f64::from(lon_e5) / 100_000.0,
                        boot_ms,
                    );
                }
                if (flags & 0x01) != 0 {
                    let tz_min = i16::from_le_bytes([pbuf[2], pbuf[3]]);
                    self.geotz.set_manual_offset(tz_min);
                }
                self.off_branding = (flags & UI_PREF_FLAG_OFF_BRANDING) != 0;
                let tz = self.geotz.current_tz();
                self.last_saved_ui_prefs = Some(pbuf);
                self.last_saved_tz_key = Some((tz.std_offset_min, tz.region_id));
            }
        }

        self.set_headline(if let Some(reason) = self.fault_mode {
            reason
        } else if self.open_sos.is_distress_active() && self.open_sos.is_ephemeral_sos() {
            "SOS LIVE (UNSAVED)"
        } else if self.open_sos.is_distress_active() && self.open_sos.is_trng_failed() {
            "SOS LIVE (NO TRNG)"
        } else if self.open_sos.is_restore_failed() {
            "SOS FLASH FAULT"
        } else if self.ble_only {
            if self.ble_hub_mode {
                "BLE 5.0 HUB 4-SLOT"
            } else {
                "BLE 5.0 DONGLE"
            }
        } else if !self.radio_ready {
            "RADIO FAULT"
        } else if !self.region_configured {
            "SET REGION (RX)"
        } else {
            "SX1262 READY"
        });
        if self.fault_mode.is_some() {
            self.set_last_msg("TX DISABLED - CHECK FAULT");
        } else if self.open_sos.is_distress_active() && self.open_sos.is_ephemeral_sos() {
            self.set_last_msg("FLASH FAULT: KEEP POWERED");
        } else if self.open_sos.is_distress_active() && self.open_sos.is_trng_failed() {
            self.set_last_msg("NO RESCUE DM");
        } else if self.open_sos.is_restore_failed() {
            self.set_last_msg("OPEN SOS STORAGE FAULT");
        } else if self.ble_only {
            if self.ble_hub_mode {
                self.set_last_msg("KS-BLE-1 4-SLOT READY");
            } else {
                self.set_last_msg("KS-BLE-1 Piconet");
            }
        } else if !self.region_configured {
            self.set_last_msg("RX-ONLY: set @KS region");
        } else {
            let mut m = FixedStr::<32>::new();
            let _ = write!(
                m,
                "Listening {}.{:03}MHz",
                self.lora_cfg.frequency_hz / 1_000_000,
                (self.lora_cfg.frequency_hz % 1_000_000) / 1_000
            );
            self.set_last_msg(m.as_str());
        }
        self.print_boot_banner();
        self.flush_display(boot_ms);
    }

    /// True whenever any full-screen focus modal (`FaultWipe`, `ActionConfirm`, `PairingSasKey`,
    /// or `EnrollOpen`) is active (`D-1`, `A1`, `M1`).
    fn has_active_modal(&self) -> bool {
        let now = self.clock.now_ms();
        self.fault_mode.is_some()
            || self.pending_confirm.is_some()
            || self.companion.has_pending_unauth()
            || self.is_enroll_window_open(now)
    }

    /// Build the pure state-only [`ui_modal::ConfirmModalState`] for any active
    /// `PendingPhysicalConfirm` using full 64-bit (8-byte) key prefixes (`A4`, `A5`, `M6`, `M8`).
    fn active_confirm_modal_state(&self) -> Option<ui_modal::ConfirmModalState> {
        let action = self.pending_confirm?;
        let seq = self.pending_confirm_seq;
        let first8 = |k: &[u8; 32]| -> [u8; 8] {
            let mut out = [0u8; 8];
            if let Some(src) = k.get(..8) {
                out.copy_from_slice(src);
            }
            out
        };
        let local_unlock = board_supports_local_ui_unlock(self.board_name);
        let state = match action {
            PendingPhysicalConfirm::EnrollCommit { anchor, .. } => {
                ui_modal::ConfirmModalState::enroll_commit(seq, anchor.as_ref().map(first8))
            }
            PendingPhysicalConfirm::EnrollWipe => ui_modal::ConfirmModalState::enroll_wipe(seq),
            PendingPhysicalConfirm::BondedWipe => ui_modal::ConfirmModalState::bonded_wipe(seq),
            PendingPhysicalConfirm::RecoverySet { new_r_pub } => {
                let next_epoch = self
                    .companion
                    .anchor()
                    .map_or(1u32, |a| a.epoch.saturating_add(1).max(1));
                ui_modal::ConfirmModalState::recovery_set(
                    seq,
                    next_epoch.min(u32::from(u16::MAX)) as u16,
                    first8(&new_r_pub),
                )
            }
            PendingPhysicalConfirm::RecoveryClear => {
                ui_modal::ConfirmModalState::recovery_clear(seq)
            }
            PendingPhysicalConfirm::RecoverUnpair { new_s_pub } => {
                ui_modal::ConfirmModalState::recover_unpair(seq, first8(&new_s_pub))
            }
            PendingPhysicalConfirm::BondAdd { new_s_pub, .. } => {
                ui_modal::ConfirmModalState::bond_add(seq, first8(&new_s_pub))
            }
            PendingPhysicalConfirm::BondRevoke { slot_id } => {
                let slot_key8 = self
                    .companion
                    .slots()
                    .as_slice()
                    .iter()
                    .find(|s| s.slot_id == slot_id)
                    .map_or([0u8; 8], |s| first8(&s.s_pub));
                ui_modal::ConfirmModalState::bond_revoke(seq, slot_id, slot_key8)
            }
            PendingPhysicalConfirm::SessionAdd { temp_s_pub } => {
                ui_modal::ConfirmModalState::session_add(seq, first8(&temp_s_pub))
            }
            PendingPhysicalConfirm::CompanionLock => {
                ui_modal::ConfirmModalState::companion_lock(seq, local_unlock)
            }
            PendingPhysicalConfirm::EnrollLockStandalone => {
                ui_modal::ConfirmModalState::enroll_lock_standalone(seq, local_unlock)
            }
        };
        Some(state)
    }

    /// Compute the pure state-classified [`ui_modal::UiModal`] at monotonic time `now` (`A1`, `A3`).
    fn current_ui_modal(&self, now: u64) -> ui_modal::UiModal {
        let confirm = self.active_confirm_modal_state();
        let pending_confirm_rem_ms = if confirm.is_some() {
            ui_modal::confirm_remaining_ms(
                now,
                self.pending_confirm_started_ms,
                COMPANION_PAIR_CONFIRM_TIMEOUT_MS,
            )
        } else {
            0
        };
        let pending_pairing = self.companion.has_pending_unauth();
        let pending_pairing_rem_ms = if pending_pairing {
            ui_modal::confirm_remaining_ms(
                now,
                self.pairing_requested_ms,
                COMPANION_PAIR_CONFIRM_TIMEOUT_MS,
            )
        } else {
            0
        };
        let enroll_window_rem_ms = ui_modal::enroll_remaining_ms(now, self.enroll_window_until_ms);
        let input = ui_modal::UiModalInput {
            fault_reason: self.fault_mode,
            pending_confirm: confirm,
            pending_confirm_rem_ms,
            pending_pairing,
            pair_sas: self.pair_sas,
            companion_fp_hex: self.companion_fp_hex,
            pending_pairing_rem_ms,
            enroll_window_rem_ms,
        };
        ui_modal::classify_ui_modal(&input)
    }

    /// Active full-screen UI focus modal derived purely from typed state (`A1`, `A3`).
    #[must_use]
    pub fn active_ui_modal(&self) -> ui_modal::UiModal {
        self.current_ui_modal(self.clock.now_ms())
    }

    /// Uniform RGB LED modal pattern for headless dongles and RGB display boards (`H3`).
    #[must_use]
    pub fn modal_led_pattern(&self) -> ui_modal::ModalLedPattern {
        self.active_ui_modal().led_pattern()
    }

    fn write_headline_raw(&mut self, s: &str) {
        let bytes = s.as_bytes();
        let n = bytes.len().min(self.headline.len());
        if let (Some(src), Some(dst)) = (bytes.get(..n), self.headline.get_mut(..n)) {
            dst.copy_from_slice(src);
        }
        self.headline_len = n;
        self.display_dirty = true;
    }

    fn write_last_msg_raw(&mut self, s: &str) {
        let bytes = s.as_bytes();
        let n = bytes.len().min(self.last_msg.len());
        if let (Some(src), Some(dst)) = (bytes.get(..n), self.last_msg.get_mut(..n)) {
            dst.copy_from_slice(src);
        }
        self.last_msg_len = n;
        self.display_dirty = true;
    }

    fn set_headline(&mut self, s: &str) {
        // Security (KC-35 / D-1 / A1 / M1): Never let background mesh/BLE/status headlines
        // overwrite an active boot fault or focus modal (`ActionConfirm`, `PairingSasKey`,
        // `EnrollOpen`). Modal-lifecycle transitions use `write_headline_raw` explicitly.
        if self.fault_mode.is_some() && !s.contains("FAULT") && !s.contains("WIPE") {
            return;
        }
        if self.has_active_modal() && self.fault_mode.is_none() {
            return;
        }
        // N3: Keep `"SOS LIVE (UNSAVED)"` / `"SOS LIVE (NO TRNG)"` banners latched while an
        // ephemeral or TRNG-fault SOS is active; casual status/radio-recovery headlines must not
        // clear the unsaved / no-TRNG warning until persist-retry succeeds or SOS cancels.
        if self.open_sos.is_distress_active()
            && (self.open_sos.is_ephemeral_sos() || self.open_sos.is_trng_failed())
            && s != "SOS LIVE (UNSAVED)"
            && s != "SOS LIVE (NO TRNG)"
            && !s.contains("FAULT")
            && !s.contains("WIPE")
            && !s.contains("RESET")
        {
            return;
        }
        self.write_headline_raw(s);
    }

    fn set_last_msg(&mut self, s: &str) {
        // Security (D-1 / A1 / A2 / M1): Never let incoming DM/group/beacon/BLE text mutate
        // `last_msg` while a focus modal is active (incoming messages are still recorded in
        // `chat_log` / `tail` via `push_chat_meta` with zero data loss).
        if self.has_active_modal() {
            return;
        }
        self.write_last_msg_raw(s);
    }

    fn save_ui_prefs(&mut self) -> bool {
        if !self.storage_ok || self.fault_mode.is_some() {
            return false;
        }
        let mut pbuf = [0u8; 12];
        pbuf[0] = self.ui_theme as u8;
        let mut flags = 0u8;
        if self.geotz.is_manual() {
            flags |= 0x01;
            let tz_le = self.geotz.current_tz().total_offset_min.to_le_bytes();
            pbuf[2] = tz_le[0];
            pbuf[3] = tz_le[1];
        }
        if let Some((lat_e5, lon_e5)) = self.geotz.coords_e5() {
            flags |= 0x02;
            let lat_b = lat_e5.to_le_bytes();
            let lon_b = lon_e5.to_le_bytes();
            pbuf[4..8].copy_from_slice(&lat_b);
            pbuf[8..12].copy_from_slice(&lon_b);
        }
        if self.off_branding {
            flags |= UI_PREF_FLAG_OFF_BRANDING;
        }
        pbuf[1] = flags;
        // KC-111: Skip redundant flash erases/commits when persisted UI prefs are unchanged.
        if self.last_saved_ui_prefs == Some(pbuf) {
            return true;
        }
        if self.storage.write(UI_PREFS_STORAGE_KEY, &pbuf).is_ok() {
            let tz = self.geotz.current_tz();
            self.last_saved_ui_prefs = Some(pbuf);
            self.last_saved_tz_key = Some((tz.std_offset_min, tz.region_id));
            true
        } else {
            false
        }
    }

    fn push_chat(&mut self, tag: [u8; 4], src_short: [u8; 4], text: &str) {
        let via_ble = matches!(&tag, b"BLE " | b"BTX " | b"BDM " | b"BDM>");
        let is_tx = matches!(&tag, b"TX  " | b"DM> " | b"BTX " | b"BDM>");
        self.push_chat_meta(
            tag,
            net_family::KESTREL,
            "KS",
            0,
            via_ble,
            0,
            if is_tx { 0 } else { self.last_rssi },
            if is_tx { 0 } else { self.last_snr_tenths },
            if is_tx { 1 } else { 0 },
            src_short,
            text,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn push_chat_meta(
        &mut self,
        tag: [u8; 4],
        src_net_family: u8,
        net_tag: &str,
        trust_tier: u8,
        via_ble: bool,
        hops: u8,
        rssi: i16,
        snr_tenths: i16,
        ack_state: u8,
        src_short: [u8; 4],
        text: &str,
    ) {
        let now = self.clock.now_ms();
        let local_hhmm = self
            .geotz
            .local_datetime(now)
            .map(|(dt, _)| (dt.hour, dt.minute));
        let mut src_net_tag = [b' '; 8];
        let nt_bytes = net_tag.as_bytes();
        let nt_len = nt_bytes.len().min(8);
        if let (Some(src), Some(dst)) = (nt_bytes.get(..nt_len), src_net_tag.get_mut(..nt_len)) {
            dst.copy_from_slice(src);
        }
        let mut entry = ChatEntry {
            tag,
            src_net_family,
            src_net_tag,
            src_net_tag_len: nt_len as u8,
            trust_tier,
            via_ble,
            hops,
            rssi,
            snr_tenths,
            ack_state,
            local_hhmm,
            src_short,
            text: [0u8; 32],
            text_len: 0,
        };
        let bytes = text.as_bytes();
        let n = bytes.len().min(entry.text.len());
        if let (Some(src), Some(dst)) = (bytes.get(..n), entry.text.get_mut(..n)) {
            dst.copy_from_slice(src);
        }
        entry.text_len = n;
        if self.chat_count < self.chat_log.len() {
            if let Some(slot) = self.chat_log.get_mut(self.chat_count) {
                *slot = entry;
            }
            if let Some(meta) = self.chat_dm_meta.get_mut(self.chat_count) {
                *meta = ChatDmMeta::empty();
            }
            self.chat_count += 1;
        } else {
            self.chat_log.copy_within(1.., 0);
            self.chat_dm_meta.copy_within(1.., 0);
            if let Some(last) = self.chat_log.last_mut() {
                *last = entry;
            }
            if let Some(last_meta) = self.chat_dm_meta.last_mut() {
                *last_meta = ChatDmMeta::empty();
            }
        }
        if !self.has_active_modal() {
            self.display_dirty = true;
        }
    }

    fn push_outbound_dm_chat(
        &mut self,
        tag: [u8; 4],
        src_short: [u8; 4],
        peer_id: [u8; 8],
        dm_epoch: u16,
        dm_seq: u32,
        text: &str,
    ) {
        self.push_chat(tag, src_short, text);
        if let Some(idx) = self.chat_count.checked_sub(1) {
            if let Some(meta) = self.chat_dm_meta.get_mut(idx) {
                *meta = ChatDmMeta {
                    active: dm_epoch != 0 && dm_seq != 0,
                    peer_id,
                    epoch: dm_epoch,
                    seq: dm_seq,
                };
            }
        }
    }

    fn mark_dms_acked(&mut self, peer_id: [u8; 8], v_ack: &kestrel_core::noise::VerifiedAck) {
        for i in 0..self.chat_count {
            let matches = self.chat_dm_meta.get(i).is_some_and(|meta| {
                meta.active && meta.peer_id == peer_id && v_ack.acknowledges(meta.epoch, meta.seq)
            });
            if matches {
                if let Some(entry) = self.chat_log.get_mut(i) {
                    if (entry.tag == *b"DM> " || entry.tag == *b"BDM>") && entry.ack_state == 1 {
                        entry.ack_state = 2;
                        self.display_dirty = true;
                    }
                }
            }
        }
    }

    fn flush_display(&mut self, now: u64) {
        // Decide boot splash on the first render when fault & radio state are known (never in
        // hardware `init()`), so fault and `RADIO FAULT` boots NEVER draw the logo and startup
        // never blocks on a slow display refresh.
        let has_fault = self.fault_mode.is_some() || (!self.ble_only && !self.radio_ready);
        match self.boot_splash {
            BootSplashState::Pending => {
                if has_fault {
                    self.boot_splash = BootSplashState::Done;
                } else {
                    match self.display.render_boot_splash() {
                        SplashOutcome::Shown => {
                            let shown_ms = self.clock.now_ms();
                            self.boot_splash = BootSplashState::Holding {
                                until_ms: shown_ms.saturating_add(BOOT_SPLASH_HOLD_MS),
                                max_until_ms: shown_ms.saturating_add(BOOT_SPLASH_MAX_HOLD_MS),
                            };
                            self.display_dirty = true;
                            self.last_display_ms = shown_ms;
                            return;
                        }
                        SplashOutcome::Busy => {
                            self.display_dirty = true;
                            self.last_display_ms = now;
                            return;
                        }
                        SplashOutcome::Unsupported => {
                            self.boot_splash = BootSplashState::Done;
                        }
                    }
                }
            }
            BootSplashState::Holding {
                until_ms,
                max_until_ms,
            } => {
                if !has_fault && now < max_until_ms && self.display.is_refreshing() {
                    // Panel is still painting the splash (e.g., e-paper BUSY); start the 1.0 s
                    // still-logo dwell once refreshing finishes, bounded by `max_until_ms`.
                    self.boot_splash = BootSplashState::Holding {
                        until_ms: now.saturating_add(BOOT_SPLASH_HOLD_MS).min(max_until_ms),
                        max_until_ms,
                    };
                    self.display_dirty = true;
                    self.last_display_ms = now;
                    return;
                }
                if !has_fault && now < until_ms {
                    // Hold logo for the full 1 s non-blocking window while keeping `display_dirty`
                    // set so an idle node transitions promptly once `until_ms` elapses.
                    self.display_dirty = true;
                    self.last_display_ms = now;
                    return;
                }
            }
            BootSplashState::Done => {}
        }

        let mut nid_hex = [0u8; 16];
        encode_hex_8(self.node.identity().node_id(), &mut nid_hex);
        let mut peer_list = [PeerSummary::empty(); 6];
        let mut peer_count = 0usize;
        for rec in self
            .node
            .keystore()
            .pinned_iter()
            .chain(self.node.keystore().observed_iter())
        {
            if peer_count >= peer_list.len() {
                break;
            }
            let mut ph = [0u8; 16];
            encode_hex_8(&rec.node_id, &mut ph);
            let nh = self.node.next_hop_for(rec.node_id, now).unwrap_or(0);
            let dm_sas = self.node.dm_session_sas(&rec.node_id);
            let via_ble = self.piconet.active_slot_for(&rec.node_id, now).is_some();
            if let Some(slot) = peer_list.get_mut(peer_count) {
                *slot = PeerSummary {
                    node_id: rec.node_id,
                    id_hex: ph,
                    epoch: rec.last_beacon_epoch,
                    next_hop: nh,
                    pinned: rec.pinned,
                    dm_ready: dm_sas.is_some(),
                    dm_sas,
                    via_ble,
                };
                peer_count += 1;
            }
        }
        let mut selected_peer_hex = [b'0'; 16];
        let (selected_peer_dm_ready, selected_peer_sas) = match self.selected_peer {
            Some(pid) => {
                encode_hex_8(&pid, &mut selected_peer_hex);
                let sas = self.node.dm_session_sas(&pid);
                (sas.is_some(), sas)
            }
            None => (false, None),
        };
        let mut gw_rules = [BridgeRuleSummary::empty(); 4];
        let mut rule_out = 0usize;
        for rid in 0..MAX_BRIDGE_RULES as u8 {
            if rule_out >= gw_rules.len() {
                break;
            }
            if let Some(r) = self.piconet.policy().get_rule(rid) {
                let mut stag = [0u8; 8];
                let slen = usize::from(r.src_net_tag_len).min(8);
                if let (Some(src), Some(dst)) = (r.src_net_tag.get(..slen), stag.get_mut(..slen)) {
                    dst.copy_from_slice(src);
                }
                let mut dtag = [0u8; 8];
                let dlen = usize::from(r.dst_net_tag_len).min(8);
                if let (Some(src), Some(dst)) = (r.dst_net_tag.get(..dlen), dtag.get_mut(..dlen)) {
                    dst.copy_from_slice(src);
                }
                if let Some(slot) = gw_rules.get_mut(rule_out) {
                    *slot = BridgeRuleSummary {
                        rule_id: r.rule_id,
                        enabled: r.enabled,
                        src_fam: r.src_net_family,
                        dst_fam: r.dst_net_family,
                        src_tag: stag,
                        src_tag_len: slen as u8,
                        dst_tag: dtag,
                        dst_tag_len: dlen as u8,
                        max_trust_tier: r.max_trust_tier,
                        max_msgs_per_min: r.max_msgs_per_min,
                    };
                    rule_out += 1;
                }
            }
        }
        let wd = self.radio.rx_watchdog_stats();
        let watchdog = WatchdogDisplayStats {
            baseline_half_db: wd.baseline_half_db,
            inst_rssi_half_db: wd.last_inst_rssi_half_db,
            restarts_floor: wd.restarts_floor,
            restarts_preamble: wd.restarts_preamble,
            deaf_ms: wd.deaf_ms,
        };
        let local_hhmm = self
            .geotz
            .local_datetime(now)
            .map(|(dt, _)| (dt.hour, dt.minute));
        let tz_cur = self.geotz.current_tz();
        let (has_coords, lat_e5, lon_e5) = match self.geotz.coords_e5() {
            Some((la, lo)) => (true, la, lo),
            None => (false, 0, 0),
        };
        let geotz_state = GeoTzDisplayState {
            has_coords,
            lat_e5,
            lon_e5,
            offset_min: tz_cur.total_offset_min,
            dst_active: tz_cur.dst_active,
            manual: self.geotz.is_manual(),
            local_hhmm,
        };
        let state = DisplayState {
            board: self.board_name,
            role: role_name(self.node.role()),
            node_id_hex: nid_hex,
            companion_fp_hex: self.companion_fp_hex,
            epoch: self.node.epoch(),
            persisted: self.storage_ok,
            radio_ok: self.radio_ready,
            freq_hz: self.lora_cfg.frequency_hz,
            bw_khz: self.lora_cfg.bandwidth_khz as u16,
            cr_denom: self.lora_cfg.coding_rate_denom,
            sf: self.lora_cfg.spreading_factor,
            sync_word: self.lora_cfg.sync_word_16,
            tx_count: self.radio.tx_count(),
            rx_count: self.radio.rx_count(),
            relay_count: self.relay_count,
            crc_errors: self.radio.rx_crc_errors(),
            last_rssi: self.last_rssi,
            last_snr_tenths: self.last_snr_tenths,
            last_sas: self.last_sas,
            headline: self.headline,
            headline_len: self.headline_len,
            last_msg: self.last_msg,
            last_msg_len: self.last_msg_len,
            compose: self.compose,
            compose_len: self.compose_len,
            kb_open: self.kb_open,
            kb_layer: self.kb_layer,
            kb_pressed: self.kb_pressed,
            brightness_pct: self.brightness_pct,
            theme: self.ui_theme,
            ui_page: self.ui_page,
            chat_filter: self.chat_filter,
            chat_log: self.chat_log,
            chat_count: self.chat_count,
            peer_list,
            peer_count,
            route_count: self.node.active_route_count(now),
            selected_peer: self.selected_peer,
            selected_peer_hex,
            selected_peer_dm_ready,
            selected_peer_sas,
            ble_connected: self.piconet.connected_count() > 0,
            ble_ui_state: if self.piconet.connected_count() > 0 {
                BleLinkUiState::Connected
            } else {
                self.ble_ui_state
            },
            ble_rx_count: self.ble_rx_count,
            ble_tx_count: self.ble_tx_count,
            gw_bridge_master: self.piconet.policy().is_master_enabled(),
            opaque_bridge_enabled: self.bridge_enabled,
            gw_rule_count: self.piconet.policy().rule_count(),
            gw_rules,
            gw_allow_count: self.piconet.policy().bridged_allow_count(),
            gw_drop_count: self.piconet.policy().policy_drop_count(),
            watchdog,
            geotz: geotz_state,
            gnss: self.gnss_health,
            tx_power_dbm: self.lora_cfg.tx_power_dbm,
            tx_output_tenths_dbm: self.output_power_tenths_dbm(),
            pa_gain_tenths_db: self.rf_power.pa_gain_tenths_db,
            region_code: self.reported_region_code("RX-ONLY"),
            fault_reason: self.fault_mode,
            pair_sas: self.pair_sas,
            pending_pairing: self.companion.has_pending_unauth(),
            pending_confirm: self.pending_confirm.is_some(),
            companion_badge: self.companion_status_badge(),
            dev_mode: cfg!(any(
                feature = "insecure-bench-group",
                feature = "debug-plaintext-cli"
            )),
            security_counters: *self.node.security_counters(),
            modal: self.current_ui_modal(now),
            tentative_pin: self.companion.has_tentative_bond(),
        };
        let modal_fp = state.modal.epaper_hash_fingerprint();
        let accepted = self.display.render(&state);
        if accepted {
            self.boot_splash = BootSplashState::Done;
            self.display_dirty = false;
            self.last_modal_epaper_fp = modal_fp;
        } else {
            // Panel was busy or refused the frame; keep `display_dirty = true` so `poll()`
            // retries until the live status or fault screen is accepted.
            self.display_dirty = true;
        }
        self.display_refreshing = self.display.is_refreshing();
        self.last_display_ms = now;
    }

    fn print_boot_banner(&mut self) {
        let nid = *self.node.identity().node_id();
        let mut hex = [0u8; 16];
        encode_hex_8(&nid, &mut hex);
        let hex_str = core::str::from_utf8(&hex).unwrap_or("0000000000000000");
        let sil_str = core::str::from_utf8(&self.silicon_ver).unwrap_or("??????");
        let role_str = role_name(self.node.role());
        let dev_err = if self.radio_ready {
            self.radio.device_errors().unwrap_or(0xFFFF)
        } else {
            0xFFFF
        };
        let grp_chains = self
            .node
            .group(0)
            .map_or(0, |g| g.sender_chains_iter().count());
        let out_s = format_tenths_dbm(self.output_power_tenths_dbm());
        let region_str = self.reported_region_code("UNSET(RX-ONLY)");
        let tx_ok = self.is_rf_tx_permitted();
        if self.ble_only {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL BOOT] board={} build={} flavour={} features={} node_id={} epoch={} kenc_flash={} gen={} peers={} grps={} admins={} sec_ver={} role={} radio_ok=false silicon={} hw_band={} region={} tx_ok=false transport=BLE5.0 hub={} ble_bridge={} ble_uplink={}",
                self.board_name,
                BUILD_COMMIT,
                BUILD_FLAVOUR,
                BUILD_FEATURES,
                hex_str,
                self.node.epoch(),
                self.storage_ok,
                self.storage.generation(),
                self.node.keystore().pinned_iter().count()
                    + self.node.keystore().observed_iter().count(),
                grp_chains,
                self.admin_gate.admin_count(),
                self.admin_gate.current_security_version(),
                role_str,
                sil_str,
                self.hw_band.as_str(),
                region_str,
                self.ble_hub_mode,
                self.ble_lora_bridge_enabled,
                self.ble_uplink_enabled
            );
        } else {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL BOOT] board={} build={} flavour={} features={} node_id={} epoch={} kenc_flash={} gen={} peers={} grps={} admins={} sec_ver={} role={} radio_ok={} silicon={} hw_band={} dev_err=0x{:04x} region={} tx_ok={} freq={} bw={} sf={} cr=4/{} sync=0x{:04x} txpwr={} txpwr_out={} ble_bridge={}",
                self.board_name,
                BUILD_COMMIT,
                BUILD_FLAVOUR,
                BUILD_FEATURES,
                hex_str,
                self.node.epoch(),
                self.storage_ok,
                self.storage.generation(),
                self.node.keystore().pinned_iter().count()
                    + self.node.keystore().observed_iter().count(),
                grp_chains,
                self.admin_gate.admin_count(),
                self.admin_gate.current_security_version(),
                role_str,
                self.radio_ready,
                sil_str,
                self.hw_band.as_str(),
                dev_err,
                region_str,
                tx_ok,
                self.lora_cfg.frequency_hz,
                self.lora_cfg.bandwidth_khz as u32,
                self.lora_cfg.spreading_factor,
                self.lora_cfg.coding_rate_denom,
                self.lora_cfg.sync_word_16,
                self.lora_cfg.tx_power_dbm,
                out_s.as_str(),
                self.ble_lora_bridge_enabled
            );
        }
        #[cfg(any(feature = "insecure-bench-group", feature = "debug-plaintext-cli"))]
        let _ = writeln!(
            ConsoleWriter(&mut self.console),
            "[KESTREL WARN] DEV MODE active (insecure-bench-group={}, debug-plaintext-cli={}) — disable for production",
            cfg!(feature = "insecure-bench-group"),
            cfg!(feature = "debug-plaintext-cli")
        );
    }

    /// Mutable access to the underlying radio bus (e.g. for shared I2C touch/expander polling).
    pub fn bus_mut(&mut self) -> &mut B {
        self.radio.bus_mut()
    }

    /// Mutable access to the attached board display driver.
    pub fn display_mut(&mut self) -> &mut D {
        &mut self.display
    }

    /// Trigger an immediate signed Ed25519 node beacon (e.g. from touchscreen or trackball press).
    pub fn trigger_beacon(&mut self) {
        let now = self.clock.now_ms();
        if self.is_tx_blocked_region_unset() && self.piconet.verified_count() == 0 {
            self.set_headline("SET REGION (RX)");
            self.set_last_msg("RX-ONLY: set @KS region");
            self.flush_display(now);
            return;
        }
        if self.queue_beacon(now) {
            self.set_headline(if self.is_tx_blocked_region_unset() {
                "BLE BEACON TX"
            } else {
                "BEACON TX"
            });
            self.set_last_msg("Signed Ed25519 beacon queued");
        } else if self.fault_mode.is_none() {
            self.set_headline("BEACON REFUSED");
            self.set_last_msg("Duty limit or TX queue full");
        }
        self.flush_display(now);
    }

    /// Send a Mode A Ed25519-signed group text broadcast from on-device input (keyboard/touch).
    pub fn send_group_text(&mut self, msg: &str) {
        let trimmed = msg.trim();
        if trimmed.is_empty() {
            return;
        }
        let now = self.clock.now_ms();
        if self.fault_mode.is_some() {
            self.set_headline("FAULT: TX BLOCKED");
            self.flush_display(now);
            return;
        }
        let rx_only_ble = self.is_tx_blocked_region_unset();
        if rx_only_ble && self.piconet.verified_count() == 0 {
            self.set_headline("SET REGION (RX)");
            self.set_last_msg("RX-ONLY: set @KS region");
            self.flush_display(now);
            return;
        }
        let mut cbor = [0u8; 160];
        if let Ok(cbor_len) = encode_text_cbor(1, trimmed, &mut cbor) {
            let mut frame = [0u8; LORA_MAX_FRAME_LEN];
            let payload = cbor.get(..cbor_len).unwrap_or(&[]);
            let send_res = if self.ble_only || rx_only_ble {
                self.node
                    .send_group_via(0, payload, 3, false, true, &mut frame)
                    .map(|n| (n, false))
            } else {
                self.node
                    .send_group(0, payload, 3, false, &mut frame)
                    .map(|n| (n, true))
            };
            match send_res {
                Ok((n, send_lora)) => {
                    if let Some(f) = frame.get(..n) {
                        let queued = if send_lora {
                            self.enqueue_tx(f, now, "GROUP_TX")
                        } else {
                            self.enqueue_ble_tx(f, "GROUP_TX")
                        };
                        if queued {
                            self.set_headline("GROUP TX");
                            self.set_last_msg(trimmed);
                            self.push_chat(*b"TX  ", *b"SELF", trimmed);
                        } else {
                            self.set_headline("TX QUEUE FULL");
                        }
                        self.flush_display(now);
                    }
                }
                Err(_) => {
                    self.set_headline("NO GROUP / TX ERR");
                    self.flush_display(now);
                }
            }
        }
    }

    /// Update the live on-screen compose buffer (e.g. T-Deck keyboard / P4 touch typing)
    /// and flush immediately so partial-redraw displays update with sub-10ms latency.
    pub fn set_compose_text(&mut self, text: &[u8]) {
        let n = text.len().min(self.compose.len());
        let unchanged = n == self.compose_len
            && self
                .compose
                .get(..n)
                .is_some_and(|cur| text.get(..n) == Some(cur));
        if unchanged {
            return;
        }
        if let (Some(src), Some(dst)) = (text.get(..n), self.compose.get_mut(..n)) {
            dst.copy_from_slice(src);
        }
        self.compose_len = n;
        let now = self.clock.now_ms();
        self.flush_display(now);
    }

    /// Update the reported display brightness percentage and refresh the screen.
    pub fn set_brightness_pct(&mut self, pct: u8) {
        self.brightness_pct = pct.clamp(1, 100);
        self.display_dirty = true;
    }

    /// Return current active UI page (`0=DASH, 1=CHAT, 2=PEERS, 3=BRIDGE, 4=RADIO`).
    #[must_use]
    pub const fn ui_page(&self) -> u8 {
        self.ui_page
    }

    /// Return whether the on-screen touchscreen keyboard overlay is open.
    #[must_use]
    pub const fn kb_open(&self) -> bool {
        self.kb_open
    }

    /// Update the on-screen touchscreen keyboard state and flush immediately.
    pub fn set_kb_ui(&mut self, open: bool, layer: u8, pressed: Option<(u8, u8)>) {
        if self.kb_open == open && self.kb_layer == layer && self.kb_pressed == pressed {
            return;
        }
        self.kb_open = open;
        self.kb_layer = layer;
        self.kb_pressed = pressed;
        let now = self.clock.now_ms();
        self.flush_display(now);
    }

    /// Update the on-screen touchscreen keyboard state together with compose text in one flush.
    pub fn set_kb_and_compose(
        &mut self,
        open: bool,
        layer: u8,
        pressed: Option<(u8, u8)>,
        text: &[u8],
    ) {
        let n = text.len().min(self.compose.len());
        if let (Some(src), Some(dst)) = (text.get(..n), self.compose.get_mut(..n)) {
            dst.copy_from_slice(src);
        }
        self.compose_len = n;
        self.kb_open = open;
        self.kb_layer = layer;
        self.kb_pressed = pressed;
        let now = self.clock.now_ms();
        self.flush_display(now);
    }

    /// Attach a display initialized after KENC persistent boot (e.g., ESP32-P4 MIPI-DSI AMOLED,
    /// which starts scanout after the boot-epoch NOR erase completes). Arms the boot splash on
    /// healthy boots and flushes the initial splash or fault frame immediately.
    pub fn attach_display(&mut self, display: D) {
        self.display = display;
        let has_fault = self.fault_mode.is_some() || (!self.ble_only && !self.radio_ready);
        self.boot_splash = if has_fault {
            BootSplashState::Done
        } else {
            BootSplashState::Pending
        };
        self.display_dirty = true;
        let now = self.clock.now_ms();
        self.flush_display(now);
    }

    /// Return whether off-state branding is enabled (defaults to `false`: blank off-state).
    /// Stored in `ui_prefs.bin` in preparation for the dedicated soft power-off feature.
    #[must_use]
    pub const fn off_branding(&self) -> bool {
        self.off_branding
    }

    fn off_branding_attempts_in_last_hour(&self, now: u64) -> usize {
        self.off_branding_save_ts
            .iter()
            .filter(|ts| ts.is_some_and(|t| now.saturating_sub(t) < 3_600_000))
            .count()
    }

    fn record_off_branding_attempt(&mut self, now: u64) {
        for slot in &mut self.off_branding_save_ts {
            if slot.is_none_or(|t| now.saturating_sub(t) >= 3_600_000) {
                *slot = Some(now);
                return;
            }
        }
        if let Some(oldest) = self
            .off_branding_save_ts
            .iter_mut()
            .min_by_key(|ts| ts.unwrap_or(0))
        {
            *oldest = Some(now);
        }
    }

    /// Enable or disable off-state branding preference (Logo Ruling 4) and persist to
    /// `ui_prefs.bin` within the rolling 1-hour write cap (`OFF_BRANDING_MAX_SAVES_PER_HOUR`).
    /// Both succeeded and failed write attempts count against the rolling cap so a failing store
    /// cannot be erased repeatedly on scripted toggles.
    pub fn set_off_branding(&mut self, enabled: bool) -> bool {
        let now = self.clock.now_ms();
        if self.off_branding == enabled && !self.off_branding_dirty {
            return true;
        }
        self.off_branding = enabled;
        if self.off_branding_attempts_in_last_hour(now)
            >= usize::from(OFF_BRANDING_MAX_SAVES_PER_HOUR)
        {
            self.off_branding_dirty = true;
            return false;
        }
        self.record_off_branding_attempt(now);
        if self.save_ui_prefs() {
            self.off_branding_dirty = false;
            true
        } else {
            self.off_branding_dirty = true;
            false
        }
    }

    /// Return `true` when an `off_branding` change is pending deferred flash persistence.
    #[must_use]
    pub const fn is_off_branding_dirty(&self) -> bool {
        self.off_branding_dirty
    }

    /// Set the board's default UI theme BEFORE `finish_persistent_boot()` without flushing the
    /// display or writing flash. A persisted theme in `ui_prefs.bin` overrides this default during
    /// `finish_persistent_boot()`, avoiding a second boot-time e-paper refresh on fresh/fault boots.
    pub fn set_default_ui_theme(&mut self, theme: UiTheme) {
        self.ui_theme = theme;
    }

    /// Return current user-selected color theme (`Dark` or `Light`).
    #[must_use]
    pub const fn ui_theme(&self) -> UiTheme {
        self.ui_theme
    }

    /// Set color theme (`Dark` or `Light`), persist to `KENC` flash if changed (`KC-111`),
    /// and refresh display.
    pub fn set_ui_theme(&mut self, theme: UiTheme) {
        if self.ui_theme == theme
            && self
                .last_saved_ui_prefs
                .is_some_and(|saved| saved[0] == theme as u8)
        {
            return;
        }
        let now = self.clock.now_ms();
        self.ui_theme = theme;
        let _ = self.save_ui_prefs();
        self.flush_display(now);
    }

    /// Toggle color theme between Dark and Light and persist to `KENC` flash.
    pub fn toggle_ui_theme(&mut self) {
        let next = match self.ui_theme {
            UiTheme::Dark => UiTheme::Light,
            UiTheme::Light => UiTheme::Dark,
        };
        self.set_ui_theme(next);
    }

    /// Return current on-device chat filter (`All`, `Kestrel`, `External`, `Ble`).
    #[must_use]
    pub const fn chat_filter(&self) -> ChatFilter {
        self.chat_filter
    }

    /// Set on-device chat filter and refresh display.
    pub fn set_chat_filter(&mut self, filter: ChatFilter) {
        let now = self.clock.now_ms();
        self.chat_filter = filter;
        self.flush_display(now);
    }

    /// Cycle on-device chat filter (`ALL -> KS -> EXT -> BLE -> ALL`).
    pub fn cycle_chat_filter(&mut self) {
        self.set_chat_filter(self.chat_filter.next());
    }

    /// Toggle RFC-0006 selective cross-mesh bridge master switch and persist.
    pub fn toggle_gw_bridge(&mut self) {
        let now = self.clock.now_ms();
        let next = !self.piconet.policy().is_master_enabled();
        self.piconet.policy_mut().set_master_enabled(next);
        if self.storage_ok {
            let _ = self.piconet.save_policy(&mut self.storage);
        }
        self.flush_display(now);
    }

    /// Minimum interval between periodic GPS-driven `ui_prefs.bin` flash commits (`KC-111`):
    /// 6 hours -> at most 4 GPS-driven writes per 24 hours within one continuous uptime (the
    /// timestamp lives in RAM so a reboot re-arms it, and these writes are currently on top of
    /// RFC-0005 §4.5's 11 commits/day ordinary wear budget; cross-reboot capping and budget
    /// accounting remain a tracked `KC-111` follow-up).
    const GPS_UI_PREFS_MIN_SAVE_INTERVAL_MS: u64 = 6 * 3600 * 1000;

    /// Update node coordinates and optional UTC Unix timestamp from an explicit operator or
    /// companion command (e.g. `loc <lat> <lon>`).
    ///
    /// Always persists `ui_prefs.bin` on any change (identical repeats are still skipped by
    /// `save_ui_prefs` byte comparison); returns `true` if the updated prefs are durable.
    pub fn set_location_and_utc(&mut self, lat: f64, lon: f64, utc_unix_secs: Option<i64>) -> bool {
        let now = self.clock.now_ms();
        if let Some(utc) = utc_unix_secs {
            let _ = self.geotz.update_fix(lat, lon, utc, now);
        } else {
            let _ = self.geotz.set_coords(lat, lon, now);
        }
        self.last_pos_fix_ms = now.max(1);
        self.last_pos_is_gnss = false;
        let persisted = self.save_ui_prefs();
        self.flush_display(now);
        persisted
    }

    /// Update node coordinates and optional UTC Unix timestamp from a periodic hardware GPS fix.
    ///
    /// KC-111: Always updates `geotz` in RAM immediately for live clock/timezone display, while
    /// persisting `ui_prefs.bin` to flash ONLY when:
    /// - no coordinates have been persisted yet (subject to failure backoff), OR
    /// - at least `GPS_UI_PREFS_MIN_SAVE_INTERVAL_MS` (6 h) has elapsed since the last periodic
    ///   GPS save attempt AND either the non-DST timezone region `(std_offset_min, region_id)`
    ///   changed OR coordinates moved more than `0.10 deg` (`10_000` in `1e-5` deg, wrapping the
    ///   antimeridian) from the last persisted fix.
    ///
    /// Stationary same-region fixes therefore trigger zero flash writes (including across winter
    /// and DST reboots), and moving/jitter/boundary cases are capped at <= 4 writes per 24 h
    /// within one continuous uptime (on top of the ordinary daily budget).
    pub fn set_gps_location_and_utc(&mut self, lat: f64, lon: f64, utc_unix_secs: Option<i64>) {
        let now = self.clock.now_ms();
        if let Some(utc) = utc_unix_secs {
            let _ = self.geotz.update_fix(lat, lon, utc, now);
        } else {
            let _ = self.geotz.set_coords(lat, lon, now);
        }
        self.last_pos_fix_ms = now.max(1);
        self.last_pos_is_gnss = true;
        let tz_now = self.geotz.resolve(now);
        let tz_key_now = (tz_now.std_offset_min, tz_now.region_id);
        let needs_persist = match (self.last_saved_ui_prefs, self.geotz.coords_e5()) {
            (_, None) => false,
            (None, Some(_)) => true,
            (Some(saved), Some((lat_e5, lon_e5))) => {
                if (saved[1] & 0x02) == 0 || self.last_saved_tz_key != Some(tz_key_now) {
                    true
                } else {
                    let prev_lat = i32::from_le_bytes([saved[4], saved[5], saved[6], saved[7]]);
                    let prev_lon = i32::from_le_bytes([saved[8], saved[9], saved[10], saved[11]]);
                    let dlat = lat_e5.abs_diff(prev_lat);
                    let raw_dlon = lon_e5.abs_diff(prev_lon);
                    let dlon = raw_dlon.min(36_000_000u32.saturating_sub(raw_dlon));
                    dlat > 10_000 || dlon > 10_000
                }
            }
        };
        let interval_ok = self
            .last_gps_save_attempt_ms
            .is_none_or(|t| now.saturating_sub(t) >= Self::GPS_UI_PREFS_MIN_SAVE_INTERVAL_MS);
        if needs_persist && interval_ok {
            self.last_gps_save_attempt_ms = Some(now);
            let _ = self.save_ui_prefs();
        }
        self.flush_display(now);
    }

    /// Update advisory GNSS telemetry health (`hAcc`, fix/SVs, spoofing, RF jamming, RX errors).
    ///
    /// Strictly advisory: never touches monotonic clocks, replay windows, epochs, or KA-25.
    /// Emits a one-shot console warning on each upward severity escalation into a flagged state
    /// (`ok -> warn -> alert` / `ok -> warn -> crit`), and only marks the display dirty on
    /// discrete status transitions (never on RX error counters or `hAcc`/`jam_ind` jitter).
    pub fn update_gnss_health(&mut self, health: GnssHealth) {
        let prev = self.gnss_health;
        self.gnss_health = health;
        if health.spoof_state.is_flagged() && health.spoof_state > prev.spoof_state {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL GNSS WARN] spoofing={} fix={} sv={} hacc_mm={}",
                health.spoof_state.as_str(),
                health.fix_type,
                health.num_sv,
                health.h_acc_mm
            );
        }
        if health.jamming_state.is_flagged() && health.jamming_state > prev.jamming_state {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL GNSS WARN] jamming={} jam_ind={} fix={} sv={}",
                health.jamming_state.as_str(),
                health.jam_ind,
                health.fix_type,
                health.num_sv
            );
        }
        if prev.ubx_active != health.ubx_active
            || prev.fix_ok != health.fix_ok
            || prev.fix_type != health.fix_type
            || prev.spoof_state != health.spoof_state
            || prev.jamming_state != health.jamming_state
        {
            self.display_dirty = true;
        }
        if !prev.fix_ok && health.fix_ok && health.fix_type >= 3 {
            self.open_sos.notify_first_fix();
        }
    }

    /// Return current advisory GNSS telemetry health snapshot.
    #[must_use]
    pub const fn gnss_health(&self) -> GnssHealth {
        self.gnss_health
    }

    /// Return the currently selected direct-DM target peer (`None` = Mode A Group broadcast).
    #[must_use]
    pub const fn selected_peer(&self) -> Option<[u8; 8]> {
        self.selected_peer
    }

    /// Cycle active UI screen page (`0=DASH -> 1=CHAT -> 2=PEERS -> 3=BRIDGE -> 4=RADIO -> 0`).
    pub fn cycle_ui_page(&mut self) {
        let now = self.clock.now_ms();
        self.ui_page = (self.ui_page + 1) % UI_PAGE_COUNT;
        self.flush_display(now);
    }

    /// Set active UI screen page directly (`0..5`).
    pub fn set_ui_page(&mut self, page: u8) {
        let now = self.clock.now_ms();
        self.ui_page = page % UI_PAGE_COUNT;
        self.flush_display(now);
    }

    /// Cycle active DM target peer (`GROUP -> peer[0] -> peer[1] -> ... -> GROUP`).
    pub fn cycle_target_peer(&mut self) {
        let now = self.clock.now_ms();
        let mut peers = [[0u8; 8]; 6];
        let mut count = 0usize;
        for rec in self
            .node
            .keystore()
            .pinned_iter()
            .chain(self.node.keystore().observed_iter())
        {
            if let Some(slot) = peers.get_mut(count) {
                *slot = rec.node_id;
                count += 1;
            }
        }
        if count == 0 {
            self.selected_peer = None;
        } else {
            self.selected_peer = match self.selected_peer {
                None => peers.first().copied(),
                Some(cur) => {
                    let pos = peers
                        .get(..count)
                        .and_then(|s| s.iter().position(|p| *p == cur));
                    match pos {
                        Some(i) if i + 1 < count => peers.get(i + 1).copied(),
                        _ => None,
                    }
                }
            };
        }
        self.flush_display(now);
    }

    /// Select or toggle a verified peer by its `PEERS` screen row index (`0..6`), or `None` for Group.
    pub fn select_peer_by_index(&mut self, idx: Option<usize>) {
        let now = self.clock.now_ms();
        let target = idx.and_then(|i| {
            self.node
                .keystore()
                .pinned_iter()
                .chain(self.node.keystore().observed_iter())
                .nth(i)
                .map(|r| r.node_id)
        });
        if target.is_some() && self.selected_peer == target {
            self.selected_peer = None;
        } else {
            self.selected_peer = target;
        }
        self.flush_display(now);
    }

    /// Create a fresh private Mode A group directly on-device using hardware TRNG (`KA-02`).
    ///
    /// Returns `true` when a new Mode A group was generated, installed, allow-listed for our own
    /// identity, and persisted to `groups.bin`.
    pub fn create_local_mode_a_group(&mut self) -> bool {
        if self.fault_mode.is_some() {
            return false;
        }
        let mut gid = [0u8; 32];
        let mut ck = [0u8; 32];
        if self.rng.fill_bytes(&mut gid).is_err()
            || self.rng.fill_bytes(&mut ck).is_err()
            || is_degenerate_seed(&gid)
            || is_degenerate_seed(&ck)
        {
            gid.zeroize();
            ck.zeroize();
            return false;
        }
        let Ok(mut grp) = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None) else {
            gid.zeroize();
            ck.zeroize();
            return false;
        };
        let own_id = *self.node.identity().node_id();
        let _ = grp.allow_member(own_id);
        let ok = grp
            .set_sender_chain_for_epoch(own_id, self.node.epoch(), ck)
            .is_ok()
            && self.node.install_group(grp).is_ok();
        gid.zeroize();
        ck.zeroize();
        if ok {
            if self.storage_ok && self.node.save_groups(&mut self.storage).is_ok() {
                self.node.clear_groups_dirty();
                self.last_groups_save_ms = self.clock.now_ms();
                self.groups_ever_saved = true;
            }
            self.set_headline("GROUP CREATED");
            self.display_dirty = true;
        }
        ok
    }

    /// Initiate a `Noise_IK` handshake to the currently selected peer (if any).
    pub fn initiate_selected_dm(&mut self) {
        let now = self.clock.now_ms();
        if let Some(peer_id) = self.selected_peer {
            if self.is_tx_blocked_region_unset()
                && self.ble_target_slot_for(&peer_id, now).is_none()
            {
                self.set_headline("SET REGION (RX)");
                self.set_last_msg("RX-ONLY: set @KS region");
                self.flush_display(now);
                return;
            }
            let _ = self.initiate_dm_to(peer_id, now);
            self.flush_display(now);
        }
    }

    /// Send composed text to either the Mode A Group (`selected_peer == None`) or as an
    /// authenticated reliable `Noise_IK` DM to `selected_peer` (auto-initiating handshake if needed).
    pub fn send_composed_message(&mut self, msg: &str) {
        let trimmed = msg.trim();
        let now = self.clock.now_ms();
        match self.selected_peer {
            None => self.send_group_text(trimmed),
            Some(peer_id) => {
                let is_unset_sos_rescue =
                    self.active_unset_sos_rescue_peer(&peer_id, now).is_some();
                let is_active_rescue_peer = self.node.has_open_rescue_dm_session(&peer_id)
                    && self.open_sos.is_distress_active()
                    && self.open_sos.dm_window().established_responder() == Some(peer_id);
                if self.is_tx_blocked_region_unset()
                    && self.ble_target_slot_for(&peer_id, now).is_none()
                    && !is_unset_sos_rescue
                {
                    self.set_headline("SET REGION (RX)");
                    self.set_last_msg("RX-ONLY: set @KS region");
                    self.flush_display(now);
                    return;
                }
                if !is_active_rescue_peer && !self.node.has_dm_session(&peer_id) {
                    if self.initiate_dm_to(peer_id, now) {
                        self.set_headline("DM HANDSHAKE TX");
                        self.set_last_msg("Pairing Noise_IK... retry msg");
                    }
                    self.flush_display(now);
                } else if !trimmed.is_empty() {
                    let _ = self.send_dm_to(peer_id, trimmed, now);
                    self.flush_display(now);
                }
            }
        }
    }

    /// Return `true` when an unapproved `Noise_XX` companion pairing awaits physical approval (`KA-30`).
    #[must_use]
    pub fn has_pending_companion_pairing(&self) -> bool {
        self.companion.has_pending_unauth()
    }

    /// Snapshot the currently-visible pending pairing SAS code when a physical button is pressed
    /// down (`KA-30` / Step 2.3).
    ///
    /// Returns `Some(sas)` ONLY when an unauthenticated companion pairing is pending AND either
    /// the board is headless (`visible_pair_sas() == None`) or the physical display has ALREADY
    /// finished rendering `sas` onto the glass (`visible_pair_sas() == Some(Some(sas))`).
    /// Returns `None` if no pairing is pending or if the panel is still refreshing/drawing `sas`,
    /// so a button hold started before the SAS is visible on glass can never approve on release.
    /// Snapshot whether an unapproved companion SAS is currently eligible to be armed on a fresh
    /// physical press (`KA-30` / Step 2.3).
    ///
    /// Returns `Some(sas)` ONLY when an unapproved pairing is pending within the 60 s window and
    /// (on display-equipped boards) that exact SAS has already finished rendering on the panel.
    /// Also latches `pairing_hold_armed` so a hold that began before 60 s gets up to 5 s grace
    /// across expiry (`poll()`).
    pub fn pairing_sas_armed_on_press(&mut self) -> Option<u32> {
        let sas = self.pairing_sas_visible_now()?;
        self.pairing_hold_armed = Some(sas);
        Some(sas)
    }

    /// Snapshot whether an unapproved companion SAS has been continuously visible on the panel
    /// for at least `min_dwell_ms` (without starting a physical hold yet). Used by touchscreen
    /// boards (e.g. P4) to sample eligibility at the last no-finger frame before touch-down.
    pub fn pairing_sas_ready_with_dwell(&mut self, min_dwell_ms: u64) -> Option<u32> {
        let sas = self.pairing_sas_visible_now()?;
        let now = self.clock.now_ms();
        let shown_since = match self.pairing_sas_visible_since {
            Some((prev_sas, t0)) if prev_sas == sas => t0,
            _ => {
                self.pairing_sas_visible_since = Some((sas, now));
                now
            }
        };
        if now.saturating_sub(shown_since) >= min_dwell_ms {
            Some(sas)
        } else {
            None
        }
    }

    /// Latch `pairing_hold_armed` when a touchscreen press begins on an already dwell-armed SAS.
    pub fn mark_pairing_hold_armed(&mut self, sas: u32) {
        if self.companion.has_pending_unauth() && self.companion.active_sas() == Some(sas) {
            self.pairing_hold_armed = Some(sas);
        }
    }

    /// Clear any active in-progress pairing button/touch hold latch on release or slide-off.
    pub fn clear_pairing_hold_arm(&mut self) {
        self.pairing_hold_armed = None;
    }

    fn pairing_sas_visible_now(&mut self) -> Option<u32> {
        let sas = self.companion.active_sas()?;
        if !self.companion.has_pending_unauth() {
            return None;
        }
        let now = self.clock.now_ms();
        // A brand-new press starting after the 90 s human window has already elapsed must never arm.
        if self.pairing_requested_ms > 0
            && now.saturating_sub(self.pairing_requested_ms) >= COMPANION_PAIR_CONFIRM_TIMEOUT_MS
        {
            return None;
        }
        match self.display.visible_pair_sas() {
            None => Some(sas),
            Some(Some(shown)) if shown == sas => Some(sas),
            Some(_) => None,
        }
    }

    /// Physically confirm an awaiting `Noise_XX` companion SAS pairing ONLY if the physical
    /// button press was armed AFTER this exact SAS code was already finished and visible on the
    /// display (`KA-30` / Step 2.3).
    pub fn confirm_companion_pairing_if_armed(
        &mut self,
        armed_sas: Option<u32>,
        force_replace: bool,
    ) -> bool {
        self.pairing_hold_armed = None;
        let Some(expected) = armed_sas else {
            return false;
        };
        if self.companion.active_sas() != Some(expected) {
            return false;
        }
        self.confirm_companion_pairing(force_replace)
    }

    /// Short companion security badge for boot/home display (`E2`, `E3`, `E8`).
    #[must_use]
    pub fn companion_status_badge(&self) -> &'static str {
        if self.companion_locked {
            "LOCKED"
        } else if self.companion.is_ephemeral_session() {
            "TEMP"
        } else if self.companion.is_enrolling() {
            "ENROLL"
        } else if self.companion.is_bonded() {
            "BONDED"
        } else {
            "UNBONDED"
        }
    }

    /// True while the physical `120 s` `ENROLL_WINDOW` is open (`E1`).
    #[must_use]
    pub fn is_enroll_window_open(&self, now: u64) -> bool {
        self.enroll_window_until_ms > 0 && now < self.enroll_window_until_ms
    }

    /// True while the physical `120 s` `ENROLL_WINDOW` is open at the current clock timestamp.
    #[must_use]
    pub fn is_enroll_window_open_now(&self) -> bool {
        self.is_enroll_window_open(self.clock.now_ms())
    }

    /// True when standalone companion lock (`KCL1`) is active (`E2`).
    #[must_use]
    pub const fn is_companion_locked(&self) -> bool {
        self.companion_locked
    }

    /// True when a non-SAS physical confirmation action is armed on-device.
    #[must_use]
    pub const fn has_pending_confirm(&self) -> bool {
        self.pending_confirm.is_some()
    }

    /// Snapshot the active non-SAS confirmation generation token on button press-down (`S-2`, `A7`).
    ///
    /// Returns `Some(seq)` ONLY when a non-SAS physical confirmation is already pending,
    /// still within its `90 s` human window, AND the display has confirmed finishing painting
    /// that exact modal sequence (`visible_confirm_seq()` matches `seq`, or headless `None`),
    /// latching `pending_confirm_hold_armed = true` so a hold that starts before `90 s` gets the
    /// full `95 s` grace window to complete.
    pub fn pending_confirm_armed_on_press(&mut self) -> Option<u32> {
        if self.pending_confirm.is_none() || self.companion.has_pending_unauth() {
            return None;
        }
        let now = self.clock.now_ms();
        if self.pending_confirm_started_ms > 0
            && now.saturating_sub(self.pending_confirm_started_ms)
                >= COMPANION_PAIR_CONFIRM_TIMEOUT_MS
        {
            return None;
        }
        let visible = self.display.visible_confirm_seq();
        if !ui_modal::confirm_visible_matches(self.pending_confirm_seq, visible) {
            return None;
        }
        self.pending_confirm_ever_drawn = Some(self.pending_confirm_seq);
        if !matches!(self.pending_confirm_visible_since, Some((s, _)) if s == self.pending_confirm_seq)
        {
            self.pending_confirm_visible_since = Some((self.pending_confirm_seq, now));
        }
        self.pending_confirm_hold_armed = true;
        Some(self.pending_confirm_seq)
    }

    /// Snapshot the active non-SAS confirmation generation token for touchscreen boards ONLY
    /// after the prompt has finished drawing (`A7`) and dwelled on-glass for at least
    /// `min_dwell_ms` (and within `90 s`).
    #[must_use]
    pub fn pending_confirm_ready_with_dwell(&self, min_dwell_ms: u64) -> Option<u32> {
        if self.pending_confirm.is_none() || self.companion.has_pending_unauth() {
            return None;
        }
        let now = self.clock.now_ms();
        let elapsed = now.saturating_sub(self.pending_confirm_started_ms);
        if self.pending_confirm_started_ms > 0 && elapsed >= COMPANION_PAIR_CONFIRM_TIMEOUT_MS {
            return None;
        }
        let (vis_seq, vis_since) = self.pending_confirm_visible_since?;
        if vis_seq == self.pending_confirm_seq && now.saturating_sub(vis_since) >= min_dwell_ms {
            Some(self.pending_confirm_seq)
        } else {
            None
        }
    }

    /// Latch `pending_confirm_hold_armed` when a touchscreen hold begins on an already
    /// dwell-armed non-SAS confirmation prompt (engaging the `95 s` hold grace window).
    pub fn mark_pending_confirm_hold_armed(&mut self, seq: u32) {
        if self.pending_confirm.is_some() && self.pending_confirm_seq == seq {
            self.pending_confirm_hold_armed = true;
        }
    }

    /// Clear any active in-progress non-SAS confirm hold latch on release or slide-off.
    pub fn clear_pending_confirm_hold_arm(&mut self) {
        self.pending_confirm_hold_armed = false;
    }

    /// Physically confirm an awaiting non-SAS action ONLY if the button/touch press began AFTER
    /// this exact confirmation prompt finished drawing (`S-2`, `A7`, `M5`).
    pub fn confirm_pending_action_if_armed(&mut self, armed_seq: Option<u32>) -> bool {
        let Some(expected) = armed_seq else {
            self.pending_confirm_hold_armed = false;
            return false;
        };
        if self.pending_confirm.is_none() || self.pending_confirm_seq != expected {
            self.pending_confirm_hold_armed = false;
            return false;
        }
        let ever_drawn = self.pending_confirm_ever_drawn == Some(expected);
        let visible = self.display.visible_confirm_seq();
        if !ever_drawn && !ui_modal::confirm_visible_matches(expected, visible) {
            self.pending_confirm_hold_armed = false;
            return false;
        }
        self.confirm_pending_action()
    }

    /// Explicitly reject an awaiting non-SAS action ONLY if the button/touch press began AFTER
    /// this exact confirmation prompt appeared (`S-2`).
    pub fn reject_pending_action_if_armed(&mut self, armed_seq: Option<u32>) -> bool {
        self.pending_confirm_hold_armed = false;
        let Some(expected) = armed_seq else {
            return false;
        };
        if self.pending_confirm.is_none() || self.pending_confirm_seq != expected {
            return false;
        }
        self.reject_pending_action()
    }

    /// Open the physical `120 s` `ENROLL_WINDOW` (e.g. `3 s` button hold or UI menu, `E1`, `R3`).
    ///
    /// - Refuses when `companion_locked == true` (`E2`) or when a physical confirm is already armed.
    /// - If currently in RAM-only `ENROLLING` (`R3`), cleanly cancels `ENROLLING` (zero flash write)
    ///   and opens a fresh `120 s` `ENROLL_WINDOW`.
    pub fn open_enroll_window(&mut self) -> bool {
        let now = self.clock.now_ms();
        if self.storage_write_blocked() {
            return false;
        }
        if self.companion_locked {
            self.set_headline("COMPANION LOCKED");
            self.set_last_msg(if board_supports_local_ui_unlock(self.board_name) {
                "Wipe or local UI unlock"
            } else {
                "Wipe required to unlock"
            });
            self.flush_display(now);
            return false;
        }
        if self.pending_confirm.is_some() || self.companion.has_pending_unauth() {
            return false;
        }
        if self.companion.is_enrolling() {
            self.companion.end_active_session();
            self.enrolling_started_ms = 0;
            self.pair_sas = None;
        }
        self.enroll_window_until_ms = now.saturating_add(COMPANION_ENROLL_WINDOW_MS).max(1);
        self.write_headline_raw("ENROLL OPEN 120S");
        self.write_last_msg_raw("Connect companion now");
        self.flush_display(now);
        true
    }

    /// Explicitly close `ENROLL_WINDOW`.
    pub fn close_enroll_window(&mut self) {
        self.enroll_window_until_ms = 0;
        self.display_dirty = true;
    }

    /// Cancel an open `ENROLL_WINDOW` via a local short-tap on the user control.
    ///
    /// Returns `true` when an active enroll window was closed (logging
    /// `[KESTREL ENROLL] window=closed reason=user_cancel` and repainting immediately), and
    /// `false` if no enroll window is open or if a SAS / action confirmation is already armed.
    pub fn cancel_enroll_window(&mut self) -> bool {
        let now = self.clock.now_ms();
        if !self.is_enroll_window_open(now)
            || self.companion.has_pending_unauth()
            || self.pending_confirm.is_some()
        {
            return false;
        }
        self.enroll_window_until_ms = 0;
        self.write_headline_raw("ENROLL CANCELLED");
        self.write_last_msg_raw("Window closed");
        let _ = writeln!(
            ConsoleWriter(&mut self.console),
            "[KESTREL ENROLL] window=closed reason=user_cancel"
        );
        self.display_dirty = true;
        self.flush_display(now);
        true
    }

    /// Set or clear standalone `companion_locked` (`KCL1`, `E2`).
    ///
    /// Unlocking (`locked == false`) is permitted ONLY when `via_local_ui == true` on a
    /// self-sufficient local-UI board (`T-Deck`, `T-Display-P4`); headless and display-only
    /// boards are strictly wipe-only.
    pub fn set_companion_locked(&mut self, locked: bool, via_local_ui: bool) -> bool {
        let now = self.clock.now_ms();
        if !locked
            && self.companion_locked
            && (!via_local_ui || !board_supports_local_ui_unlock(self.board_name))
        {
            return false;
        }
        let rec = CompanionLock { locked }.encode();
        if !self.persist_record_strict(COMPANION_LOCK_STORAGE_KEY, &rec) {
            return false;
        }
        self.companion_locked = locked;
        if locked {
            self.enroll_window_until_ms = 0;
            self.companion.cancel_pending_for_lock();
            self.recover_chal_started_ms = 0;
            self.recovery_target_until_ms = 0;
            self.bond_add_target_until_ms = 0;
            self.temp_session_target_until_ms = 0;
            self.pending_xx_started_ms = 0;
            self.enrolling_started_ms = 0;
            self.pairing_requested_ms = 0;
            self.pairing_tentative_since_ms = 0;
            self.pair_sas = None;
            self.pairing_sas_visible_since = None;
            self.pairing_hold_armed = None;
            self.pending_confirm = None;
            self.pending_confirm_started_ms = 0;
            self.pending_confirm_hold_armed = false;
            self.set_headline("COMPANION LOCKED");
            if board_supports_local_ui_unlock(self.board_name) {
                self.set_last_msg("Wipe or local UI unlock");
            } else {
                self.set_last_msg("Wipe-only unlock");
            }
        } else {
            self.set_headline("COMPANION UNLOCK");
            self.set_last_msg("Enroll available");
        }
        self.flush_display(now);
        true
    }

    /// Compute canonical public-only 32-byte BLAKE2s-256 `trust_digest` (`E4` / `R2`).
    ///
    /// Covers EVERY persisted trust & configuration field with ZERO secret key bytes.
    #[must_use]
    pub fn compute_trust_digest(&self) -> [u8; 32] {
        let mut flags = 0u8;
        if self.ble_lora_bridge_enabled {
            flags |= 1 << 0;
        }
        if self.piconet.policy().is_master_enabled() {
            flags |= 1 << 1;
        }
        if self.bridge_enabled || self.node.bridge_uplink_enabled() {
            flags |= 1 << 2;
        }
        if self.region_configured {
            flags |= 1 << 3;
        }
        if self.ble_uplink_enabled {
            flags |= 1 << 4;
        }
        if self.ble_uplink_target_id.is_some() {
            flags |= 1 << 5;
        }
        if self.configured_mesh_id.is_some() {
            flags |= 1 << 6;
        }
        if self.role_configured {
            flags |= 1 << 7;
        }
        let role_u8 = match self.node.role() {
            NodeRole::Leaf => 0u8,
            NodeRole::Client => 1u8,
            NodeRole::RouterBackbone => 2u8,
            NodeRole::RouterFill => 3u8,
        };
        // 0 = unset, 1..=5 = RegionId code + 1 (distinguishes unset from BenchUnlicensed=0).
        let region_u8 = if self.region_configured {
            region_id_to_u8(self.region.id).saturating_add(1)
        } else {
            0
        };
        let mut hasher = TrustDigestHasher::start(
            flags,
            role_u8,
            region_u8,
            self.lora_cfg.tx_power_dbm,
            self.ble_uplink_target_id.unwrap_or([0u8; 8]),
            self.configured_mesh_id.unwrap_or(0),
        );

        // Pinned contact IDs (sorted ascending; observed beacons excluded).
        const {
            assert!(BENCH_NODE_PEER_CAP == 16);
            assert!(BENCH_GW_PEER_CAP == 4);
            assert!(BENCH_NODE_GROUP_CAP == 2);
            assert!(BENCH_ADMIN_CAP == 4);
        }
        let mut pins = [[0u8; 8]; BENCH_NODE_PEER_CAP];
        let mut pin_n = 0usize;
        for rec in self.node.keystore().pinned_iter() {
            if let Some(dst) = pins.get_mut(pin_n) {
                *dst = rec.node_id;
                pin_n += 1;
            }
        }
        if let Some(sl) = pins.get_mut(..pin_n) {
            sl.sort_unstable();
            hasher.update_id8_list(sl);
        }

        // Designated gateway peer IDs (sorted ascending).
        let mut gws = [[0u8; 8]; BENCH_GW_PEER_CAP];
        let mut gw_n = 0usize;
        for pid in self.gateway_peers.iter().flatten() {
            if let Some(dst) = gws.get_mut(gw_n) {
                *dst = *pid;
                gw_n += 1;
            }
        }
        if let Some(sl) = gws.get_mut(..gw_n) {
            sl.sort_unstable();
            hasher.update_id8_list(sl);
        }

        // KBC3 BLE bridge allow-list entries (sorted ascending by (kind, flags, id)).
        let mut ble_al = [(0u8, 0u8, [0u8; 8]); MAX_BLE_BRIDGE_ALLOWLIST];
        let mut ble_n = 0usize;
        for e in self
            .ble_bridge_allowlist
            .get(..self.ble_bridge_allow_len)
            .unwrap_or(&[])
        {
            if let Some(dst) = ble_al.get_mut(ble_n) {
                *dst = (
                    BLE_ALLOW_KIND_NODE,
                    if e.migrated_review {
                        BLE_ALLOW_FLAG_MIGRATED_REVIEW
                    } else {
                        0
                    },
                    e.id,
                );
                ble_n += 1;
            }
        }
        if let Some(sl) = ble_al.get_mut(..ble_n) {
            sl.sort_unstable();
            hasher.update_ble_allow_list(sl);
        }

        // Public 4-byte group_tags ONLY (ZERO secret key bytes!).
        let mut gids = [[0u8; 4]; BENCH_NODE_GROUP_CAP];
        let mut grp_n = 0usize;
        for idx in 0..BENCH_NODE_GROUP_CAP {
            if let Some(g) = self.node.group(idx) {
                if let Some(dst) = gids.get_mut(grp_n) {
                    *dst = *g.group_tag();
                    grp_n += 1;
                }
            }
        }
        if let Some(sl) = gids.get_mut(..grp_n) {
            sl.sort_unstable();
            hasher.update_group_id_list(sl);
        }

        // Remote mesh-admin Ed25519 public keys (sorted ascending).
        let mut admins = [[0u8; 32]; BENCH_ADMIN_CAP];
        let mut adm_n = 0usize;
        for pk in self.admin_gate.admin_pubkeys_iter() {
            if let Some(dst) = admins.get_mut(adm_n) {
                *dst = pk;
                adm_n += 1;
            }
        }
        if let Some(sl) = admins.get_mut(..adm_n) {
            sl.sort_unstable();
            hasher.update_admin_pubkeys(sl);
        }

        // Canonical public gateway bridge policy blob (`gw_pol.bin`, sorted by rule_id).
        let mut pol_buf = [0u8; MAX_GW_POLICY_BLOB_BYTES];
        let pol_len = self
            .piconet
            .policy()
            .encode_policy_blob(&mut pol_buf)
            .unwrap_or(0);
        hasher.update_gw_policy_blob(pol_buf.get(..pol_len).unwrap_or(&[]));

        hasher.finish()
    }

    /// True iff this radio has zero prior enrollment and zero persisted trust/config grants (`E4`/`R2`).
    #[must_use]
    pub fn is_factory_fresh(&self) -> bool {
        !self.enrolled_before
            && !self.role_configured
            && !self.region_configured
            && self.lora_cfg.tx_power_dbm == self.rf_power.initial_drive_dbm
            && self.node.keystore().pinned_iter().next().is_none()
            && self.gateway_peers.iter().all(Option::is_none)
            && (0..2).all(|i| self.node.group(i).is_none())
            && self.admin_gate.admin_count() == 0
            && !self.piconet.policy().is_master_enabled()
            && !self.bridge_enabled
            && !self.node.bridge_uplink_enabled()
            && self.piconet.policy().rule_count() == 0
            && !self.ble_lora_bridge_enabled
            && self.ble_bridge_allow_len == 0
            && !self.ble_uplink_enabled
            && self.ble_uplink_target_id.is_none()
            && self.configured_mesh_id.is_none()
    }

    /// True iff this radio uses persistent flash (`is_persistent() == true`) whose storage
    /// substrate is unavailable (wiped or faulted) or any `fault_mode` is latched (`W-2`).
    ///
    /// Never conflates RAM-only host tests (`!storage.is_persistent()`) with a wiped/faulted
    /// flash-backed device so trust/enrollment/lock/recovery mutations can NEVER silently succeed
    /// into volatile RAM.
    #[must_use]
    fn storage_write_blocked(&self) -> bool {
        self.fault_mode.is_some() || (self.storage.is_persistent() && !self.storage_ok)
    }

    /// Persist `data` under `key` strictly:
    /// - Fails closed (`false`) if `fault_mode` is latched or a persistent flash backend is down.
    /// - Succeeds (`true`) without writing ONLY for non-persistent RAM test backends.
    /// - Otherwise requires `self.storage.write(key, data).is_ok()`.
    fn persist_record_strict(&mut self, key: &str, data: &[u8]) -> bool {
        if self.storage_write_blocked() {
            return false;
        }
        if !self.storage_ok {
            return true;
        }
        self.storage.write(key, data).is_ok()
    }

    fn persist_ble_cfg_strict(&mut self) -> bool {
        if self.storage_write_blocked() {
            return false;
        }
        if !self.storage_ok {
            return true;
        }
        self.save_ble_cfg()
    }

    fn schedule_reboot(&mut self, now: u64, reason: RebootReason) {
        let earliest_at_ms = now.saturating_add(WIPE_AUTO_REBOOT_DELAY_MS).max(1);
        let max_at_ms = now
            .saturating_add(WIPE_REBOOT_DISPLAY_MAX_WAIT_MS)
            .max(earliest_at_ms);
        self.pending_reboot = Some(PendingReboot {
            earliest_at_ms,
            max_at_ms,
            reason,
        });
    }

    fn schedule_clean_reboot(&mut self, now: u64) {
        self.schedule_reboot(now, RebootReason::CleanFactory);
    }

    /// Latch the boot-time `WIPE INCOMPLETE` recovery state after a failed wipe auto-rebooted
    /// with the board's retention flag set. Caller MUST skip `storage.open_in_place()` so zero
    /// stale keys, bonds, or lock state can load, while keeping `RawFlash` available for the
    /// on-device 5 s recovery wipe gesture.
    pub fn latch_boot_wipe_incomplete(&mut self) {
        let now = self.clock.now_ms();
        self.storage_ok = false;
        self.region_configured = false;
        self.node.set_lora_tx_enabled(false);
        self.fault_mode = Some("WIPE INCOMPLETE");
        self.pending_reboot = None;
        self.write_headline_raw("WIPE INCOMPLETE");
        self.write_last_msg_raw("Hold 5s to finish wipe");
        let _ = writeln!(
            ConsoleWriter(&mut self.console),
            "[KESTREL FAULT] reason=wipe_incomplete mode=tx_disabled action=hold_5s_to_finish_wipe"
        );
        self.display_dirty = true;
        self.flush_display(now);
    }

    /// Abort a previously scheduled reboot if the board firmware's final pre-reset check
    /// encounters an unrecoverable hardware fault (`W-6`).
    pub fn abort_pending_reboot(&mut self) {
        self.pending_reboot = None;
        self.fault_mode = Some("FLASH HW FAULT");
        self.write_headline_raw("FLASH HW FAULT");
        self.write_last_msg_raw("If persists: support");
        self.display_dirty = true;
    }

    /// Returns `Some(reason)` once a scheduled post-wipe software reboot is due (after the
    /// bounded flush delay so `@KS WIPE_OK` / error status finishes flushing to the host AND
    /// any asynchronous display refresh painting the wipe banner completes, bounded by
    /// [`WIPE_REBOOT_DISPLAY_MAX_WAIT_MS`] so a stuck display can never stall reboot).
    #[must_use]
    pub fn reboot_requested_reason(&self) -> Option<RebootReason> {
        let pending = self.pending_reboot?;
        let now = self.clock.now_ms();
        if now < pending.earliest_at_ms {
            return None;
        }
        if (self.display_dirty || self.display_refreshing) && now < pending.max_at_ms {
            return None;
        }
        Some(pending.reason)
    }

    /// Returns `true` once any post-wipe software reboot is due.
    #[must_use]
    pub fn reboot_requested(&self) -> bool {
        self.reboot_requested_reason().is_some()
    }

    /// Returns `Some(reason)` as soon as a software reboot has been scheduled (even during the
    /// bounded flush window before [`Self::reboot_requested_reason`] fires).
    #[must_use]
    pub fn reboot_scheduled_reason(&self) -> Option<RebootReason> {
        self.pending_reboot.map(|p| p.reason)
    }

    /// Returns `true` as soon as a software reboot has been scheduled.
    #[must_use]
    pub fn reboot_scheduled(&self) -> bool {
        self.pending_reboot.is_some()
    }

    /// Returns `true` while an asynchronous flash backend is still flushing/verifying a wipe (`W-6`).
    #[must_use]
    pub fn wipe_flush_pending(&self) -> bool {
        self.pending_wipe_flush.is_some() || self.pending_admin_wipe_flush.is_some()
    }

    fn finalize_wipe_outcome(&mut self, kind: PendingWipeKind, outcome: WipeOutcome, now: u64) {
        match outcome {
            WipeOutcome::Durable => {
                self.fault_mode = Some("FACTORY RESET");
                self.schedule_clean_reboot(now);
                match kind {
                    PendingWipeKind::Companion => {
                        self.write_headline_raw("WIPE OK");
                        self.write_last_msg_raw("Rebooting clean...");
                        let _ = writeln!(ConsoleWriter(&mut self.console), "@KS WIPE_OK");
                    }
                    PendingWipeKind::Recovery => {
                        self.write_headline_raw("WIPE OK - REBOOTING");
                        self.write_last_msg_raw("Starting fresh...");
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL RECOVERY] kenc_factory_reset=ok rebooting=true"
                        );
                    }
                    #[cfg(feature = "debug-plaintext-cli")]
                    PendingWipeKind::DebugCli => {
                        self.write_headline_raw("WIPE OK");
                        self.write_last_msg_raw("Rebooting clean...");
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL FACTORY_RESET] wiped=true rebooting=true"
                        );
                    }
                }
            }
            WipeOutcome::EraseErr | WipeOutcome::NotDurable => match kind {
                PendingWipeKind::Companion => {
                    // Failed-erase ruling: auto-reboot ONCE into boot `WIPE INCOMPLETE` recovery
                    // screen (with retention flag so stale keys never load and BLE stays off) so
                    // the user can finish erasing on-device without unplugging or reflashing.
                    self.schedule_reboot(now, RebootReason::FaultRecovery);
                    self.fault_mode = Some("WIPE INCOMPLETE");
                    self.write_headline_raw("WIPE INCOMPLETE");
                    self.write_last_msg_raw("Rebooting to recovery...");
                    let tag = if outcome == WipeOutcome::NotDurable {
                        "wipe_not_durable"
                    } else {
                        "wipe_failed"
                    };
                    let _ = writeln!(ConsoleWriter(&mut self.console), "@KS ERR {}", tag);
                }
                PendingWipeKind::Recovery => {
                    // Recovery erase ALSO failed: stay halted in honest `FLASH HW FAULT` with NO
                    // auto-reboot loop and NO silent retries.
                    self.pending_reboot = None;
                    self.fault_mode = Some("FLASH HW FAULT");
                    self.write_headline_raw("FLASH HW FAULT");
                    self.write_last_msg_raw("If persists: support");
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL RECOVERY] kenc_factory_reset=err hardware_fault=true (reflash or contact support)"
                    );
                }
                #[cfg(feature = "debug-plaintext-cli")]
                PendingWipeKind::DebugCli => {
                    self.schedule_reboot(now, RebootReason::FaultRecovery);
                    self.fault_mode = Some("WIPE INCOMPLETE");
                    self.write_headline_raw("WIPE INCOMPLETE");
                    self.write_last_msg_raw("Rebooting to recovery...");
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL FACTORY_RESET] wiped=false rebooting=fault_recovery"
                    );
                }
            },
        }
        self.display_dirty = true;
        self.flush_display(now);
    }

    fn persist_companion_slots(&mut self, slots: &CompanionSlots) -> bool {
        let mut buf = [0u8; KCS1_MAX_LEN];
        let len = slots.encode(&mut buf);
        self.persist_record_strict(COMPANION_SLOTS_STORAGE_KEY, buf.get(..len).unwrap_or(&[]))
    }

    fn arm_pending_confirm(&mut self, action: PendingPhysicalConfirm, now: u64) {
        let next_seq = self.pending_confirm_seq.wrapping_add(1);
        self.pending_confirm_seq = if next_seq == 0 { 1 } else { next_seq };
        self.pending_confirm = Some(action);
        self.pending_confirm_started_ms = now.max(1);
        self.pending_confirm_hold_armed = false;
        self.pending_confirm_visible_since = None;
        self.pending_confirm_ever_drawn = None;
        self.ui_page = 0;
        // S-2: never write legacy confirm details into `last_msg`; the pure-state `UiModal`
        // is the sole source of confirm titles and 64-bit key fingerprints.
        self.write_last_msg_raw("");
        self.flush_display(now);
        if ui_modal::confirm_visible_matches(
            self.pending_confirm_seq,
            self.display.visible_confirm_seq(),
        ) {
            self.pending_confirm_visible_since = Some((self.pending_confirm_seq, now));
            self.pending_confirm_ever_drawn = Some(self.pending_confirm_seq);
        }
    }

    /// Execute full Condition 4 factory wipe across KENC storage and RAM (`E6`).
    fn execute_full_wipe(&mut self, now: u64) -> bool {
        let ok = self.storage.factory_reset().is_ok();
        self.storage_ok = false;
        self.region_configured = false;
        self.role_configured = false;
        self.enrolled_before = false;
        self.companion_locked = false;
        self.enroll_window_until_ms = 0;
        self.enrolling_started_ms = 0;
        self.recover_chal_started_ms = 0;
        self.recovery_target_until_ms = 0;
        self.bond_add_target_until_ms = 0;
        self.temp_session_target_until_ms = 0;
        self.pending_confirm = None;
        self.pending_confirm_started_ms = 0;
        self.pending_confirm_hold_armed = false;
        self.pair_sas = None;
        self.pending_xx_started_ms = 0;
        self.pairing_requested_ms = 0;
        self.pairing_tentative_since_ms = 0;
        self.companion.wipe_all_state();
        self.ble_lora_bridge_enabled = false;
        self.ble_bridge_allow_len = 0;
        self.ble_uplink_enabled = false;
        self.ble_uplink_target_id = None;
        self.configured_mesh_id = None;
        self.gateway_peers = [None; 4];
        self.bridge_enabled = false;
        self.node.clear_all_sessions();
        self.node.set_lora_tx_enabled(false);
        self.fault_mode = Some("FACTORY RESET");
        self.pending_reboot = None;
        self.pending_wipe_flush = None;
        if !ok {
            self.finalize_wipe_outcome(PendingWipeKind::Companion, WipeOutcome::EraseErr, now);
            return false;
        }
        match self.storage.factory_reset_flush_state() {
            storage::WipeFlushState::Complete => {
                self.finalize_wipe_outcome(PendingWipeKind::Companion, WipeOutcome::Durable, now);
                true
            }
            storage::WipeFlushState::Pending => {
                self.fault_mode = Some("WIPING FLASH");
                self.pending_wipe_flush = Some(PendingWipeFlush {
                    kind: PendingWipeKind::Companion,
                    deadline_ms: now.saturating_add(WIPE_FLUSH_TIMEOUT_MS),
                });
                self.write_headline_raw("WIPING FLASH...");
                self.write_last_msg_raw("Please wait...");
                self.display_dirty = true;
                self.flush_display(now);
                true
            }
            storage::WipeFlushState::Failed => {
                self.finalize_wipe_outcome(
                    PendingWipeKind::Companion,
                    WipeOutcome::NotDurable,
                    now,
                );
                false
            }
        }
    }

    /// Physically confirm an armed non-SAS action (`EnrollCommit`, `RecoverUnpair`, `BondAdd`,
    /// `BondRevoke`, `SessionAdd`, `RecoverySet`, `RecoveryClear`, `EnrollWipe`, `BondedWipe`).
    pub fn confirm_pending_action(&mut self) -> bool {
        let Some(action) = self.pending_confirm else {
            return false;
        };
        if !self.companion.local_confirm_supported() {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "@KS ERR no_safe_confirm_hw"
            );
            return false;
        }
        let now = self.clock.now_ms();
        let timeout_ms = if self.pending_confirm_hold_armed {
            COMPANION_PAIR_CONFIRM_GRACE_MS
        } else {
            COMPANION_PAIR_CONFIRM_TIMEOUT_MS
        };
        if self.pending_confirm_started_ms > 0
            && now.saturating_sub(self.pending_confirm_started_ms) >= timeout_ms
        {
            return false;
        }
        self.pending_confirm = None;
        self.pending_confirm_started_ms = 0;
        self.pending_confirm_hold_armed = false;
        self.pairing_timeout_streak = 0;

        match action {
            PendingPhysicalConfirm::EnrollCommit {
                anchor: new_r_pub_opt,
                peer_static,
            } => {
                if self.storage_write_blocked() {
                    let _ = writeln!(ConsoleWriter(&mut self.console), "@KS ERR fault_mode");
                    return false;
                }
                // Crash-safe write order (`E9`):
                // (1) recovery_anchor.bin (if 01), (2) enroll_meta.bin, (3) companion_slots.bin.
                let new_anchor = if let Some(r_pub) = new_r_pub_opt {
                    let next_epoch = self
                        .companion
                        .anchor()
                        .map_or(1, |a| a.epoch.saturating_add(1).max(1));
                    let Ok(anc) = RecoveryAnchor::new(r_pub, next_epoch, false) else {
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "@KS ERR recovery_anchor_invalid"
                        );
                        return false;
                    };
                    if !self.persist_record_strict(RECOVERY_ANCHOR_STORAGE_KEY, &anc.encode()) {
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "@KS ERR enroll_persist_failed"
                        );
                        return false;
                    }
                    Some(anc)
                } else {
                    self.companion.anchor()
                };

                let meta_bytes = EnrollMeta {
                    enrolled_before: true,
                }
                .encode();
                if !self.persist_record_strict(ENROLL_META_STORAGE_KEY, &meta_bytes) {
                    // Anchor (if written) remains intact on flash for crash-safe recovery (`E9`).
                    if let Some(anc) = new_anchor {
                        self.companion.set_anchor(Some(anc));
                    }
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "@KS ERR enroll_persist_failed"
                    );
                    return false;
                }

                let Ok(slot) =
                    CompanionSlot::new(0, u32::from(self.node.epoch()), peer_static, "primary")
                else {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "@KS ERR enroll_slot_invalid"
                    );
                    return false;
                };
                let mut next_slots = *self.companion.slots();
                if next_slots.insert(slot).is_err() || !self.persist_companion_slots(&next_slots) {
                    if let Some(anc) = new_anchor {
                        self.companion.set_anchor(Some(anc));
                    }
                    self.enrolled_before = true;
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "@KS ERR enroll_persist_failed"
                    );
                    return false;
                }

                self.companion.set_anchor(new_anchor);
                self.enrolled_before = true;
                let _ = self.companion.commit_bonded_slot(slot);
                self.enrolling_started_ms = 0;
                self.recovery_target_until_ms = 0;
                self.enroll_window_until_ms = 0;
                self.set_headline("COMPANION BONDED");
                let mut key_line = FixedStr::<24>::new();
                let _ = write!(
                    key_line,
                    "KEY {}",
                    core::str::from_utf8(&self.companion_fp_hex).unwrap_or("?")
                );
                self.set_last_msg(key_line.as_str());
                let (has_anc, ep) = match new_anchor {
                    Some(a) => (1u8, a.epoch),
                    None => (0u8, 0u32),
                };
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "@KS ENROLL_OK bonded=true anchor={} epoch={}",
                    has_anc,
                    ep
                );
                self.flush_display(now);
                true
            }
            PendingPhysicalConfirm::EnrollWipe | PendingPhysicalConfirm::BondedWipe => {
                self.execute_full_wipe(now)
            }
            PendingPhysicalConfirm::RecoverySet { new_r_pub } => {
                let next_epoch = self
                    .companion
                    .anchor()
                    .map_or(1, |a| a.epoch.saturating_add(1).max(1));
                let Ok(anc) = RecoveryAnchor::new(new_r_pub, next_epoch, false) else {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "@KS ERR recovery_anchor_invalid"
                    );
                    return false;
                };
                if !self.persist_record_strict(RECOVERY_ANCHOR_STORAGE_KEY, &anc.encode()) {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "@KS ERR recovery_persist_failed"
                    );
                    return false;
                }
                self.companion.set_anchor(Some(anc));
                self.set_headline("RECOVERY UPDATED");
                let mut msg = FixedStr::<24>::new();
                let _ = write!(msg, "Anchor epoch #{}", anc.epoch);
                self.set_last_msg(msg.as_str());
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "@KS RECOVERY_OK epoch={}",
                    anc.epoch
                );
                self.flush_display(now);
                true
            }
            PendingPhysicalConfirm::RecoveryClear => {
                if !self.persist_record_strict(RECOVERY_ANCHOR_STORAGE_KEY, &[]) {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "@KS ERR recovery_clear_failed"
                    );
                    return false;
                }
                self.companion.set_anchor(None);
                self.set_headline("RECOVERY CLEARED");
                self.set_last_msg("No recovery anchor");
                let _ = writeln!(ConsoleWriter(&mut self.console), "@KS RECOVERY_CLEARED");
                self.flush_display(now);
                true
            }
            PendingPhysicalConfirm::RecoverUnpair { new_s_pub } => {
                if self.storage_write_blocked() {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "@KS ERR recover_persist_failed"
                    );
                    return false;
                }
                // Crash-safe erase order (`E9`):
                // (1) Clear BLE bridge allow-list (`ble_cfg.bin`) FIRST; fail -> abort before unbonding!
                // (2) Write empty `KCS1` (`companion_slots.bin`) & clear RAM slots.
                // (3) Set RAM `recovery_target` (`120 s`).
                let prev_allow = self.ble_bridge_allowlist;
                let prev_allow_len = self.ble_bridge_allow_len;
                let prev_ble_bridge = self.ble_lora_bridge_enabled;
                self.ble_bridge_allow_len = 0;
                self.ble_bridge_allowlist = [BleBridgeAllowEntry::EMPTY; MAX_BLE_BRIDGE_ALLOWLIST];
                self.ble_lora_bridge_enabled = false;
                if !self.persist_ble_cfg_strict() {
                    // Roll back RAM BLE cfg; companion slots untouched!
                    self.ble_bridge_allowlist = prev_allow;
                    self.ble_bridge_allow_len = prev_allow_len;
                    self.ble_lora_bridge_enabled = prev_ble_bridge;
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "@KS ERR recover_persist_failed"
                    );
                    return false;
                }
                let empty_slots = CompanionSlots::new();
                if !self.persist_companion_slots(&empty_slots) {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "@KS ERR recover_persist_failed"
                    );
                    return false;
                }
                self.companion.clear_all_bonded_slots();
                self.pair_sas = None;
                self.pending_xx_started_ms = 0;
                self.pairing_requested_ms = 0;
                self.pairing_tentative_since_ms = 0;
                self.enrolling_started_ms = 0;
                self.companion.set_recovery_target(Some(new_s_pub));
                self.recovery_target_until_ms =
                    now.saturating_add(COMPANION_RECOVERY_TARGET_MS).max(1);
                // Keep `ENROLL_WINDOW` open for the same 120 s so the authorized recovery host can connect immediately.
                self.enroll_window_until_ms = self.recovery_target_until_ms;
                self.set_headline("RECOVER UNPAIRED");
                self.set_last_msg("Pair new companion 120s");
                let _ = writeln!(ConsoleWriter(&mut self.console), "@KS RECOVER_OK");
                self.flush_display(now);
                true
            }
            PendingPhysicalConfirm::BondAdd {
                new_s_pub,
                label,
                label_len,
            } => {
                if self.storage_write_blocked() {
                    let _ = writeln!(ConsoleWriter(&mut self.console), "@KS ERR fault_mode");
                    return false;
                }
                self.companion
                    .set_bond_add_target(Some((new_s_pub, label, label_len)));
                self.bond_add_target_until_ms =
                    now.saturating_add(COMPANION_BOND_ADD_TARGET_MS).max(1);
                self.set_headline("BOND ADD READY");
                self.set_last_msg("Connect 2nd host 120s");
                let _ = writeln!(ConsoleWriter(&mut self.console), "@KS BOND_ADD_OK");
                self.flush_display(now);
                true
            }
            PendingPhysicalConfirm::BondRevoke { slot_id } => {
                let mut next_slots = *self.companion.slots();
                if next_slots.remove_by_id(slot_id).is_none() {
                    let _ = writeln!(ConsoleWriter(&mut self.console), "@KS ERR slot_not_found");
                    return false;
                }
                if !self.persist_companion_slots(&next_slots) {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "@KS ERR revoke_persist_failed"
                    );
                    return false;
                }
                let _ = self.companion.remove_bonded_slot(slot_id);
                self.set_headline("SLOT REVOKED");
                let mut msg = FixedStr::<24>::new();
                let _ = write!(msg, "Removed slot {}", slot_id);
                self.set_last_msg(msg.as_str());
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "@KS REVOKE_OK slot={}",
                    slot_id
                );
                self.flush_display(now);
                true
            }
            PendingPhysicalConfirm::SessionAdd { temp_s_pub } => {
                if self.storage_write_blocked() {
                    let _ = writeln!(ConsoleWriter(&mut self.console), "@KS ERR fault_mode");
                    return false;
                }
                self.companion.set_temp_session_target(Some(temp_s_pub));
                self.temp_session_target_until_ms =
                    now.saturating_add(COMPANION_BOND_ADD_TARGET_MS).max(1);
                self.set_headline("TEMP SESS READY");
                self.set_last_msg("Connect temp host 120s");
                let _ = writeln!(ConsoleWriter(&mut self.console), "@KS SESSION_ADD_OK");
                self.flush_display(now);
                true
            }
            PendingPhysicalConfirm::CompanionLock => {
                if self.set_companion_locked(true, false) {
                    let _ = writeln!(ConsoleWriter(&mut self.console), "@KS COMPANION_LOCKED");
                    true
                } else {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "@KS ERR lock_persist_failed"
                    );
                    false
                }
            }
            PendingPhysicalConfirm::EnrollLockStandalone => {
                if self.set_companion_locked(true, false) {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "@KS COMPANION_LOCKED standalone=1"
                    );
                    true
                } else {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "@KS ERR lock_persist_failed"
                    );
                    false
                }
            }
        }
    }

    /// Explicitly reject an armed non-SAS physical confirm action.
    pub fn reject_pending_action(&mut self) -> bool {
        if self.pending_confirm.take().is_none() {
            return false;
        }
        let now = self.clock.now_ms();
        self.pending_confirm_started_ms = 0;
        self.pending_confirm_hold_armed = false;
        self.pairing_timeout_streak = 0;
        self.pairing_cooldown_until_ms = now.saturating_add(COMPANION_PAIR_COOLDOWN_MS);
        self.write_headline_raw("ACTION REJECTED");
        let _ = writeln!(ConsoleWriter(&mut self.console), "@KS ERR action_rejected");
        self.flush_display(now);
        true
    }

    /// Physically confirm an awaiting `Noise_XX` companion SAS pairing (or armed physical action)
    /// on-device (`KST-02`, `KA-30`, `RFC-0005 §2.3–§2.4`).
    pub fn confirm_companion_pairing(&mut self, force_replace: bool) -> bool {
        if !self.companion.has_pending_unauth() && self.pending_confirm.is_some() {
            return self.confirm_pending_action();
        }
        let now = self.clock.now_ms();
        let Some(sas) = self.companion.active_sas() else {
            return false;
        };
        // Security (PR #8): on display-equipped boards, only allow physical approval once the
        // panel has actually finished rendering this exact SAS code on the glass (also blocks
        // blind approval when an expected panel is missing/undetected or mid-refresh).
        if let Some(shown_sas) = self.display.visible_pair_sas() {
            if shown_sas != Some(sas) {
                return false;
            }
        }
        match self.companion.begin_tentative_approval(sas, force_replace) {
            CompanionReply::TentativeApproved { .. } => {
                self.pairing_requested_ms = 0;
                self.pairing_sas_visible_since = None;
                self.pairing_hold_armed = None;
                self.pairing_tentative_since_ms = now.max(1);
                // B4-F1 / A1 rev 3: transient pinning status is rendered from `DisplayState::tentative_pin`
                // (never stored as `"Awaiting CLI pin"` in `last_msg`), so `PIN_OK` / rollback clears it cleanly.
                self.write_headline_raw("PINNING...");
                self.write_last_msg_raw("");
                // Emit `@KS AUTH_OK` BEFORE display flush so slow panels never stall the host.
                let _ = writeln!(ConsoleWriter(&mut self.console), "@KS AUTH_OK");
                self.flush_display(now);
                true
            }
            CompanionReply::Error(reason) => {
                let _ = writeln!(ConsoleWriter(&mut self.console), "@KS ERR {}", reason);
                false
            }
            _ => false,
        }
    }

    /// Configure whether this board's physical input is isolated from the USB host (false for
    /// boards like Heltec Wireless Paper where CP2102 DTR drives GPIO0).
    pub fn set_local_pairing_confirm_supported(&mut self, supported: bool) {
        self.companion.set_local_confirm_supported(supported);
    }

    /// Explicitly reject and drop an awaiting `Noise_XX` companion pairing or pending action (`KA-30`).
    pub fn reject_companion_pairing(&mut self) -> bool {
        if !self.companion.has_pending_unauth() {
            return self.reject_pending_action();
        }
        let now = self.clock.now_ms();
        self.companion.reject_pending_pairing();
        self.pair_sas = None;
        self.pending_xx_started_ms = 0;
        self.pairing_requested_ms = 0;
        self.pairing_timeout_streak = 0;
        self.pairing_sas_visible_since = None;
        self.pairing_hold_armed = None;
        self.pairing_cooldown_until_ms = now.saturating_add(COMPANION_PAIR_COOLDOWN_MS);
        self.write_headline_raw("PAIRING REJECTED");
        let _ = writeln!(ConsoleWriter(&mut self.console), "@KS ERR pairing_rejected");
        self.flush_display(now);
        true
    }

    /// Context-aware handheld action button (e.g. P4 button #2):
    /// - Pending companion SAS: physically approves the waiting `Noise_XX` companion pairing (`KST-02`).
    /// - Group target: broadcasts Mode A group ping.
    /// - Selected peer without DM session: initiates `Noise_IK` handshake (`PAIR`).
    /// - Selected peer with DM session: sends directed reliable `DM_DATA` ping (`DM TX`).
    pub fn trigger_action_button(&mut self, group_ping: &str, dm_ping: &str) {
        if self.companion.has_pending_unauth() {
            let armed = self.pairing_sas_armed_on_press();
            let _ = self.confirm_companion_pairing_if_armed(armed, false);
            return;
        }
        if self.pending_confirm.is_some() {
            // S-2: Non-SAS physical confirmations MUST go through fresh-press/dwell-armed
            // `confirm_pending_action_if_armed`; never approve unconditionally here.
            return;
        }
        let now = self.clock.now_ms();
        match self.selected_peer {
            None => self.send_group_text(group_ping),
            Some(peer_id) => {
                let is_unset_sos_rescue =
                    self.active_unset_sos_rescue_peer(&peer_id, now).is_some();
                let is_active_rescue_peer = self.node.has_open_rescue_dm_session(&peer_id)
                    && self.open_sos.is_distress_active()
                    && self.open_sos.dm_window().established_responder() == Some(peer_id);
                if self.is_tx_blocked_region_unset()
                    && self.ble_target_slot_for(&peer_id, now).is_none()
                    && !is_unset_sos_rescue
                {
                    self.set_headline("SET REGION (RX)");
                    self.set_last_msg("RX-ONLY: set @KS region");
                    self.flush_display(now);
                    return;
                }
                if is_active_rescue_peer || self.node.has_dm_session(&peer_id) {
                    let _ = self.send_dm_to(peer_id, dm_ping, now);
                    self.flush_display(now);
                } else {
                    let _ = self.initiate_dm_to(peer_id, now);
                    self.flush_display(now);
                }
            }
        }
    }

    /// Single non-blocking iteration of the main event loop.
    pub fn poll(&mut self) {
        let now = self.clock.now_ms();
        // Security (KA-01): advance rolling 60-minute duty-cycle window from monotonic clock.
        self.node.tick(now);

        // Track when an unapproved SAS first became visible on-glass (used for dwell gating).
        if self.companion.has_pending_unauth() {
            if let Some(sas) = self.companion.active_sas() {
                let visible = match self.display.visible_pair_sas() {
                    None => true,
                    Some(Some(shown)) => shown == sas,
                    Some(None) => false,
                };
                if visible {
                    if !matches!(self.pairing_sas_visible_since, Some((s, _)) if s == sas) {
                        self.pairing_sas_visible_since = Some((sas, now));
                    }
                } else {
                    self.pairing_sas_visible_since = None;
                }
            }
        } else {
            self.pairing_sas_visible_since = None;
            self.pairing_hold_armed = None;
        }

        // A7: Track when the active non-SAS confirm modal first finished painting on-glass.
        if self.pending_confirm.is_some() {
            let seq = self.pending_confirm_seq;
            if ui_modal::confirm_visible_matches(seq, self.display.visible_confirm_seq()) {
                self.pending_confirm_ever_drawn = Some(seq);
                if !matches!(self.pending_confirm_visible_since, Some((s, _)) if s == seq) {
                    self.pending_confirm_visible_since = Some((seq, now));
                }
            } else {
                self.pending_confirm_visible_since = None;
            }
        } else {
            self.pending_confirm_visible_since = None;
            self.pending_confirm_ever_drawn = None;
        }

        // Machine timer (`RFC-0005 §2.2` `T_XX2_XX3`): expire any in-flight `XX2V2 -> XX3V2`
        // handshake after 10 s so an uncompleted commit-reveal handshake cannot linger.
        if self.companion.has_pending_handshake()
            && self.pending_xx_started_ms > 0
            && now.saturating_sub(self.pending_xx_started_ms) >= COMPANION_XX2_XX3_TIMEOUT_MS
        {
            let _ = self.companion.expire_pending_handshake();
            self.pending_xx_started_ms = 0;
            let _ = writeln!(ConsoleWriter(&mut self.console), "@KS ERR xx_timeout");
        }

        // Security (KA-30 / RFC-0005 §2.2 `G8`): auto-reject any unapproved pending companion
        // pairing after 90 s human confirm timeout, deferring up to 5 s grace ONLY when a press
        // that armed on this exact code before 90 s is still physically held down so a release
        // straddling 90 s completes cleanly.
        let held_same_code = self.pairing_hold_armed.is_some()
            && self.pairing_hold_armed == self.companion.active_sas();
        let effective_timeout_ms = if held_same_code {
            COMPANION_PAIR_CONFIRM_GRACE_MS
        } else {
            COMPANION_PAIR_CONFIRM_TIMEOUT_MS
        };
        if self.companion.has_pending_unauth()
            && self.pairing_requested_ms > 0
            && now.saturating_sub(self.pairing_requested_ms) >= effective_timeout_ms
        {
            self.companion.reject_pending_pairing();
            self.pair_sas = None;
            self.pending_xx_started_ms = 0;
            self.pairing_requested_ms = 0;
            self.pairing_sas_visible_since = None;
            self.pairing_hold_armed = None;
            self.pairing_timeout_streak = self.pairing_timeout_streak.saturating_add(1);
            if self.pairing_timeout_streak >= 2 {
                self.pairing_timeout_streak = 0;
                self.pairing_cooldown_until_ms = now.saturating_add(COMPANION_PAIR_COOLDOWN_MS);
                self.write_headline_raw("PAIR COOLDOWN 30S");
                self.write_last_msg_raw("Cooldown 30s");
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "@KS ERR pairing_timeout cooldown=30s"
                );
            } else {
                self.write_headline_raw("PAIRING TIMEOUT");
                let _ = writeln!(ConsoleWriter(&mut self.console), "@KS ERR pairing_timeout");
            }
            self.flush_display(now);
        }

        // Two-phase pairing rollback: if host never replied `@KS PINNED` within 10 s of
        // `@KS AUTH_OK` (e.g. CLI crashed or timed out), drop the tentative bond without
        // writing KENC flash so half-bonds can never happen.
        if self.companion.has_tentative_bond()
            && self.pairing_tentative_since_ms > 0
            && now.saturating_sub(self.pairing_tentative_since_ms)
                >= COMPANION_TENTATIVE_PIN_TIMEOUT_MS
        {
            self.companion.rollback_tentative_bond();
            self.pair_sas = None;
            self.pairing_tentative_since_ms = 0;
            self.write_headline_raw("PAIR NOT COMPLETED");
            self.write_last_msg_raw("Host pin timed out");
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "@KS ERR pairing_not_completed"
            );
            self.flush_display(now);
        }

        // PR 2b-i (`E1`, `E3`, `E7`, `E10`) timers:
        // 1. `ENROLL_WINDOW` (120 s human timer) — flush immediately on close (`A8`).
        if self.enroll_window_until_ms > 0 && now >= self.enroll_window_until_ms {
            self.enroll_window_until_ms = 0;
            self.write_headline_raw("ENROLL CLOSED");
            self.flush_display(now);
        }
        // 2. `T_RECOVER_CHAL` (15 s machine timer)
        if self.companion.has_pending_recover_chal()
            && self.recover_chal_started_ms > 0
            && now.saturating_sub(self.recover_chal_started_ms) >= COMPANION_RECOVER_CHAL_TIMEOUT_MS
        {
            let _ = self.companion.expire_pending_recover_chal();
            self.recover_chal_started_ms = 0;
            let _ = writeln!(ConsoleWriter(&mut self.console), "@KS ERR recover_timeout");
        }
        // 3. `T_RECOVERY_TARGET` (120 s human timer)
        if self.recovery_target_until_ms > 0 && now >= self.recovery_target_until_ms {
            self.recovery_target_until_ms = 0;
            self.companion.set_recovery_target(None);
        }
        // 4. `T_BOND_ADD_TARGET` (120 s human timer)
        if self.bond_add_target_until_ms > 0 && now >= self.bond_add_target_until_ms {
            self.bond_add_target_until_ms = 0;
            self.companion.set_bond_add_target(None);
        }
        // 5. Delegated `D2` `temp_session_target` (120 s human timer)
        if self.temp_session_target_until_ms > 0 && now >= self.temp_session_target_until_ms {
            self.temp_session_target_until_ms = 0;
            self.companion.set_temp_session_target(None);
        }
        // 6. `T_ENROLLING_IDLE` (600 s = 10 min human timer)
        if self.companion.is_enrolling()
            && self.enrolling_started_ms > 0
            && now.saturating_sub(self.enrolling_started_ms) >= COMPANION_ENROLLING_IDLE_MS
        {
            self.companion.end_active_session();
            self.enrolling_started_ms = 0;
            self.pair_sas = None;
            if matches!(
                self.pending_confirm,
                Some(
                    PendingPhysicalConfirm::EnrollCommit { .. }
                        | PendingPhysicalConfirm::EnrollWipe
                )
            ) {
                self.pending_confirm = None;
                self.pending_confirm_started_ms = 0;
                self.pending_confirm_hold_armed = false;
            }
            self.write_headline_raw("ENROLL TIMEOUT");
            self.write_last_msg_raw("Enrollment dropped");
            let _ = writeln!(ConsoleWriter(&mut self.console), "@KS ERR enroll_timeout");
            self.flush_display(now);
        }
        // 7. Non-SAS `PendingPhysicalConfirm` (90 s human / 95 s hold grace)
        let pending_timeout = if self.pending_confirm_hold_armed {
            COMPANION_PAIR_CONFIRM_GRACE_MS
        } else {
            COMPANION_PAIR_CONFIRM_TIMEOUT_MS
        };
        if self.pending_confirm.is_some()
            && self.pending_confirm_started_ms > 0
            && now.saturating_sub(self.pending_confirm_started_ms) >= pending_timeout
        {
            self.pending_confirm = None;
            self.pending_confirm_started_ms = 0;
            self.pending_confirm_hold_armed = false;
            self.pairing_timeout_streak = self.pairing_timeout_streak.saturating_add(1);
            if self.pairing_timeout_streak >= 2 {
                self.pairing_timeout_streak = 0;
                self.pairing_cooldown_until_ms = now.saturating_add(COMPANION_PAIR_COOLDOWN_MS);
                self.write_headline_raw("PAIR COOLDOWN 30S");
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "@KS ERR confirm_timeout cooldown=30s"
                );
            } else {
                self.write_headline_raw("CONFIRM TIMEOUT");
                let _ = writeln!(ConsoleWriter(&mut self.console), "@KS ERR confirm_timeout");
            }
            self.flush_display(now);
        }

        // A8: Trigger an immediate refresh whenever the active modal or its e-paper time bucket
        // crosses a milestone boundary (`<2m` -> `<1m` -> `<30s` -> CLOSED, `<90s` -> `<30s` -> EXPIRED).
        let modal_fp = self.current_ui_modal(now).epaper_hash_fingerprint();
        if modal_fp != self.last_modal_epaper_fp {
            self.display_dirty = true;
            self.flush_display(now);
        }

        // Update status LED: solid during RF/BLE TX/RX activity, gentle heartbeat when idle,
        // rapid warning blink if a LoRa-equipped board has radio_ready == false or a boot fault.
        let led_on = if self.fault_mode.is_some() || (!self.radio_ready && !self.ble_only) {
            (now % 240) < 120
        } else if now < self.led_activity_until_ms {
            true
        } else {
            (now % 1_500) < 90
        };
        self.led.set(led_on);

        // Periodic timer-driven Ed25519 discovery beacon (`KA-08`, `KC-08`, RFC-0004 §2.5):
        // Boot burst: #0 at `hop_start=3` (+1.5s, multi-hop join discovery), #1 at `hop_start=0`
        // (+20s, 1-hop neighbor refresh for KA-36). Steady state: 10-minute randomized `hop_start=0`
        // with one low-rate `hop_start=3` discovery heal every 3rd period (~30 min, <0.02% duty).
        // Fail-closed receive-only gate (`RFC-0004 §4`): LoRa boards suppress all automatic beacons
        // (leaving `boot_beacons_sent = 0`) until an explicit region is selected and persisted.
        if self.fault_mode.is_none()
            && ((self.radio_ready && self.region_configured)
                || (self.ble_only && self.piconet.connected_count() > 0))
            && now >= self.next_beacon_ms
        {
            let mut rbytes = [0u8; 4];
            let rval = if self.rng.fill_bytes(&mut rbytes).is_ok() {
                u32::from_le_bytes(rbytes)
            } else {
                let nid = self.node.identity().node_id();
                u32::from_le_bytes([nid[0], nid[3], nid[5], nid[7]])
            };
            let (hop_start, next_interval) = if self.boot_beacons_sent == 0 {
                self.boot_beacons_sent = 1;
                (3u8, BOOT_BURST_BEACON_INTERVAL_MS + u64::from(rval % 4_000))
            } else if self.boot_beacons_sent == 1 {
                self.boot_beacons_sent = 2;
                (0u8, PERIODIC_BEACON_INTERVAL_MS + u64::from(rval % 60_000))
            } else {
                let hops = if self.periodic_beacons_sent % 3 == 2 {
                    3u8
                } else {
                    0u8
                };
                self.periodic_beacons_sent = self.periodic_beacons_sent.wrapping_add(1);
                (hops, PERIODIC_BEACON_INTERVAL_MS + u64::from(rval % 60_000))
            };
            self.next_beacon_ms = now.saturating_add(next_interval);
            self.queue_beacon_hops(now, hop_start);
        }

        // 1. Poll SX1262 RX
        if self.radio_ready {
            let mut rx_buf = [0u8; LORA_MAX_FRAME_LEN];
            match self.radio.try_receive(&mut rx_buf) {
                Ok(Some((len, meta))) => {
                    if let Some(frame) = rx_buf.get(..len) {
                        self.handle_rx_frame(frame, meta.rssi_dbm, meta.snr_db, now);
                    }
                }
                Ok(None) => {
                    if let Ok(Some(reason)) = self.radio.poll_rx_watchdog(now) {
                        let st = self.radio.rx_watchdog_stats();
                        let total = st.restarts_floor.saturating_add(st.restarts_preamble);
                        if total <= 5 || total.is_multiple_of(16) {
                            let _ = writeln!(
                                ConsoleWriter(&mut self.console),
                                "[KESTREL RX_WATCHDOG] restart={:?} floor={} preamble={} deaf_ms={}",
                                reason,
                                st.restarts_floor,
                                st.restarts_preamble,
                                st.deaf_ms
                            );
                        }
                    }
                }
                Err(e) => {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL RADIO_ERR] rx={:?}",
                        e
                    );
                    let _ = self.radio.restart_rx_via_standby();
                }
            }
            // Single RFC-0004 §3.2 PHY RX occupancy drain across Ok(Some), Ok(None) (including
            // HeaderValid watchdog stalls), and Err(_): accounts valid RxDone (including
            // driver-rejected frames), HeaderValid|CrcErr, and HeaderErr header-floor airtime
            // while excluding own TX and BLE.
            let rx_airtime_ms = self.radio.take_rx_airtime_ms();
            if rx_airtime_ms > 0 {
                self.node.record_channel_rx_airtime_ms(rx_airtime_ms, now);
            }
        }

        // 2. Poll due reliable DM retries & exhaustions across LoRa, BLE-only, and hybrid BLE links
        // (`KA-06`, `KC-04`). Entries tagged `via_ble == true` NEVER fall back or leak onto LoRa RF!
        if self.fault_mode.is_none()
            && ((self.radio_ready && self.region_configured)
                || self.ble_only
                || self.piconet.connected_count() > 0
                || self.active_unset_sos_rf_resolution(now).is_some())
        {
            // KC-04: Record a delivery failure ONCE per genuinely exhausted DM (strictly after
            // attempt #3's ACK wait window has expired with no ACK), never on retry emission.
            // Hostile non-ACKing `SenderKeyReq` requesters are downgraded to single-shot replies
            // without triggering responder-side KC-04 DM session teardown.
            while let Some((peer_id, via_ble, is_reply, session_kind)) =
                self.node.poll_reliable_dm_exhausted_with_session_kind(now)
            {
                if is_reply {
                    let now_s = (now / 1_000).min(u64::from(u32::MAX)) as u32;
                    skd_reply_ledger_mark_unacked(&mut self.skd_reply_ledgers, peer_id, now_s);
                    continue;
                }
                if session_kind == DmSessionKind::OpenRescueInitiator {
                    self.on_rescuer_dm_exhausted(peer_id, now);
                    continue;
                }
                if session_kind == DmSessionKind::OpenRescueResponder {
                    // R-01 / A5: Exhausting a rescue DM MUST NEVER tear down a coexisting private
                    // session or trigger a private `node_id` `DM_HANDSHAKE` Msg1 on the home band!
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL WARN] sos_rescue_dm_exhausted"
                    );
                    continue;
                }
                // On a hybrid board (`!self.ble_only`), a reactive BLE-tagged DM exhausting MUST
                // NOT leak onto LoRa and MUST NOT count toward KC-04 teardown of a working LoRa
                // DM session (`ab7`). Demote the BLE fast-path ONLY when LoRa TX is actually
                // available to fall back to (`radio_ready && region_configured`); in `RX-ONLY`
                // (`!region_configured`) or `!radio_ready`, keep the verified BLE slot routable
                // so subsequent `dm` / `dm_init` / `re_pair` sends continue working over BLE
                // (`NR-DEMOTE`).
                if via_ble && !self.ble_only {
                    if self.radio_ready && self.region_configured {
                        self.piconet.demote_dm_fast_path_for(&peer_id);
                    }
                    continue;
                }
                if self.node.note_dm_delivery_failure(&peer_id) {
                    self.node.remove_dm_session(&peer_id);
                    if via_ble || self.ble_only {
                        if self.piconet.verified_count() > 0 {
                            let _ =
                                self.initiate_dm_to_via(peer_id, now.saturating_add(1_200), true);
                        }
                    } else if self.region_configured {
                        let _ = self.initiate_dm_to_via(peer_id, now.saturating_add(1_200), false);
                    }
                }
            }
            let mut retry_buf = [0u8; LORA_MAX_FRAME_LEN];
            if let Some(retry) = self.node.poll_reliable_dm_retry(now, &mut retry_buf) {
                if let Some(rf) = retry_buf.get(..retry.frame_len) {
                    if retry.is_open_rescue {
                        // A5 / R-01: Rescue DM retries ALWAYS transmit on the bound rendezvous
                        // preset (`TxClass::SosRescueDm`) on BOTH configured and unset boards,
                        // and drop cleanly if the incident or rescue session is no longer active.
                        if let Some(sos_res) =
                            self.active_sos_rescue_rf_for_peer(&retry.peer_id, now)
                        {
                            let _ = self.enqueue_open_sos_frame(
                                rf,
                                sos_res,
                                now,
                                "SOS_DM_RETRY",
                                TxClass::SosRescueDm,
                                retry.peer_id,
                            );
                        }
                    } else if retry.via_ble || self.ble_only {
                        if self.piconet.verified_count() > 0 {
                            let _ = self.enqueue_ble_tx(rf, "BLE_DM_RETRY");
                        }
                    } else if self.radio_ready && self.region_configured {
                        let tag = if retry.is_fallback_flood {
                            "DM_FLOOD_RETRY"
                        } else {
                            "DM_RETRY"
                        };
                        if retry.is_recovery_reply {
                            let now_s = (now / 1_000).min(u64::from(u32::MAX)) as u32;
                            let peer_ok = skd_reply_ledger_can_spend(
                                &self.skd_reply_ledgers,
                                retry.peer_id,
                                now_s,
                                self.node.lora_airtime_ms(rf.len()),
                                self.node.recovery_reply_peer_cap_ms(),
                                true,
                            );
                            if self.node.can_transmit_recovery_reply_airtime(rf.len()) && peer_ok {
                                let _ = self.enqueue_recovery_reply(
                                    rf,
                                    now,
                                    tag,
                                    retry.peer_id,
                                    0,
                                    true,
                                );
                            } else {
                                // Cancel the pending recovery-reply slot quietly so local reply
                                // airtime caps neither burn attempts nor falsely mark honest peers.
                                self.node.cancel_reliable_recovery_reply(&retry.peer_id);
                                let _ = skd_reply_ledger_on_cancel(
                                    &mut self.skd_reply_ledgers,
                                    retry.peer_id,
                                    None,
                                );
                            }
                        } else {
                            let _ = self.enqueue_tx(rf, now, tag);
                        }
                    }
                }
            }
        }

        // 2a. Poll KSLA v2 link-auth resend timers & 10 s unverified-slot timeouts.
        if self.fault_mode.is_none() {
            self.poll_ble_link_auth(now);
            self.poll_open_sos(now);
            self.poll_sos_group(now);
            self.poll_rescuer_state(now);
        }

        // 2b. Per-medium ordinary-traffic flash wear budget (`KC-53`, `KA-10`, `KA-22`, `KC-14`):
        // Derived from 5-year 24/7 continuous service life across two alternating KENC slots:
        // - `Nor100k` (ESP32 100k-cycle NOR): <= 4/h and <= 96/24h (<= 4.0/h vs 4.6/h ceiling)
        // - `Nvmc10k` (nRF52840 10k-cycle NVMC): <= 11/24h (~0.46/h) with 2/h burst paid back.
        if now.saturating_sub(self.replay_saves_hour_start_ms) >= 3_600_000 {
            self.replay_saves_hour_start_ms = now;
            self.replay_saves_this_hour = 0;
            self.groups_saves_hour_start_ms = now;
            self.groups_saves_this_hour = 0;
        }
        if now.saturating_sub(self.ordinary_commits_day_start_ms) >= 86_400_000 {
            self.ordinary_commits_day_start_ms = now;
            self.ordinary_commits_this_day = 0;
        }
        let max_hour = self.flash_wear_profile.max_ordinary_per_hour();
        let max_file_hour = self.flash_wear_profile.max_per_file_per_hour();
        let max_day = self.flash_wear_profile.max_ordinary_per_day();
        let debounce_ms = self.flash_wear_profile.debounce_ms();
        let ordinary_commits_this_hour = self
            .replay_saves_this_hour
            .saturating_add(self.groups_saves_this_hour);

        if self.storage_ok
            && self.fault_mode.is_none()
            && self.node.replay_needs_persist()
            && now >= self.replay_save_backoff_until_ms
        {
            let due = self.node.replay_crossed_stride()
                || now.saturating_sub(self.last_replay_save_ms) >= debounce_ms;
            let under_cap = self.replay_saves_this_hour < max_file_hour
                && ordinary_commits_this_hour < max_hour
                && self.ordinary_commits_this_day < max_day;
            if due && under_cap {
                if self.node.save_replay_table(&mut self.storage).is_ok() {
                    self.node.clear_replay_dirty();
                    self.last_replay_save_ms = now;
                    self.replay_save_fail_streak = 0;
                    self.replay_saves_this_hour = self.replay_saves_this_hour.saturating_add(1);
                    self.ordinary_commits_this_day =
                        self.ordinary_commits_this_day.saturating_add(1);
                } else {
                    // KC-14: Exponential backoff on failing flash save (never erase every poll!).
                    let shift = u32::from(self.replay_save_fail_streak.min(6));
                    let backoff = 5_000u64.saturating_mul(1u64 << shift);
                    self.replay_save_fail_streak = self.replay_save_fail_streak.saturating_add(1);
                    self.replay_save_backoff_until_ms = now.saturating_add(backoff);
                }
            }
        }

        // 2b-bis. Flush any burst-coalesced or repeat-throttled `SenderKeyInstalled` save once
        // its debounce/cooldown expires (`KC-54`, `KC-16`, `KC-102`), without waiting for the
        // 15 min / 130 min ordinary traffic debounce, while strictly honoring the separate
        // `<= 4/h` repeat cap for repeat rotations.
        if let Some(due_ms) = self.skd_deferred_save_due_ms {
            if !self.node.groups_needs_persist() {
                self.skd_deferred_save_due_ms = None;
                self.skd_burst_coalesce_pending = false;
            } else if self.storage_ok && self.fault_mode.is_none() && now >= due_ms {
                if now.saturating_sub(self.skd_saves_hour_start_ms) >= 3_600_000 {
                    self.skd_saves_hour_start_ms = now;
                    self.skd_first_saves_this_hour = 0;
                    self.skd_repeat_saves_this_hour = 0;
                    for r in &mut self.skd_peer_rates {
                        r.saves_this_hour = 0;
                    }
                }
                if self.skd_burst_coalesce_pending || self.skd_repeat_saves_this_hour < 4 {
                    if self.node.save_groups(&mut self.storage).is_ok() {
                        self.node.clear_groups_dirty();
                        self.last_groups_save_ms = now;
                        self.last_skd_save_ms = now;
                        self.groups_ever_saved = true;
                        self.skd_save_fail_streak = 0;
                        if !self.skd_burst_coalesce_pending {
                            self.skd_repeat_saves_this_hour =
                                self.skd_repeat_saves_this_hour.saturating_add(1);
                        }
                        self.skd_burst_coalesce_pending = false;
                        self.skd_deferred_save_due_ms = None;
                        if self.node.keystore_needs_persist()
                            && self.node.save_keystore(&mut self.storage).is_ok()
                        {
                            self.node.clear_keystore_dirty();
                            self.last_keystore_save_ms = now;
                        }
                    } else {
                        // KC-102: Exponential backoff on failing SKD flash save (15 s -> 30 s ->
                        // 60 s -> 120 s -> 240 s -> 480 s -> 960 s) instead of erasing every 15 s.
                        let shift = u32::from(self.skd_save_fail_streak.min(6));
                        let backoff = 15_000u64.saturating_mul(1u64 << shift);
                        self.skd_save_fail_streak = self.skd_save_fail_streak.saturating_add(1);
                        self.skd_deferred_save_due_ms = Some(now.saturating_add(backoff));
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL WARN] skd_save_failed streak={} retry_ms={}",
                            self.skd_save_fail_streak,
                            backoff
                        );
                    }
                } else {
                    self.skd_deferred_save_due_ms =
                        Some(self.skd_saves_hour_start_ms.saturating_add(3_600_000));
                }
            }
        }

        // 2b-ter. Drain rate-limited automatic Mode A sender-key recovery (`KC-98`, `KA-10`).
        if (self.radio_ready || self.ble_only) && self.fault_mode.is_none() {
            self.poll_skd_recovery(now);
        }

        // 2c. Stride & debounced `groups.bin` persistence (`KA-10`, `KC-53`, `KC-14`)
        let ordinary_commits_this_hour = self
            .replay_saves_this_hour
            .saturating_add(self.groups_saves_this_hour);
        if self.storage_ok
            && self.fault_mode.is_none()
            && self.node.groups_needs_persist()
            && now >= self.groups_save_backoff_until_ms
        {
            let stride_due = self.node.groups_crossed_stride();
            let debounce_due = !self.groups_ever_saved
                || now.saturating_sub(self.last_groups_save_ms) >= debounce_ms;
            let under_cap = self.groups_saves_this_hour < max_file_hour
                && ordinary_commits_this_hour < max_hour
                && self.ordinary_commits_this_day < max_day;
            if (stride_due || debounce_due) && under_cap {
                if self.node.save_groups(&mut self.storage).is_ok() {
                    self.node.clear_groups_dirty();
                    self.last_groups_save_ms = now;
                    self.groups_ever_saved = true;
                    self.skd_deferred_save_due_ms = None;
                    self.groups_save_fail_streak = 0;
                    self.groups_saves_this_hour = self.groups_saves_this_hour.saturating_add(1);
                    self.ordinary_commits_this_day =
                        self.ordinary_commits_this_day.saturating_add(1);
                } else {
                    let shift = u32::from(self.groups_save_fail_streak.min(6));
                    let backoff = 5_000u64.saturating_mul(1u64 << shift);
                    self.groups_save_fail_streak = self.groups_save_fail_streak.saturating_add(1);
                    self.groups_save_backoff_until_ms = now.saturating_add(backoff);
                }
            }
        }

        // 2d. Debounced protected-peer `peers.bin` persistence (`KC-09` without breaking `KA-23`):
        // Only runs when a pinned, allowlisted Mode A member, or DM peer key was newly learned.
        if self.storage_ok
            && self.fault_mode.is_none()
            && self.node.keystore_needs_persist()
            && now >= self.keystore_save_backoff_until_ms
        {
            if now.saturating_sub(self.keystore_saves_hour_start_ms) >= 3_600_000 {
                self.keystore_saves_hour_start_ms = now;
                self.keystore_saves_this_hour = 0;
            }
            if self.keystore_saves_this_hour < 4
                && now.saturating_sub(self.last_keystore_save_ms) >= 2_000
            {
                if self.node.save_keystore(&mut self.storage).is_ok() {
                    self.node.clear_keystore_dirty();
                    self.last_keystore_save_ms = now;
                    self.keystore_save_fail_streak = 0;
                    self.keystore_saves_this_hour = self.keystore_saves_this_hour.saturating_add(1);
                } else {
                    let shift = u32::from(self.keystore_save_fail_streak.min(6));
                    let backoff = 5_000u64.saturating_mul(1u64 << shift);
                    self.keystore_save_fail_streak =
                        self.keystore_save_fail_streak.saturating_add(1);
                    self.keystore_save_backoff_until_ms = now.saturating_add(backoff);
                }
            }
        }

        // 2e. Flush deferred `off_branding` preference write once a rolling 1-hour slot opens.
        if self.off_branding_dirty
            && self.storage_ok
            && self.fault_mode.is_none()
            && self.off_branding_attempts_in_last_hour(now)
                < usize::from(OFF_BRANDING_MAX_SAVES_PER_HOUR)
        {
            self.record_off_branding_attempt(now);
            if self.save_ui_prefs() {
                self.off_branding_dirty = false;
            }
        }

        // 3. Drain scheduled TX queue
        self.drain_tx_queue(now);

        // 3b. R-07 Part 2: duty-cycled RX-only rendezvous listen-scan when home != rendezvous
        //     (runs after `drain_tx_queue` so due home beacons/DMs drain first without double-retune;
        //     complete no-op on US915 / AU915 / EU868_G3 / BENCH where home == rendezvous).
        self.poll_rendezvous_scan(now);

        // W-6: Resolve any in-flight asynchronous physical flash wipe BEFORE emitting `WIPE_OK`
        // or scheduling a clean reboot (nRF52840 MPSL timeslot flash).
        if let Some(pw) = self.pending_wipe_flush {
            match self.storage.factory_reset_flush_state() {
                storage::WipeFlushState::Complete => {
                    self.pending_wipe_flush = None;
                    self.finalize_wipe_outcome(pw.kind, WipeOutcome::Durable, now);
                }
                storage::WipeFlushState::Failed => {
                    self.pending_wipe_flush = None;
                    self.finalize_wipe_outcome(pw.kind, WipeOutcome::NotDurable, now);
                }
                storage::WipeFlushState::Pending => {
                    if now >= pw.deadline_ms {
                        self.pending_wipe_flush = None;
                        self.finalize_wipe_outcome(pw.kind, WipeOutcome::NotDurable, now);
                    }
                }
            }
        }
        if let Some((admin_id, flush_deadline)) = self.pending_admin_wipe_flush {
            match self.storage.factory_reset_flush_state() {
                storage::WipeFlushState::Complete => {
                    self.pending_admin_wipe_flush = None;
                    self.pending_factory_reset_erased = true;
                    self.pending_factory_reset_halt_ms = Some(now.saturating_add(4_000));
                    self.send_dm_reply_delayed(
                        admin_id,
                        "ADMIN_OK factory_reset_erased",
                        now.saturating_add(400),
                        now,
                    );
                    self.set_headline("FACTORY RESETTING");
                    self.set_last_msg("Sending admin ack");
                }
                storage::WipeFlushState::Failed => {
                    self.pending_admin_wipe_flush = None;
                    self.pending_factory_reset_erased = false;
                    self.pending_factory_reset_halt_ms = Some(now.saturating_add(4_000));
                    self.send_dm_reply_delayed(
                        admin_id,
                        "ADMIN_ERR factory_reset_failed",
                        now.saturating_add(400),
                        now,
                    );
                    self.set_headline("FACTORY RESET ERR");
                    self.set_last_msg("Halting - reboot");
                }
                storage::WipeFlushState::Pending => {
                    if now >= flush_deadline {
                        self.pending_admin_wipe_flush = None;
                        self.pending_factory_reset_erased = false;
                        self.pending_factory_reset_halt_ms = Some(now.saturating_add(4_000));
                        self.send_dm_reply_delayed(
                            admin_id,
                            "ADMIN_ERR factory_reset_failed",
                            now.saturating_add(400),
                            now,
                        );
                        self.set_headline("FACTORY RESET ERR");
                        self.set_last_msg("Halting - reboot");
                    }
                }
            }
        }

        // KC-24: Once an admin `FactoryReset` has transmitted its ACK + `ADMIN_OK` reply
        // (or the short flush deadline expires), zeroize RAM sessions/groups and latch fault mode.
        if let Some(halt_deadline) = self.pending_factory_reset_halt_ms {
            let tx_empty = self.tx_queue.iter().all(|s| !s.used);
            if tx_empty || now >= halt_deadline {
                let erased = self.pending_factory_reset_erased
                    && self.storage.factory_reset_flush_state()
                        == storage::WipeFlushState::Complete;
                self.pending_factory_reset_halt_ms = None;
                self.pending_factory_reset_erased = false;
                self.node.clear_all_sessions();
                self.companion.wipe_all_state();
                self.enrolled_before = false;
                self.companion_locked = false;
                self.role_configured = false;
                self.gateway_peers = [None; 4];
                self.storage_ok = false;
                self.region_configured = false;
                self.node.set_lora_tx_enabled(false);
                self.fault_mode = Some("FACTORY RESET");
                if erased {
                    self.schedule_clean_reboot(now);
                    self.write_headline_raw("WIPE OK");
                    self.write_last_msg_raw("Rebooting clean...");
                } else {
                    self.schedule_reboot(now, RebootReason::FaultRecovery);
                    self.fault_mode = Some("WIPE INCOMPLETE");
                    self.write_headline_raw("WIPE INCOMPLETE");
                    self.write_last_msg_raw("Rebooting to recovery...");
                }
                self.display_dirty = true;
                self.flush_display(now);
            }
        }

        // 3. Poll serial console input
        while let Some(b) = self.console.try_read_byte() {
            if b == b'\r' || b == b'\n' {
                if self.cmd_len > 0 {
                    let mut line_copy = [0u8; CMD_BUF_LEN];
                    let n = self.cmd_len;
                    if let (Some(src), Some(dst)) = (self.cmd_buf.get(..n), line_copy.get_mut(..n))
                    {
                        dst.copy_from_slice(src);
                    }
                    self.cmd_len = 0;
                    if let Ok(line) = core::str::from_utf8(line_copy.get(..n).unwrap_or(&[])) {
                        self.handle_command(line.trim(), now);
                    }
                }
            } else if self.cmd_len < CMD_BUF_LEN {
                if let Some(slot) = self.cmd_buf.get_mut(self.cmd_len) {
                    *slot = b;
                    self.cmd_len += 1;
                }
            }
        }

        // 4. Refresh attached OLED/TFT display when state changes or local clock minute ticks
        if self.pending_reboot.is_none() {
            if let Some((dt, _)) = self.geotz.local_datetime(now) {
                if self.last_clock_minute != Some(dt.minute) {
                    self.last_clock_minute = Some(dt.minute);
                    self.display_dirty = true;
                }
            }
        }
        let display_retry_ms = if self.pending_reboot.is_some() {
            50
        } else {
            150
        };
        if self.display_dirty && now.saturating_sub(self.last_display_ms) >= display_retry_ms {
            self.flush_display(now);
        }
        // Always tick display refresh completion (e.g. prompt e-paper HV charge-pump POF on
        // JD79656 as soon as BUSY releases) even when `display_dirty` is false on a quiet screen,
        // and cache the result so `reboot_requested_reason()` waits cleanly for wipe-banner draws.
        self.display_refreshing = self.display.is_refreshing();
    }

    fn enqueue_tx(&mut self, frame: &[u8], send_at_ms: u64, tag: &'static str) -> bool {
        let class = if tag == "RELAY" || tag == "RELAY_LOCAL" || tag == "RELAY_DIRECTED" {
            TxClass::Relay
        } else {
            TxClass::Local
        };
        self.enqueue_tx_class(frame, send_at_ms, tag, class)
    }

    fn enqueue_relay_tx(
        &mut self,
        frame: &[u8],
        send_at_ms: u64,
        tag: &'static str,
        relay_grant: RelayGrant,
    ) -> bool {
        let queued = self.enqueue_tx_inner(
            frame,
            send_at_ms,
            tag,
            TxClass::Relay,
            [0u8; 8],
            0,
            false,
            SOS_TARGET_NONE,
            relay_grant,
        );
        if !queued {
            let _ = self.node.rollback_relay_grant(frame, relay_grant);
        }
        queued
    }

    fn enqueue_bridge_tx(&mut self, frame: &[u8], send_at_ms: u64) -> bool {
        self.enqueue_tx_class(frame, send_at_ms, "BLE_BRIDGE", TxClass::Bridge)
    }

    fn enqueue_tx_class(
        &mut self,
        frame: &[u8],
        send_at_ms: u64,
        tag: &'static str,
        tx_class: TxClass,
    ) -> bool {
        self.enqueue_tx_inner(
            frame,
            send_at_ms,
            tag,
            tx_class,
            [0u8; 8],
            0,
            false,
            SOS_TARGET_NONE,
            RelayGrant::None,
        )
    }

    fn enqueue_recovery_reply(
        &mut self,
        frame: &[u8],
        send_at_ms: u64,
        tag: &'static str,
        dst_peer_id: [u8; 8],
        reply_group_idx: u8,
        reply_want_ack: bool,
    ) -> bool {
        self.enqueue_tx_inner(
            frame,
            send_at_ms,
            tag,
            TxClass::RecoveryReply,
            dst_peer_id,
            reply_group_idx,
            reply_want_ack,
            SOS_TARGET_NONE,
            RelayGrant::None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn enqueue_tx_inner(
        &mut self,
        frame: &[u8],
        send_at_ms: u64,
        tag: &'static str,
        tx_class: TxClass,
        dst_peer_id: [u8; 8],
        reply_group_idx: u8,
        reply_want_ack: bool,
        sos_target: u8,
        relay_grant: RelayGrant,
    ) -> bool {
        if self.fault_mode.is_some()
            || (self.is_tx_blocked_region_unset() && !tx_class.is_sos_any())
            || frame.is_empty()
            || frame.len() > LORA_MAX_FRAME_LEN
        {
            return false;
        }
        let is_local = tx_class.is_local();
        // RFC-0006 §2.3: Mirror locally-originated encrypted frames onto connected BLE piconet
        // peers immediately at enqueue time so LoRa CAD deferrals, SPI faults, or regional LoRa
        // duty limits never starve nearby BLE peers (and CAD retries never duplicate BLE frames).
        if is_local && !self.ble_only && self.piconet.connected_count() > 0 {
            let _ = self.enqueue_ble_tx(frame, tag);
        }
        // RFC-0004 §3.2 (`KA-07`, `KA-24`): Reserve `RESERVED_LOCAL_TX` (4) of `MAX_PENDING_TX` (16)
        // slots exclusively for locally originated TX; relays/bridges may use at most 12 slots and
        // can never evict a local packet.
        if !is_local {
            let relay_used = self
                .tx_queue
                .iter()
                .filter(|s| s.used && !s.tx_class.is_local())
                .count();
            if relay_used >= MAX_PENDING_TX - RESERVED_LOCAL_TX {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL WARN] tx_queue_relay_cap dropped={}",
                    tag
                );
                return false;
            }
        }
        // `SA-R02` (`A4 = QS`): Supersede any older queued own `DISTRESS` (`SOS_TX` / `SOS_KEY`)
        // before slot allocation so only the newest own build waits (rolling back any held grant;
        // never superseding relayed `DISTRESS`, `SOS_CANCEL`, `SOS_INTERR`, or rescue DMs).
        if is_own_distress_qs_slot(tx_class, tag) {
            for slot in &mut self.tx_queue {
                if slot.used && qs_supersedes_slot(tx_class, tag, slot.tx_class, slot.tag) {
                    let old_tag = slot.tag;
                    let old_retries = slot.cad_retries;
                    if slot.relay_grant != RelayGrant::None {
                        if let Some(old_frame) = slot.buf.get(..slot.len) {
                            let _ = self.node.rollback_relay_grant(old_frame, slot.relay_grant);
                        }
                    }
                    *slot = PendingTx::empty();
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL OPEN] sos_qs_superseded old_tag={} new_tag={} cad_retries={}",
                        old_tag,
                        tag,
                        old_retries
                    );
                }
            }
        }
        for slot in &mut self.tx_queue {
            if !slot.used {
                slot.used = true;
                slot.tx_class = tx_class;
                slot.cad_retries = 0;
                slot.reply_group_idx = reply_group_idx;
                slot.reply_want_ack = reply_want_ack;
                slot.sos_target = sos_target;
                slot.dst_peer_id = dst_peer_id;
                slot.send_at_ms = send_at_ms;
                slot.len = frame.len();
                slot.tag = tag;
                slot.relay_grant = relay_grant;
                if let Some(dst) = slot.buf.get_mut(..frame.len()) {
                    dst.copy_from_slice(frame);
                }
                return true;
            }
        }
        // Local TX may preempt the oldest queued relay slot when the queue is full.
        // RFC-0004 §3.2 / §4.0a (`F-13`): `TxClass::SosEmergency` (DISTRESS family) ranks strictly
        // first even within the local reserve and may preempt any non-`SosEmergency` slot (including
        // `SosRescueDm` or ordinary `Local`) so rescue DM frames can NEVER displace `DISTRESS`.
        if is_local {
            let mut victim_idx: Option<usize> = None;
            let mut latest_at = 0u64;
            for (i, slot) in self.tx_queue.iter().enumerate() {
                if slot.used && !slot.tx_class.is_local() && slot.send_at_ms >= latest_at {
                    latest_at = slot.send_at_ms;
                    victim_idx = Some(i);
                }
            }
            if victim_idx.is_none() && tx_class.is_sos_emergency() {
                latest_at = 0;
                for (i, slot) in self.tx_queue.iter().enumerate() {
                    if slot.used
                        && !slot.tx_class.is_sos_emergency()
                        && slot.send_at_ms >= latest_at
                    {
                        latest_at = slot.send_at_ms;
                        victim_idx = Some(i);
                    }
                }
            }
            if let Some(vi) = victim_idx {
                let mut victim_copy = [0u8; LORA_MAX_FRAME_LEN];
                let mut victim_len = 0usize;
                let mut victim_grant = RelayGrant::None;
                if let Some(slot) = self.tx_queue.get_mut(vi) {
                    if slot.relay_grant != RelayGrant::None {
                        victim_len = slot.len;
                        victim_grant = slot.relay_grant;
                        if let (Some(src), Some(dst)) = (
                            slot.buf.get(..victim_len),
                            victim_copy.get_mut(..victim_len),
                        ) {
                            dst.copy_from_slice(src);
                        }
                    }
                    slot.used = true;
                    slot.tx_class = tx_class;
                    slot.cad_retries = 0;
                    slot.reply_group_idx = reply_group_idx;
                    slot.reply_want_ack = reply_want_ack;
                    slot.sos_target = sos_target;
                    slot.dst_peer_id = dst_peer_id;
                    slot.send_at_ms = send_at_ms;
                    slot.len = frame.len();
                    slot.tag = tag;
                    slot.relay_grant = relay_grant;
                    if let Some(dst) = slot.buf.get_mut(..frame.len()) {
                        dst.copy_from_slice(frame);
                    }
                    if let Some(vf) = victim_copy.get(..victim_len) {
                        if victim_grant != RelayGrant::None {
                            let _ = self.node.rollback_relay_grant(vf, victim_grant);
                        }
                    }
                    return true;
                }
            }
        }
        let _ = writeln!(
            ConsoleWriter(&mut self.console),
            "[KESTREL WARN] tx_queue_full dropped={}",
            tag
        );
        false
    }

    fn drain_tx_queue(&mut self, now: u64) {
        if self.fault_mode.is_some() || (!self.ble_only && !self.radio_ready) {
            return;
        }
        // RFC-0004 §4.0 / §4.0a defense-in-depth:
        // When `region_configured == false` on a LoRa board, ALL ordinary frames (`Local`,
        // `Relay`, `Bridge`, `Recovery`, `RecoveryReply`) remain 100% receive-only blocked.
        // ONLY `TxClass::SosEmergency` frames from an active SOS incident / pending cancel with a
        // resolved §4.0a rendezvous preset may drain on LoRa!
        let sos_assumed_rf_ok = !self.ble_only
            && !self.region_configured
            && (self.open_sos.is_distress_active()
                || self.open_sos.has_pending_cancel()
                || self.cancel_rf_target.is_some());
        if !self.ble_only && !self.region_configured && !sos_assumed_rf_ok {
            return;
        }
        // Review #2 & Follow-up #2: Never preempt an active RX-only rendezvous listen-scan for an
        // ordinary home TX while SX1262 is mid-frame receiving on rendezvous (bounded 1.4 s cap),
        // or during an anti-starvation forced scan window (`RENDEZVOUS_SCAN_FORCED`, <= window_ms).
        let defer_home_for_rdv_rx = self.is_rendezvous_scan_active()
            && !self.ble_only
            && (self.rendezvous_scan_state == RENDEZVOUS_SCAN_FORCED
                || (now
                    < self
                        .rendezvous_scan_until_ms
                        .saturating_add(RENDEZVOUS_SCAN_RX_DEFER_MAX_MS)
                    && self.radio.is_rx_active()));
        let victim_stay =
            self.open_sos.is_distress_active() && self.sos_group.is_victim_on_rendezvous_stay();
        let r4_rx_only = self.sos_group.is_r4_listen_active();
        let allow_non_sos = (self.ble_only || self.region_configured)
            && !self.rescue_attempt.rf_stay_off_home
            && !defer_home_for_rdv_rx
            && !victim_stay
            && !r4_rx_only;
        let allow_sos = !self.sos_group.is_announcing_off_home()
            && !self.sos_group.is_hb_listen_off_home()
            && !r4_rx_only;
        let ready_idx = select_ready_tx_slot_opts(&self.tx_queue, now, allow_non_sos, allow_sos);
        if let Some(idx) = ready_idx {
            let mut copy = [0u8; LORA_MAX_FRAME_LEN];
            let (
                len,
                tag,
                tx_class,
                cad_retries,
                dst_peer_id,
                reply_group_idx,
                reply_want_ack,
                sos_target,
                relay_grant,
            ) = if let Some(slot) = self.tx_queue.get_mut(idx) {
                let len = slot.len;
                let tag = slot.tag;
                let tx_class = slot.tx_class;
                let cad_retries = slot.cad_retries;
                let dst_peer_id = slot.dst_peer_id;
                let reply_group_idx = slot.reply_group_idx;
                let reply_want_ack = slot.reply_want_ack;
                let sos_target = slot.sos_target;
                let relay_grant = slot.relay_grant;
                if let (Some(src), Some(dst)) = (slot.buf.get(..len), copy.get_mut(..len)) {
                    dst.copy_from_slice(src);
                }
                slot.used = false;
                slot.sos_target = SOS_TARGET_NONE;
                slot.relay_grant = RelayGrant::None;
                (
                    len,
                    tag,
                    tx_class,
                    cad_retries,
                    dst_peer_id,
                    reply_group_idx,
                    reply_want_ack,
                    sos_target,
                    relay_grant,
                )
            } else {
                return;
            };
            let is_local = tx_class.is_local();
            let is_bridge = tx_class.is_bridge();
            if let Some(frame) = copy.get(..len) {
                if self.ble_only {
                    if self.piconet.connected_count() > 0 && self.enqueue_ble_tx(frame, tag) {
                        self.led.set(true);
                        self.led_activity_until_ms = self.clock.now_ms().saturating_add(220);
                        self.display_dirty = true;
                    }
                    return;
                }
                // F-11 / F-09 / A5 (R-03) / RFC-0004 §4.0a: Every SOS / rescue slot carries its
                // exact bound rendezvous target (`sos_target`). Check dwell and the rendezvous
                // preset's own hourly duty ledger BEFORE retuning the radio, retune fail-closed
                // right before transmit, charge ONLY the rendezvous ledger (never the home limit),
                // and for configured-region nodes return immediately to the home preset afterwards
                // so beacons, group traffic, and ordinary DMs NEVER move off the home preset.
                let sos_slot_preset = if tx_class.is_sos_any() || sos_target != SOS_TARGET_NONE {
                    let Some(preset) = decode_sos_preset(sos_target) else {
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL WARN] sos_slot_missing_preset dropped={}",
                            tag
                        );
                        return;
                    };
                    Some(preset)
                } else {
                    None
                };
                let sos_airtime_ms = if let Some(preset) = sos_slot_preset {
                    u64::from(
                        kestrel_core::routing::lora_airtime_ms(
                            frame.len(),
                            preset.spreading_factor,
                            preset.bandwidth_khz,
                            preset.coding_rate_denom,
                            preset.preamble_syms,
                        )
                        .unwrap_or(1)
                        .max(1),
                    )
                } else {
                    0
                };
                let dwell_ok = if let Some(preset) = sos_slot_preset {
                    preset.max_dwell_ms == 0 || sos_airtime_ms <= u64::from(preset.max_dwell_ms)
                } else {
                    self.region
                        .allows_frame_dwell(frame.len(), self.lora_cfg.preamble_syms)
                };
                if !dwell_ok {
                    if tx_class.is_recovery_reply() && reply_want_ack {
                        let match_g = (tag == "SKD_DM").then_some(reply_group_idx);
                        if skd_reply_ledger_on_cancel(
                            &mut self.skd_reply_ledgers,
                            dst_peer_id,
                            match_g,
                        ) {
                            self.node.cancel_reliable_recovery_reply(&dst_peer_id);
                        }
                    }
                    let _ = self.node.rollback_relay_grant(frame, relay_grant);
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL WARN] region_dwell_exceeded region={} tag={} len={}",
                        self.region.code,
                        tag,
                        frame.len()
                    );
                    return;
                }
                if tx_class.is_recovery_reply() {
                    let now_s = (now / 1_000).min(u64::from(u32::MAX)) as u32;
                    let peer_ok = skd_reply_ledger_can_spend(
                        &self.skd_reply_ledgers,
                        dst_peer_id,
                        now_s,
                        self.node.lora_airtime_ms(frame.len()),
                        self.node.recovery_reply_peer_cap_ms(),
                        reply_want_ack,
                    );
                    if !self.node.can_transmit_recovery_reply_airtime(frame.len()) || !peer_ok {
                        // Cancel only the matching in-flight reliable recovery-reply slot quietly
                        // on TX-time refusal so a refused single-shot copy for another group never
                        // cancels an unrelated in-flight reliable reply, and CAD-deferred copies
                        // refused by local reply caps never falsely mark honest requesters.
                        if reply_want_ack {
                            let match_g = (tag == "SKD_DM").then_some(reply_group_idx);
                            if skd_reply_ledger_on_cancel(
                                &mut self.skd_reply_ledgers,
                                dst_peer_id,
                                match_g,
                            ) {
                                self.node.cancel_reliable_recovery_reply(&dst_peer_id);
                            }
                        }
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL WARN] duty_cycle_recovery_reply_cap tag={} len={}",
                            tag,
                            frame.len()
                        );
                        return;
                    }
                } else if tx_class.is_recovery()
                    && !self.node.can_transmit_recovery_airtime(frame.len())
                {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL WARN] duty_cycle_recovery_cap tag={} len={}",
                        tag,
                        frame.len()
                    );
                    return;
                }
                let budget_ok = if let Some(preset) = sos_slot_preset {
                    // RFC-0004 §4.0a (`F-10`) & A5 (`R-03`): ALL SOS rendezvous TX (configured
                    // AND pre-region) are gated under the rolling 60-minute rendezvous ledger.
                    // When configured home shares the same physical sub-band (`EU868_G3` home),
                    // combined `home + rendezvous` spend is capped at the sub-band's regulatory
                    // ceiling so ordinary + SOS can NEVER reach 20% on a 10% band. Rescue DM
                    // frames (`SosRescueDm`) cap at 80% so `DISTRESS` / `DISTRESS_CANCEL` always
                    // keep a 20% reserved floor.
                    self.tick_sos_rendezvous_ledger(now);
                    let permille = preset.max_hourly_duty_permille;
                    let cap_ms = if permille == 0 {
                        3_600_000u64
                    } else {
                        u64::from(permille) * 3_600
                    };
                    let effective_cap = if !tx_class.is_sos_emergency() {
                        (cap_ms.saturating_mul(80)) / 100
                    } else {
                        cap_ms
                    };
                    let same_band_as_home =
                        self.region_configured && self.region.frequency_hz == preset.frequency_hz;
                    let used_ms = if same_band_as_home {
                        self.sos_rendezvous_used_ms()
                            .saturating_add(u64::from(self.node.duty_cycle().total_tx_ms()))
                    } else {
                        self.sos_rendezvous_used_ms()
                    };
                    used_ms.saturating_add(sos_airtime_ms) <= effective_cap
                } else {
                    let base_ok = if is_bridge {
                        self.node.can_transmit_ble_bridge_airtime(frame.len())
                    } else {
                        self.node.can_transmit_airtime(frame.len(), is_local)
                    };
                    if base_ok
                        && self.region_configured
                        && self.region.frequency_hz == self.region.sos_rendezvous().frequency_hz
                    {
                        // Same-band guard (`EU868_G3` home): ordinary TX must also respect prior
                        // rendezvous SOS spend inside the rolling 60-minute window (and leave the
                        // 20% DISTRESS floor untouched while SOS is active).
                        self.tick_sos_rendezvous_ledger(now);
                        let cap_ms = if self.region.max_hourly_duty_permille == 0 {
                            3_600_000u64
                        } else {
                            u64::from(self.region.max_hourly_duty_permille) * 3_600
                        };
                        let ord_cap = if self.open_sos.is_distress_active() {
                            (cap_ms.saturating_mul(80)) / 100
                        } else {
                            cap_ms
                        };
                        let combined = u64::from(self.node.duty_cycle().total_tx_ms())
                            .saturating_add(self.sos_rendezvous_used_ms())
                            .saturating_add(u64::from(self.node.lora_airtime_ms(frame.len())));
                        combined <= ord_cap
                    } else {
                        base_ok
                    }
                };
                if !budget_ok {
                    if is_bridge {
                        self.ble_bridge_dropped_duty =
                            self.ble_bridge_dropped_duty.saturating_add(1);
                        self.display_dirty = true;
                        let (used_ms, cap_ms) = self.node.ble_bridge_budget_ms();
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL BLE_BRIDGE] drop=duty_subbudget_exhausted used_ms={} cap_ms={} drops_duty={}",
                            used_ms,
                            cap_ms,
                            self.ble_bridge_dropped_duty
                        );
                    } else if tx_class.is_recovery_reply() && reply_want_ack {
                        let match_g = (tag == "SKD_DM").then_some(reply_group_idx);
                        if skd_reply_ledger_on_cancel(
                            &mut self.skd_reply_ledgers,
                            dst_peer_id,
                            match_g,
                        ) {
                            self.node.cancel_reliable_recovery_reply(&dst_peer_id);
                        }
                    }
                    let _ = self.node.rollback_relay_grant(frame, relay_grant);
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL WARN] duty_cycle_exceeded tag={} len={}",
                        tag,
                        frame.len()
                    );
                    return;
                }
                // A5 (`R-03`), DE-01 v1.5 §2.3 & DE-08 Option B (`R-07 v2.1 §3.2`): Save home
                // preset before per-slot SOS retune when region is configured AND NOT on an active
                // off-home stay (rescuer Choice 2 stay OR victim DE-08 Option B stay).
                let stay_off_home = self.rescue_attempt.rf_stay_off_home
                    || (self.open_sos.is_distress_active()
                        && self.sos_group.is_victim_on_rendezvous_stay());
                let home_restore_cfg = if let Some(preset) = sos_slot_preset {
                    let saved_home = if self.region_configured
                        && !stay_off_home
                        && !self.is_rendezvous_scan_active()
                    {
                        Some(self.lora_cfg)
                    } else {
                        None
                    };
                    let retune_ok = if tx_class.is_sos_any() {
                        self.ensure_sos_rendezvous_configured(preset)
                    } else {
                        // R-07 Part 2 / R2 off-home relay: preserve operator's home TX drive
                        // (clamped <= preset max) rather than auto-boosting relays to full power.
                        let home_drive = self
                            .pre_sos_lora_restore
                            .map_or(self.lora_cfg.tx_power_dbm, |(p, _)| p);
                        self.ensure_sos_rendezvous_configured_capped_drive(preset, Some(home_drive))
                    };
                    if !retune_ok {
                        let _ = self.node.rollback_relay_grant(frame, relay_grant);
                        return;
                    }
                    saved_home
                } else {
                    if self.is_rendezvous_scan_active() {
                        // Preempt RX-only rendezvous listen-scan fail-closed before home TX so
                        // ordinary traffic never leaks onto 869.525 MHz and incurs zero delay.
                        self.exit_rendezvous_scan(now);
                        if !self.radio_ready {
                            let _ = self.node.rollback_relay_grant(frame, relay_grant);
                            return;
                        }
                    }
                    None
                };
                self.led.set(true);
                let is_own_distress_qs = is_own_distress_qs_slot(tx_class, tag);
                match self.radio.transmit(frame) {
                    Ok(()) => {
                        // Security (KA-01, KA-41, A5/R-03): record actual TX airtime on TX-done for
                        // EVERY RF transmission; rendezvous SOS TX charges ONLY the rendezvous
                        // preset's ledger (never the home preset's duty tracker).
                        if is_bridge {
                            self.node.record_ble_bridge_tx_airtime(frame.len());
                        } else if sos_slot_preset.is_some() {
                            self.record_sos_rendezvous_tx_ms(now, sos_airtime_ms);
                        } else {
                            // Review #1: Hold off entering off-home listen-scan after home TX that
                            // may elicit a reply (`ACK_RECEIPT`, `DM_HS_MSG2`, `SKD_DM`); one-way
                            // periodic `BEACON` broadcasts expect no reply.
                            if !tag.starts_with("BEACON") && !tag.starts_with("BOOT_BEACON") {
                                self.last_home_tx_ms = now;
                            }
                            self.node.record_tx_airtime(frame.len());
                            if tx_class.is_recovery_reply() {
                                self.node.record_recovery_reply_tx_airtime(frame.len());
                                let now_s = (now / 1_000).min(u64::from(u32::MAX)) as u32;
                                let air = self.node.lora_airtime_ms(frame.len());
                                let (ep, sq) = FrameHeader::decode(frame, LORA_MAX_FRAME_LEN)
                                    .map_or((0, 0), |h| (h.epoch, h.seq));
                                skd_reply_ledger_record_tx(
                                    &mut self.skd_reply_ledgers,
                                    dst_peer_id,
                                    reply_group_idx,
                                    ep,
                                    sq,
                                    now_s,
                                    air,
                                    reply_want_ack,
                                    tag == "SKD_DM",
                                );
                            } else if tx_class.is_recovery() {
                                self.node.record_recovery_tx_airtime(frame.len());
                            }
                        }
                        self.led_activity_until_ms = self.clock.now_ms().saturating_add(220);
                        if tag == "RELAY" || tag == "RELAY_DIRECTED" {
                            self.relay_count = self.relay_count.saturating_add(1);
                            self.set_headline("BLIND RELAY TX");
                        } else if tag == "RELAY_LOCAL" || tag == "BLE_BRIDGE" {
                            self.relay_count = self.relay_count.saturating_add(1);
                            self.display_dirty = true;
                        } else {
                            self.display_dirty = true;
                        }
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL TX] tag={} len={} tx_total={}",
                            tag,
                            len,
                            self.radio.tx_count()
                        );
                    }
                    Err(RadioError::ChannelBusy)
                        if cad_retries < MAX_CAD_DEFERRALS || is_own_distress_qs =>
                    {
                        let mut rb = [0u8; 2];
                        let jitter = if self.rng.fill_bytes(&mut rb).is_ok() {
                            u64::from(u16::from_le_bytes(rb) % 240)
                        } else {
                            80
                        };
                        let defer_ms = cad_defer_ms(cad_retries, jitter);
                        if let Some(slot) = self.tx_queue.get_mut(idx) {
                            slot.used = true;
                            slot.tx_class = tx_class;
                            slot.cad_retries = cad_retries.saturating_add(1);
                            slot.reply_group_idx = reply_group_idx;
                            slot.reply_want_ack = reply_want_ack;
                            slot.sos_target = sos_target;
                            slot.dst_peer_id = dst_peer_id;
                            slot.send_at_ms = now.saturating_add(defer_ms);
                            slot.len = len;
                            slot.tag = tag;
                            slot.relay_grant = relay_grant;
                            if let Some(dst) = slot.buf.get_mut(..len) {
                                dst.copy_from_slice(frame);
                            }
                        }
                    }
                    Err(e) => {
                        let _ = self.node.rollback_relay_grant(frame, relay_grant);
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL TX_ERR] tag={} err={:?}",
                            tag,
                            e
                        );
                    }
                }
                // A5 (`R-03`): Return configured-region radio immediately to its home preset after
                // every SOS slot TX attempt so ordinary traffic never moves off the home preset.
                if let Some(home_cfg) = home_restore_cfg {
                    let need_home_restore = self.lora_cfg.frequency_hz != home_cfg.frequency_hz
                        || self.lora_cfg.spreading_factor != home_cfg.spreading_factor
                        || (self.lora_cfg.bandwidth_khz - home_cfg.bandwidth_khz).abs() > 0.1
                        || self.lora_cfg.coding_rate_denom != home_cfg.coding_rate_denom
                        || self.lora_cfg.preamble_syms != home_cfg.preamble_syms
                        || self.lora_cfg.tx_power_dbm != home_cfg.tx_power_dbm;
                    if need_home_restore {
                        if self.radio.configure(&home_cfg).is_ok() {
                            self.lora_cfg = home_cfg;
                            self.radio_ready = true;
                            self.pre_sos_lora_restore = None;
                            self.node.set_lora_airtime_params(LoRaAirtimeParams {
                                sf: home_cfg.spreading_factor,
                                bw_khz: home_cfg.bandwidth_khz,
                                cr_denom: home_cfg.coding_rate_denom,
                                preamble_syms: home_cfg.preamble_syms,
                            });
                        } else {
                            self.radio_ready = false;
                            let now_s = (now / 1_000).min(u64::from(u32::MAX)) as u32;
                            self.sos_radio_recovery_next_s = now_s.saturating_add(5);
                            self.set_headline("RADIO FAULT");
                            self.display_dirty = true;
                            let _ = writeln!(
                                ConsoleWriter(&mut self.console),
                                "[KESTREL WARN] sos_radio_restore_failed freq={}",
                                home_cfg.frequency_hz
                            );
                        }
                    } else {
                        self.pre_sos_lora_restore = None;
                    }
                }
            }
        }
    }

    /// Return whether the engine booted into a fail-closed fault mode (`KA-14`/`KA-15`/`KA-16`).
    #[must_use]
    pub fn is_fault_mode(&self) -> bool {
        self.fault_mode.is_some()
    }

    /// Return the active boot fault reason label, if any.
    #[must_use]
    pub fn fault_mode(&self) -> Option<&'static str> {
        self.fault_mode
    }

    /// Explicit local operator recovery from `STORAGE FAULT` / `EPOCH FAULT` (`KC-10`).
    ///
    /// Erases ONLY the `KENC` sectors (never any separate PKI trust-floor region) so the device
    /// can cleanly provision fresh state on the next reboot.
    pub fn trigger_factory_reset_recovery(&mut self) -> bool {
        let now = self.clock.now_ms();
        let ok = self.storage.factory_reset().is_ok();
        // Security: `factory_reset` zeroizes the KENC DEK even on partial/failed erase; poison
        // storage_ok unconditionally so no subsequent write can ever seal under a zeroed DEK.
        self.storage_ok = false;
        self.region_configured = false;
        self.role_configured = false;
        self.enrolled_before = false;
        self.companion_locked = false;
        self.enroll_window_until_ms = 0;
        self.enrolling_started_ms = 0;
        self.pair_sas = None;
        self.companion.wipe_all_state();
        self.pending_confirm = None;
        self.clear_open_sos_state();
        self.node.set_lora_tx_enabled(false);
        self.fault_mode = Some("FACTORY RESET");
        self.pending_reboot = None;
        self.pending_wipe_flush = None;
        if !ok {
            self.finalize_wipe_outcome(PendingWipeKind::Recovery, WipeOutcome::EraseErr, now);
            return false;
        }
        match self.storage.factory_reset_flush_state() {
            storage::WipeFlushState::Complete => {
                self.finalize_wipe_outcome(PendingWipeKind::Recovery, WipeOutcome::Durable, now);
                true
            }
            storage::WipeFlushState::Pending => {
                self.fault_mode = Some("WIPING FLASH");
                self.pending_wipe_flush = Some(PendingWipeFlush {
                    kind: PendingWipeKind::Recovery,
                    deadline_ms: now.saturating_add(WIPE_FLUSH_TIMEOUT_MS),
                });
                self.write_headline_raw("WIPING FLASH...");
                self.write_last_msg_raw("Please wait...");
                self.display_dirty = true;
                self.flush_display(now);
                true
            }
            storage::WipeFlushState::Failed => {
                self.finalize_wipe_outcome(PendingWipeKind::Recovery, WipeOutcome::NotDurable, now);
                false
            }
        }
    }

    /// Return this node's persisted 64-bit cryptographic `NodeId`.
    #[must_use]
    pub fn node_id(&self) -> [u8; 8] {
        *self.node.identity().node_id()
    }

    /// Rolling 60 s LoRa RX channel utilization in tenths of a percent (`0..=1000`, `RFC-0004 §3.2`).
    #[must_use]
    pub fn channel_util_tenths_pct(&self, now: u64) -> u16 {
        self.node.channel_util_tenths_pct(now)
    }

    /// Rolling 60 s LoRa RX channel utilization percentage (`0.0..=100.0`, `RFC-0004 §3.2`).
    #[must_use]
    pub fn channel_util_pct(&self, now: u64) -> f32 {
        self.node.channel_util_pct(now)
    }

    /// Return this node's effective non-zero `mesh_id` (owner-configured, or derived from LoRa
    /// profile / radio-less node identity so `mesh_id == 0` is never overloaded).
    #[must_use]
    pub fn effective_mesh_id(&self) -> u32 {
        if let Some(mid) = self.configured_mesh_id {
            if mid != 0 {
                return mid;
            }
        }
        if self.ble_only {
            derive_ble_mesh_id(self.node.identity().node_id())
        } else {
            derive_rf_mesh_id(
                self.lora_cfg.frequency_hz,
                self.lora_cfg.bandwidth_khz as u16,
                self.lora_cfg.spreading_factor,
                self.lora_cfg.coding_rate_denom,
                self.lora_cfg.sync_word_16,
            )
        }
    }

    fn build_local_ble_hello(&mut self) -> Option<(BleLinkHello, [u8; 32])> {
        let mut eph_priv = [0u8; 32];
        let mut nonce = [0u8; 16];
        if self.rng.fill_bytes(&mut eph_priv).is_err() || is_degenerate_seed(&eph_priv) {
            return None;
        }
        if self.rng.fill_bytes(&mut nonce).is_err() || nonce.iter().all(|&b| b == 0) {
            eph_priv.zeroize();
            return None;
        }
        let Ok(eph_pub) = x25519_public(&eph_priv) else {
            eph_priv.zeroize();
            return None;
        };
        let hello = BleLinkHello {
            node_id: *self.node.identity().node_id(),
            ed_pub: *self.node.identity().ed_pub(),
            eph_pub,
            nonce,
            flags: if self.ble_only {
                BLE_LINK_FLAG_RADIO_LESS
            } else {
                0
            },
            mesh_id: self.effective_mesh_id(),
        };
        Some((hello, eph_priv))
    }

    fn start_ble_link_auth(&mut self, slot: usize, now: u64) {
        if self.fault_mode.is_some()
            || !self.piconet.is_slot_connected(slot)
            || !self.piconet.is_slot_subscribed(slot)
            || self.piconet.is_slot_auth_aborted(slot)
            || self.piconet.verified_peer_id(slot).is_some()
            || self.piconet.pending_auth_init(slot).is_some()
            || self.piconet.pending_auth_resp(slot).is_some()
        {
            return;
        }
        let Some((hello, eph_priv)) = self.build_local_ble_hello() else {
            return;
        };
        if self.piconet.set_auth_init_sent(slot, hello, eph_priv, now) {
            let mut buf = [0u8; KSLA_TX_BUF_LEN];
            if let Ok(len) = BleLinkAuthMsg::Init(hello).encode(&mut buf) {
                if let Some(slice) = buf.get(..len) {
                    let _ = self.enqueue_ksla_tx(slot, slice, "BLE_AUTH_INIT");
                }
            }
        }
    }

    /// Pop the next BLE slot that the engine wants the hardware BLE driver to actively disconnect
    /// (e.g. unsubscribed stall, `KSLA` v2 timeout, half-open `Confirm` stall, or policy reject).
    pub fn take_ble_disconnect_request(&mut self) -> Option<usize> {
        for (slot, pending) in self.ble_disconnect_pending.iter_mut().enumerate() {
            if *pending {
                *pending = false;
                return Some(slot);
            }
        }
        None
    }

    fn request_ble_disconnect(&mut self, slot: usize, reason: &'static str) {
        self.piconet.abort_slot_auth(slot);
        if slot == BLE_UPLINK_SLOT {
            self.ble_uplink_verified = false;
        }
        if let Some(p) = self.ble_disconnect_pending.get_mut(slot) {
            *p = true;
        }
        let _ = writeln!(
            ConsoleWriter(&mut self.console),
            "[KESTREL BLE_AUTH] slot={} verified=false disconnect=true reason={}",
            slot,
            reason
        );
    }

    fn check_ble_peer_policy(
        &self,
        slot: usize,
        peer_hello: &BleLinkHello,
    ) -> Result<(), &'static str> {
        if let Some(known) = self.node.keystore().get(&peer_hello.node_id) {
            if known.ed_pub != peer_hello.ed_pub {
                return Err("keystore_key_conflict");
            }
        }
        if slot == BLE_UPLINK_SLOT
            && self.ble_uplink_enabled
            && self.ble_uplink_target_id != Some(peer_hello.node_id)
        {
            return Err("uplink_target_mismatch");
        }
        Ok(())
    }

    fn poll_ble_link_auth(&mut self, now: u64) {
        for slot in 0..MAX_PICONET_PEERS {
            if let Some(hello) = self.piconet.poll_auth_init_resend(slot, now) {
                let mut buf = [0u8; KSLA_TX_BUF_LEN];
                if let Ok(len) = BleLinkAuthMsg::Init(hello).encode(&mut buf) {
                    if let Some(slice) = buf.get(..len) {
                        let _ = self.enqueue_ksla_tx(slot, slice, "BLE_AUTH_INIT_RETRY");
                    }
                }
            }
            if let Some((initiator_id, responder_id, ed_sig)) =
                self.piconet.poll_auth_confirm_resend(slot, now)
            {
                let confirm = BleLinkAuthMsg::Confirm {
                    initiator_id,
                    responder_id,
                    ed_sig,
                };
                let mut buf = [0u8; KSLA_TX_BUF_LEN];
                if let Ok(len) = confirm.encode(&mut buf) {
                    if buf
                        .get(..len)
                        .is_some_and(|s| self.enqueue_ksla_tx(slot, s, "BLE_AUTH_CONFIRM_RETRY"))
                    {
                        // Also re-emit a link-up KSLF beacon behind the retried Confirm so a
                        // Responder that dropped our initial link-up KSLF while still in RespSent
                        // immediately confirms RX after Confirm #2 and never hits
                        // `confirm_stall_timeout` (`S4`).
                        if let Some(last) = self.ble_link_beacon_last_ms.get_mut(slot) {
                            *last = 0;
                        }
                        self.send_ble_link_up_beacon(slot, now);
                    }
                }
            }
            if let Some(reason) = self.piconet.poll_auth_timeout(slot, now) {
                self.request_ble_disconnect(slot, reason);
            }
        }
    }

    /// Notify `BenchApp` that a BLE piconet peer connected on `slot` WITHOUT yet subscribing to
    /// GATT RX notifications (used by Peripheral hubs so `KSLA` v2 `Init` waits for CCCD subscribe).
    pub fn set_ble_peer_connected_deferred(
        &mut self,
        slot: usize,
        info: PiconetInfoRecord,
        ble_rssi_dbm: i16,
    ) {
        let now = self.clock.now_ms();
        if !self
            .piconet
            .set_peer_connected(slot, info, ble_rssi_dbm, now)
        {
            return;
        }
        if let Some(p) = self.ble_disconnect_pending.get_mut(slot) {
            *p = false;
        }
        // Must-Fix (`LV-1`, `LV-8`): Reset per-slot link-up beacon cooldown on every new
        // connection so reconnects or peer swaps within 15 s still emit a link-up KSLF beacon
        // and never stall-flap against the 12 s `confirm_stall_timeout`.
        if let Some(last) = self.ble_link_beacon_last_ms.get_mut(slot) {
            *last = 0;
        }
        if slot == BLE_UPLINK_SLOT && self.ble_uplink_enabled {
            self.ble_uplink_verified = false;
        }
        self.ble_ui_state = BleLinkUiState::Connected;
        self.display_dirty = true;
        let mut ph = [0u8; 16];
        encode_hex_8(&info.node_id, &mut ph);
        let pstr = core::str::from_utf8(&ph).unwrap_or("?");
        self.set_headline("BLE PICONET UP");
        self.set_last_msg(pstr);
        self.flush_display(now);
        let _ = writeln!(
            ConsoleWriter(&mut self.console),
            "[KESTREL BLE_CONN] slot={} peer={} roles=0x{:04x} gw_mask=0x{:08x} rssi={}",
            slot,
            pstr,
            info.role_flags,
            info.gw_family_mask,
            ble_rssi_dbm
        );
    }

    /// Notify `BenchApp` that connected `slot` has enabled RX CCCD notifications and is ready
    /// to begin `KSLA` v2 mutual ephemeral link authentication (`RFC-0006 §3.4`).
    pub fn set_ble_slot_subscribed(&mut self, slot: usize) {
        let now = self.clock.now_ms();
        if !self.piconet.set_slot_subscribed(slot, now) {
            return;
        }
        self.start_ble_link_auth(slot, now);
    }

    /// Notify `BenchApp` that a BLE piconet peer connected AND subscribed on `slot` (`RFC-0006 §3`).
    pub fn set_ble_peer_connected(
        &mut self,
        slot: usize,
        info: PiconetInfoRecord,
        ble_rssi_dbm: i16,
    ) {
        self.set_ble_peer_connected_deferred(slot, info, ble_rssi_dbm);
        self.set_ble_slot_subscribed(slot);
    }

    /// Notify `BenchApp` that a BLE piconet peer disconnected on `slot`.
    pub fn set_ble_peer_disconnected(&mut self, slot: usize) {
        if !self.piconet.is_slot_connected(slot) {
            return;
        }
        self.piconet.set_peer_disconnected(slot);
        if let Some(p) = self.ble_disconnect_pending.get_mut(slot) {
            *p = false;
        }
        if let Some(last) = self.ble_link_beacon_last_ms.get_mut(slot) {
            *last = 0;
        }
        if slot == BLE_UPLINK_SLOT {
            self.ble_uplink_connected = false;
            self.ble_uplink_verified = false;
        }
        self.display_dirty = true;
        let now = self.clock.now_ms();
        if self.piconet.connected_count() == 0 {
            self.ble_ui_state = BleLinkUiState::Scanning;
            self.set_headline("BLE PICONET OFF");
        }
        self.flush_display(now);
        let _ = writeln!(
            ConsoleWriter(&mut self.console),
            "[KESTREL BLE_DISC] slot={}",
            slot
        );
    }

    /// Update the live BLE link UI badge state (`Scanning` / `Connecting` / `Idle`) and repaint.
    pub fn set_ble_ui_state(&mut self, state: BleLinkUiState) {
        if self.piconet.connected_count() > 0 && state != BleLinkUiState::Connected {
            return;
        }
        if self.ble_ui_state != state {
            self.ble_ui_state = state;
            self.display_dirty = true;
            let now = self.clock.now_ms();
            self.flush_display(now);
        }
    }

    /// Configure `BenchApp` for a radio-less BLE 5.0 USB dongle (`KS-BLE-1` piconet + USB-CDC).
    ///
    /// Persist authorized gateway peer IDs into KENC flash (`KC-31`).
    fn save_gateway_peers(&mut self) -> bool {
        if !self.storage_ok || self.fault_mode.is_some() {
            return false;
        }
        let mut buf = [0u8; 32];
        let mut n = 0usize;
        for pid in self.gateway_peers.into_iter().flatten() {
            if let Some(dst) = buf.get_mut(n..n + 8) {
                dst.copy_from_slice(&pid);
                n += 8;
            }
        }
        self.storage
            .write(GW_PEERS_STORAGE_KEY, buf.get(..n).unwrap_or(&[]))
            .is_ok()
    }

    /// Configure the flash wear budget profile for this board's persistent storage medium (`KC-53`).
    pub fn set_flash_wear_profile(&mut self, profile: FlashWearProfile) {
        self.flash_wear_profile = profile;
    }

    /// Return `true` once an explicit regulatory region profile has been selected & persisted
    /// (or configured for the current session on ephemeral storage).
    #[must_use]
    pub const fn is_region_configured(&self) -> bool {
        self.region_configured
    }

    /// Return `true` when LoRa RF transmission is permitted (no boot fault, radio configured,
    /// and an explicit regulatory region profile is active).
    #[must_use]
    pub const fn is_rf_tx_permitted(&self) -> bool {
        self.fault_mode.is_none() && self.radio_ready && self.region_configured
    }

    #[inline]
    const fn is_tx_blocked_region_unset(&self) -> bool {
        self.fault_mode.is_none() && !self.ble_only && !self.region_configured
    }

    #[inline]
    const fn reported_region_code(&self, unset_label: &'static str) -> &'static str {
        if self.fault_mode.is_some() {
            "FAULT"
        } else if self.ble_only {
            "BLE-ONLY"
        } else if !self.region_configured {
            unset_label
        } else {
            self.region.code
        }
    }

    /// Apply and persist an explicit regulatory region profile (`KC-12`, `KA-40`, `KC-62`,
    /// `KC-64`, `RFC-0004 §4`), transitioning a fresh Receive-Only board to TX-enabled operation.
    fn set_region_profile(&mut self, prof: RegionProfile, now: u64) -> Result<(), &'static str> {
        if self.fault_mode.is_some() {
            return Err("fault_mode");
        }
        // Idempotent no-op when the requested region is already active on a healthy radio (`KC-53`):
        // avoids unnecessary flash erases and radio resets on repeated `region <same>`.
        if self.region_configured
            && self.region.id == prof.id
            && (self.ble_only || self.radio_ready)
        {
            return Ok(());
        }
        let mut new_cfg = self.lora_cfg;
        // Part 2 follow-up #1: restore saved operator TX power & preamble whenever
        // `pre_sos_lora_restore` is populated (during own SOS, rescue stay, OR rendezvous scan)
        // so a mid-SOS region change never latches boosted SOS power/preamble as the new home.
        if let Some((orig_tx_pwr, orig_preamble)) = self.pre_sos_lora_restore {
            new_cfg.tx_power_dbm = orig_tx_pwr;
            new_cfg.preamble_syms = orig_preamble;
        }
        new_cfg.frequency_hz = prof.frequency_hz;
        new_cfg.bandwidth_khz = prof.bandwidth_khz;
        new_cfg.spreading_factor = prof.spreading_factor;
        new_cfg.coding_rate_denom = prof.coding_rate_denom;
        // Addendum 1 §1.3 / KA-55: Never apply a regulatory TX power cap; operating TX power is
        // the operator's responsibility (hardware PA drive protection is enforced separately in
        // `set_tx_power_dbm`).
        // KC-64: ALWAYS attempt `radio.configure` on LoRa boards (even if `radio_ready` was
        // previously `false`) so recovery actually touches the hardware!
        let radio_ok = self.ble_only || self.radio.configure(&new_cfg).is_ok();
        if !radio_ok {
            self.radio_ready = false;
            self.display_dirty = true;
            return Err("radio_reconfigure_failed");
        }
        // KC-62: Persist region BEFORE flipping `region_configured = true` or reporting `ok`!
        // If persistence fails on a persistent store, roll back radio & return error.
        let persist_ok =
            self.persist_record_strict(REGION_STORAGE_KEY, &[region_id_to_u8(prof.id)]);
        if !persist_ok {
            if !self.ble_only && self.radio.configure(&self.lora_cfg).is_err() {
                self.radio_ready = false;
                self.display_dirty = true;
            }
            return Err("region_persist_failed");
        }
        let was_unconfigured = !self.region_configured;
        let rf_changed = new_cfg.frequency_hz != self.lora_cfg.frequency_hz
            || (new_cfg.bandwidth_khz - self.lora_cfg.bandwidth_khz).abs() > 0.01
            || new_cfg.spreading_factor != self.lora_cfg.spreading_factor
            || new_cfg.coding_rate_denom != self.lora_cfg.coding_rate_denom
            || new_cfg.sync_word_16 != self.lora_cfg.sync_word_16
            || new_cfg.preamble_syms != self.lora_cfg.preamble_syms;
        self.lora_cfg = new_cfg;
        self.region = prof;
        self.region_configured = true;
        self.rendezvous_scan_state = RENDEZVOUS_SCAN_INACTIVE;
        self.rendezvous_scan_next_ms = 0;
        self.rendezvous_scan_until_ms = 0;
        self.rendezvous_scan_last_done_ms = 0;
        self.pre_sos_lora_restore = None;
        // F-02(b): Purge any queued SOS/cancel emergency slots built for an earlier preset so
        // they can never drain on the newly configured home preset.
        self.purge_sos_emergency_tx_slots();
        if !self.ble_only {
            self.radio_ready = true;
        }
        if rf_changed {
            self.node.reset_channel_occupancy();
        }
        self.node.set_lora_airtime_params(LoRaAirtimeParams {
            sf: new_cfg.spreading_factor,
            bw_khz: new_cfg.bandwidth_khz,
            cr_denom: new_cfg.coding_rate_denom,
            preamble_syms: new_cfg.preamble_syms,
        });
        self.node.set_duty_cycle_limit(if self.ble_only {
            1000
        } else {
            prof.max_hourly_duty_permille
        });
        self.node.set_lora_tx_enabled(!self.ble_only);
        if was_unconfigured && !self.ble_only {
            if self.boot_beacons_sent == 0 {
                let nid = *self.node.identity().node_id();
                let boot_jitter = u64::from(nid[0] ^ nid[7]) * 12;
                self.next_beacon_ms = now.saturating_add(1_500 + boot_jitter);
            }
            self.set_headline("REGION SET");
            let mut m = FixedStr::<32>::new();
            let _ = write!(
                m,
                "{} {}.{:03}MHz",
                prof.code,
                prof.frequency_hz / 1_000_000,
                (prof.frequency_hz % 1_000_000) / 1_000
            );
            self.set_last_msg(m.as_str());
        }
        self.display_dirty = true;
        let _ = writeln!(
            ConsoleWriter(&mut self.console),
            "[KESTREL REGION] region={} tx_ok={} freq={} bw={} sf={}",
            prof.code,
            !self.ble_only,
            prof.frequency_hz,
            FmtBwKhz(prof.bandwidth_khz),
            prof.spreading_factor
        );
        Ok(())
    }

    /// Suppresses the missing-SX1262 LED fault blink and routes `group`/`beacon`/`dm` commands
    /// directly onto connected BLE piconet links.
    pub fn set_ble_only_mode(&mut self) {
        self.ble_only = true;
        self.hw_band = HwBand::BleOnly;
        self.silicon_ver = *b"BLE5.0";
        self.radio_ready = false;
        self.node.set_lora_tx_enabled(false);
        if self.fault_mode.is_none() {
            // BLE-only boards have no LoRa RF transmitter; restore non-LoRa node TX budget.
            self.node.set_duty_cycle_limit(1000);
            self.set_headline("BLE 5.0 DONGLE");
            self.set_last_msg("KS-BLE-1 Piconet");
        }
        self.display_dirty = true;
    }

    /// Mark this board as a multi-slot BLE 5.0 Peripheral Hub (`t3s3`, `t-dongle-s3`).
    pub fn set_ble_hub_mode(&mut self, hub: bool) {
        self.ble_hub_mode = hub;
        if hub && self.ble_only {
            self.set_headline("BLE 5.0 HUB 4-SLOT");
            self.set_last_msg("KS-BLE-1 4-SLOT READY");
        }
        self.display_dirty = true;
    }

    /// Mark the display state dirty so the next `poll()` paints updated board/hub indicators.
    pub fn mark_display_dirty(&mut self) {
        self.display_dirty = true;
    }

    /// Current number of connected BLE piconet peers (`0..=4`).
    #[must_use]
    pub fn ble_connected_count(&self) -> usize {
        self.piconet.connected_count()
    }

    /// Current number of connected BLE peers that passed live Ed25519 link-auth (`0..=4`).
    #[must_use]
    pub fn ble_verified_count(&self) -> usize {
        self.piconet.verified_count()
    }

    /// Return whether owner-enabled BLE->LoRa bridging is currently active (defaults OFF).
    #[must_use]
    pub const fn ble_lora_bridge_enabled(&self) -> bool {
        self.ble_lora_bridge_enabled
    }

    /// Return `(used_ms, cap_ms)` for the dedicated rolling 60-minute BLE->LoRa bridge sub-budget.
    #[must_use]
    pub fn ble_bridge_budget_ms(&self) -> (u32, u32) {
        self.node.ble_bridge_budget_ms()
    }

    /// Return `(dropped_duty, dropped_policy)` BLE->LoRa bridge refusal counters (`R4`).
    #[must_use]
    pub const fn ble_bridge_drop_counts(&self) -> (u32, u32) {
        (self.ble_bridge_dropped_duty, self.ble_bridge_dropped_policy)
    }

    /// Return the number of explicit owner allow-listed `NodeId`s for BLE->LoRa bridging.
    #[must_use]
    pub const fn ble_bridge_allowlist_len(&self) -> usize {
        self.ble_bridge_allow_len
    }

    /// Number of allow-list entries created by the one-time `KBC1`/`KBC2` -> `KBC3` pinned-peer
    /// upgrade migration that have not yet been reviewed/re-added by the owner.
    #[must_use]
    pub fn ble_bridge_allow_migrated_count(&self) -> usize {
        self.ble_bridge_allowlist
            .get(..self.ble_bridge_allow_len)
            .map_or(0, |list| list.iter().filter(|e| e.migrated_review).count())
    }

    /// Returns `true` when `src_id` is in `ble_bridge_allowlist` with the `migrated,review` flag.
    #[must_use]
    pub fn is_ble_bridge_allow_migrated_review(&self, src_id: &[u8; 8]) -> bool {
        self.ble_bridge_allowlist
            .get(..self.ble_bridge_allow_len)
            .is_some_and(|list| list.iter().any(|e| e.id == *src_id && e.migrated_review))
    }

    /// Returns `true` ONLY when `src_id` is explicitly present in the owner `ble_bridge_allowlist`
    /// (`D5`, `RFC-0006 §2.3.4`: pinning a peer in `KeyStore` for DM verification NEVER grants
    /// BLE->LoRa RF bridging or hub vouching privileges).
    #[must_use]
    pub fn is_explicit_ble_bridge_allowed(&self, src_id: &[u8; 8]) -> bool {
        self.ble_bridge_allowlist
            .get(..self.ble_bridge_allow_len)
            .is_some_and(|list| list.iter().any(|e| e.id == *src_id))
    }

    /// Returns `true` ONLY when `src_id` is explicitly present in `ble_bridge_allowlist` (`D5`).
    #[must_use]
    pub fn is_ble_bridge_allowed(&self, src_id: &[u8; 8]) -> bool {
        self.is_explicit_ble_bridge_allowed(src_id)
    }

    /// One-time `KBC1`/`KBC2` -> `KBC3` upgrade helper (`D5`): when upgrading a radio that already
    /// had `ble_bridge on`, promote its currently pinned `KeyStore` peers into explicit allow-list
    /// entries marked `migrated_review` (up to `MAX_BLE_BRIDGE_ALLOWLIST`, deterministic ascending
    /// order) so existing setups do not silently break while new pins never imply bridging.
    fn migrate_pinned_ble_allowlist(&mut self) {
        let mut candidates = [[0u8; 8]; MAX_BLE_BRIDGE_ALLOWLIST];
        let mut cand_len = 0usize;
        for peer in self.node.keystore().pinned_iter() {
            if peer.node_id.iter().all(|&b| b == 0)
                || self.is_explicit_ble_bridge_allowed(&peer.node_id)
            {
                continue;
            }
            if let Some(dst) = candidates.get_mut(cand_len) {
                *dst = peer.node_id;
                cand_len += 1;
            }
        }
        if cand_len == 0 {
            return;
        }
        if let Some(slice) = candidates.get_mut(..cand_len) {
            slice.sort_unstable();
        }
        let mut added = 0usize;
        let mut truncated = 0usize;
        for aid in candidates.get(..cand_len).unwrap_or(&[]) {
            if let Some(dst) = self.ble_bridge_allowlist.get_mut(self.ble_bridge_allow_len) {
                *dst = BleBridgeAllowEntry {
                    id: *aid,
                    migrated_review: true,
                };
                self.ble_bridge_allow_len += 1;
                added += 1;
            } else {
                truncated += 1;
            }
        }
        if added > 0 || truncated > 0 {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL BLE_BRIDGE] migrated_pinned_allowlist added={} truncated={} total={} action=review_allowlist",
                added,
                truncated,
                self.ble_bridge_allow_len
            );
        }
    }

    fn ble_target_slot_for(&self, peer_id: &[u8; 8], now: u64) -> Option<usize> {
        self.piconet
            .verified_slot_for(peer_id, now)
            .or_else(|| self.piconet.verified_hub_slot_for_handheld(peer_id, now))
    }

    /// Return the verified hub slot currently holding a fresh authenticated vouch for `handheld_id`.
    #[must_use]
    pub fn piconet_verified_hub_slot_for_handheld(&self, handheld_id: &[u8; 8]) -> Option<usize> {
        self.piconet
            .verified_hub_slot_for_handheld(handheld_id, self.clock.now_ms())
    }

    /// Return the verified direct BLE slot currently attributed to `peer_id` (if any).
    #[must_use]
    pub fn piconet_verified_slot_for(&self, peer_id: &[u8; 8]) -> Option<usize> {
        self.piconet.verified_slot_for(peer_id, self.clock.now_ms())
    }

    /// Add `node_id` to the owner-approved BLE->LoRa bridge allow-list (persisted in `ble_cfg.bin`).
    /// Re-adding a `migrated_review` entry clears its review flag and persists `KBC3`.
    pub fn add_ble_bridge_allow(&mut self, node_id: [u8; 8]) -> bool {
        if self.fault_mode.is_some() || node_id.iter().all(|&b| b == 0) {
            return false;
        }
        let mut h = [0u8; 16];
        encode_hex_8(&node_id, &mut h);
        let node_str = core::str::from_utf8(&h).unwrap_or("?");
        if let Some(pos) = self
            .ble_bridge_allowlist
            .get(..self.ble_bridge_allow_len)
            .and_then(|list| list.iter().position(|e| e.id == node_id))
        {
            let was_migrated = self
                .ble_bridge_allowlist
                .get(pos)
                .is_some_and(|e| e.migrated_review);
            if was_migrated {
                if let Some(entry) = self.ble_bridge_allowlist.get_mut(pos) {
                    entry.migrated_review = false;
                }
                if !self.persist_ble_cfg_strict() {
                    if let Some(entry) = self.ble_bridge_allowlist.get_mut(pos) {
                        entry.migrated_review = true;
                    }
                    return false;
                }
                self.display_dirty = true;
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL BLE_BRIDGE] allow_grant node={} reviewed=true count={} saved={}",
                    node_str,
                    self.ble_bridge_allow_len,
                    self.storage_ok
                );
            }
            return true;
        }
        let Some(dst) = self.ble_bridge_allowlist.get_mut(self.ble_bridge_allow_len) else {
            return false;
        };
        *dst = BleBridgeAllowEntry {
            id: node_id,
            migrated_review: false,
        };
        self.ble_bridge_allow_len += 1;
        if !self.persist_ble_cfg_strict() {
            self.ble_bridge_allow_len = self.ble_bridge_allow_len.saturating_sub(1);
            if let Some(slot) = self.ble_bridge_allowlist.get_mut(self.ble_bridge_allow_len) {
                *slot = BleBridgeAllowEntry::EMPTY;
            }
            return false;
        }
        self.display_dirty = true;
        let _ = writeln!(
            ConsoleWriter(&mut self.console),
            "[KESTREL BLE_BRIDGE] allow_grant node={} count={} saved={}",
            node_str,
            self.ble_bridge_allow_len,
            self.storage_ok
        );
        true
    }

    /// Remove `node_id` from the owner-approved BLE->LoRa bridge allow-list (persisted in `ble_cfg.bin`)
    /// and disconnect any matching active BLE slot immediately (`policy_revoked`).
    pub fn del_ble_bridge_allow(&mut self, node_id: [u8; 8]) -> bool {
        if self.fault_mode.is_some() {
            return false;
        }
        let Some(pos) = self
            .ble_bridge_allowlist
            .get(..self.ble_bridge_allow_len)
            .and_then(|list| list.iter().position(|e| e.id == node_id))
        else {
            return false;
        };
        let prev = self.ble_bridge_allowlist;
        let prev_len = self.ble_bridge_allow_len;
        let last = self.ble_bridge_allow_len.saturating_sub(1);
        let last_val = self
            .ble_bridge_allowlist
            .get(last)
            .copied()
            .unwrap_or(BleBridgeAllowEntry::EMPTY);
        if let Some(dst) = self.ble_bridge_allowlist.get_mut(pos) {
            *dst = last_val;
        }
        if let Some(tail) = self.ble_bridge_allowlist.get_mut(last) {
            *tail = BleBridgeAllowEntry::EMPTY;
        }
        self.ble_bridge_allow_len = last;
        if !self.persist_ble_cfg_strict() {
            self.ble_bridge_allowlist = prev;
            self.ble_bridge_allow_len = prev_len;
            return false;
        }
        self.display_dirty = true;
        let mut h = [0u8; 16];
        encode_hex_8(&node_id, &mut h);
        let node_str = core::str::from_utf8(&h).unwrap_or("?");
        let _ = writeln!(
            ConsoleWriter(&mut self.console),
            "[KESTREL BLE_BRIDGE] allow_revoke node={} count={} saved={}",
            node_str,
            self.ble_bridge_allow_len,
            self.storage_ok
        );
        let now = self.clock.now_ms();
        if let Some(slot) = self.piconet.verified_slot_for(&node_id, now) {
            self.request_ble_disconnect(slot, "policy_revoked");
        }
        true
    }

    /// Clear all explicit entries from the BLE->LoRa bridge allow-list (persisted in `ble_cfg.bin`)
    /// and disconnect any active BLE slots matching previously allow-listed peers (`policy_revoked`).
    pub fn clear_ble_bridge_allow(&mut self) -> bool {
        if self.fault_mode.is_some() {
            return false;
        }
        let prev = self.ble_bridge_allowlist;
        let prev_len = self.ble_bridge_allow_len;
        self.ble_bridge_allowlist = [BleBridgeAllowEntry::EMPTY; MAX_BLE_BRIDGE_ALLOWLIST];
        self.ble_bridge_allow_len = 0;
        if !self.persist_ble_cfg_strict() {
            self.ble_bridge_allowlist = prev;
            self.ble_bridge_allow_len = prev_len;
            return false;
        }
        self.display_dirty = true;
        let _ = writeln!(
            ConsoleWriter(&mut self.console),
            "[KESTREL BLE_BRIDGE] allow_clear prev_count={} saved={}",
            prev_len,
            self.storage_ok
        );
        let now = self.clock.now_ms();
        for entry in prev.get(..prev_len).unwrap_or(&[]) {
            if let Some(slot) = self.piconet.verified_slot_for(&entry.id, now) {
                self.request_ble_disconnect(slot, "policy_revoked");
            }
        }
        true
    }

    /// Set or clear the owner-configured non-zero `mesh_id` (`None` = auto-derive from radio/node).
    pub fn set_configured_mesh_id(&mut self, mesh_id: Option<u32>) -> bool {
        if self.fault_mode.is_some() || mesh_id == Some(0) {
            return false;
        }
        let prev = self.configured_mesh_id;
        self.configured_mesh_id = mesh_id;
        if !self.persist_ble_cfg_strict() {
            self.configured_mesh_id = prev;
            return false;
        }
        self.display_dirty = true;
        true
    }

    fn save_ble_cfg(&mut self) -> bool {
        if !self.storage_ok || self.fault_mode.is_some() {
            return false;
        }
        let allow_len = self.ble_bridge_allow_len.min(MAX_BLE_BRIDGE_ALLOWLIST);
        let total_len = BLE_CFG_HDR_V3 + allow_len * BLE_CFG_ENTRY_LEN_V3;
        let mut bbuf = [0u8; BLE_CFG_MAX_LEN];
        bbuf[0..4].copy_from_slice(&BLE_CFG_MAGIC_V3);
        let mut flags = 0u8;
        if self.ble_lora_bridge_enabled {
            flags |= 0x01;
        }
        if self.ble_uplink_enabled && self.ble_uplink_target_id.is_some() {
            flags |= 0x02;
        }
        if let Some(tid) = self.ble_uplink_target_id {
            flags |= 0x04;
            bbuf[5..13].copy_from_slice(&tid);
        }
        if let Some(mid) = self.configured_mesh_id {
            if mid != 0 {
                flags |= 0x08;
                bbuf[13..17].copy_from_slice(&mid.to_le_bytes());
            }
        }
        bbuf[4] = flags;
        bbuf[17] = allow_len as u8;
        for (i, entry) in self.ble_bridge_allowlist.iter().enumerate().take(allow_len) {
            let off = BLE_CFG_HDR_V3 + i * BLE_CFG_ENTRY_LEN_V3;
            if let Some(dst) = bbuf.get_mut(off..off + BLE_CFG_ENTRY_LEN_V3) {
                let eflags = if entry.migrated_review {
                    BLE_ALLOW_FLAG_MIGRATED_REVIEW
                } else {
                    0
                };
                let encoded = [
                    BLE_ALLOW_KIND_NODE,
                    eflags,
                    entry.id[0],
                    entry.id[1],
                    entry.id[2],
                    entry.id[3],
                    entry.id[4],
                    entry.id[5],
                    entry.id[6],
                    entry.id[7],
                ];
                dst.copy_from_slice(&encoded);
            }
        }
        self.storage
            .write(BLE_CFG_STORAGE_KEY, bbuf.get(..total_len).unwrap_or(&[]))
            .is_ok()
    }

    /// Enable or disable owner-controlled BLE->LoRa bridging (`ble_cfg.bin`, defaults OFF).
    /// Disabling bridging immediately disconnects active BLE slots matching allow-listed peers
    /// (`policy_revoked`).
    pub fn set_ble_lora_bridge(&mut self, enabled: bool) -> bool {
        if self.fault_mode.is_some() || (enabled && self.ble_only) {
            return false;
        }
        let prev = self.ble_lora_bridge_enabled;
        self.ble_lora_bridge_enabled = enabled;
        if !self.persist_ble_cfg_strict() {
            self.ble_lora_bridge_enabled = prev;
            return false;
        }
        self.display_dirty = true;
        let (used_ms, cap_ms) = self.node.ble_bridge_budget_ms();
        let _ = writeln!(
            ConsoleWriter(&mut self.console),
            "[KESTREL BLE_BRIDGE] enabled={} persisted={} used_ms={} cap_ms={}",
            self.ble_lora_bridge_enabled,
            self.storage_ok,
            used_ms,
            cap_ms
        );
        if prev && !enabled {
            let now = self.clock.now_ms();
            let allow_snapshot = self.ble_bridge_allowlist;
            let allow_len = self.ble_bridge_allow_len;
            for entry in allow_snapshot.get(..allow_len).unwrap_or(&[]) {
                if let Some(slot) = self.piconet.verified_slot_for(&entry.id, now) {
                    self.request_ble_disconnect(slot, "policy_revoked");
                }
            }
        }
        true
    }

    /// Update live cross-piconet BLE Central uplink connection status (Slot 3 -> target hub).
    pub fn set_ble_uplink_connected(&mut self, connected: bool) {
        if self.ble_uplink_connected != connected {
            self.ble_uplink_connected = connected;
            if !connected {
                self.ble_uplink_verified = false;
            }
            self.display_dirty = true;
            let now = self.clock.now_ms();
            self.flush_display(now);
        }
    }

    /// Return whether the cross-piconet BLE uplink is currently enabled (defaults OFF).
    #[must_use]
    pub const fn ble_uplink_enabled(&self) -> bool {
        self.ble_uplink_enabled
    }

    /// Return whether Slot 3's cross-piconet BLE uplink is connected AND Ed25519-verified.
    #[must_use]
    pub const fn ble_uplink_verified(&self) -> bool {
        self.ble_uplink_verified
    }

    /// Return the configured verified target 64-bit `NodeId` for Slot 3 uplink, if any.
    #[must_use]
    pub const fn ble_uplink_target_id(&self) -> Option<[u8; 8]> {
        self.ble_uplink_target_id
    }

    /// Consume any pending cross-piconet BLE uplink configuration change for the board BLE task.
    pub fn take_ble_uplink_request(&mut self) -> Option<(bool, Option<[u8; 8]>)> {
        if !self.ble_uplink_dirty {
            return None;
        }
        self.ble_uplink_dirty = false;
        Some((self.ble_uplink_enabled, self.ble_uplink_target_id))
    }

    /// Configure cross-piconet BLE uplink (`Slot 3` -> target peer `NodeId`, defaults OFF,
    /// persisted in `ble_cfg.bin`). Enabling requires a non-zero 64-bit target `NodeId`.
    pub fn set_ble_uplink_target(&mut self, enabled: bool, target_id: Option<[u8; 8]>) -> bool {
        if self.fault_mode.is_some() {
            return false;
        }
        let next_target = match target_id {
            Some(id) if id.iter().all(|&b| b == 0) => return false,
            Some(id) => Some(id),
            None => self.ble_uplink_target_id,
        };
        if enabled && next_target.is_none() {
            return false;
        }
        let prev_en = self.ble_uplink_enabled;
        let prev_target = self.ble_uplink_target_id;
        self.ble_uplink_target_id = next_target;
        self.ble_uplink_enabled = enabled;
        if !self.persist_ble_cfg_strict() {
            self.ble_uplink_enabled = prev_en;
            self.ble_uplink_target_id = prev_target;
            return false;
        }
        if !enabled || next_target != prev_target {
            self.ble_uplink_connected = false;
            self.ble_uplink_verified = false;
        }
        self.ble_uplink_dirty = true;
        self.display_dirty = true;
        let mut th = [0u8; 16];
        let t_str = if let Some(tid) = self.ble_uplink_target_id {
            encode_hex_8(&tid, &mut th);
            core::str::from_utf8(&th).unwrap_or("none")
        } else {
            "none"
        };
        let _ = writeln!(
            ConsoleWriter(&mut self.console),
            "[KESTREL BLE_UPLINK] enabled={} connected={} verified={} target={} persisted={}",
            self.ble_uplink_enabled,
            self.ble_uplink_connected,
            self.ble_uplink_verified,
            t_str,
            self.storage_ok
        );
        true
    }

    /// Board RF power geometry (external PA gain, hardware max drive, startup drive, `KA-55`).
    #[must_use]
    pub const fn rf_power(&self) -> BoardRfPower {
        self.rf_power
    }

    /// Current SX1262 chip drive power in dBm.
    #[must_use]
    pub const fn tx_drive_dbm(&self) -> i8 {
        self.lora_cfg.tx_power_dbm
    }

    /// Estimated connector output power in tenths of a dBm (`drive * 10 + pa_gain_tenths_db`, `KA-55`).
    #[must_use]
    pub const fn output_power_tenths_dbm(&self) -> i16 {
        self.rf_power.output_tenths_dbm(self.lora_cfg.tx_power_dbm)
    }

    /// Return `true` when the SX1262 radio is configured and ready for TX/RX.
    #[must_use]
    pub const fn is_radio_ready(&self) -> bool {
        self.radio_ready
    }

    /// Set the SX126x chip TX drive power in dBm and reconfigure the radio (`KA-55`).
    ///
    /// Operating TX power is the operator's choice (no regulatory cap); requests outside
    /// `-9..=self.rf_power.max_drive_dbm` (hardware PA protection) are refused without modifying
    /// the radio. If `radio.configure` fails, clears `radio_ready = false` so no transmission is
    /// attempted while the chip is reset or partially configured.
    pub fn set_tx_power_dbm(&mut self, drive_dbm: i8) -> bool {
        // KC-61: Never touch or enable the radio while the node is in fail-closed fault mode.
        if self.fault_mode.is_some() {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL TXPWR] err=fault_mode req={}",
                drive_dbm
            );
            return false;
        }
        if drive_dbm < -9 || drive_dbm > self.rf_power.max_drive_dbm {
            let out_s = format_tenths_dbm(self.output_power_tenths_dbm());
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL TXPWR] err=out_of_range req={} min=-9 max={} drive={} out={}",
                drive_dbm,
                self.rf_power.max_drive_dbm,
                self.lora_cfg.tx_power_dbm,
                out_s.as_str()
            );
            return false;
        }
        let mut next_cfg = self.lora_cfg;
        next_cfg.tx_power_dbm = drive_dbm;
        self.display_dirty = true;
        if self.ble_only {
            self.lora_cfg = next_cfg;
            return true;
        }
        match self.radio.configure(&next_cfg) {
            Ok(()) => {
                self.lora_cfg = next_cfg;
                if let Some((ref mut orig_tx_pwr, _)) = self.pre_sos_lora_restore {
                    *orig_tx_pwr = drive_dbm;
                }
                if let Some(ref mut saved_home) = self.rescue_attempt.saved_home_lora {
                    saved_home.tx_power_dbm = drive_dbm;
                }
                self.radio_ready = true;
                true
            }
            Err(_) => {
                self.radio_ready = false;
                self.set_headline("RADIO FAULT");
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ERR] txpwr_configure_failed req={} radio_ready=false",
                    drive_dbm
                );
                false
            }
        }
    }

    /// Emit a single diagnostic line to the board's serial console.
    pub fn log_line(&mut self, line: &str) {
        self.console.write_str(line);
        self.console.write_str("\r\n");
    }

    /// Return `true` when at least one BLE piconet peer is currently connected.
    #[must_use]
    pub fn is_ble_connected(&self) -> bool {
        self.piconet.connected_count() > 0
    }

    /// Provide immediate on-device UI feedback when the user taps the BLE pill to rescan.
    pub fn notify_ble_rescan(&mut self) {
        let now = self.clock.now_ms();
        self.ble_ui_state = BleLinkUiState::Scanning;
        self.ui_page = 3;
        self.set_headline("BLE RESCANNING...");
        self.display_dirty = true;
        self.flush_display(now);
        let _ = writeln!(
            ConsoleWriter(&mut self.console),
            "[KESTREL BLE_UI] action=rescan"
        );
    }

    /// Deliver one reassembled frame received over BLE piconet (`KS-BLE-1`).
    pub fn on_ble_rx_frame(&mut self, slot: usize, frame: &[u8], ble_rssi_dbm: i16) {
        if self.fault_mode.is_some() {
            return;
        }
        if !self.piconet.is_slot_connected(slot) {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL DROP] reason=BleSlotNotConnected slot={}",
                slot
            );
            return;
        }
        let now = self.clock.now_ms();
        if BleLinkAuthMsg::is_link_auth(frame) {
            self.handle_ble_link_auth(slot, frame, ble_rssi_dbm, now);
            return;
        }
        if is_ble_auth_frame(frame) {
            let mut inner = [0u8; LORA_MAX_FRAME_LEN];
            match self.piconet.open_slot_frame(slot, frame, &mut inner) {
                Ok((meta, inner_len)) => {
                    // Only refresh `last_seen_ms` / RSSI after `KSLF` MAC + monotonic seq passes
                    // so unauthenticated junk can never keep a dead or hijacked slot fresh.
                    self.piconet.touch_peer(slot, ble_rssi_dbm, now);
                    self.ble_rx_count = self.ble_rx_count.saturating_add(1);
                    self.led_activity_until_ms = now.saturating_add(220);
                    if let Some(payload) = inner.get(..inner_len) {
                        self.handle_rx_frame_inner(
                            payload,
                            ble_rssi_dbm,
                            0.0,
                            now,
                            Some(slot),
                            Some(meta),
                        );
                    }
                }
                Err(_) => {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL BLE_AUTH] slot={} drop=kslf_mac_or_replay",
                        slot
                    );
                }
            }
            return;
        }
        // Reject ALL raw un-MAC'd wire frames on both verified slots (no downgrade!) AND
        // unverified slots (never admit unauthenticated BLE traffic into `KestrelNode`).
        if self.piconet.verified_peer_id(slot).is_some() {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL BLE_AUTH] slot={} drop=unauthenticated_frame_on_verified_slot",
                slot
            );
        } else {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL BLE_AUTH] slot={} drop=unverified_slot",
                slot
            );
        }
    }

    fn send_ble_link_up_beacon(&mut self, slot: usize, now: u64) {
        if self.fault_mode.is_some() {
            return;
        }
        let Some(&last) = self.ble_link_beacon_last_ms.get(slot) else {
            return;
        };
        if last > 0 && now.saturating_sub(last) < BLE_LINK_BEACON_COOLDOWN_MS {
            return;
        }
        let mut meta = [0u8; 48];
        let meta_len = encode_text_cbor(0, self.board_name, &mut meta).unwrap_or(0);
        let mut frame = [0u8; LORA_MAX_FRAME_LEN];
        if let Ok(n) = self.node.send_beacon_via(
            meta.get(..meta_len).unwrap_or(&[]),
            3,
            false,
            true,
            &mut frame,
        ) {
            if let Some(f) = frame.get(..n) {
                if let Some(ts) = self.ble_link_beacon_last_ms.get_mut(slot) {
                    *ts = now.max(1);
                }
                let _ = self.enqueue_ble_wire_for_slots(
                    None,
                    Some(slot),
                    f,
                    self.ble_only,
                    self.effective_mesh_id(),
                    None,
                    false,
                    "BLE_LINK_BEACON",
                );
            }
        }
    }

    fn finish_ble_slot_verified(
        &mut self,
        slot: usize,
        peer_hello: &BleLinkHello,
        keys: kestrel_core::piconet::BleLinkSessionKeys,
        confirm_resend: Option<([u8; 8], [u8; 8], [u8; 64])>,
        now: u64,
    ) {
        if let Err(reason) = self.check_ble_peer_policy(slot, peer_hello) {
            self.request_ble_disconnect(slot, reason);
            return;
        }
        if slot == BLE_UPLINK_SLOT && self.ble_uplink_enabled {
            self.ble_uplink_verified = true;
        }
        if self
            .piconet
            .complete_slot_verified(slot, peer_hello, keys, confirm_resend, now)
        {
            let mut ph = [0u8; 16];
            encode_hex_8(&peer_hello.node_id, &mut ph);
            let pstr = core::str::from_utf8(&ph).unwrap_or("?");
            self.display_dirty = true;
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL BLE_AUTH] slot={} peer={} verified=true radio_less={} mesh_id={:08x}",
                slot,
                pstr,
                peer_hello.is_radio_less(),
                peer_hello.mesh_id
            );
            self.send_ble_link_up_beacon(slot, now);
        }
    }

    fn handle_ble_link_auth(&mut self, slot: usize, frame: &[u8], ble_rssi_dbm: i16, now: u64) {
        if self.piconet.is_slot_auth_aborted(slot) {
            return;
        }
        if !self.piconet.allow_auth_rx(slot, now) {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL BLE_AUTH] slot={} verified=false reason=rate_limited",
                slot
            );
            return;
        }
        let Ok(msg) = BleLinkAuthMsg::decode(frame) else {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL BLE_AUTH] slot={} verified=false reason=decode_err",
                slot
            );
            return;
        };
        match msg {
            BleLinkAuthMsg::Init(peer_init) => {
                if self.piconet.verified_peer_id(slot).is_some() {
                    return;
                }
                let own_id = *self.node.identity().node_id();
                if peer_init.node_id == own_id
                    || peer_init.node_id.iter().all(|&b| b == 0)
                    || peer_init.nonce.iter().all(|&b| b == 0)
                {
                    return;
                }
                // If an identical `Init` resend crosses our `Resp` in flight, re-send the exact
                // cached `Resp` without re-keying so the Initiator never ends up half-open.
                if let Some((cached_resp, cached_sig)) =
                    self.piconet.cached_resp_for_init(slot, &peer_init)
                {
                    let resp = BleLinkAuthMsg::Resp {
                        hello: cached_resp,
                        ed_sig: cached_sig,
                    };
                    let mut out = [0u8; KSLA_TX_BUF_LEN];
                    if let Ok(len) = resp.encode(&mut out) {
                        if let Some(slice) = out.get(..len) {
                            let _ = self.enqueue_ksla_tx(slot, slice, "BLE_AUTH_RESP_RETRY");
                        }
                    }
                    self.piconet.touch_peer(slot, ble_rssi_dbm, now);
                    return;
                }
                // Deterministic simultaneous-open tie-break: larger NodeId stays Initiator and
                // waits for the peer's Resp; smaller NodeId yields to Responder.
                if let Some((local_init, _)) = self.piconet.pending_auth_init(slot) {
                    if local_init.node_id > peer_init.node_id {
                        return;
                    }
                }
                if let Err(reason) = self.check_ble_peer_policy(slot, &peer_init) {
                    self.request_ble_disconnect(slot, reason);
                    return;
                }
                let Some((local_resp, eph_priv)) = self.build_local_ble_hello() else {
                    return;
                };
                let resp = BleLinkAuthMsg::build_resp(self.node.identity(), &peer_init, local_resp);
                let BleLinkAuthMsg::Resp {
                    ed_sig: resp_sig, ..
                } = resp
                else {
                    return;
                };
                if self
                    .piconet
                    .set_auth_resp_sent(slot, peer_init, local_resp, resp_sig, eph_priv)
                {
                    let mut out = [0u8; KSLA_TX_BUF_LEN];
                    if let Ok(len) = resp.encode(&mut out) {
                        if let Some(slice) = out.get(..len) {
                            let _ = self.enqueue_ksla_tx(slot, slice, "BLE_AUTH_RESP");
                        }
                    }
                    self.piconet.touch_peer(slot, ble_rssi_dbm, now);
                }
            }
            BleLinkAuthMsg::Resp {
                hello: peer_resp,
                ed_sig,
            } => {
                // If the Responder retransmitted `Resp` while our `Confirm` was dropped in flight,
                // immediately re-queue our cached `Confirm` instead of stalling half-open.
                if let Some((initiator_id, responder_id, conf_sig)) = self
                    .piconet
                    .cached_confirm_for_unconfirmed_slot(slot, &peer_resp.node_id)
                {
                    let confirm = BleLinkAuthMsg::Confirm {
                        initiator_id,
                        responder_id,
                        ed_sig: conf_sig,
                    };
                    let mut out = [0u8; KSLA_TX_BUF_LEN];
                    if let Ok(len) = confirm.encode(&mut out) {
                        if out.get(..len).is_some_and(|s| {
                            self.enqueue_ksla_tx(slot, s, "BLE_AUTH_CONFIRM_RETRY")
                        }) {
                            if let Some(last) = self.ble_link_beacon_last_ms.get_mut(slot) {
                                *last = 0;
                            }
                            self.send_ble_link_up_beacon(slot, now);
                        }
                    }
                    self.piconet.touch_peer(slot, ble_rssi_dbm, now);
                    return;
                }
                let Some((local_init_copy, local_eph_copy)) =
                    self.piconet.pending_auth_init(slot).map(|(i, k)| (*i, *k))
                else {
                    return;
                };
                let mut eph_priv = local_eph_copy;
                let keys_opt = verify_ble_link_resp_and_derive(
                    &local_init_copy,
                    &eph_priv,
                    &peer_resp,
                    &ed_sig,
                );
                eph_priv.zeroize();
                let Some(keys) = keys_opt else {
                    self.request_ble_disconnect(slot, "resp_sig_or_dh_invalid");
                    return;
                };
                // Enforce KeyStore & Slot 3 target policy BEFORE building/queueing `Confirm` so
                // a rejected peer NEVER receives a valid `Confirm` and enters `Verified` alone.
                if let Err(reason) = self.check_ble_peer_policy(slot, &peer_resp) {
                    self.request_ble_disconnect(slot, reason);
                    return;
                }
                let confirm = BleLinkAuthMsg::build_confirm(
                    self.node.identity(),
                    &local_init_copy,
                    &peer_resp,
                );
                let BleLinkAuthMsg::Confirm {
                    initiator_id,
                    responder_id,
                    ed_sig: conf_sig,
                } = confirm
                else {
                    return;
                };
                let mut out = [0u8; KSLA_TX_BUF_LEN];
                let queued = confirm.encode(&mut out).ok().is_some_and(|len| {
                    out.get(..len)
                        .is_some_and(|s| self.enqueue_ksla_tx(slot, s, "BLE_AUTH_CONFIRM"))
                });
                if !queued {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL BLE_AUTH] slot={} verified=false reason=confirm_queue_full",
                        slot
                    );
                    return;
                }
                self.piconet.touch_peer(slot, ble_rssi_dbm, now);
                self.finish_ble_slot_verified(
                    slot,
                    &peer_resp,
                    keys,
                    Some((initiator_id, responder_id, conf_sig)),
                    now,
                );
            }
            BleLinkAuthMsg::Confirm {
                initiator_id,
                responder_id,
                ed_sig,
            } => {
                let Some((peer_init_copy, local_resp_copy, local_eph_copy)) = self
                    .piconet
                    .pending_auth_resp(slot)
                    .map(|(pi, lr, k)| (*pi, *lr, *k))
                else {
                    return;
                };
                let mut eph_priv = local_eph_copy;
                let keys_opt = verify_ble_link_confirm_and_derive(
                    &peer_init_copy,
                    &local_resp_copy,
                    &eph_priv,
                    &initiator_id,
                    &responder_id,
                    &ed_sig,
                );
                eph_priv.zeroize();
                let Some(keys) = keys_opt else {
                    self.request_ble_disconnect(slot, "confirm_sig_or_dh_invalid");
                    return;
                };
                if let Err(reason) = self.check_ble_peer_policy(slot, &peer_init_copy) {
                    self.request_ble_disconnect(slot, reason);
                    return;
                }
                self.piconet.touch_peer(slot, ble_rssi_dbm, now);
                self.finish_ble_slot_verified(slot, &peer_init_copy, keys, None, now);
            }
        }
    }

    /// Pop the next queued outbound encrypted Kestrel wire frame for BLE GATT transmission.
    pub fn pop_ble_tx_frame(&mut self, out: &mut [u8]) -> Option<usize> {
        self.pop_ble_tx_frame_routed(out).map(|(len, _, _)| len)
    }

    /// Pop the next queued outbound encrypted Kestrel wire frame along with its optional
    /// originating BLE slot (so multi-slot hubs avoid echoing relayed frames back to the sender).
    pub fn pop_ble_tx_frame_with_origin(
        &mut self,
        out: &mut [u8],
    ) -> Option<(usize, Option<usize>)> {
        self.pop_ble_tx_frame_routed(out)
            .map(|(len, origin, _)| (len, origin))
    }

    /// Pop the next queued outbound BLE frame in strict FIFO order along with `(len, origin_slot, target_slot)`.
    ///
    /// Dedicated `KSLA` v2 control frames are drained ahead of `KSLF` traffic so data fan-out can
    /// never starve or drop `Init`/`Resp`/`Confirm`. Strict FIFO preserves monotonic per-slot `KSLF`
    /// sequence ordering on the wire.
    pub fn pop_ble_tx_frame_routed(
        &mut self,
        out: &mut [u8],
    ) -> Option<(usize, Option<usize>, Option<usize>)> {
        let kcap = self.ksla_tx_queue.len();
        if self.ksla_tx_q_len > 0 && kcap > 0 {
            let head = usize::from(self.ksla_tx_q_head) % kcap;
            let kslot = self.ksla_tx_queue.get_mut(head)?;
            let len = usize::from(kslot.len);
            if !kslot.used || len == 0 || len > out.len() {
                return None;
            }
            let target = usize::from(kslot.target_slot);
            if let (Some(src), Some(dst)) = (kslot.buf.get(..len), out.get_mut(..len)) {
                dst.copy_from_slice(src);
            }
            kslot.used = false;
            kslot.len = 0;
            kslot.target_slot = 0;
            self.ksla_tx_q_head = ((head + 1) % kcap) as u8;
            self.ksla_tx_q_len = self.ksla_tx_q_len.saturating_sub(1);
            self.display_dirty = true;
            return Some((len, None, Some(target)));
        }
        let cap = self.ble_tx_queue.len();
        if self.ble_tx_q_len == 0 || cap == 0 {
            return None;
        }
        let head = usize::from(self.ble_tx_q_head) % cap;
        let slot = self.ble_tx_queue.get_mut(head)?;
        let len = usize::from(slot.len);
        if !slot.used || len == 0 || len > out.len() {
            return None;
        }
        let origin = BlePendingTx::decode_slot(slot.origin_slot);
        let target = BlePendingTx::decode_slot(slot.target_slot);
        if let (Some(src), Some(dst)) = (slot.buf.get(..len), out.get_mut(..len)) {
            dst.copy_from_slice(src);
        }
        slot.used = false;
        slot.len = 0;
        slot.origin_slot = BLE_SLOT_NONE;
        slot.target_slot = BLE_SLOT_NONE;
        self.ble_tx_q_head = ((head + 1) % cap) as u8;
        self.ble_tx_q_len = self.ble_tx_q_len.saturating_sub(1);
        if !BleLinkAuthMsg::is_link_auth(out.get(..len).unwrap_or(&[])) {
            self.ble_tx_count = self.ble_tx_count.saturating_add(1);
        }
        self.display_dirty = true;
        Some((len, origin, target))
    }

    fn enqueue_ksla_tx(&mut self, target_slot: usize, frame: &[u8], tag: &'static str) -> bool {
        if self.fault_mode.is_some()
            || frame.is_empty()
            || frame.len() > KSLA_TX_BUF_LEN
            || target_slot >= MAX_PICONET_PEERS
        {
            return false;
        }
        let cap = self.ksla_tx_queue.len();
        if usize::from(self.ksla_tx_q_len) >= cap || cap == 0 {
            return false;
        }
        let tail = (usize::from(self.ksla_tx_q_head) + usize::from(self.ksla_tx_q_len)) % cap;
        if let Some(slot) = self.ksla_tx_queue.get_mut(tail) {
            if let Some(dst) = slot.buf.get_mut(..frame.len()) {
                dst.copy_from_slice(frame);
            }
            slot.len = frame.len() as u8;
            slot.target_slot = target_slot as u8;
            slot.used = true;
            self.ksla_tx_q_len = self.ksla_tx_q_len.saturating_add(1);
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL BLE_TX] tag={} len={}",
                tag,
                frame.len()
            );
            return true;
        }
        false
    }

    fn enqueue_ble_tx(&mut self, frame: &[u8], tag: &'static str) -> bool {
        let orig_non_lora = self.ble_only;
        let mesh_id = self.effective_mesh_id();
        self.enqueue_ble_wire_for_slots(None, None, frame, orig_non_lora, mesh_id, None, false, tag)
    }

    fn enqueue_ble_tx_target(
        &mut self,
        target_slot: usize,
        frame: &[u8],
        tag: &'static str,
    ) -> bool {
        let orig_non_lora = self.ble_only;
        let mesh_id = self.effective_mesh_id();
        self.enqueue_ble_wire_for_slots(
            None,
            Some(target_slot),
            frame,
            orig_non_lora,
            mesh_id,
            None,
            false,
            tag,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn enqueue_ble_wire_for_slots(
        &mut self,
        origin_slot: Option<usize>,
        target_slot: Option<usize>,
        frame: &[u8],
        orig_non_lora: bool,
        origin_mesh_id: u32,
        vouched_src_id: Option<[u8; 8]>,
        allow_unverified_raw: bool,
        tag: &'static str,
    ) -> bool {
        if self.fault_mode.is_some() || frame.is_empty() || frame.len() > LORA_MAX_FRAME_LEN {
            return false;
        }
        let mut any_queued = false;
        for slot in 0..MAX_PICONET_PEERS {
            if usize::from(self.ble_tx_q_len) >= self.ble_tx_queue.len() {
                break;
            }
            if !self.piconet.is_slot_connected(slot) {
                continue;
            }
            if target_slot.is_some_and(|t| t != slot) || origin_slot == Some(slot) {
                continue;
            }
            if self.piconet.verified_peer_id(slot).is_some() {
                let mut env = [0u8; BLE_AUTH_MAX_FRAME_LEN];
                if let Ok(elen) = self.piconet.seal_slot_frame(
                    slot,
                    orig_non_lora,
                    origin_mesh_id,
                    vouched_src_id,
                    frame,
                    &mut env,
                ) {
                    if env.get(..elen).is_some_and(|s| {
                        self.enqueue_ble_raw_frame(origin_slot, Some(slot), s, tag)
                    }) {
                        any_queued = true;
                    }
                }
            } else if allow_unverified_raw
                && self.enqueue_ble_raw_frame(origin_slot, Some(slot), frame, tag)
            {
                any_queued = true;
            }
        }
        any_queued
    }

    fn enqueue_ble_raw_frame(
        &mut self,
        origin_slot: Option<usize>,
        target_slot: Option<usize>,
        frame: &[u8],
        tag: &'static str,
    ) -> bool {
        if self.fault_mode.is_some() || frame.is_empty() || frame.len() > BLE_AUTH_MAX_FRAME_LEN {
            return false;
        }
        let cap = self.ble_tx_queue.len();
        if usize::from(self.ble_tx_q_len) >= cap || cap == 0 {
            return false;
        }
        let tail = (usize::from(self.ble_tx_q_head) + usize::from(self.ble_tx_q_len)) % cap;
        if let Some(slot) = self.ble_tx_queue.get_mut(tail) {
            if let Some(dst) = slot.buf.get_mut(..frame.len()) {
                dst.copy_from_slice(frame);
            }
            slot.len = frame.len() as u16;
            slot.origin_slot = BlePendingTx::encode_slot(origin_slot);
            slot.target_slot = BlePendingTx::encode_slot(target_slot);
            slot.used = true;
            self.ble_tx_q_len = self.ble_tx_q_len.saturating_add(1);
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL BLE_TX] tag={} len={}",
                tag,
                frame.len()
            );
            return true;
        }
        false
    }

    /// Choose reply transport by peer (never blindly by inbound transport — PR #7 Must-Fix #2).
    ///
    /// - Radio-less (`ble_only`) nodes always reply over BLE.
    /// - Hybrid LoRa+BLE nodes reply BLE-only ONLY when `peer_id` is the verified direct peer on
    ///   `rx_ble_slot` OR a handheld vouched by a verified radio-less hub on `rx_ble_slot`.
    ///   Replies to remote LoRa peers whose frame arrived forwarded over BLE go over LoRa.
    fn reply_ble_slot_for(
        &self,
        peer_id: &[u8; 8],
        rx_ble_slot: Option<usize>,
        now: u64,
    ) -> Option<usize> {
        if self.ble_only {
            return rx_ble_slot
                .filter(|&s| self.piconet.verified_peer_id(s).is_some())
                .or_else(|| self.piconet.verified_slot_for(peer_id, now))
                .or_else(|| self.piconet.verified_hub_slot_for_handheld(peer_id, now))
                .or(rx_ble_slot);
        }
        if let Some(s) = rx_ble_slot {
            if self.piconet.verified_peer_id(s) == Some(*peer_id)
                || self.piconet.is_hub_vouched_handheld(s, peer_id, now)
            {
                return Some(s);
            }
        }
        None
    }

    fn was_recently_delivered(&self, digest: [u8; 12], now: u64) -> bool {
        let base = self.dual_rx_base_ms;
        self.dual_rx_seen.iter().any(|&(d, ts_plus1)| {
            if ts_plus1 == 0 || d != digest {
                return false;
            }
            let abs_ts = base.saturating_add(u64::from(ts_plus1 - 1));
            now.saturating_sub(abs_ts) <= 10_000
        })
    }

    fn mark_recently_delivered(&mut self, digest: [u8; 12], now: u64) {
        const DUAL_RX_REBASE_SPAN_MS: u64 = 1u64 << 30;
        let any_used = self.dual_rx_seen.iter().any(|&(_, ts_plus1)| ts_plus1 > 0);
        if !any_used {
            self.dual_rx_base_ms = now;
        } else if now < self.dual_rx_base_ms {
            let shift = self.dual_rx_base_ms - now;
            if shift < DUAL_RX_REBASE_SPAN_MS {
                let shift32 = shift as u32;
                for entry in &mut self.dual_rx_seen {
                    if entry.1 > 0 {
                        entry.1 = (entry.1 - 1).saturating_add(shift32).saturating_add(1);
                    }
                }
                self.dual_rx_base_ms = now;
            }
        } else if now.saturating_sub(self.dual_rx_base_ms) >= DUAL_RX_REBASE_SPAN_MS {
            let old_base = self.dual_rx_base_ms;
            let new_base = now.saturating_sub(10_000);
            for entry in &mut self.dual_rx_seen {
                if entry.1 == 0 {
                    continue;
                }
                let abs_ts = old_base.saturating_add(u64::from(entry.1 - 1));
                if now.saturating_sub(abs_ts) > 10_000 {
                    *entry = ([0u8; 12], 0);
                } else {
                    #[allow(clippy::cast_possible_truncation)]
                    {
                        entry.1 =
                            abs_ts.saturating_sub(new_base).min(u64::from(u32::MAX - 1)) as u32 + 1;
                    }
                }
            }
            self.dual_rx_base_ms = new_base;
        }
        #[allow(clippy::cast_possible_truncation)]
        let ts_plus1 = now
            .saturating_sub(self.dual_rx_base_ms)
            .min(u64::from(u32::MAX - 1)) as u32
            + 1;
        for entry in &mut self.dual_rx_seen {
            if entry.1 > 0 && entry.0 == digest {
                entry.1 = ts_plus1;
                return;
            }
        }
        let idx = usize::from(self.dual_rx_cursor) % self.dual_rx_seen.len();
        if let Some(slot) = self.dual_rx_seen.get_mut(idx) {
            *slot = (digest, ts_plus1);
        }
        self.dual_rx_cursor = self.dual_rx_cursor.wrapping_add(1);
    }

    fn handle_rx_frame(&mut self, frame: &[u8], rssi_dbm: i16, snr_db: f32, now: u64) {
        self.handle_rx_frame_inner(frame, rssi_dbm, snr_db, now, None, None);
    }

    fn handle_rx_frame_inner(
        &mut self,
        frame: &[u8],
        rssi_dbm: i16,
        snr_db: f32,
        now: u64,
        ble_slot: Option<usize>,
        auth_meta: Option<BleAuthFrameMeta>,
    ) {
        let via_ble = ble_slot.is_some();
        self.led_activity_until_ms = now.saturating_add(280);
        self.led.set(true);
        if !via_ble && rssi_dbm != 0 {
            self.last_rssi = rssi_dbm;
            self.last_snr_tenths = (snr_db * 10.0) as i16;
        }
        let rx_mtu = if via_ble {
            BLE_MAX_FRAME_LEN
        } else {
            LORA_MAX_FRAME_LEN
        };
        self.display_dirty = true;
        let Ok(hdr) = FrameHeader::decode(frame, rx_mtu) else {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL DROP] reason=InvalidHeader len={} rssi={} snr={}",
                frame.len(),
                rssi_dbm,
                FmtDec2(snr_db)
            );
            return;
        };

        let hops_taken = hdr.hop_start.saturating_sub(hdr.hop_limit);
        let mut src_hex = [0u8; 16];
        encode_hex_8(&hdr.src_id, &mut src_hex);
        let src_str = core::str::from_utf8(&src_hex).unwrap_or("?");

        // Bench-only 2-hop relay test filter: drop direct 0-hop packets locally.
        if self.require_relayed && hops_taken == 0 {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL FILTER] ignored_direct_0hop type={:?} src={} rssi={} snr={}",
                hdr.frame_type,
                src_str,
                rssi_dbm,
                FmtDec2(snr_db)
            );
            return;
        }

        let own_id = *self.node.identity().node_id();
        let our_tag = [own_id[0], own_id[1], own_id[2], own_id[3]];
        let frame_digest = RelaySeenRing::<1>::frame_digest(frame);
        if via_ble {
            if let Some(d) = frame_digest {
                if self.was_recently_delivered(d, now) {
                    return;
                }
            }
        }
        if hdr.frame_type == FrameType::Open {
            self.handle_open_rx_frame(frame, rssi_dbm, snr_db, now, via_ble);
            return;
        }
        if hdr.frame_type == FrameType::DmHandshake && !hdr.is_broadcast {
            let open_tag = self.open_identity.as_ref().map(|id| {
                let oid = id.open_src_id();
                [oid[0], oid[1], oid[2], oid[3]]
            });
            if open_tag == Some(hdr.dst_tag)
                && self.handle_open_rescue_dm_handshake(
                    &hdr, frame, rssi_dbm, snr_db, hops_taken, now, ble_slot,
                )
            {
                return;
            }
            if hdr.dst_tag == our_tag {
                self.handle_dm_handshake(&hdr, frame, rssi_dbm, snr_db, hops_taken, now, ble_slot);
                return;
            }
        }

        // RFC-0004 §3.1: cancel any pending queued Client LoRa relay ONLY when a distinct neighbor
        // relays the frame over LoRa (never on a BLE copy, which is not heard by LoRa neighbors!).
        // Also cancel any pending `BLE_BRIDGE` LoRa TX if a sibling radio board already transmitted
        // that exact frame onto LoRa (two radio boards on one hub -> one LoRa TX, not two).
        // Security (N2-2): never cancel a `"RELAY_DIRECTED"` slot admitted because inbound
        // `hdr.next_hop == our_handle` (we are the sole designated carrier).
        // Security (N2-1b): collect ALL cancelled non-Initial grants (`Retry`/`Fallback`/
        // `HopUpgrade`) into a fixed stack array and roll them back LIFO right AFTER
        // `on_rx_frame_with_transport` processes this canceling duplicate (skipping `Initial` so
        // an `Initial` slot in `tx_queue` can never shadow a co-queued `HopUpgrade`/`Retry`/
        // `Fallback` grant, and ensuring the canceling copy cannot self-admit in the same tick).
        let mut deferred_rollbacks = [RelayGrant::None; MAX_PENDING_TX];
        let mut deferred_rollback_count = 0usize;
        if !via_ble {
            for slot in &mut self.tx_queue {
                if slot.used
                    && (slot.tag == "RELAY"
                        || slot.tag == "RELAY_LOCAL"
                        || slot.tag == "BLE_BRIDGE")
                {
                    if let Some(q_frame) = slot.buf.get(..slot.len) {
                        let cancel_bridge = slot.tag == "BLE_BRIDGE"
                            && RelaySeenRing::<1>::frame_digest(q_frame) == frame_digest
                            && FrameHeader::decode(q_frame, LORA_MAX_FRAME_LEN)
                                .is_ok_and(|qh| hdr.hop_limit <= qh.hop_limit);
                        if cancel_bridge
                            || self.node.should_cancel_queued_relay(q_frame, frame, now)
                        {
                            if !matches!(slot.relay_grant, RelayGrant::None | RelayGrant::Initial)
                                && deferred_rollback_count < deferred_rollbacks.len()
                            {
                                if let Some(dst) =
                                    deferred_rollbacks.get_mut(deferred_rollback_count)
                                {
                                    *dst = slot.relay_grant;
                                    deferred_rollback_count += 1;
                                }
                            }
                            slot.used = false;
                            slot.relay_grant = RelayGrant::None;
                            let _ = writeln!(
                                ConsoleWriter(&mut self.console),
                                "[KESTREL RELAY_CANCEL] duplicate_overheard type={:?} src={} tag={}",
                                hdr.frame_type,
                                src_str,
                                slot.tag
                            );
                        }
                    }
                }
            }
        }

        let mut pt_out = [0u8; BLE_MAX_FRAME_LEN];
        let mut ack_out = [0u8; LORA_MAX_FRAME_LEN];
        let mut relay_out = [0u8; LORA_MAX_FRAME_LEN];
        #[cfg_attr(not(feature = "insecure-bench-group"), allow(unused_mut))]
        let mut report = self.node.on_rx_frame_with_transport(
            frame,
            snr_db,
            now,
            rx_mtu,
            !via_ble,
            &mut pt_out,
            &mut ack_out,
            &mut relay_out,
        );
        for &grant in deferred_rollbacks
            .get(..deferred_rollback_count)
            .unwrap_or(&[])
            .iter()
            .rev()
        {
            let _ = self.node.rollback_relay_grant(frame, grant);
        }

        // In bench-dev mode (`insecure-bench-group`), if a known peer's `GroupData` frame fails
        // AEAD decryption (e.g. peer rebooted into a higher epoch before its beacon arrived, or
        // receiver joined late), test-decrypt using `derive_bench_sender_chain(src_id, hdr.epoch)`.
        // `decrypt_group` still verifies the strict Ed25519 signature first; if retry fails, the
        // prior chain is restored untouched so unauthenticated spoofers cannot mutate state.
        #[cfg(feature = "insecure-bench-group")]
        if matches!(report.event, RxEvent::Dropped(DropReason::AuthFailed))
            && hdr.frame_type == FrameType::GroupData
            && hdr.epoch > 0
            && self.node.keystore().get(&hdr.src_id).is_some()
        {
            let prev_chain = self.node.group(0).and_then(|g| g.sender_chain(&hdr.src_id));
            let bench_chain = derive_bench_sender_chain(&hdr.src_id, hdr.epoch);
            let already_same = prev_chain.is_some_and(|c| c == bench_chain);
            if !already_same {
                if let Some(grp) = self.node.group_mut(0) {
                    let _ = grp.set_sender_chain(hdr.src_id, bench_chain);
                }
                let retry = self.node.on_rx_frame(
                    frame,
                    snr_db,
                    now,
                    &mut pt_out,
                    &mut ack_out,
                    &mut relay_out,
                );
                if matches!(retry.event, RxEvent::GroupDelivered { .. }) {
                    let mut updated = false;
                    for idx in 0..self.peer_chain_epochs.len() {
                        if let Some(slot) = self.peer_chain_epochs.get_mut(idx) {
                            if slot.0 == hdr.src_id && slot.1 != 0 {
                                slot.1 = hdr.epoch;
                                if let Some(flag) = self.peer_custom_skd.get_mut(idx) {
                                    *flag = false;
                                }
                                updated = true;
                                break;
                            }
                        }
                    }
                    if !updated {
                        for idx in 0..self.peer_chain_epochs.len() {
                            if let Some(slot) = self.peer_chain_epochs.get_mut(idx) {
                                if slot.1 == 0 {
                                    *slot = (hdr.src_id, hdr.epoch);
                                    if let Some(flag) = self.peer_custom_skd.get_mut(idx) {
                                        *flag = false;
                                    }
                                    break;
                                }
                            }
                        }
                    }
                    report = retry;
                } else if let (Some(prev), Some(grp)) = (prev_chain, self.node.group_mut(0)) {
                    let _ = grp.set_sender_chain(hdr.src_id, prev);
                }
            }
        }

        // Must-Fix #1, #2 & `V-TRUST`: Record a radio-less hub's vouch for reply steering ONLY
        // AFTER `KestrelNode` cryptographically authenticated the inner frame as coming from
        // `hdr.src_id`, AND only when the vouching hub is explicitly on `ble_bridge_allowlist`
        // (never merely pinned for DM contact verification, and never from opaque unauthenticated
        // transit bytes).
        if let (Some(rx_slot), Some(meta)) = (ble_slot, auth_meta) {
            let inner_src_authenticated = matches!(
                report.event,
                RxEvent::BeaconAccepted { .. }
                    | RxEvent::DmDelivered { .. }
                    | RxEvent::SenderKeyInstalled { .. }
                    | RxEvent::SenderKeyUnchanged { .. }
                    | RxEvent::AckVerified(_)
                    | RxEvent::GroupDelivered {
                        individually_signed: true,
                        ..
                    }
            );
            if inner_src_authenticated {
                if let Some(verified_peer) = self.piconet.verified_peer_id(rx_slot) {
                    if self.piconet.verified_peer_radio_less(rx_slot)
                        && self.is_explicit_ble_bridge_allowed(&verified_peer)
                        && meta.orig_non_lora
                        && meta.vouched_src_id == Some(hdr.src_id)
                        && hdr.src_id != verified_peer
                        && hdr.hop_limit.saturating_add(1) == hdr.hop_start
                    {
                        self.piconet
                            .record_hub_vouched_handheld(rx_slot, hdr.src_id, now);
                    }
                }
            }
        }

        // KC-98 / KA-10: When an Ed25519-authenticated Mode A `GroupData` frame from an
        // allow-listed member failed decryption due to a missing or out-of-sync sender chain,
        // enqueue a rate-limited sender-key recovery request (while preserving `OpaqueTransit`).
        if let Some((g_idx, sync_src)) = report.group_key_sync_needed {
            if self.fault_mode.is_none() && sync_src != *self.node.identity().node_id() {
                self.queue_skd_recovery(g_idx, sync_src, hdr.epoch, hdr.seq, via_ble, now);
            }
        }

        match report.event {
            RxEvent::BeaconAccepted { src_id } => {
                // Install or refresh the verified peer's default bench Mode A sender chain
                // when first seen, when missing from group 0, or when the peer rebooted into a
                // strictly higher epoch (never clobbering an explicit custom SKD for the same epoch).
                let mut should_install = false;
                let mut matched_idx: Option<usize> = None;
                for idx in 0..self.peer_chain_epochs.len() {
                    if let Some(slot) = self.peer_chain_epochs.get_mut(idx) {
                        if slot.0 == src_id && slot.1 != 0 {
                            matched_idx = Some(idx);
                            if hdr.epoch > slot.1 {
                                slot.1 = hdr.epoch;
                                if let Some(flag) = self.peer_custom_skd.get_mut(idx) {
                                    *flag = false;
                                }
                                should_install = true;
                            }
                            break;
                        }
                    }
                }
                if matched_idx.is_none() {
                    for idx in 0..self.peer_chain_epochs.len() {
                        if let Some(slot) = self.peer_chain_epochs.get_mut(idx) {
                            if slot.1 == 0 {
                                *slot = (src_id, hdr.epoch);
                                if let Some(flag) = self.peer_custom_skd.get_mut(idx) {
                                    *flag = false;
                                }
                                matched_idx = Some(idx);
                                should_install = true;
                                break;
                            }
                        }
                    }
                }
                #[cfg(not(feature = "insecure-bench-group"))]
                let _ = matched_idx;
                #[cfg(feature = "insecure-bench-group")]
                {
                    let is_custom = matched_idx
                        .and_then(|i| self.peer_custom_skd.get(i).copied())
                        .unwrap_or(false);
                    let missing_chain = self
                        .node
                        .group(0)
                        .is_some_and(|g| !g.has_sender_chain(src_id));
                    if (should_install || missing_chain) && !is_custom {
                        if let Some(grp) = self.node.group_mut(0) {
                            let chain = derive_bench_sender_chain(&src_id, hdr.epoch);
                            let _ = grp.allow_member_auto(src_id);
                            let _ = grp.set_sender_chain(src_id, chain);
                        }
                    }
                }
                if should_install {
                    // Security (KA-23): NEVER erase/rewrite a flash sector for unpinned Observed
                    // peer beacons (prevents single-radio A2 flash-wear DoS). Only persist eagerly
                    // when updating an explicitly Pinned peer's metadata.
                    let is_pinned = self.node.keystore().get(&src_id).is_some_and(|r| r.pinned);
                    if is_pinned && self.storage_ok {
                        let _ = self.node.save_keystore(&mut self.storage);
                    }
                    self.set_headline("BEACON VERIFIED");
                    self.set_last_msg(src_str);
                }
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL BEACON] peer={} hops={} rssi={} snr={}",
                    src_str,
                    hops_taken,
                    rssi_dbm,
                    FmtDec2(snr_db)
                );
                // KA-54: Only attribute the BLE piconet peer's NodeId from a direct 0-hop beacon
                // arriving over BLE with immutable signed `hop_start == 0 && hop_limit == 0`
                // (never from a multi-hop or LoRa-forwarded third-party beacon, Draft 3.1 §8 (8)).
                if let Some(slot) = ble_slot {
                    if hdr.hop_start == 0 && hdr.hop_limit == 0 && hops_taken == 0 {
                        if let Some(p) = self.piconet.peer(slot) {
                            if p.node_id == [0u8; 8] {
                                let mut updated = p.info;
                                updated.node_id = src_id;
                                let _ = self
                                    .piconet
                                    .set_peer_connected(slot, updated, rssi_dbm, now);
                            }
                        }
                    }
                }
            }
            RxEvent::DmDelivered {
                src_id,
                plaintext_len,
            } => {
                // RFC-0003 §6.4 (`R-01`, `M-2b`, `F-06`) & DE-01 §2.5: Only DMs delivered on the
                // victim's isolated `open_x25519` rescue identity (`dst_tag == open_src_id[0..4]`)
                // close the post-SOS window and promote the responder. Rescuer-side
                // `OpenRescueInitiator` DMs arrive on our own node tag and receive identical
                // isolation (no Admin/Gateway, amber `SOS?` display, never touch SKD ledgers).
                let is_rescue_dm = self.open_identity.as_ref().is_some_and(|id| {
                    let oid = id.open_src_id();
                    hdr.dst_tag == [oid[0], oid[1], oid[2], oid[3]]
                });
                let is_rescue_initiator_dm =
                    !is_rescue_dm && self.node.has_open_rescue_initiator_session(&src_id);
                let is_any_rescue_dm = is_rescue_dm || is_rescue_initiator_dm;
                let is_pinned = self.node.keystore().get(&src_id).is_some_and(|r| r.pinned);
                let rescue_unverified = is_any_rescue_dm && !is_pinned;
                if is_rescue_dm {
                    self.sos_group.note_rescue_rx(now);
                }
                if is_rescue_dm && self.open_sos.dm_window_mut().on_dm_established(src_id, now) {
                    let _ = self
                        .node
                        .mark_open_rescue_session_local_engaged(&src_id, now);
                    self.sync_sos_protected_peers(now);
                }
                // Any authenticated private DM_DATA from `src_id` proves bidirectional DM liveness;
                // clear any stale `unacked_reply` downgrade (never triggered by rescue sessions).
                if !is_any_rescue_dm {
                    skd_reply_ledger_clear_unacked(&mut self.skd_reply_ledgers, src_id);
                }
                let pt = pt_out.get(..plaintext_len).unwrap_or(&[]);
                if is_any_rescue_dm {
                    // RFC-0003 §6.4 / DE-01 §2.5: NEVER invoke Admin (port 4) or GatewayEnvelope
                    // handlers on any rescue DM session (victim responder OR rescuer initiator);
                    // drop and count forbidden control payloads instead of executing or displaying.
                    if is_admin_cbor(pt) || GatewayEnvelope::decode_cbor(pt).is_ok() {
                        self.node.record_rescue_isolation_drop();
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL SEC] rescue_isolation_drop peer={}",
                            src_str
                        );
                    } else {
                        // RFC-0003 §6.4 (`F-06`) / DE-01 §2.5: Rescue DM is marked unverified/amber
                        // (`SOS?`) until out-of-band SAS confirmation.
                        let text = extract_text_from_cbor(pt);
                        self.set_headline(if rescue_unverified {
                            "SOS DM (UNVERIFIED)"
                        } else {
                            "SOS DM (VERIFIED)"
                        });
                        self.set_last_msg(text);
                        let src4 = [
                            src_hex[0].to_ascii_uppercase(),
                            src_hex[1].to_ascii_uppercase(),
                            src_hex[2].to_ascii_uppercase(),
                            src_hex[3].to_ascii_uppercase(),
                        ];
                        self.push_chat_meta(
                            if rescue_unverified {
                                *b"SOS?"
                            } else {
                                *b"SOS "
                            },
                            net_family::KESTREL,
                            "KS",
                            0,
                            via_ble,
                            hops_taken,
                            rssi_dbm,
                            (snr_db * 10.0) as i16,
                            0,
                            src4,
                            text,
                        );
                        #[cfg(feature = "debug-plaintext-cli")]
                        {
                            let mut w = ConsoleWriter(&mut self.console);
                            let _ = write!(
                                w,
                                "[KESTREL DM_RX] transport={} rescue_unverified={} from={} hops={} rssi={} snr={} text=",
                                if via_ble { "BLE" } else { "LORA" },
                                rescue_unverified,
                                src_str,
                                hops_taken,
                                rssi_dbm,
                                FmtDec2(snr_db)
                            );
                            write_sanitized_log(&mut w, text);
                            let _ = writeln!(w);
                        }
                        #[cfg(not(feature = "debug-plaintext-cli"))]
                        {
                            let _ = writeln!(
                                ConsoleWriter(&mut self.console),
                                "[KESTREL DM_RX] transport={} rescue_unverified={} hops={} rssi={} snr={}",
                                if via_ble { "BLE" } else { "LORA" },
                                rescue_unverified,
                                hops_taken,
                                rssi_dbm,
                                FmtDec2(snr_db)
                            );
                        }
                        self.emit_json_chat_event(
                            "dm_rx",
                            if via_ble { "BLE" } else { "LORA" },
                            net_family::KESTREL,
                            if rescue_unverified { "SOS?" } else { "SOS" },
                            0,
                            src_str,
                            hops_taken,
                            rssi_dbm,
                            (snr_db * 10.0) as i16,
                            text,
                        );
                    }
                } else if is_admin_cbor(pt) {
                    self.handle_admin_dm(
                        &report.event,
                        pt,
                        src_str,
                        hops_taken,
                        rssi_dbm,
                        snr_db,
                        now,
                    );
                } else if let Ok(gw_env) = GatewayEnvelope::decode_cbor(pt) {
                    self.handle_gateway_envelope_rx(&gw_env, src_id, src_str, via_ble);
                } else {
                    let text = extract_text_from_cbor(pt);
                    if let Some(chal_hex) = text.strip_prefix("ADMIN_CHAL ") {
                        let mut chal = [0u8; 16];
                        if decode_hex(chal_hex.trim(), &mut chal) == Some(16) {
                            self.last_admin_challenge = Some((src_id, chal));
                        }
                    }
                    self.set_headline(if via_ble {
                        "DM RX (BLE)"
                    } else if hops_taken > 0 {
                        "DM RX (RELAYED)"
                    } else {
                        "DM RX (DIRECT)"
                    });
                    self.set_last_msg(text);
                    let src4 = [
                        src_hex[0].to_ascii_uppercase(),
                        src_hex[1].to_ascii_uppercase(),
                        src_hex[2].to_ascii_uppercase(),
                        src_hex[3].to_ascii_uppercase(),
                    ];
                    self.push_chat_meta(
                        if via_ble { *b"BDM " } else { *b"DM  " },
                        net_family::KESTREL,
                        "KS",
                        0,
                        via_ble,
                        hops_taken,
                        rssi_dbm,
                        (snr_db * 10.0) as i16,
                        0,
                        src4,
                        text,
                    );
                    #[cfg(feature = "debug-plaintext-cli")]
                    {
                        let mut w = ConsoleWriter(&mut self.console);
                        let _ = write!(
                            w,
                            "[KESTREL DM_RX] transport={} from={} hops={} rssi={} snr={} text=",
                            if via_ble { "BLE" } else { "LORA" },
                            src_str,
                            hops_taken,
                            rssi_dbm,
                            FmtDec2(snr_db)
                        );
                        write_sanitized_log(&mut w, text);
                        let _ = writeln!(w);
                    }
                    #[cfg(not(feature = "debug-plaintext-cli"))]
                    {
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL DM_RX] transport={} hops={} rssi={} snr={}",
                            if via_ble { "BLE" } else { "LORA" },
                            hops_taken,
                            rssi_dbm,
                            FmtDec2(snr_db)
                        );
                    }
                    self.emit_json_chat_event(
                        "dm_rx",
                        if via_ble { "BLE" } else { "LORA" },
                        net_family::KESTREL,
                        "KS",
                        0,
                        src_str,
                        hops_taken,
                        rssi_dbm,
                        (snr_db * 10.0) as i16,
                        text,
                    );
                }
                // Receiving an authenticated private DM proves the session is alive at the peer;
                // clear unanswered-request streak and outage re-arm backoff without resetting
                // attempts (never touched by isolated rescue sessions).
                if !is_any_rescue_dm {
                    let now_s = (now / 1_000).min(u64::from(u32::MAX)) as u32;
                    skd_recovery_on_peer_auth_traffic(&mut self.skd_recovery_states, src_id, now_s);
                }
            }
            RxEvent::SenderKeyInstalled {
                group_idx,
                src_id,
                sender_epoch,
            } => {
                if group_idx == 0 {
                    let mut updated = false;
                    for idx in 0..self.peer_chain_epochs.len() {
                        if let Some(slot) = self.peer_chain_epochs.get_mut(idx) {
                            if slot.0 == src_id && slot.1 != 0 {
                                slot.1 = sender_epoch;
                                if let Some(flag) = self.peer_custom_skd.get_mut(idx) {
                                    *flag = true;
                                }
                                updated = true;
                                break;
                            }
                        }
                    }
                    if !updated {
                        for idx in 0..self.peer_chain_epochs.len() {
                            if let Some(slot) = self.peer_chain_epochs.get_mut(idx) {
                                if slot.1 == 0 {
                                    *slot = (src_id, sender_epoch);
                                    if let Some(flag) = self.peer_custom_skd.get_mut(idx) {
                                        *flag = true;
                                    }
                                    break;
                                }
                            }
                        }
                    }
                }
                // KC-54 + KC-16: Installing a new or changed sender key is a structural write and
                // commits immediately outside the ordinary traffic wear budget (so forming a multi-
                // node group or rotating keys in one sitting never leaves keys in RAM only!).
                // Remotely-triggered repeat rotations from the same `(group_idx, src_id)` remain
                // bounded by a separate small hourly cap (`<= 4/h`, `>= 60 s` spacing after the
                // first rotation) so an insider SKD storm cannot wear out flash (`KC-16`).
                if self.storage_ok && self.fault_mode.is_none() {
                    if now.saturating_sub(self.skd_saves_hour_start_ms) >= 3_600_000 {
                        self.skd_saves_hour_start_ms = now;
                        self.skd_first_saves_this_hour = 0;
                        self.skd_repeat_saves_this_hour = 0;
                        for r in &mut self.skd_peer_rates {
                            r.saves_this_hour = 0;
                        }
                    }
                    let g_u8 = group_idx.min(usize::from(u8::MAX)) as u8;
                    let now_s = (now / 1_000).min(u64::from(u32::MAX)) as u32;
                    let slot_idx = if let Some(idx) = self
                        .skd_peer_rates
                        .iter()
                        .position(|r| r.used && r.group_idx == g_u8 && r.peer_id == src_id)
                    {
                        idx
                    } else if let Some(idx) = self.skd_peer_rates.iter().position(|r| !r.used) {
                        if let Some(slot) = self.skd_peer_rates.get_mut(idx) {
                            *slot = SkdPeerSaveRate {
                                used: true,
                                group_idx: g_u8,
                                saves_this_hour: 0,
                                peer_id: src_id,
                                last_save_s: 0,
                            };
                        }
                        idx
                    } else {
                        let mut oldest = 0usize;
                        for (idx, cand) in self.skd_peer_rates.iter().enumerate().skip(1) {
                            if self
                                .skd_peer_rates
                                .get(oldest)
                                .is_some_and(|o| cand.last_save_s < o.last_save_s)
                            {
                                oldest = idx;
                            }
                        }
                        if let Some(slot) = self.skd_peer_rates.get_mut(oldest) {
                            *slot = SkdPeerSaveRate {
                                used: true,
                                group_idx: g_u8,
                                saves_this_hour: 0,
                                peer_id: src_id,
                                last_save_s: 0,
                            };
                        }
                        oldest
                    };
                    let (peer_saves, peer_last_s) = self
                        .skd_peer_rates
                        .get(slot_idx)
                        .map_or((0, 0), |r| (r.saves_this_hour, r.last_save_s));
                    let is_first_for_peer = peer_saves == 0;
                    let allow_skd_save = if is_first_for_peer {
                        self.skd_first_saves_this_hour < 32
                    } else {
                        self.skd_repeat_saves_this_hour < 4
                            && (peer_saves == 1 || now_s.saturating_sub(peer_last_s) >= 60)
                    };
                    // Coalesce multi-sender formation / recovery bursts into one flash commit
                    // while preserving immediate commits for isolated single-peer updates (`KC-102`).
                    // Anchor a wider 18 s window specifically to installs triggered by a recovery
                    // item so a multi-sender recovery round (replies arriving ~10 s apart) collapses
                    // into one commit without delaying early-reboot formation installs.
                    let g_u8_clear = group_idx.min(usize::from(u8::MAX)) as u8;
                    let recent_attempt = |e: &SkdRecoveryState| {
                        e.used
                            && e.last_attempt_s > 0
                            && now_s.saturating_sub(e.last_attempt_s) <= 30
                    };
                    let was_recovery_triggered = self.pending_skd_recovery.iter().any(|item| {
                        item.used && item.group_idx == g_u8_clear && item.peer_id == src_id
                    }) || self.skd_recovery_states.iter().any(|e| {
                        recent_attempt(e) && e.group_idx == g_u8_clear && e.peer_id == src_id
                    });
                    let other_recovery_in_flight = self.pending_skd_recovery.iter().any(|item| {
                        item.used && !(item.group_idx == g_u8_clear && item.peer_id == src_id)
                    }) || self.skd_recovery_states.iter().any(|e| {
                        recent_attempt(e) && !(e.group_idx == g_u8_clear && e.peer_id == src_id)
                    });
                    let recent_skd_commit = self.last_skd_save_ms > 0
                        && now.saturating_sub(self.last_skd_save_ms) < 20_000;
                    if allow_skd_save
                        && (was_recovery_triggered || other_recovery_in_flight || recent_skd_commit)
                    {
                        let coalesce_ms = if was_recovery_triggered || other_recovery_in_flight {
                            SKD_RECOVERY_COALESCE_MS
                        } else {
                            SKD_BURST_COALESCE_MS
                        };
                        self.node.mark_groups_dirty();
                        self.skd_burst_coalesce_pending = true;
                        if let Some(rate) = self.skd_peer_rates.get_mut(slot_idx) {
                            rate.saves_this_hour = peer_saves.saturating_add(1);
                            rate.last_save_s = now_s;
                        }
                        if is_first_for_peer {
                            self.skd_first_saves_this_hour =
                                self.skd_first_saves_this_hour.saturating_add(1);
                        } else {
                            self.skd_repeat_saves_this_hour =
                                self.skd_repeat_saves_this_hour.saturating_add(1);
                        }
                        self.skd_deferred_save_due_ms = Some(now.saturating_add(coalesce_ms));
                    } else if allow_skd_save {
                        if self.node.save_groups(&mut self.storage).is_ok() {
                            self.node.clear_groups_dirty();
                            self.last_groups_save_ms = now;
                            self.last_skd_save_ms = now;
                            self.groups_ever_saved = true;
                            self.skd_save_fail_streak = 0;
                            self.skd_burst_coalesce_pending = false;
                            self.skd_deferred_save_due_ms = None;
                            if let Some(rate) = self.skd_peer_rates.get_mut(slot_idx) {
                                rate.saves_this_hour = peer_saves.saturating_add(1);
                                rate.last_save_s = now_s;
                            }
                            if is_first_for_peer {
                                self.skd_first_saves_this_hour =
                                    self.skd_first_saves_this_hour.saturating_add(1);
                            } else {
                                self.skd_repeat_saves_this_hour =
                                    self.skd_repeat_saves_this_hour.saturating_add(1);
                            }
                            // KC-09: Persist protected group member keys immediately when dirty so
                            // first reboot never forgets the sender whose SKD we just installed.
                            if self.node.keystore_needs_persist()
                                && self.node.save_keystore(&mut self.storage).is_ok()
                            {
                                self.node.clear_keystore_dirty();
                                self.last_keystore_save_ms = now;
                            }
                        } else {
                            // KC-102: Log and track the VERY FIRST SKD flash-save failure as well
                            // as subsequent deferred retries, and schedule with exponential backoff.
                            let shift = u32::from(self.skd_save_fail_streak.min(6));
                            let backoff = 15_000u64.saturating_mul(1u64 << shift);
                            self.skd_save_fail_streak = self.skd_save_fail_streak.saturating_add(1);
                            self.node.mark_groups_dirty();
                            let next_due = now.saturating_add(backoff);
                            self.skd_deferred_save_due_ms = Some(
                                self.skd_deferred_save_due_ms
                                    .map_or(next_due, |cur| cur.min(next_due)),
                            );
                            let _ = writeln!(
                                ConsoleWriter(&mut self.console),
                                "[KESTREL WARN] skd_save_failed streak={} retry_ms={}",
                                self.skd_save_fail_streak,
                                backoff
                            );
                        }
                    } else {
                        self.node.mark_groups_dirty();
                        let next_due = if self.skd_repeat_saves_this_hour < 4 {
                            now.saturating_add(60_000)
                        } else {
                            self.skd_saves_hour_start_ms.saturating_add(3_600_000)
                        };
                        self.skd_deferred_save_due_ms = Some(
                            self.skd_deferred_save_due_ms
                                .map_or(next_due, |cur| cur.min(next_due)),
                        );
                    }
                } else {
                    self.node.mark_groups_dirty();
                }
                // Clear any pending SKD recovery item and backoff state for `(group_idx, src_id)`
                // now that we have installed a fresh sender chain key (`KC-98`, `KA-10`).
                let g_u8 = group_idx.min(usize::from(u8::MAX)) as u8;
                for item in &mut self.pending_skd_recovery {
                    if item.used && item.group_idx == g_u8 && item.peer_id == src_id {
                        *item = PendingSkdRecovery::empty();
                    }
                }
                skd_recovery_on_synced(&mut self.skd_recovery_states, group_idx, src_id);
                // KA-02 / KC-103: Reciprocate our own SKD once per 60 s per `(group_idx, peer_id)`
                // so out-of-order `group_add` and multi-group formations heal without one group
                // suppressing another.
                let now_s = (now / 1_000).min(u64::from(u32::MAX)) as u32;
                let should_recip =
                    !skd_cooldown_active(&self.skd_recip_log, group_idx, src_id, now_s);
                if should_recip && self.node.has_dm_session(&src_id) {
                    skd_cooldown_record(&mut self.skd_recip_log, group_idx, src_id, now_s);
                    let jitter = self.jitter_ms(800, 1_200, now);
                    let _ = self.send_skd_for_group(
                        group_idx,
                        src_id,
                        now.saturating_add(jitter),
                        via_ble,
                    );
                }
                self.set_headline("SENDER KEY RX");
                self.set_last_msg(src_str);
                #[cfg(all(feature = "debug-plaintext-cli", not(feature = "slim-bench-cli")))]
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL SKD_RX] from={} grp={} sender_epoch={} hops={} rssi={} snr={}",
                    src_str,
                    group_idx,
                    sender_epoch,
                    hops_taken,
                    rssi_dbm,
                    FmtDec2(snr_db)
                );
                #[cfg(not(all(feature = "debug-plaintext-cli", not(feature = "slim-bench-cli"))))]
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL SKD_RX] grp={} sender_epoch={} hops={} rssi={} snr={}",
                    group_idx,
                    sender_epoch,
                    hops_taken,
                    rssi_dbm,
                    FmtDec2(snr_db)
                );
            }
            RxEvent::SenderKeyUnchanged {
                group_idx, src_id, ..
            } => {
                // KC-60 & KC-16: Identical/already-installed SKD — key material already wiped,
                // zero flash write, never logged or displayed as a phantom DM!
                let g_u8 = group_idx.min(usize::from(u8::MAX)) as u8;
                for item in &mut self.pending_skd_recovery {
                    if item.used && item.group_idx == g_u8 && item.peer_id == src_id {
                        *item = PendingSkdRecovery::empty();
                    }
                }
                skd_recovery_on_unchanged(&mut self.skd_recovery_states, group_idx, src_id);
            }
            RxEvent::SenderKeyRequested { group_idx, src_id } => {
                // KC-98 / KA-10: Authorized group member requested our current Mode A sender key
                // over forward-secret DM; reply under responder replies' dedicated <= 35% rolling
                // duty sub-budget (<= 75% overall), per-peer sliding 3,600 s unACKed/repeat ledger
                // keyed on full `src_id`, and backed-off per-pair reply cooldown.
                let now_s = (now / 1_000).min(u64::from(u32::MAX)) as u32;
                let want_ack = !skd_reply_ledger_is_unacked(&self.skd_reply_ledgers, src_id, now_s)
                    && !self.node.has_pending_reliable_dm_for(&src_id);
                let budget_ok = via_ble
                    || self.ble_only
                    || (self.node.can_transmit_recovery_reply_airtime(160)
                        && skd_reply_ledger_can_spend(
                            &self.skd_reply_ledgers,
                            src_id,
                            now_s,
                            self.node.lora_airtime_ms(160),
                            self.node.recovery_reply_peer_cap_ms(),
                            want_ack,
                        ));
                if self.fault_mode.is_none()
                    && self.node.has_dm_session(&src_id)
                    && budget_ok
                    && !skd_req_reply_cooldown_active(
                        &self.skd_req_reply_rates,
                        group_idx,
                        src_id,
                        now_s,
                    )
                {
                    let jitter = self.jitter_ms(400, 1_000, now);
                    if self.send_skd_for_group_opts(
                        group_idx,
                        src_id,
                        now.saturating_add(jitter),
                        via_ble,
                        true,
                    ) {
                        skd_req_reply_record(
                            &mut self.skd_req_reply_rates,
                            group_idx,
                            src_id,
                            now_s,
                        );
                    }
                }
            }
            RxEvent::GroupDelivered {
                group_idx,
                src_id,
                plaintext_len,
                individually_signed,
            } => {
                if skd_recovery_on_group_delivered(
                    &mut self.skd_recovery_states,
                    group_idx,
                    src_id,
                    hdr.epoch,
                    hdr.seq,
                ) {
                    let g_u8 = group_idx.min(usize::from(u8::MAX)) as u8;
                    for item in &mut self.pending_skd_recovery {
                        if item.used && item.group_idx == g_u8 && item.peer_id == src_id {
                            *item = PendingSkdRecovery::empty();
                        }
                    }
                }
                let pt = pt_out.get(..plaintext_len).unwrap_or(&[]);
                if let Ok(gw_env) = GatewayEnvelope::decode_cbor(pt) {
                    self.handle_gateway_envelope_rx(&gw_env, src_id, src_str, via_ble);
                } else if let Ok(sos_notice) = SosGroupNotice::decode_cbor(pt) {
                    if individually_signed {
                        self.handle_sos_group_notice_rx(
                            group_idx,
                            src_id,
                            src_str,
                            sos_notice,
                            frame,
                            hdr.hop_limit,
                            report.relay_len > 0,
                            via_ble,
                            now,
                        );
                    }
                } else {
                    let text = extract_text_from_cbor(pt);
                    self.set_headline(if via_ble {
                        if individually_signed {
                            "BLE GROUP A-Ed"
                        } else {
                            "BLE GROUP B-Sym"
                        }
                    } else if individually_signed {
                        "GROUP A-Ed25519"
                    } else {
                        "GROUP B-Sym"
                    });
                    self.set_last_msg(text);
                    let src4 = [
                        src_hex[0].to_ascii_uppercase(),
                        src_hex[1].to_ascii_uppercase(),
                        src_hex[2].to_ascii_uppercase(),
                        src_hex[3].to_ascii_uppercase(),
                    ];
                    self.push_chat_meta(
                        if via_ble { *b"BLE " } else { *b"GRP " },
                        net_family::KESTREL,
                        "KS",
                        0,
                        via_ble,
                        hops_taken,
                        rssi_dbm,
                        (snr_db * 10.0) as i16,
                        0,
                        src4,
                        text,
                    );
                    #[cfg(feature = "debug-plaintext-cli")]
                    {
                        let mut w = ConsoleWriter(&mut self.console);
                        let _ = write!(
                            w,
                            "[KESTREL GROUP_RX] transport={} from={} grp={} mode={} hops={} rssi={} snr={} text=",
                            if via_ble { "BLE" } else { "LORA" },
                            src_str,
                            group_idx,
                            if individually_signed { "A-Ed25519" } else { "B-Sym" },
                            hops_taken,
                            rssi_dbm,
                            FmtDec2(snr_db)
                        );
                        write_sanitized_log(&mut w, text);
                        let _ = writeln!(w);
                    }
                    #[cfg(not(feature = "debug-plaintext-cli"))]
                    {
                        let _ =
                            writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL GROUP_RX] transport={} grp={} mode={} hops={} rssi={} snr={}",
                            if via_ble { "BLE" } else { "LORA" },
                            group_idx,
                            if individually_signed { "A-Ed25519" } else { "B-Sym" },
                            hops_taken,
                            rssi_dbm,
                            FmtDec2(snr_db)
                        );
                    }
                    self.emit_json_chat_event(
                        "group_rx",
                        if via_ble { "BLE" } else { "LORA" },
                        net_family::KESTREL,
                        "KS",
                        0,
                        src_str,
                        hops_taken,
                        rssi_dbm,
                        (snr_db * 10.0) as i16,
                        text,
                    );
                }
            }
            RxEvent::AckVerified(v_ack) => {
                // DE-01 v1.5 §2.2 & v1.6 §3 Test 2: An authenticated ACK on an isolated
                // `OpenRescueInitiator` session commits `ConnectedUnconfirmed -> Live` and resets
                // the live consecutive-failure streak without touching private SKD ledgers.
                let is_rescue_init_ack = self.node.has_open_rescue_initiator_session(&hdr.src_id);
                if is_rescue_init_ack {
                    if report.ack_cleared_count > 0 {
                        self.on_rescuer_dm_acked(hdr.src_id, now);
                    }
                } else {
                    // A verified ACK proves the DM session is alive at the peer; clear unanswered
                    // recovery request streak, restore reliable SKD replies for this peer, and pull
                    // a stopped re-arm in at most once per stop period without resetting attempts.
                    let now_s = (now / 1_000).min(u64::from(u32::MAX)) as u32;
                    skd_recovery_on_peer_auth_traffic(
                        &mut self.skd_recovery_states,
                        hdr.src_id,
                        now_s,
                    );
                    skd_reply_ledger_on_ack(&mut self.skd_reply_ledgers, hdr.src_id, &v_ack);
                }
                self.mark_dms_acked(hdr.src_id, &v_ack);
                if !is_rescue_init_ack {
                    self.set_headline(if hops_taken > 0 {
                        "ACK OK (RELAYED)"
                    } else {
                        "ACK VERIFIED"
                    });
                }
                #[cfg(feature = "debug-plaintext-cli")]
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ACK_RX] from={} ack_epoch={} ack_seq={} sack=0x{:04x} cleared={} hops_obs={} rx_hops={} rssi={} snr={}",
                    src_str,
                    v_ack.acked_epoch,
                    v_ack.acked_seq,
                    v_ack.sack_bitmap,
                    report.ack_cleared_count,
                    v_ack.hops_observed,
                    hops_taken,
                    rssi_dbm,
                    FmtDec2(snr_db)
                );
                #[cfg(not(feature = "debug-plaintext-cli"))]
                {
                    let _ = v_ack;
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ACK_RX] cleared={} rssi={} snr={}",
                        report.ack_cleared_count,
                        rssi_dbm,
                        FmtDec2(snr_db)
                    );
                }
            }
            RxEvent::LinkProbeAccepted {
                src_id: _,
                peer_handle,
                peer_role_byte,
            } => {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL LINK_PROBE] peer={} handle=0x{:04x} role={} rssi={} snr={}",
                    src_str,
                    peer_handle,
                    peer_role_byte,
                    rssi_dbm,
                    FmtDec2(snr_db)
                );
            }
            RxEvent::OwnEcho => {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ECHO] suppressed type={:?} hops={}",
                    hdr.frame_type,
                    hops_taken
                );
            }
            RxEvent::OpaqueTransit => {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL TRANSIT] type={:?} src={} hops={} relay_len={} rssi={} snr={}",
                    hdr.frame_type,
                    src_str,
                    hops_taken,
                    report.relay_len,
                    rssi_dbm,
                    FmtDec2(snr_db)
                );
            }
            RxEvent::Dropped(reason) => {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL DROP] reason={:?} type={:?} src={} hops={} rssi={} snr={}",
                    reason,
                    hdr.frame_type,
                    src_str,
                    hops_taken,
                    rssi_dbm,
                    FmtDec2(snr_db)
                );
            }
        }

        // KC-06: If a pending responder DM session was just promoted to active by the initiator's
        // first authenticated DM/SKD, now distribute our Mode A sender keys under the NEW session
        // (NEVER over an `open_x25519` rescue DM or pre-region unset LoRa).
        if let Some(promoted_peer) = self.node.take_promoted_dm_peer() {
            let is_rescue_dm = self.open_identity.as_ref().is_some_and(|id| {
                let oid = id.open_src_id();
                hdr.dst_tag == [oid[0], oid[1], oid[2], oid[3]]
            });
            let reply_via_ble = self
                .reply_ble_slot_for(&promoted_peer, ble_slot, now)
                .is_some();
            if !is_rescue_dm && (reply_via_ble || !self.is_tx_blocked_region_unset()) {
                self.distribute_shared_group_keys(
                    promoted_peer,
                    now.saturating_add(900),
                    reply_via_ble,
                );
            }
        }

        if matches!(
            report.event,
            RxEvent::BeaconAccepted { .. }
                | RxEvent::GroupDelivered { .. }
                | RxEvent::DmDelivered { .. }
                | RxEvent::AckVerified(_)
                | RxEvent::SenderKeyInstalled { .. }
                | RxEvent::SenderKeyUnchanged { .. }
        ) {
            if let Some(d) = frame_digest {
                self.mark_recently_delivered(d, now);
            }
        }

        if report.ack_len > 0 {
            if let Some(af) = ack_out.get(..report.ack_len) {
                let mut rb = [0u8; 2];
                let jitter = if self.rng.fill_bytes(&mut rb).is_ok() {
                    u64::from(u16::from_le_bytes(rb) % 60)
                } else {
                    u64::from(own_id[7] & 0x1F) * 2
                };
                let is_rescue_dm = self.open_identity.as_ref().is_some_and(|id| {
                    let oid = id.open_src_id();
                    hdr.dst_tag == [oid[0], oid[1], oid[2], oid[3]]
                });
                let is_rescue_initiator_ack =
                    !is_rescue_dm && self.node.has_open_rescue_initiator_session(&hdr.src_id);
                if let Some(reply_slot) = self.reply_ble_slot_for(&hdr.src_id, ble_slot, now) {
                    let _ = self.enqueue_ble_tx_target(reply_slot, af, "BLE_ACK");
                } else if is_rescue_dm || is_rescue_initiator_ack {
                    if let Some(sos_res) = self.active_sos_rescue_rf_for_peer(&hdr.src_id, now) {
                        let _ = self.enqueue_open_sos_frame(
                            af,
                            sos_res,
                            now.saturating_add(80 + jitter),
                            "SOS_ACK",
                            TxClass::SosRescueDm,
                            hdr.src_id,
                        );
                    } else if is_rescue_initiator_ack && !self.is_tx_blocked_region_unset() {
                        let _ = self.enqueue_tx_inner(
                            af,
                            now.saturating_add(80 + jitter),
                            "SOS_ACK",
                            TxClass::SosRescueDm,
                            hdr.src_id,
                            0,
                            false,
                            SOS_TARGET_NONE,
                            RelayGrant::None,
                        );
                    }
                } else if !self.is_tx_blocked_region_unset() {
                    // KA-07: Schedule ACK_RECEIPT inside the quiet post-RX gap (80..140 ms),
                    // strictly outside the Client CSMA relay window (>= 750 ms).
                    self.enqueue_tx(af, now.saturating_add(80 + jitter), "ACK_RECEIPT");
                }
            }
        }

        // Schedule LoRa relay for deduplicated multi-hop LoRa frames (standard RFC-0004 path).
        // RFC-0004 §3.2: An active DISTRESS originator switches to LEAF and relays nothing for others.
        if !via_ble
            && !self.ble_only
            && self.radio_ready
            && !self.is_tx_blocked_region_unset()
            && !self.open_sos.is_leaf_forced()
            && report.relay_len > 0
        {
            // KA-07 / KC-50 / KC-51: Role-tiered, SNR-weighted CSMA relay delay with healthy
            // low-SNR sibling spread (`60 ms/slot` at -20 dB on Bench -> 480 ms across 8 siblings)
            // and bounded upper tails so 3-hop Client and RouterFill links stay strictly inside
            // the dynamic DM retry timer while preserving strict `Backbone < Client < RouterFill`
            // separation AND staying strictly outside the `80..140 ms` ACK quiet gap!
            let airtime_ms = kestrel_core::routing::lora_airtime_ms(
                report.relay_len,
                self.lora_cfg.spreading_factor,
                self.lora_cfg.bandwidth_khz,
                self.lora_cfg.coding_rate_denom,
                self.lora_cfg.preamble_syms,
            )
            .unwrap_or(240);
            let unit_ms = u64::from((airtime_ms / 24).clamp(24, 48));
            let mut rb = [0u8; 4];
            let rand_u32 = if self.rng.fill_bytes(&mut rb).is_ok() {
                u32::from_le_bytes(rb)
            } else {
                u32::from(own_id[7])
            };
            let chosen_slot = match report.relay_window {
                Some(w) => {
                    let span = w.max_slots.saturating_sub(w.min_slots).saturating_add(1);
                    let offset = rand_u32 % span.max(1);
                    w.min_slots.saturating_add(offset)
                }
                None => 1,
            };
            let client_base_ms = 480u64.saturating_add(unit_ms.saturating_mul(2));
            let client_max_span_ms = unit_ms
                .saturating_mul(14)
                .saturating_add(248u64.saturating_mul(unit_ms) / 12);
            let sub_jitter = u64::from((rand_u32 >> 16) % (unit_ms as u32).max(1));
            let delay_ms = if chosen_slot < 16 {
                160u64
                    .saturating_add(u64::from(chosen_slot).saturating_mul(unit_ms / 2))
                    .saturating_add(sub_jitter / 2)
            } else if chosen_slot < 272 {
                let rel = u64::from(chosen_slot - 16);
                let offset_ms = if rel <= 7 {
                    rel.saturating_mul(unit_ms.saturating_mul(2))
                } else {
                    unit_ms
                        .saturating_mul(14)
                        .saturating_add((rel - 7).saturating_mul(unit_ms) / 12)
                };
                client_base_ms
                    .saturating_add(offset_ms)
                    .saturating_add(sub_jitter)
            } else {
                let fill_base_ms = client_base_ms
                    .saturating_add(client_max_span_ms)
                    .saturating_add(unit_ms.saturating_mul(2));
                let rel = u64::from(chosen_slot - 272);
                let offset_ms = if rel <= 7 {
                    rel.saturating_mul(unit_ms)
                } else {
                    unit_ms
                        .saturating_mul(7)
                        .saturating_add((rel - 7).saturating_mul(unit_ms) / 16)
                };
                fill_base_ms
                    .saturating_add(offset_ms)
                    .saturating_add(sub_jitter)
            };
            let relay_tag = if report.relay_directed_to_us {
                "RELAY_DIRECTED"
            } else if matches!(
                report.event,
                RxEvent::GroupDelivered { .. } | RxEvent::BeaconAccepted { .. }
            ) {
                "RELAY_LOCAL"
            } else {
                "RELAY"
            };
            if let Some(rf) = relay_out.get(..report.relay_len) {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL RELAY_QUEUE] type={:?} src={} new_hop_limit={} delay_ms={}",
                    hdr.frame_type,
                    src_str,
                    hdr.hop_limit.saturating_sub(1),
                    delay_ms
                );
                let _ = self.enqueue_relay_tx(
                    rf,
                    now.saturating_add(delay_ms),
                    relay_tag,
                    report.relay_grant,
                );
            }
        }

        let addressed_to_us = !hdr.is_broadcast && hdr.dst_tag == our_tag;
        let forwardable_event = !matches!(report.event, RxEvent::Dropped(_) | RxEvent::OwnEcho);

        // RFC-0006 §2.3.4 Opt-In BLE -> LoRa Bridging:
        // Requires:
        //   1. `ble_lora_bridge_enabled == true` + region configured (`!is_tx_blocked_region_unset`)
        //   2. Verified `KSLF` MAC envelope (`auth_meta == Some(meta)`) with `meta.orig_non_lora == true`
        //   3. Either:
        //      (a) Direct verified radio-less peer (`verified_peer_radio_less(rx_slot)`):
        //          `hdr.src_id == verified_peer` and `hdr.hop_limit == hdr.hop_start` (0 hops); OR
        //      (b) Handheld behind an EXPLICITLY OWNER-ALLOWLISTED verified radio-less hub:
        //          `verified_peer_radio_less(rx_slot)`, `is_explicit_ble_bridge_allowed(&verified_peer)`,
        //          `meta.vouched_src_id == Some(hdr.src_id)`, `hdr.src_id != verified_peer`,
        //          and `hop_limit + 1 == hop_start` (one BLE hop through hub, never gains reach).
        //   4. Explicit owner allow-list (`ble_bridge_allowlist`, `D5` / `RFC-0006 §2.3.4`) on
        //      BOTH the source (`hdr.src_id` in Case A direct & Case B behind-hub) AND the
        //      vouching hub (`verified_peer` in Case B). Merely pinning a contact in `KeyStore`
        //      never grants BLE->LoRa bridging rights.
        //   5. Separate LoRa radio meshes are NOT bridged here (Stage 2 policy + ACLs + per-rule
        //      loop circuit breakers); dedicated 20% bridge sub-budget (shared out of the 70% pool).
        if let Some(rx_slot) = ble_slot {
            if !self.ble_only
                && self.radio_ready
                && !self.is_tx_blocked_region_unset()
                && !self.open_sos.is_leaf_forced()
                && self.ble_lora_bridge_enabled
                && forwardable_event
                && !addressed_to_us
                && frame.len() <= LORA_MAX_FRAME_LEN
                && hdr.hop_limit > 0
            {
                if let (Some(meta), Some(verified_peer)) =
                    (auth_meta, self.piconet.verified_peer_id(rx_slot))
                {
                    let peer_radio_less = self.piconet.verified_peer_radio_less(rx_slot);
                    let direct_ok = peer_radio_less
                        && meta.orig_non_lora
                        && hdr.src_id == verified_peer
                        && hdr.hop_limit == hdr.hop_start;
                    let hub_handheld_ok = peer_radio_less
                        && meta.orig_non_lora
                        && meta.vouched_src_id == Some(hdr.src_id)
                        && hdr.src_id != verified_peer
                        && hdr.hop_limit.saturating_add(1) == hdr.hop_start;
                    if direct_ok || hub_handheld_ok {
                        let hub_allowed =
                            !hub_handheld_ok || self.is_explicit_ble_bridge_allowed(&verified_peer);
                        if !hub_allowed || !self.is_explicit_ble_bridge_allowed(&hdr.src_id) {
                            self.ble_bridge_dropped_policy =
                                self.ble_bridge_dropped_policy.saturating_add(1);
                            let _ = writeln!(
                                ConsoleWriter(&mut self.console),
                                "[KESTREL BLE_BRIDGE] drop=not_allowlisted src={} hub_allowed={} drops_pol={}",
                                src_str,
                                hub_allowed,
                                self.ble_bridge_dropped_policy
                            );
                        } else {
                            let mut bridge_out = [0u8; LORA_MAX_FRAME_LEN];
                            let (blen, _win) =
                                self.node
                                    .build_ble_bridge_lora_relay(frame, now, &mut bridge_out);
                            if blen > 0 {
                                if let Some(bf) = bridge_out.get(..blen) {
                                    let airtime_ms = kestrel_core::routing::lora_airtime_ms(
                                        bf.len(),
                                        self.lora_cfg.spreading_factor,
                                        self.lora_cfg.bandwidth_khz,
                                        self.lora_cfg.coding_rate_denom,
                                        self.lora_cfg.preamble_syms,
                                    )
                                    .unwrap_or(240);
                                    let slot_ms = u64::from(airtime_ms).saturating_add(40).max(300);
                                    let mut rb = [0u8; 2];
                                    let rand_u16 = if self.rng.fill_bytes(&mut rb).is_ok() {
                                        u16::from_le_bytes(rb)
                                    } else {
                                        u16::from_le_bytes([own_id[6], own_id[7]])
                                    };
                                    let bridge_delay_ms =
                                        160u64.saturating_add(u64::from(rand_u16 % 10) * slot_ms);
                                    let _ = writeln!(
                                        ConsoleWriter(&mut self.console),
                                        "[KESTREL RELAY_QUEUE] type={:?} src={} new_hop_limit={} delay_ms={} mode=ble_bridge vouched={}",
                                        hdr.frame_type,
                                        src_str,
                                        hdr.hop_limit.saturating_sub(1),
                                        bridge_delay_ms,
                                        hub_handheld_ok
                                    );
                                    self.enqueue_bridge_tx(bf, now.saturating_add(bridge_delay_ms));
                                }
                            } else if !self.node.can_transmit_ble_bridge_airtime(frame.len()) {
                                self.ble_bridge_dropped_duty =
                                    self.ble_bridge_dropped_duty.saturating_add(1);
                                self.display_dirty = true;
                                let (used_ms, cap_ms) = self.node.ble_bridge_budget_ms();
                                let _ = writeln!(
                                    ConsoleWriter(&mut self.console),
                                    "[KESTREL BLE_BRIDGE] drop=duty_subbudget_exhausted used_ms={} cap_ms={} drops_duty={}",
                                    used_ms,
                                    cap_ms,
                                    self.ble_bridge_dropped_duty
                                );
                            }
                        }
                    }
                }
            }
        }

        // RFC-0006 §2.3.3 Independent BLE Piconet Forwarding (`PiconetRateLimiter` + `PiconetSeenRing`):
        // Security: Never forward frames from an unverified BLE slot (`auth_meta == None`), and
        // NEVER mark a LoRa-originated frame as `orig_non_lora = true`.
        if forwardable_event
            && !addressed_to_us
            && !self.open_sos.is_leaf_forced()
            && hdr.src_id != own_id
            && hdr.frame_type != FrameType::LinkControl
            && frame.len() <= LORA_MAX_FRAME_LEN
        {
            let our_handle = node_handle(&own_id);
            let handle_le = our_handle.to_le_bytes();
            if let Some(rx_slot) = ble_slot {
                let uplink_ok = rx_slot != BLE_UPLINK_SLOT
                    || !self.ble_uplink_enabled
                    || self.ble_uplink_verified;
                if let (Some(in_meta), Some(verified_peer)) =
                    (auth_meta, self.piconet.verified_peer_id(rx_slot))
                {
                    if uplink_ok
                        && self.piconet.verified_count() > 1
                        && hdr.hop_limit > 0
                        && self.piconet_seen.allow_forward(frame, now)
                        && self.piconet_limiter.allow(now)
                    {
                        let mut ble_fwd = [0u8; LORA_MAX_FRAME_LEN];
                        if let Some(dst) = ble_fwd.get_mut(..frame.len()) {
                            dst.copy_from_slice(frame);
                            if let Some(b0) = dst.first_mut() {
                                *b0 = hdr.hop_limit.saturating_sub(1);
                            }
                            if let Some(rly) = dst.get_mut(4..6) {
                                rly.copy_from_slice(&handle_le);
                            }
                            // A radio-less hub vouches ONLY direct 0-hop `orig_non_lora` frames
                            // sent by its own link-authenticated handheld on `rx_slot`.
                            let vouch_handheld = self.ble_only
                                && in_meta.orig_non_lora
                                && hdr.src_id == verified_peer
                                && hdr.hop_limit == hdr.hop_start;
                            let out_orig_non_lora = vouch_handheld;
                            let out_vouched = if vouch_handheld {
                                Some(verified_peer)
                            } else {
                                None
                            };
                            let _ = self.enqueue_ble_wire_for_slots(
                                Some(rx_slot),
                                None,
                                dst,
                                out_orig_non_lora,
                                in_meta.origin_mesh_id,
                                out_vouched,
                                false,
                                "BLE_RELAY",
                            );
                        }
                    }
                }
            } else if hdr.hop_limit > 0
                && self.piconet.verified_count() > 0
                && self.piconet_seen.allow_forward(frame, now)
                && self.piconet_limiter.allow(now)
            {
                let mut ble_fwd = [0u8; LORA_MAX_FRAME_LEN];
                if let Some(dst) = ble_fwd.get_mut(..frame.len()) {
                    dst.copy_from_slice(frame);
                    if let Some(b0) = dst.first_mut() {
                        *b0 = hdr.hop_limit.saturating_sub(1);
                    }
                    if let Some(rly) = dst.get_mut(4..6) {
                        rly.copy_from_slice(&handle_le);
                    }
                    // LoRa-originated frame forwarded onto BLE: `orig_non_lora = false` ALWAYS!
                    let _ = self.enqueue_ble_wire_for_slots(
                        None,
                        None,
                        dst,
                        false,
                        self.effective_mesh_id(),
                        None,
                        false,
                        "LORA_TO_BLE",
                    );
                }
            }
        }

        // RFC-0005 §5: Offer consented frames (`ok_to_bridge == true`, not already `VIA_BRIDGE`)
        // to the zero-knowledge opaque bridge uplink ONLY when not dropped as invalid/replayed (`KST-05`).
        if !via_ble
            && self.bridge_enabled
            && !matches!(report.event, RxEvent::Dropped(_) | RxEvent::OwnEcho)
        {
            self.maybe_emit_bridge_uplink(frame);
        }
    }

    fn handle_gateway_envelope_rx(
        &mut self,
        env: &GatewayEnvelope,
        gw_src_id: [u8; 8],
        gw_src_str: &str,
        via_ble: bool,
    ) {
        // Security (`KA-34`, `KA-54`): Only accept external trust badges from peers explicitly
        // pinned AND designated as trusted gateways (`gw_peer <16hex>`). Unrecognized senders
        // cannot forge "Strong-Signed External" badges on local screens!
        let is_pinned = self
            .node
            .keystore()
            .get(&gw_src_id)
            .is_some_and(|r| r.pinned);
        let is_designated_gw = self.gateway_peers.contains(&Some(gw_src_id));
        if !(is_pinned && is_designated_gw) {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL DROP] reason=UntrustedGatewayPeer gw={} fam={}",
                gw_src_str,
                env.src_net_family
            );
            return;
        }
        let tag4 = match env.trust_tier {
            TrustTier::ExternalStrongSigned => *b"GW+ ",
            TrustTier::ExternalSharedSecret => *b"GW~ ",
            TrustTier::ExternalUnauthenticated | TrustTier::NativeKestrelVerified => *b"GW! ",
        };
        let mut src4 = *b"EXT ";
        let lbl = env.origin_label_str().as_bytes();
        for (i, b) in lbl.iter().take(4).enumerate() {
            if let Some(d) = src4.get_mut(i) {
                *d = b.to_ascii_uppercase();
            }
        }
        let body = core::str::from_utf8(env.payload_bytes()).unwrap_or("<bin>");
        let mut line = FixedStr::<48>::new();
        let _ = write!(
            line,
            "[{}{}] {}: {}",
            env.src_net_tag_str(),
            env.trust_tier.badge_marker(),
            env.origin_label_str(),
            body
        );
        self.set_headline("GW RX [EXT]");
        self.set_last_msg(line.as_str());
        self.push_chat_meta(
            tag4,
            env.src_net_family,
            env.src_net_tag_str(),
            env.trust_tier as u8,
            via_ble,
            env.bridge_hops,
            self.last_rssi,
            self.last_snr_tenths,
            0,
            src4,
            body,
        );
        #[cfg(all(feature = "debug-plaintext-cli", not(feature = "slim-bench-cli")))]
        {
            let mut w = ConsoleWriter(&mut self.console);
            let _ = write!(
                w,
                "[KESTREL GW_RX] transport={} gw={} fam={} tag=",
                if via_ble { "BLE" } else { "LORA" },
                gw_src_str,
                env.src_net_family
            );
            write_sanitized_log(&mut w, env.src_net_tag_str());
            let _ = write!(w, " tier={:?} sender=", env.trust_tier);
            write_sanitized_log(&mut w, env.origin_label_str());
            let _ = write!(w, " text=");
            write_sanitized_log(&mut w, body);
            let _ = writeln!(w);
        }
        #[cfg(not(all(feature = "debug-plaintext-cli", not(feature = "slim-bench-cli"))))]
        {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL GW_RX] transport={} fam={} tier={:?}",
                if via_ble { "BLE" } else { "LORA" },
                env.src_net_family,
                env.trust_tier
            );
        }
        self.emit_json_chat_event(
            "gw_rx",
            if via_ble { "BLE" } else { "LORA" },
            env.src_net_family,
            env.src_net_tag_str(),
            env.trust_tier as u8,
            env.origin_label_str(),
            env.bridge_hops,
            self.last_rssi,
            self.last_snr_tenths,
            body,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_dm_handshake(
        &mut self,
        hdr: &FrameHeader,
        frame: &[u8],
        rssi_dbm: i16,
        snr_db: f32,
        hops_taken: u8,
        now: u64,
        ble_slot: Option<usize>,
    ) {
        if self.fault_mode.is_some() {
            return;
        }
        let reply_slot = self.reply_ble_slot_for(&hdr.src_id, ble_slot, now);
        let mut src_hex = [0u8; 16];
        encode_hex_8(&hdr.src_id, &mut src_hex);
        let src_str = core::str::from_utf8(&src_hex).unwrap_or("?");

        let Some(body) = frame.get(HEADER_LEN..) else {
            return;
        };
        let Some(&stage) = body.first() else {
            return;
        };
        let msg = body.get(1..).unwrap_or(&[]);

        if stage == HS_STAGE_MSG1 {
            // RFC-0004 §4.0 / §4.0a (`F-01`): While `region.bin` is unset on a LoRa board,
            // DM_HANDSHAKE Msg1 AND Msg2 remain strictly suppressed on LoRa (only BLE replies
            // proceed; the §4.0a LoRa exception is strictly limited to the DISTRESS family).
            if reply_slot.is_none() && self.is_tx_blocked_region_unset() {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL RX_ONLY] ignored_dm_hs_msg1 peer={} reason=region_unset",
                    src_str
                );
                return;
            }
            // RFC-0003 §3.1: enforce handshake X25519 DoS rate limiter.
            if !self.node.allow_handshake(hdr.src_id, now) {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL DROP] reason=HandshakeRateLimit src={}",
                    src_str
                );
                return;
            }
            // Security (KST-08, KA-11): Check persisted 32-entry per-peer replay table for Msg1.
            if self.node.check_peer_replay(hdr.src_id, hdr.epoch, hdr.seq)
                == kestrel_core::replay::ReplayVerdict::RejectReplay
            {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL DROP] reason=Replay type=DmHandshake src={} hops={}",
                    src_str,
                    hops_taken
                );
                return;
            }
            let Some(peer) = self.node.keystore().get(&hdr.src_id).copied() else {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL HS_ERR] unknown_peer={} (need_beacon_first)",
                    src_str
                );
                return;
            };
            let mut e_priv = [0u8; 32];
            if self.rng.fill_bytes(&mut e_priv).is_err() {
                return;
            }
            let Ok(mut hs) = NoiseHandshake::new(
                self.node.identity(),
                peer.node_id,
                peer.ed_pub,
                peer.x_pub,
                false,
                e_priv,
                None,
            ) else {
                return;
            };
            let mut pt = [0u8; 64];
            let Some(imm_hdr) = frame.get(6..HEADER_LEN) else {
                return;
            };
            // Security (`KA-11`, `KA-45`): bind immutable frame header `frame[6..26]` (including
            // `epoch` and `seq`) into Noise_IK handshake hash so an A2 replayer cannot rewrite
            // `(epoch, seq)` on a recorded Msg1 to bypass the replay watermark!
            // Verify Msg1 AEAD BEFORE touching `PostSosDmWindow` so unauthenticated spoofing of
            // an honest rescuer's `src_id` can NEVER occupy a pending slot or trigger a cooldown.
            if hs.read_msg1_bound(imm_hdr, msg, &mut pt).is_err() {
                e_priv.zeroize();
                self.node.record_handshake_error();
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL HS_ERR] msg1_verify_failed peer={}",
                    src_str
                );
                return;
            }
            e_priv.zeroize();

            // KC-47: Simultaneous pairing tie-breaker across both owner and recovery handshake
            // slots. If both sides initiated Msg1 within one RTT, compare NodeIds deterministically:
            // - `own_id > peer_id`: WE keep Initiator role and ignore the crossing Msg1.
            // - `own_id < peer_id`: PEER wins Initiator role; drop our losing pending handshake and
            //   proceed as Responder so both ends converge on the exact same session!
            let own_id = *self.node.identity().node_id();
            if let Some(ref p) = self.pending_hs {
                if p.peer_id == peer.node_id && now.saturating_sub(p.initiated_ms) < 25_000 {
                    if own_id > peer.node_id {
                        let _ = self.node.commit_peer_replay(hdr.src_id, hdr.epoch, hdr.seq);
                        return;
                    }
                    self.pending_hs = None;
                }
            }
            if let Some(ref p) = self.pending_recovery_hs {
                if p.peer_id == peer.node_id && now.saturating_sub(p.initiated_ms) < 25_000 {
                    if own_id > peer.node_id {
                        let _ = self.node.commit_peer_replay(hdr.src_id, hdr.epoch, hdr.seq);
                        return;
                    }
                    self.pending_recovery_hs = None;
                }
            }

            // Build reply header BEFORE write_msg2_bound so reply `frame[6..26]` is authenticated too!
            let Ok(seq) = self.node.alloc_wire_seq() else {
                return;
            };
            let reply_hdr = FrameHeader {
                hop_limit: 3,
                transit_flags: 0,
                next_hop: 0,
                relay_id: 0,
                frame_type: FrameType::DmHandshake,
                hop_start: 3,
                want_ack: false,
                ok_to_bridge: false,
                is_broadcast: false,
                qos_class: 1,
                src_id: *self.node.identity().node_id(),
                dst_tag: [
                    peer.node_id[0],
                    peer.node_id[1],
                    peer.node_id[2],
                    peer.node_id[3],
                ],
                epoch: self.node.epoch(),
                seq,
            };
            let mut out = [0u8; LORA_MAX_FRAME_LEN];
            if reply_hdr.encode(&mut out).is_err() {
                return;
            }
            let reply_imm = [
                out[6], out[7], out[8], out[9], out[10], out[11], out[12], out[13], out[14],
                out[15], out[16], out[17], out[18], out[19], out[20], out[21], out[22], out[23],
                out[24], out[25],
            ];
            let mut msg2 = [0u8; 96];
            let Ok((m2_len, session)) = hs.write_msg2_bound(&reply_imm, &[], &mut msg2) else {
                self.node.record_handshake_error();
                return;
            };
            let sas = session.sas_code();
            // Security (`KA-11`, `KA-12`, `KC-06`, `KC-43`): promote immediately if `hdr.epoch`
            // strictly exceeds the active session's `peer_hs_epoch` (peer rebooted, RAM wiped);
            // otherwise store in this peer's dedicated compact `pending` slot so an unconfirmed
            // same-epoch Msg1 never clobbers a working DM link.
            let installed_active =
                match self
                    .node
                    .install_responder_dm_session(peer.node_id, hdr.epoch, session, now)
                {
                    Ok(active) => active,
                    Err(_) => {
                        self.set_headline("DM TABLE FULL");
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL HS_ERR] session_table_full peer={}",
                            src_str
                        );
                        return;
                    }
                };
            // Commit per-peer monotonic `(epoch, seq)` into persisted replay table ONLY after
            // Msg1 AEAD authenticated and session installed (KST-08, KA-11).
            let _ = self.node.commit_peer_replay(hdr.src_id, hdr.epoch, hdr.seq);
            // Clear any prior `unacked_reply` single-shot downgrade when the peer authenticates
            // a fresh Noise handshake with us so honest lossy links recover cleanly.
            skd_reply_ledger_clear_unacked(&mut self.skd_reply_ledgers, peer.node_id);
            self.node.set_peer_rx_hops(&peer.node_id, hops_taken);
            let installed_as_pending = !installed_active;
            if installed_active {
                self.last_sas = Some(sas);
                self.set_headline("NOISE_IK LINK UP");
                #[cfg(all(feature = "debug-plaintext-cli", not(feature = "slim-bench-cli")))]
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL DM_ESTABLISHED] peer={} role=responder sas={:06} hops={} rssi={} snr={}",
                    src_str,
                    sas,
                    hops_taken,
                    rssi_dbm,
                    FmtDec2(snr_db)
                );
                #[cfg(not(all(feature = "debug-plaintext-cli", not(feature = "slim-bench-cli"))))]
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL DM_ESTABLISHED] role=responder hops={} rssi={} snr={}",
                    hops_taken,
                    rssi_dbm,
                    FmtDec2(snr_db)
                );
            }

            let total = HEADER_LEN + 1 + m2_len;
            if let Some(s) = out.get_mut(HEADER_LEN) {
                *s = HS_STAGE_MSG2;
            }
            if let (Some(src), Some(dst)) = (msg2.get(..m2_len), out.get_mut(HEADER_LEN + 1..total))
            {
                dst.copy_from_slice(src);
            }
            if let Some(f) = out.get(..total) {
                self.node.record_outbound_frame(self.node.epoch(), seq, f);
                if let Some(rs) = reply_slot {
                    let _ = self.enqueue_ble_tx_target(rs, f, "BLE_HS_MSG2");
                } else if !self.is_tx_blocked_region_unset() {
                    self.enqueue_tx(f, now.saturating_add(780), "DM_HS_MSG2");
                }
            }
            // KA-02 / KC-06: Only distribute Mode A sender keys immediately if this session is
            // already active; if it is pending (old session still active), wait until the
            // initiator's first DM/SKD promotes the new session so SKD is never encrypted under
            // the stale session!
            if !installed_as_pending {
                self.distribute_shared_group_keys(
                    peer.node_id,
                    now.saturating_add(1_800),
                    reply_slot.is_some(),
                );
            }
        } else if stage == HS_STAGE_MSG2 {
            // Security (KST-08, KA-11, DE-01 §2.4): verify Msg2 + immutable header transactionally
            // via `try_read_msg2_bound` BEFORE consuming the matching pending handshake slot:
            // dedicated `pending_rescue_hs`, owner `pending_hs`, or `pending_recovery_hs`.
            let Some(imm_hdr) = frame.get(6..HEADER_LEN) else {
                return;
            };
            #[derive(Clone, Copy, PartialEq, Eq)]
            enum HsSlotKind {
                Owner,
                Recovery,
                Rescue,
            }
            let mut pt = [0u8; 64];
            let mut matched_slot: Option<(
                HsSlotKind,
                Result<(usize, kestrel_core::noise::DmSession), _>,
            )> = None;
            for (kind, slot) in [
                (HsSlotKind::Rescue, &mut self.pending_rescue_hs),
                (HsSlotKind::Owner, &mut self.pending_hs),
                (HsSlotKind::Recovery, &mut self.pending_recovery_hs),
            ] {
                if let Some(p) = slot.as_mut() {
                    if p.peer_id == hdr.src_id {
                        let r = p.hs.try_read_msg2_bound(imm_hdr, msg, &mut pt);
                        let ok = r.is_ok();
                        if ok || matched_slot.is_none() {
                            matched_slot = Some((kind, r));
                        }
                        if ok {
                            break;
                        }
                    }
                }
            }
            let Some((slot_kind, res)) = matched_slot else {
                return;
            };
            let is_recovery_hs = slot_kind == HsSlotKind::Recovery;
            match res {
                Ok((_, session)) => {
                    match slot_kind {
                        HsSlotKind::Rescue => self.pending_rescue_hs = None,
                        HsSlotKind::Recovery => self.pending_recovery_hs = None,
                        HsSlotKind::Owner => self.pending_hs = None,
                    }
                    let sas = session.sas_code();
                    let is_open_rescue_hs = !is_recovery_hs && session.is_open_rescue_handshake();
                    let install_res = if is_recovery_hs {
                        self.node
                            .install_recovery_dm_session_at(hdr.src_id, session, now)
                    } else if is_open_rescue_hs {
                        // DE-01 user-initiated open-rescue handshakes install strictly as
                        // `DmSessionKind::OpenRescueInitiator` (`allow_owner_evict = false`) and
                        // atomically re-anchor the victim's `ReplaySlot` to the immutable-header-bound
                        // `(hdr.epoch, hdr.seq)`.
                        self.node.install_open_rescue_initiator_session_at(
                            hdr.src_id, session, hdr.epoch, hdr.seq, now,
                        )
                    } else {
                        self.node.install_dm_session_at(hdr.src_id, session, now)
                    };
                    if install_res.is_err() {
                        if is_open_rescue_hs {
                            if let Some(ent) =
                                self.open_inbox.find_distress_by_src_id_mut(&hdr.src_id)
                            {
                                if ent.rescue_state == RescueState::Pending
                                    || ent.rescue_state == RescueState::Armed
                                {
                                    ent.rescue_state = RescueState::Offerable;
                                }
                            }
                            if self.rescue_attempt.active
                                && self.rescue_attempt.peer_id == hdr.src_id
                            {
                                self.release_rescue_rf_stay(now);
                                self.rescue_attempt = ActiveRescueAttempt::empty();
                            }
                            self.set_headline("RESCUE TABLE FULL");
                            let _ = writeln!(
                                ConsoleWriter(&mut self.console),
                                "[KESTREL HS_ERR] rescue_session_table_full peer={}",
                                src_str
                            );
                        } else {
                            self.set_headline("DM TABLE FULL");
                            let _ = writeln!(
                                ConsoleWriter(&mut self.console),
                                "[KESTREL HS_ERR] session_table_full peer={}",
                                src_str
                            );
                        }
                        return;
                    }
                    if is_open_rescue_hs {
                        // DE-01 v1.6 §1 & §3 Test 3: seed victim's Msg2 epoch & observed hop count
                        // on `OpenRescueInitiator` so the first rescue DM retry interval matches
                        // the real path length instead of falling back to `hop_start`.
                        self.node
                            .set_open_rescue_initiator_hs_epoch(&hdr.src_id, hdr.epoch);
                        self.node
                            .set_open_rescue_initiator_rx_hops(&hdr.src_id, hops_taken);
                        self.last_sas = Some(sas);
                        // DE-01 v1.5 §2.2: Pending -> ConnectedUnconfirmed (NEVER Live at Msg2!).
                        // Send the first reliable DM_DATA immediately on the incident's rendezvous
                        // preset and anchor the DE-01 v1.6 90 s floor timestamp on `rescue_attempt`.
                        let mut moved_to_unconfirmed = false;
                        if let Some(ent) = self.open_inbox.find_distress_by_src_id_mut(&hdr.src_id)
                        {
                            if matches!(ent.rescue_state, RescueState::Pending | RescueState::Armed)
                            {
                                ent.rescue_state = RescueState::ConnectedUnconfirmed;
                                moved_to_unconfirmed = true;
                            }
                        }
                        if moved_to_unconfirmed {
                            self.set_headline("CONNECTED: WAITING");
                            self.sync_sos_protected_peers(now);
                            if self.rescue_attempt.active
                                && self.rescue_attempt.peer_id == hdr.src_id
                                && self.rescue_attempt.first_dm_sent_ms == 0
                            {
                                self.rescue_attempt.first_dm_sent_ms = now;
                            }
                            let _ = self.send_rescuer_first_dm(hdr.src_id, now);
                            if self.rescue_attempt.active
                                && self.rescue_attempt.peer_id == hdr.src_id
                            {
                                self.rescue_attempt.next_msg1_ms = now.saturating_add(5_000);
                            }
                        } else {
                            self.set_headline("NOISE_IK LINK UP");
                        }
                    } else {
                        self.node.set_peer_hs_epoch(&hdr.src_id, hdr.epoch);
                        self.node.set_peer_rx_hops(&hdr.src_id, hops_taken);
                        // Mark any waiting recovery handshake for this peer as established so its
                        // post-handshake `SenderKeyReq` can now fire safely on the new session.
                        skd_recovery_clear_unanswered_for_peer(
                            &mut self.skd_recovery_states,
                            hdr.src_id,
                        );
                        for item in &mut self.pending_skd_recovery {
                            if item.used && item.hs_started && item.peer_id == hdr.src_id {
                                item.hs_established = true;
                            }
                        }
                        self.last_sas = Some(sas);
                        self.set_headline("NOISE_IK LINK UP");
                    }
                    #[cfg(all(feature = "debug-plaintext-cli", not(feature = "slim-bench-cli")))]
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL DM_ESTABLISHED] peer={} role=initiator sas={:06} hops={} rssi={} snr={}",
                        src_str,
                        sas,
                        hops_taken,
                        rssi_dbm,
                        FmtDec2(snr_db)
                    );
                    #[cfg(not(all(
                        feature = "debug-plaintext-cli",
                        not(feature = "slim-bench-cli")
                    )))]
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL DM_ESTABLISHED] role=initiator hops={} rssi={} snr={}",
                        hops_taken,
                        rssi_dbm,
                        FmtDec2(snr_db)
                    );
                    // KA-02 / DE-01 §2.5: Automatically distribute Mode A sender keys for
                    // authorized shared groups on normal handshakes ONLY. Skip on background
                    // recovery handshakes AND unconditionally skip on `is_open_rescue_hs` as
                    // defense in depth so rescue sessions never trigger group key distribution.
                    if !is_recovery_hs && !is_open_rescue_hs {
                        self.distribute_shared_group_keys(
                            hdr.src_id,
                            now.saturating_add(900),
                            reply_slot.is_some(),
                        );
                    }
                }
                Err(_) => {
                    self.node.record_handshake_error();
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL HS_ERR] msg2_verify_failed peer={}",
                        src_str
                    );
                }
            }
        }
    }

    fn queue_beacon(&mut self, now: u64) -> bool {
        self.queue_beacon_hops(now, 3)
    }

    fn queue_beacon_hops(&mut self, now: u64, hop_start: u8) -> bool {
        if self.fault_mode.is_some() {
            return false;
        }
        let rx_only_ble = self.is_tx_blocked_region_unset();
        if rx_only_ble && self.piconet.verified_count() == 0 {
            return false;
        }
        let mut meta = [0u8; 48];
        let meta_len = encode_text_cbor(0, self.board_name, &mut meta).unwrap_or(0);
        let meta_slice = meta.get(..meta_len).unwrap_or(&[]);
        let mut frame = [0u8; LORA_MAX_FRAME_LEN];
        let send_res = if self.ble_only || rx_only_ble {
            self.node
                .send_beacon_via(meta_slice, hop_start, false, true, &mut frame)
                .map(|n| (n, false))
        } else {
            match self
                .node
                .send_beacon(meta_slice, hop_start, false, &mut frame)
            {
                Ok(n) => Ok((n, true)),
                Err(NodeError::DutyCycleExceeded) if self.piconet.verified_count() > 0 => self
                    .node
                    .send_beacon_via(meta_slice, hop_start, false, true, &mut frame)
                    .map(|n| (n, false)),
                Err(e) => Err(e),
            }
        };
        match send_res {
            Ok((n, send_lora)) => {
                if let Some(f) = frame.get(..n) {
                    if send_lora {
                        self.enqueue_tx(f, now, "BEACON")
                    } else {
                        self.enqueue_ble_tx(f, "BLE_BEACON")
                    }
                } else {
                    false
                }
            }
            Err(e) => {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ERR] beacon={:?}",
                    e
                );
                false
            }
        }
    }

    fn handle_companion_line(&mut self, rest: &str, now: u64) {
        // Inline expiry of time-bounded PR 2b-i windows/targets before gating any wire op,
        // so expired windows or targets never slip through between `poll()` ticks.
        if self.enroll_window_until_ms > 0 && now >= self.enroll_window_until_ms {
            self.enroll_window_until_ms = 0;
        }
        if self.recovery_target_until_ms > 0 && now >= self.recovery_target_until_ms {
            self.recovery_target_until_ms = 0;
            self.companion.set_recovery_target(None);
        }
        if self.bond_add_target_until_ms > 0 && now >= self.bond_add_target_until_ms {
            self.bond_add_target_until_ms = 0;
            self.companion.set_bond_add_target(None);
        }
        if self.temp_session_target_until_ms > 0 && now >= self.temp_session_target_until_ms {
            self.temp_session_target_until_ms = 0;
            self.companion.set_temp_session_target(None);
        }
        if self.companion.is_enrolling()
            && self.enrolling_started_ms > 0
            && now.saturating_sub(self.enrolling_started_ms) >= COMPANION_ENROLLING_IDLE_MS
        {
            self.companion.end_active_session();
            self.enrolling_started_ms = 0;
            self.pair_sas = None;
            let _ = writeln!(ConsoleWriter(&mut self.console), "@KS ERR enroll_timeout");
        }

        // KA-30 / E7: Enforce cooldown after pairing timeout/rejection or invalid recovery proofs.
        // Legacy v1 `XX1` bypasses cooldown so it always reports `@KS ERR companion_v2_required` (`G6`).
        let trimmed = rest.trim();
        let op = trimmed.split_ascii_whitespace().next().unwrap_or("");
        // W-3: Never allow recovery proofs or unbonded recovery initiation while fault_mode is
        // latched or persistent flash is wiped/unavailable.
        if (op == "RECOVER_INIT" || op == "RECOVER_PROOF") && self.storage_write_blocked() {
            let _ = writeln!(ConsoleWriter(&mut self.console), "@KS ERR fault_mode");
            return;
        }
        if (op == "XX1V2" || op == "RECOVER_INIT") && now < self.pairing_cooldown_until_ms {
            let rem_s = self
                .pairing_cooldown_until_ms
                .saturating_sub(now)
                .saturating_add(999)
                / 1_000;
            let mut msg = FixedStr::<24>::new();
            let _ = write!(msg, "Cooldown {}s", rem_s);
            self.set_headline("PAIR COOLDOWN");
            self.set_last_msg(msg.as_str());
            self.flush_display(now);
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "@KS ERR pairing_cooldown {}s",
                rem_s
            );
            return;
        }
        // Inline `T_XX2_XX3` check (`10 s`).
        if op == "XX3V2"
            && self.companion.has_pending_handshake()
            && self.pending_xx_started_ms > 0
            && now.saturating_sub(self.pending_xx_started_ms) >= COMPANION_XX2_XX3_TIMEOUT_MS
        {
            let _ = self.companion.expire_pending_handshake();
            self.pending_xx_started_ms = 0;
            let _ = writeln!(ConsoleWriter(&mut self.console), "@KS ERR xx_timeout");
            return;
        }
        // Inline `T_RECOVER_CHAL` check (`15 s` machine timer).
        if op == "RECOVER_PROOF"
            && self.companion.has_pending_recover_chal()
            && self.recover_chal_started_ms > 0
            && now.saturating_sub(self.recover_chal_started_ms) >= COMPANION_RECOVER_CHAL_TIMEOUT_MS
        {
            let _ = self.companion.expire_pending_recover_chal();
            self.recover_chal_started_ms = 0;
            let _ = writeln!(ConsoleWriter(&mut self.console), "@KS ERR recover_timeout");
            return;
        }

        let gate = CompanionGateContext {
            enroll_window_open: self.is_enroll_window_open(now),
            companion_locked: self.companion_locked,
            has_pending_confirm: self.pending_confirm.is_some(),
            node_id: *self.node.identity().node_id(),
        };

        match self.companion.handle_line_gated(rest, &mut self.rng, gate) {
            CompanionReply::SendXx2 { buf, len } => {
                self.pending_xx_started_ms = now.max(1);
                let mut hex = [0u8; MAX_COMPANION_HEX];
                if let Some(m2) = buf.get(..len) {
                    if let Some(hlen) = encode_hex(m2, &mut hex) {
                        if let Ok(s) = core::str::from_utf8(hex.get(..hlen).unwrap_or(&[])) {
                            let _ = writeln!(ConsoleWriter(&mut self.console), "@KS XX2V2 {}", s);
                        }
                    }
                }
            }
            CompanionReply::HandshakeComplete {
                sas,
                peer_static: _,
                authorized,
                slot_id: _,
                reveal_nonce,
            } => {
                self.pending_xx_started_ms = 0;
                self.pair_sas = Some(sas);
                self.pairing_sas_visible_since = None;
                self.pairing_hold_armed = None;
                if authorized {
                    self.pairing_requested_ms = 0;
                    self.pairing_timeout_streak = 0;
                } else {
                    if self.pairing_requested_ms == 0 {
                        self.pairing_requested_ms = now.max(1);
                    }
                    self.ui_page = 0;
                }
                self.write_headline_raw(if authorized {
                    "COMPANION LINK UP"
                } else {
                    "VERIFY PAIR SAS"
                });
                if self.fault_mode.is_none() {
                    let mut key_line = FixedStr::<24>::new();
                    let _ = write!(
                        key_line,
                        "KEY {}",
                        core::str::from_utf8(&self.companion_fp_hex).unwrap_or("?")
                    );
                    self.write_last_msg_raw(key_line.as_str());
                }
                let mut nonce_hex = [0u8; 32];
                let nonce_s = encode_hex(&reveal_nonce, &mut nonce_hex)
                    .and_then(|n| core::str::from_utf8(nonce_hex.get(..n).unwrap_or(&[])).ok())
                    .unwrap_or("");
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "@KS SASV2 {:06} {} {}",
                    sas,
                    authorized,
                    nonce_s
                );
                self.flush_display(now);
            }
            CompanionReply::TentativeApproved { .. } => {}
            CompanionReply::PinRequested {
                peer_static,
                kind,
                tentative_kind,
            } => {
                self.pending_xx_started_ms = 0;
                self.pairing_requested_ms = 0;
                self.pairing_tentative_since_ms = 0;
                self.pairing_timeout_streak = 0;
                self.pairing_cooldown_until_ms = 0;
                self.pairing_sas_visible_since = None;
                self.pairing_hold_armed = None;
                match kind {
                    PinRequestKind::Enroll => {
                        // `E3`: Immediately close `ENROLL_WINDOW`, enter RAM-only `ENROLLING`
                        // (zero flash write!), start 10 min idle timer.
                        self.enroll_window_until_ms = 0;
                        if self.companion.commit_enter_enrolling().is_some() {
                            self.enrolling_started_ms = now.max(1);
                            self.write_headline_raw("ENROLLING RAM");
                            self.write_last_msg_raw("Complete enroll on host");
                            let _ = writeln!(
                                ConsoleWriter(&mut self.console),
                                "@KS PIN_OK enrolling=1"
                            );
                        } else {
                            self.write_headline_raw("PAIR NOT COMPLETED");
                            self.write_last_msg_raw("Enroll pin failed");
                            let _ = writeln!(
                                ConsoleWriter(&mut self.console),
                                "@KS ERR pairing_not_completed"
                            );
                        }
                    }
                    PinRequestKind::Session => {
                        // `E8` / `R1`: Zero flash writes; close `ENROLL_WINDOW`; display `"TEMP SESSION"`.
                        self.enroll_window_until_ms = 0;
                        if self.companion.commit_ephemeral_session().is_some() {
                            self.temp_session_target_until_ms = 0;
                            self.recovery_target_until_ms = 0;
                            self.write_headline_raw("TEMP SESSION");
                            let grouped = ui_modal::format_key_4x4x4x4(&self.companion_fp_hex);
                            let mut key_line = FixedStr::<24>::new();
                            let _ = write!(
                                key_line,
                                "KEY {}",
                                core::str::from_utf8(&grouped).unwrap_or("?")
                            );
                            self.write_last_msg_raw(key_line.as_str());
                            let _ = writeln!(
                                ConsoleWriter(&mut self.console),
                                "@KS PIN_OK persisted=false session=1"
                            );
                        } else {
                            self.write_headline_raw("PAIR NOT COMPLETED");
                            self.write_last_msg_raw("Session pin failed");
                            let _ = writeln!(
                                ConsoleWriter(&mut self.console),
                                "@KS ERR pairing_not_completed"
                            );
                        }
                    }
                    PinRequestKind::Plain => {
                        // Valid ONLY for `BondAdd` or `UnbondedOwnerRecovery` (`R4`).
                        let (label_bytes, label_len) = match tentative_kind {
                            TentativeKind::BondAdd { label, label_len } => (label, label_len),
                            _ => {
                                let mut b = [0u8; MAX_SLOT_LABEL_LEN];
                                b[..7].copy_from_slice(b"primary");
                                (b, 7u8)
                            }
                        };
                        let label_str = core::str::from_utf8(
                            label_bytes
                                .get(..usize::from(label_len))
                                .unwrap_or(b"primary"),
                        )
                        .unwrap_or("primary");
                        let Some(slot_id) = self.companion.slots().next_free_slot_id() else {
                            self.companion.rollback_tentative_bond();
                            self.write_headline_raw("PAIR NOT COMPLETED");
                            self.write_last_msg_raw("Bond slots full");
                            let _ =
                                writeln!(ConsoleWriter(&mut self.console), "@KS ERR slots_full");
                            self.flush_display(now);
                            return;
                        };
                        let Ok(slot) = CompanionSlot::new(
                            slot_id,
                            u32::from(self.node.epoch()),
                            peer_static,
                            label_str,
                        ) else {
                            self.companion.rollback_tentative_bond();
                            self.write_headline_raw("PAIR NOT COMPLETED");
                            self.write_last_msg_raw("Invalid bond slot");
                            let _ =
                                writeln!(ConsoleWriter(&mut self.console), "@KS ERR slot_invalid");
                            self.flush_display(now);
                            return;
                        };
                        let mut next_slots = *self.companion.slots();
                        let meta_ok = self.persist_record_strict(
                            ENROLL_META_STORAGE_KEY,
                            &EnrollMeta {
                                enrolled_before: true,
                            }
                            .encode(),
                        );
                        let persisted = next_slots.insert(slot).is_ok()
                            && meta_ok
                            && self.persist_companion_slots(&next_slots);
                        if persisted && self.companion.commit_bonded_slot(slot) {
                            self.enrolled_before = true;
                            self.enroll_window_until_ms = 0;
                            self.bond_add_target_until_ms = 0;
                            self.recovery_target_until_ms = 0;
                            // B4-F1: Clear tentative `"Awaiting CLI pin"` text immediately on `PIN_OK`.
                            self.write_headline_raw("COMPANION BONDED");
                            let mut slot_line = FixedStr::<24>::new();
                            let _ = write!(slot_line, "Slot {} bonded", slot_id);
                            self.write_last_msg_raw(slot_line.as_str());
                            let _ = writeln!(
                                ConsoleWriter(&mut self.console),
                                "@KS PIN_OK slot={}",
                                slot_id
                            );
                        } else {
                            self.companion.rollback_tentative_bond();
                            self.write_headline_raw("PAIR NOT COMPLETED");
                            self.write_last_msg_raw("Pin persist failed");
                            let _ = writeln!(
                                ConsoleWriter(&mut self.console),
                                "@KS ERR pin_persist_failed"
                            );
                        }
                    }
                }
                self.flush_display(now);
            }
            CompanionReply::RecoverChallenge {
                challenge,
                new_s_pub: _,
            } => {
                self.recover_chal_started_ms = now.max(1);
                let mut chal_hex = [0u8; 32];
                let chal_s = encode_hex(&challenge, &mut chal_hex)
                    .and_then(|n| core::str::from_utf8(chal_hex.get(..n).unwrap_or(&[])).ok())
                    .unwrap_or("");
                let mut nid_hex = [0u8; 16];
                encode_hex_8(self.node.identity().node_id(), &mut nid_hex);
                let nid_s = core::str::from_utf8(&nid_hex).unwrap_or("?");
                let radio_s_pub = self.companion.local_static_pub();
                let mut rsp_hex = [0u8; 64];
                let rsp_s = encode_hex(&radio_s_pub, &mut rsp_hex)
                    .and_then(|n| core::str::from_utf8(rsp_hex.get(..n).unwrap_or(&[])).ok())
                    .unwrap_or("");
                let (epoch, r_pub) = match self.companion.anchor() {
                    Some(a) => (a.epoch, a.r_pub),
                    None => (0u32, [0u8; 32]),
                };
                let mut rpub_hex = [0u8; 64];
                let rpub_s = encode_hex(&r_pub, &mut rpub_hex)
                    .and_then(|n| core::str::from_utf8(rpub_hex.get(..n).unwrap_or(&[])).ok())
                    .unwrap_or("");
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "@KS RECOVER_CHAL {} {} {} {} {}",
                    chal_s,
                    nid_s,
                    rsp_s,
                    epoch,
                    rpub_s
                );
            }
            CompanionReply::RecoverProofVerified { new_s_pub } => {
                self.recover_chal_started_ms = 0;
                self.recover_fail_streak = 0;
                if self.pending_confirm.is_some()
                    || self.companion.has_pending_unauth()
                    || self.companion.has_tentative_bond()
                {
                    let _ = writeln!(ConsoleWriter(&mut self.console), "@KS ERR pairing_pending");
                } else {
                    self.arm_pending_confirm(
                        PendingPhysicalConfirm::RecoverUnpair { new_s_pub },
                        now,
                    );
                    let _ = writeln!(ConsoleWriter(&mut self.console), "@KS RECOVER_READY");
                }
            }
            CompanionReply::DecryptedCommand { buf, len, mode } => {
                let cmd_line = core::str::from_utf8(buf.get(..len).unwrap_or(&[]))
                    .unwrap_or("")
                    .trim();
                let (cmd, arg) = split_first_word(cmd_line);
                let mut reply_buf = FixedStr::<COMPANION_REPLY_BUF_LEN>::new();
                let mut drop_slot_after_reply: Option<u8> = None;
                let mut end_ephemeral_after_reply = false;

                // Enforce strict mode sandboxes BEFORE dispatching any command (`E3`, `E8`/`R1`).
                let sandbox_err: Option<&'static str> = match mode {
                    SessionMode::Enrolling { .. } if !is_enrolling_cmd_allowed(cmd) => {
                        Some("enrollment_incomplete")
                    }
                    SessionMode::EphemeralSession { .. } if !is_ephemeral_cmd_allowed(cmd, arg) => {
                        Some("ephemeral_session_restricted")
                    }
                    _ => None,
                };

                if let Some(err_code) = sandbox_err {
                    let _ = write!(reply_buf, "err {}", err_code);
                } else {
                    match cmd {
                        "ble_id" => {
                            let mut nid_hex = [0u8; 16];
                            encode_hex_8(self.node.identity().node_id(), &mut nid_hex);
                            let _ = write!(
                                reply_buf,
                                "ok ble_id={} key_fp={}",
                                core::str::from_utf8(&nid_hex).unwrap_or("?"),
                                core::str::from_utf8(&self.companion_fp_hex).unwrap_or("?")
                            );
                        }
                        "enroll_status" => {
                            let mut nid_hex = [0u8; 16];
                            encode_hex_8(self.node.identity().node_id(), &mut nid_hex);
                            let digest = self.compute_trust_digest();
                            let mut dig_hex = [0u8; 64];
                            let dig_s = encode_hex(&digest, &mut dig_hex)
                                .and_then(|n| {
                                    core::str::from_utf8(dig_hex.get(..n).unwrap_or(&[])).ok()
                                })
                                .unwrap_or("?");
                            let fresh = self.is_factory_fresh();
                            let (factory_anc, anc_ep) = match self.companion.anchor() {
                                Some(a) => (u8::from(a.is_factory()), a.epoch),
                                None => (0u8, 0u32),
                            };
                            let pins = self.node.keystore().pinned_iter().count();
                            let gw_peers = self.gateway_peers.iter().flatten().count();
                            let rules = self.piconet.policy().rule_count();
                            let admins = self.admin_gate.admin_count();
                            let groups = (0..2).filter(|&i| self.node.group(i).is_some()).count();
                            let bridge_on = u8::from(
                                self.bridge_enabled || self.piconet.policy().is_master_enabled(),
                            );
                            let _ = write!(
                            reply_buf,
                            "ok enrolled_before={} fresh={} factory_anchor={} anchor_epoch={} local_confirm={} companion_locked={} node_id={} key_fp={} role={} pins={} gw_peers={} rules={} admins={} ble_allow={} ble_uplink={} groups={} bridge={} ble_bridge={} region={} txpwr={} trust_digest={}",
                            u8::from(self.enrolled_before),
                            u8::from(fresh),
                            factory_anc,
                            anc_ep,
                            u8::from(self.companion.local_confirm_supported()),
                            u8::from(self.companion_locked),
                            core::str::from_utf8(&nid_hex).unwrap_or("?"),
                            core::str::from_utf8(&self.companion_fp_hex).unwrap_or("?"),
                            role_name(self.node.role()),
                            pins,
                            gw_peers,
                            rules,
                            admins,
                            self.ble_bridge_allow_len,
                            u8::from(self.ble_uplink_enabled),
                            groups,
                            bridge_on,
                            u8::from(self.ble_lora_bridge_enabled),
                            self.reported_region_code("UNSET"),
                            self.lora_cfg.tx_power_dbm,
                            dig_s
                        );
                        }
                        "enroll_wipe" => {
                            if !matches!(mode, SessionMode::Enrolling { .. }) {
                                let _ = write!(reply_buf, "err not_enrolling");
                            } else if self.companion.anchor().is_some() {
                                let _ = write!(reply_buf, "err recovery_required");
                            } else if !self.companion.local_confirm_supported() {
                                let _ = write!(reply_buf, "err no_safe_confirm_hw");
                            } else if self.pending_confirm.is_some() {
                                let _ = write!(reply_buf, "err confirm_pending");
                            } else {
                                self.arm_pending_confirm(PendingPhysicalConfirm::EnrollWipe, now);
                                let _ = write!(reply_buf, "ok confirm_on_device");
                            }
                        }
                        "enroll_commit" => {
                            if self.storage_write_blocked() {
                                let _ = write!(reply_buf, "err fault_mode");
                            } else if let SessionMode::Enrolling {
                                peer_static,
                                handshake_hash,
                                ..
                            } = mode
                            {
                                if !self.companion.local_confirm_supported() {
                                    let _ = write!(reply_buf, "err no_safe_confirm_hw");
                                } else if self.pending_confirm.is_some() {
                                    let _ = write!(reply_buf, "err confirm_pending");
                                } else {
                                    let (mode_tok, rem) = split_first_word(arg);
                                    let mut parsed_anchor: Result<Option<[u8; 32]>, &'static str> =
                                        Err("usage_enroll_commit");
                                    let mut tail = rem;
                                    if mode_tok == "00" {
                                        if self.companion.anchor().is_some_and(|a| a.is_factory()) {
                                            parsed_anchor = Err("factory_anchor_must_rotate");
                                        } else {
                                            parsed_anchor = Ok(None);
                                        }
                                    } else if mode_tok == "01" {
                                        let (rpub_hex, rem2) = split_first_word(rem);
                                        let (pop_hex, rem3) = split_first_word(rem2);
                                        tail = rem3;
                                        match (parse_hex_32(rpub_hex), parse_hex_64(pop_hex)) {
                                            (Some(r_pub), Some(pop_sig)) => {
                                                if verify_recovery_pop(
                                                    &r_pub,
                                                    &handshake_hash,
                                                    &pop_sig,
                                                )
                                                .is_err()
                                                {
                                                    parsed_anchor = Err("recovery_pop_invalid");
                                                } else if self.companion.anchor().is_some_and(|a| {
                                                    a.is_factory() && ct_eq_32(&a.r_pub, &r_pub)
                                                }) {
                                                    parsed_anchor =
                                                        Err("factory_anchor_must_rotate");
                                                } else {
                                                    parsed_anchor = Ok(Some(r_pub));
                                                }
                                            }
                                            _ => parsed_anchor = Err("usage_enroll_commit"),
                                        }
                                    }

                                    match parsed_anchor {
                                        Err(e) => {
                                            let _ = write!(reply_buf, "err {}", e);
                                        }
                                        Ok(new_anc_opt) => {
                                            let fresh = self.is_factory_fresh();
                                            let existing_ok = if fresh {
                                                tail.is_empty()
                                            } else {
                                                let (kw, dig_hex) = split_first_word(tail);
                                                if kw == "accept_existing" {
                                                    parse_hex_32(dig_hex).is_some_and(|supplied| {
                                                        ct_eq_32(
                                                            &supplied,
                                                            &self.compute_trust_digest(),
                                                        )
                                                    })
                                                } else {
                                                    false
                                                }
                                            };
                                            if !existing_ok {
                                                let _ = write!(reply_buf, "err not_factory_fresh");
                                            } else {
                                                self.arm_pending_confirm(
                                                    PendingPhysicalConfirm::EnrollCommit {
                                                        anchor: new_anc_opt,
                                                        peer_static,
                                                    },
                                                    now,
                                                );
                                                let _ = write!(reply_buf, "ok confirm_on_device");
                                            }
                                        }
                                    }
                                }
                            } else {
                                let _ = write!(reply_buf, "err not_enrolling");
                            }
                        }
                        "enroll_lock_standalone" => {
                            if self.storage_write_blocked() {
                                let _ = write!(reply_buf, "err fault_mode");
                            } else if !matches!(mode, SessionMode::Enrolling { .. }) {
                                let _ = write!(reply_buf, "err not_enrolling");
                            } else if self.companion_locked {
                                let _ = write!(reply_buf, "err already_locked");
                            } else if !self.companion.local_confirm_supported() {
                                let _ = write!(reply_buf, "err no_safe_confirm_hw");
                            } else if self.pending_confirm.is_some() {
                                let _ = write!(reply_buf, "err confirm_pending");
                            } else {
                                self.arm_pending_confirm(
                                    PendingPhysicalConfirm::EnrollLockStandalone,
                                    now,
                                );
                                let _ = write!(reply_buf, "ok confirm_on_device");
                            }
                        }
                        "companion_lock" => {
                            if self.storage_write_blocked() {
                                let _ = write!(reply_buf, "err fault_mode");
                            } else if !matches!(mode, SessionMode::Bonded { .. }) {
                                let _ = write!(reply_buf, "err not_bonded");
                            } else if self.companion_locked {
                                let _ = write!(reply_buf, "err already_locked");
                            } else if !self.companion.local_confirm_supported() {
                                let _ = write!(reply_buf, "err no_safe_confirm_hw");
                            } else if self.pending_confirm.is_some() {
                                let _ = write!(reply_buf, "err confirm_pending");
                            } else {
                                self.arm_pending_confirm(
                                    PendingPhysicalConfirm::CompanionLock,
                                    now,
                                );
                                let _ = write!(reply_buf, "ok confirm_on_device");
                            }
                        }
                        "bond_list" => {
                            let active_slot = match mode {
                                SessionMode::Bonded { slot_id, .. } => Some(slot_id),
                                _ => None,
                            };
                            let _ = write!(
                                reply_buf,
                                "ok slots={}/{}",
                                self.companion.slots().len(),
                                MAX_COMPANION_SLOTS
                            );
                            for s in self.companion.slots().as_slice() {
                                let mut fp8 = [0u8; 8];
                                fp8.copy_from_slice(&s.s_pub[..8]);
                                let mut fp_hex = [0u8; 16];
                                encode_hex_8(&fp8, &mut fp_hex);
                                let self_tag = if active_slot == Some(s.slot_id) {
                                    "(self)"
                                } else {
                                    ""
                                };
                                let _ = write!(
                                    reply_buf,
                                    " {}:{}:{}{}",
                                    s.slot_id,
                                    core::str::from_utf8(&fp_hex).unwrap_or("?"),
                                    s.label_str(),
                                    self_tag
                                );
                            }
                        }
                        "bond_add" => {
                            if self.storage_write_blocked() {
                                let _ = write!(reply_buf, "err fault_mode");
                            } else if !matches!(mode, SessionMode::Bonded { .. }) {
                                let _ = write!(reply_buf, "err not_bonded");
                            } else if self.companion_locked {
                                let _ = write!(reply_buf, "err companion_locked");
                            } else if !self.companion.local_confirm_supported() {
                                let _ = write!(reply_buf, "err no_safe_confirm_hw");
                            } else if self.pending_confirm.is_some() {
                                let _ = write!(reply_buf, "err confirm_pending");
                            } else if self.companion.slots().len() >= MAX_COMPANION_SLOTS {
                                let _ = write!(reply_buf, "err slots_full");
                            } else {
                                let (pk_hex, raw_lbl) = split_first_word(arg);
                                let lbl_str = if raw_lbl.is_empty() {
                                    "companion"
                                } else {
                                    raw_lbl
                                };
                                if let Some(new_s_pub) = parse_hex_32(pk_hex) {
                                    if kestrel_core::crypto::is_low_order_x25519(&new_s_pub) {
                                        let _ = write!(reply_buf, "err invalid_pubkey");
                                    } else if self
                                        .companion
                                        .slots()
                                        .find_by_pub(&new_s_pub)
                                        .is_some()
                                    {
                                        let _ = write!(reply_buf, "err slot_already_bonded");
                                    } else if !is_valid_slot_label(lbl_str.as_bytes()) {
                                        let _ = write!(reply_buf, "err invalid_label");
                                    } else {
                                        let mut label = [0u8; MAX_SLOT_LABEL_LEN];
                                        let lb = lbl_str.as_bytes();
                                        if let Some(dst) = label.get_mut(..lb.len()) {
                                            dst.copy_from_slice(lb);
                                        }
                                        self.arm_pending_confirm(
                                            PendingPhysicalConfirm::BondAdd {
                                                new_s_pub,
                                                label,
                                                label_len: lb.len() as u8,
                                            },
                                            now,
                                        );
                                        let _ = write!(reply_buf, "ok confirm_on_device");
                                    }
                                } else {
                                    let _ = write!(reply_buf, "err usage_bond_add_64hex_label");
                                }
                            }
                        }
                        "bond_revoke" => {
                            let active_slot = match mode {
                                SessionMode::Bonded { slot_id, .. } => slot_id,
                                _ => 255,
                            };
                            if self.storage_write_blocked() {
                                let _ = write!(reply_buf, "err fault_mode");
                            } else if !matches!(mode, SessionMode::Bonded { .. }) {
                                let _ = write!(reply_buf, "err not_bonded");
                            } else if let Ok(target_id) = arg.parse::<u8>() {
                                if let Some(target_slot) =
                                    self.companion.slots().find_by_id(target_id)
                                {
                                    if target_id == active_slot {
                                        let mut next_slots = *self.companion.slots();
                                        let _ = next_slots.remove_by_id(target_id);
                                        if self.persist_companion_slots(&next_slots) {
                                            drop_slot_after_reply = Some(target_id);
                                            self.pair_sas = None;
                                            self.pairing_requested_ms = 0;
                                            self.display_dirty = true;
                                            let _ =
                                                write!(reply_buf, "ok revoked slot={}", target_id);
                                        } else {
                                            let _ = write!(reply_buf, "err revoke_persist_failed");
                                        }
                                    } else if !self.companion.local_confirm_supported() {
                                        let _ = write!(reply_buf, "err no_safe_confirm_hw");
                                    } else if self.pending_confirm.is_some() {
                                        let _ = write!(reply_buf, "err confirm_pending");
                                    } else {
                                        let _ = target_slot;
                                        self.arm_pending_confirm(
                                            PendingPhysicalConfirm::BondRevoke {
                                                slot_id: target_id,
                                            },
                                            now,
                                        );
                                        let _ = write!(reply_buf, "ok confirm_on_device");
                                    }
                                } else {
                                    let _ = write!(reply_buf, "err slot_not_found");
                                }
                            } else {
                                let _ = write!(reply_buf, "err usage_bond_revoke_slot_id");
                            }
                        }
                        "session_add" => {
                            if self.storage_write_blocked() {
                                let _ = write!(reply_buf, "err fault_mode");
                            } else if !matches!(mode, SessionMode::Bonded { .. }) {
                                let _ = write!(reply_buf, "err not_bonded");
                            } else if self.companion_locked {
                                let _ = write!(reply_buf, "err companion_locked");
                            } else if !self.companion.local_confirm_supported() {
                                let _ = write!(reply_buf, "err no_safe_confirm_hw");
                            } else if self.pending_confirm.is_some() {
                                let _ = write!(reply_buf, "err confirm_pending");
                            } else if let Some(temp_s_pub) = parse_hex_32(arg) {
                                if kestrel_core::crypto::is_low_order_x25519(&temp_s_pub) {
                                    let _ = write!(reply_buf, "err invalid_pubkey");
                                } else {
                                    self.arm_pending_confirm(
                                        PendingPhysicalConfirm::SessionAdd { temp_s_pub },
                                        now,
                                    );
                                    let _ = write!(reply_buf, "ok confirm_on_device");
                                }
                            } else {
                                let _ = write!(reply_buf, "err usage_session_add_64hex");
                            }
                        }
                        "recovery_set" => {
                            if self.storage_write_blocked() {
                                let _ = write!(reply_buf, "err fault_mode");
                            } else if let SessionMode::Bonded { handshake_hash, .. } = mode {
                                if !self.companion.local_confirm_supported() {
                                    let _ = write!(reply_buf, "err no_safe_confirm_hw");
                                } else if self.pending_confirm.is_some() {
                                    let _ = write!(reply_buf, "err confirm_pending");
                                } else {
                                    let (mode_tok, rem) = split_first_word(arg);
                                    let (rpub_hex, pop_hex) = split_first_word(rem);
                                    if mode_tok != "01" {
                                        let _ =
                                            write!(reply_buf, "err usage_recovery_set_01_rpub_pop");
                                    } else if let (Some(new_r_pub), Some(pop_sig)) =
                                        (parse_hex_32(rpub_hex), parse_hex_64(pop_hex))
                                    {
                                        if verify_recovery_pop(
                                            &new_r_pub,
                                            &handshake_hash,
                                            &pop_sig,
                                        )
                                        .is_err()
                                        {
                                            let _ = write!(reply_buf, "err recovery_pop_invalid");
                                        } else {
                                            self.arm_pending_confirm(
                                                PendingPhysicalConfirm::RecoverySet { new_r_pub },
                                                now,
                                            );
                                            let _ = write!(reply_buf, "ok confirm_on_device");
                                        }
                                    } else {
                                        let _ =
                                            write!(reply_buf, "err usage_recovery_set_01_rpub_pop");
                                    }
                                }
                            } else {
                                let _ = write!(reply_buf, "err not_bonded");
                            }
                        }
                        "recovery_clear" => {
                            if self.storage_write_blocked() {
                                let _ = write!(reply_buf, "err fault_mode");
                            } else if !matches!(mode, SessionMode::Bonded { .. }) {
                                let _ = write!(reply_buf, "err not_bonded");
                            } else if !self.companion.local_confirm_supported() {
                                let _ = write!(reply_buf, "err no_safe_confirm_hw");
                            } else if self.pending_confirm.is_some() {
                                let _ = write!(reply_buf, "err confirm_pending");
                            } else if self.companion.anchor().is_none() {
                                let _ = write!(reply_buf, "err no_recovery_anchor");
                            } else {
                                self.arm_pending_confirm(
                                    PendingPhysicalConfirm::RecoveryClear,
                                    now,
                                );
                                let _ = write!(reply_buf, "ok confirm_on_device");
                            }
                        }
                        "wipe" => {
                            if !matches!(mode, SessionMode::Bonded { .. }) {
                                let _ = write!(reply_buf, "err not_bonded");
                            } else if !self.companion.local_confirm_supported() {
                                let _ = write!(reply_buf, "err no_safe_confirm_hw");
                            } else if self.pending_confirm.is_some() {
                                let _ = write!(reply_buf, "err confirm_pending");
                            } else {
                                self.arm_pending_confirm(PendingPhysicalConfirm::BondedWipe, now);
                                let _ = write!(reply_buf, "ok confirm_on_device");
                            }
                        }
                        "status" | "info" => {
                            let mut nid_hex = [0u8; 16];
                            encode_hex_8(self.node.identity().node_id(), &mut nid_hex);
                            let nid = core::str::from_utf8(&nid_hex).unwrap_or("?");
                            let peers = self.node.keystore().pinned_iter().count()
                                + self.node.keystore().observed_iter().count();
                            let sc = self.node.security_counters();
                            let out_s = format_tenths_dbm(self.output_power_tenths_dbm());
                            let reg_s = self.reported_region_code("UNSET");
                            let skd_stopped = skd_recovery_stopped_count(&self.skd_recovery_states);
                            let mut nbr_est_s = FixedStr::<12>::new();
                            match self.node.lora_neighbor_count(now) {
                                Some(n) => {
                                    let _ = write!(nbr_est_s, "{}", n);
                                }
                                None => {
                                    let _ = write!(nbr_est_s, "unk");
                                }
                            }
                            let _ = write!(
                            reply_buf,
                            "board={} build={} flav={} feats={} id={} ep={} kenc={} fault={} radio_ok={} region={} tx_ok={} peers={} rts={} nbr_est={} role={} drive={} out={} tx={} rx={} rly={} chan_util10={} ble_brg={} ble_allow={} ble_br_drop={}/{} ble_auth={} ble_upl={} mesh={:08x} sec_auth={} sec_rpl={} sec_kc={} off_brand={} skd_fail={} skd_stopped={} companion_locked={}",
                            self.board_name,
                            BUILD_COMMIT,
                            BUILD_FLAVOUR,
                            BUILD_FEATURES,
                            nid,
                            self.node.epoch(),
                            self.storage_ok,
                            self.fault_mode.unwrap_or("none"),
                            self.radio_ready,
                            reg_s,
                            self.is_rf_tx_permitted(),
                            peers,
                            self.node.active_route_count(now),
                            nbr_est_s.as_str(),
                            role_name(self.node.role()),
                            self.lora_cfg.tx_power_dbm,
                            out_s.as_str(),
                            self.radio.tx_count(),
                            self.radio.rx_count(),
                            self.relay_count,
                            self.node.channel_util_tenths_pct(now),
                            if self.ble_lora_bridge_enabled { "on" } else { "off" },
                            self.ble_bridge_allow_len,
                            self.ble_bridge_dropped_duty,
                            self.ble_bridge_dropped_policy,
                            self.piconet.verified_count(),
                            if self.ble_uplink_enabled { "on" } else { "off" },
                            self.effective_mesh_id(),
                            sc.auth_failures,
                            sc.replay_drops,
                            sc.key_conflicts,
                            if self.off_branding { "on" } else { "off" },
                            self.skd_save_fail_streak,
                            skd_stopped,
                            u8::from(self.companion_locked)
                        );
                        }
                        "txpwr" => {
                            // KA-55 §2.5: Authenticated Noise companion TX power control in default builds.
                            if arg.is_empty() {
                                let out_s = format_tenths_dbm(self.output_power_tenths_dbm());
                                let _ = write!(
                                    reply_buf,
                                    "ok txpwr drive={} out={} max_drive={} pa_gain_tenths={}",
                                    self.lora_cfg.tx_power_dbm,
                                    out_s.as_str(),
                                    self.rf_power.max_drive_dbm,
                                    self.rf_power.pa_gain_tenths_db
                                );
                            } else if let Ok(dbm) = arg.parse::<i8>() {
                                let ok = self.set_tx_power_dbm(dbm);
                                let out_s = format_tenths_dbm(self.output_power_tenths_dbm());
                                if ok {
                                    let _ = write!(
                                        reply_buf,
                                        "ok txpwr drive={} out={} max_drive={}",
                                        self.lora_cfg.tx_power_dbm,
                                        out_s.as_str(),
                                        self.rf_power.max_drive_dbm
                                    );
                                } else {
                                    let _ = write!(
                                    reply_buf,
                                    "err txpwr_failed req={} drive={} out={} max_drive={} radio_ok={}",
                                    dbm,
                                    self.lora_cfg.tx_power_dbm,
                                    out_s.as_str(),
                                    self.rf_power.max_drive_dbm,
                                    self.radio_ready
                                );
                                }
                            } else {
                                let _ = write!(
                                    reply_buf,
                                    "err usage_txpwr_min_-9_max_{}",
                                    self.rf_power.max_drive_dbm
                                );
                            }
                        }
                        "gnss" => {
                            let g = self.gnss_health;
                            let tz = self.geotz.resolve(now);
                            let (has_coords, lat_e5, lon_e5) = match self.geotz.coords_e5() {
                                Some((la, lo)) => (1u8, la, lo),
                                None => (0u8, 0, 0),
                            };
                            let hdg_d10: i32 = if g.heading_deg10 == ubx::HEADING_UNKNOWN {
                                -1
                            } else {
                                i32::from(g.heading_deg10)
                            };
                            let _ = write!(
                                reply_buf,
                                "ok gnss ubx={} fix={} fix_ok={} sv={} hacc_mm={} spoof={} jam={} jam_ind={} rx_err={} rx_ovf={} has_coords={} lat_e5={} lon_e5={} tz_min={} baud={} rx_ring_ovf={} alt_m={} spd_cms={} hdg_d10={}",
                                u8::from(g.ubx_active),
                                g.fix_type,
                                u8::from(g.fix_ok),
                                g.num_sv,
                                g.h_acc_mm,
                                g.spoof_state.as_str(),
                                g.jamming_state.as_str(),
                                g.jam_ind,
                                g.rx_err,
                                g.rx_ovf,
                                has_coords,
                                lat_e5,
                                lon_e5,
                                tz.total_offset_min,
                                g.baud_rate,
                                g.rx_ring_ovf,
                                g.alt_m,
                                g.speed_cms,
                                hdg_d10
                            );
                        }
                        "sec_counters" => {
                            let sc = self.node.security_counters();
                            let _ = write!(
                            reply_buf,
                            "auth={} replay={} key_conflict={} rate_limit={} duty={} table_full={} hs_err={} unauth_mbr={} nbr_ref={} nbr_ev={} nbr_pchurn={} nbr_col={}",
                            sc.auth_failures,
                            sc.replay_drops,
                            sc.key_conflicts,
                            sc.rate_limit_drops,
                            sc.duty_cycle_refusals,
                            sc.table_full_drops,
                            sc.handshake_errors,
                            sc.unauthorized_members,
                            sc.neighbor_refusals,
                            sc.neighbor_evictions,
                            sc.neighbor_probationary_churn,
                            sc.neighbor_handle_collisions
                        );
                        }
                        "open_status" => {
                            let st = self.open_sos.persisted_state();
                            let arm_s = match self.sos_arm {
                                SosArmState::Idle => "idle",
                                SosArmState::Countdown { .. } => "countdown",
                                SosArmState::Active => "active",
                            };
                            let cancel_save_s = if self.open_sos.is_cancel_awaiting_flush() {
                                "saving"
                            } else if !st.incident_active && self.open_sos.has_active_on_disk() {
                                "unsaved"
                            } else {
                                "saved"
                            };
                            let _ = write!(
                                reply_buf,
                                "ok open hw_band={} gen={} ep={} active={} test={} arm={} alarms={} rx={} relay_q={} cancel_save={}",
                                self.hw_band.as_str(),
                                st.open_id_gen,
                                st.open_epoch,
                                u8::from(st.incident_active),
                                u8::from(st.incident_is_test),
                                arm_s,
                                u8::from(self.open_inbox.has_active_alarm()),
                                self.open_inbox.total_rx(),
                                self.open_sos.pending_relay_count(),
                                cancel_save_s
                            );
                        }
                        "open_tx" => {
                            if arg.trim().is_empty() {
                                let _ = write!(reply_buf, "err empty_open_text");
                            } else if self.send_open_text(arg.trim(), false, now) {
                                let _ = write!(reply_buf, "ok open_tx");
                            } else {
                                let _ = write!(reply_buf, "err open_tx_blocked");
                            }
                        }
                        "open_urgent" => {
                            if arg.trim().is_empty() {
                                let _ = write!(reply_buf, "err empty_open_text");
                            } else if self.send_open_text(arg.trim(), true, now) {
                                let _ = write!(reply_buf, "ok open_urgent");
                            } else {
                                let _ = write!(reply_buf, "err open_tx_blocked");
                            }
                        }
                        "sos_arm" => {
                            let trimmed = arg.trim();
                            let parsed_test = if trimmed.is_empty() {
                                Some(false)
                            } else if trimmed.eq_ignore_ascii_case("test") {
                                Some(true)
                            } else {
                                None
                            };
                            if let Some(is_test) = parsed_test {
                                let region_prompt =
                                    !is_test && !self.ble_only && !self.region_configured;
                                if self.arm_sos_countdown(is_test, now) {
                                    if region_prompt {
                                        let _ = write!(
                                            reply_buf,
                                            "ok sos_countdown secs=10 test={} region_prompt=1",
                                            u8::from(is_test)
                                        );
                                    } else {
                                        let _ = write!(
                                            reply_buf,
                                            "ok sos_countdown secs=10 test={}",
                                            u8::from(is_test)
                                        );
                                    }
                                } else {
                                    let _ = write!(reply_buf, "err sos_arm_rejected");
                                }
                            } else {
                                let _ = write!(reply_buf, "err invalid_sos_arm_arg");
                            }
                        }
                        "sos_abort" => {
                            if self.abort_sos_countdown(now) {
                                let _ = write!(reply_buf, "ok sos_countdown_aborted");
                            } else {
                                let _ = write!(reply_buf, "err no_countdown");
                            }
                        }
                        "sos_cancel" => {
                            if self.cancel_sos_incident(now) {
                                if self.open_sos.is_cancel_awaiting_flush() {
                                    let _ = write!(reply_buf, "ok sos_cancelled saving");
                                } else if self.open_sos.has_active_on_disk() {
                                    let _ = write!(reply_buf, "ok sos_cancelled unsaved");
                                } else {
                                    let _ = write!(reply_buf, "ok sos_cancelled");
                                }
                            } else {
                                let _ = write!(reply_buf, "err no_active_sos");
                            }
                        }
                        "open_silence" => {
                            self.silence_open_alarms();
                            let _ = write!(reply_buf, "ok open_alarms_silenced");
                        }
                        "sos_drop_responder" => {
                            if self.drop_sos_responder_and_reopen(now) {
                                let _ = write!(reply_buf, "ok sos_responder_dropped");
                            } else {
                                let _ = write!(reply_buf, "err no_active_sos");
                            }
                        }
                        "rescue_status" | "rescue_confirm" | "rescue_leave" => {
                            self.handle_companion_rescue_cmd(cmd, arg, now, &mut reply_buf);
                        }
                        "group_create" => {
                            // KA-02 & KA-33: Create a fresh CSPRNG Mode A group with explicit allowlist.
                            let mut gid = [0u8; 32];
                            let mut own_ck = [0u8; 32];
                            if self.rng.fill_bytes(&mut gid).is_ok()
                                && self.rng.fill_bytes(&mut own_ck).is_ok()
                                && !is_degenerate_seed(&gid)
                                && !is_degenerate_seed(&own_ck)
                            {
                                let own_id = *self.node.identity().node_id();
                                if let Ok(mut grp) =
                                    GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None)
                                {
                                    let _ = grp.allow_member(own_id);
                                    if grp.set_sender_chain(own_id, own_ck).is_ok() {
                                        own_ck.zeroize();
                                        match self.node.install_group(grp) {
                                            Ok(idx) => {
                                                let saved = if self.storage_ok
                                                    && self
                                                        .node
                                                        .save_groups(&mut self.storage)
                                                        .is_ok()
                                                {
                                                    self.node.clear_groups_dirty();
                                                    self.last_groups_save_ms = now;
                                                    self.groups_ever_saved = true;
                                                    true
                                                } else {
                                                    false
                                                };
                                                let mut gh = [0u8; 64];
                                                let _ = encode_hex(&gid, &mut gh);
                                                let gs = core::str::from_utf8(&gh).unwrap_or("?");
                                                let _ = write!(
                                                    reply_buf,
                                                    "ok group_created idx={} gid={} saved={}",
                                                    idx, gs, saved
                                                );
                                            }
                                            Err(e) => {
                                                let _ =
                                                    write!(reply_buf, "err group_create={:?}", e);
                                            }
                                        }
                                    } else {
                                        own_ck.zeroize();
                                        let _ = write!(reply_buf, "err chain_init");
                                    }
                                } else {
                                    own_ck.zeroize();
                                    let _ = write!(reply_buf, "err group_init");
                                }
                            } else {
                                own_ck.zeroize();
                                let _ = write!(reply_buf, "err rng_failed");
                            }
                        }
                        "group_join" => {
                            let mut gid = [0u8; 32];
                            let mut own_ck = [0u8; 32];
                            if decode_hex(arg, &mut gid) == Some(32)
                                && self.rng.fill_bytes(&mut own_ck).is_ok()
                                && !is_degenerate_seed(&own_ck)
                            {
                                let own_id = *self.node.identity().node_id();
                                if let Ok(mut grp) =
                                    GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None)
                                {
                                    let _ = grp.allow_member(own_id);
                                    if grp.set_sender_chain(own_id, own_ck).is_ok() {
                                        own_ck.zeroize();
                                        match self.node.install_group(grp) {
                                            Ok(idx) => {
                                                let saved = if self.storage_ok
                                                    && self
                                                        .node
                                                        .save_groups(&mut self.storage)
                                                        .is_ok()
                                                {
                                                    self.node.clear_groups_dirty();
                                                    self.last_groups_save_ms = now;
                                                    self.groups_ever_saved = true;
                                                    true
                                                } else {
                                                    false
                                                };
                                                let _ = write!(
                                                    reply_buf,
                                                    "ok group_joined idx={} saved={}",
                                                    idx, saved
                                                );
                                            }
                                            Err(e) => {
                                                let _ = write!(reply_buf, "err group_join={:?}", e);
                                            }
                                        }
                                    } else {
                                        own_ck.zeroize();
                                        let _ = write!(reply_buf, "err chain_init");
                                    }
                                } else {
                                    own_ck.zeroize();
                                    let _ = write!(reply_buf, "err group_init");
                                }
                            } else {
                                own_ck.zeroize();
                                let _ = write!(reply_buf, "err usage_group_join_64hex");
                            }
                        }
                        "group_add" => {
                            let (idx_s, peer_s) = split_first_word(arg);
                            if let (Ok(g_idx), Some(pid)) =
                                (idx_s.parse::<usize>(), parse_hex_8(peer_s))
                            {
                                // KC-100: Use `allow_group_member` so re-adding a previously revoked
                                // member clears its revocation tombstone and stale SKD watermark.
                                let added = self.node.allow_group_member(g_idx, pid).is_ok();
                                if added {
                                    // Clear any prior recovery backoff for this owner-added member so
                                    // immediate re-add after revoke heals without waiting (`KC-100`).
                                    skd_recovery_reset(&mut self.skd_recovery_states, g_idx, pid);
                                    let saved = if self.storage_ok {
                                        let g_ok = self.node.save_groups(&mut self.storage).is_ok();
                                        if g_ok {
                                            self.node.clear_groups_dirty();
                                            self.last_groups_save_ms = now;
                                            self.groups_ever_saved = true;
                                        }
                                        // KC-09: Immediately persist `peers.bin` when adding a group
                                        // member so the VERY FIRST reboot never forgets group members!
                                        if self.node.save_keystore(&mut self.storage).is_ok() {
                                            self.node.clear_keystore_dirty();
                                            self.last_keystore_save_ms = now;
                                        }
                                        g_ok
                                    } else {
                                        false
                                    };
                                    // KA-02 / KC-100: Auto-send our SenderKeyDist AND request the
                                    // peer's SenderKeyDist if we do not yet hold their chain!
                                    let skd_sent = self.send_skd_for_group(g_idx, pid, now, false);
                                    let missing_peer_chain = self
                                        .node
                                        .group(g_idx)
                                        .is_some_and(|g| !g.has_sender_chain(pid));
                                    if missing_peer_chain && self.node.has_dm_session(&pid) {
                                        let _ = self.send_skd_req_for_group(
                                            g_idx,
                                            pid,
                                            now.saturating_add(700),
                                            false,
                                        );
                                    }
                                    let _ = write!(
                                        reply_buf,
                                        "ok member_added grp={} peer={} skd={} saved={}",
                                        g_idx, peer_s, skd_sent, saved
                                    );
                                } else {
                                    let _ = write!(reply_buf, "err group_or_full");
                                }
                            } else {
                                let _ = write!(reply_buf, "err usage_group_add_idx_16hex");
                            }
                        }
                        "group_revoke" => {
                            let (idx_s, peer_s) = split_first_word(arg);
                            if let (Ok(g_idx), Some(pid)) =
                                (idx_s.parse::<usize>(), parse_hex_8(peer_s))
                            {
                                let _ = self.node.revoke_group_member(g_idx, pid);
                                let mut new_ck = [0u8; 32];
                                let rotated = self.rng.fill_bytes(&mut new_ck).is_ok()
                                    && self.node.rotate_own_sender_key(g_idx, new_ck).is_ok();
                                new_ck.zeroize();
                                let saved = if self.storage_ok
                                    && self.node.save_groups(&mut self.storage).is_ok()
                                {
                                    self.node.clear_groups_dirty();
                                    self.last_groups_save_ms = now;
                                    self.groups_ever_saved = true;
                                    true
                                } else {
                                    false
                                };
                                let dist_cnt = if rotated {
                                    self.reset_skd_reply_for_group(g_idx);
                                    self.redistribute_group_key_to_members(g_idx, now)
                                } else {
                                    0
                                };
                                if self.is_tx_blocked_region_unset() {
                                    let _ = write!(
                                    reply_buf,
                                    "ok revoked grp={} peer={} rotated={} skd_sent={} saved={} dist=deferred_rx_only",
                                    g_idx, peer_s, rotated, dist_cnt, saved
                                );
                                } else {
                                    let _ = write!(
                                        reply_buf,
                                        "ok revoked grp={} peer={} rotated={} skd_sent={} saved={}",
                                        g_idx, peer_s, rotated, dist_cnt, saved
                                    );
                                }
                            } else {
                                let _ = write!(reply_buf, "err usage_group_revoke_idx_16hex");
                            }
                        }
                        "skd" => {
                            if let Some(pid) = parse_hex_8(arg) {
                                let via_ble =
                                    self.ble_only || self.ble_target_slot_for(&pid, now).is_some();
                                if !via_ble && self.is_tx_blocked_region_unset() {
                                    let _ = write!(reply_buf, "err region_unset_rx_only");
                                } else {
                                    skd_recovery_reset_peer(&mut self.skd_recovery_states, pid);
                                    let cnt = self.distribute_shared_group_keys(pid, now, via_ble);
                                    let _ = write!(
                                        reply_buf,
                                        "ok skd_queued peer={} count={}",
                                        arg, cnt
                                    );
                                }
                            } else if self.is_tx_blocked_region_unset() {
                                let _ = write!(reply_buf, "err region_unset_rx_only");
                            } else {
                                let _ = write!(reply_buf, "err usage_skd_16hex");
                            }
                        }
                        "rekey" => {
                            let mut new_ck = [0u8; 32];
                            let rotated = self.rng.fill_bytes(&mut new_ck).is_ok()
                                && self.node.rotate_own_sender_key(0, new_ck).is_ok();
                            new_ck.zeroize();
                            if rotated {
                                skd_recovery_reset_group(&mut self.skd_recovery_states, 0);
                                self.reset_skd_reply_for_group(0);
                                let saved = if self.storage_ok
                                    && self.node.save_groups(&mut self.storage).is_ok()
                                {
                                    self.node.clear_groups_dirty();
                                    self.last_groups_save_ms = now;
                                    self.groups_ever_saved = true;
                                    true
                                } else {
                                    false
                                };
                                let cnt = self.redistribute_group_key_to_members(0, now);
                                if self.is_tx_blocked_region_unset() {
                                    let _ = write!(
                                    reply_buf,
                                    "ok rekeyed grp=0 skd_sent={} saved={} dist=deferred_rx_only",
                                    cnt, saved
                                );
                                } else {
                                    let _ = write!(
                                        reply_buf,
                                        "ok rekeyed grp=0 skd_sent={} saved={}",
                                        cnt, saved
                                    );
                                }
                            } else {
                                let _ = write!(reply_buf, "err rekey_failed");
                            }
                        }
                        "re_pair" => {
                            if let Some(pid) = parse_hex_8(arg) {
                                if self.is_tx_blocked_region_unset()
                                    && self.ble_target_slot_for(&pid, now).is_none()
                                {
                                    let _ = write!(reply_buf, "err region_unset_rx_only");
                                } else {
                                    skd_recovery_reset_peer(&mut self.skd_recovery_states, pid);
                                    self.node.remove_dm_session(&pid);
                                    if self.initiate_dm_to(pid, now) {
                                        let _ = write!(reply_buf, "ok re_pair_queued peer={}", arg);
                                    } else {
                                        let _ = write!(reply_buf, "err re_pair_failed");
                                    }
                                }
                            } else if self.is_tx_blocked_region_unset() {
                                let _ = write!(reply_buf, "err region_unset_rx_only");
                            } else {
                                let _ = write!(reply_buf, "err usage_re_pair_16hex");
                            }
                        }
                        "gw_peer" => {
                            // KA-34 / KC-31: Explicitly designate a pinned peer as an authorized gateway
                            // and persist `gw_peers.bin` in KENC flash across reboots.
                            if let Some(pid) = parse_hex_8(arg) {
                                let is_pinned =
                                    self.node.keystore().get(&pid).is_some_and(|r| r.pinned);
                                if !is_pinned {
                                    let _ = write!(reply_buf, "err peer_must_be_pinned_first");
                                } else if self.gateway_peers.contains(&Some(pid)) {
                                    let _ = write!(reply_buf, "ok gw_peer_already_authorized");
                                } else if let Some(slot) =
                                    self.gateway_peers.iter_mut().find(|s| s.is_none())
                                {
                                    *slot = Some(pid);
                                    let saved = self.save_gateway_peers();
                                    let _ = write!(
                                        reply_buf,
                                        "ok gw_peer_authorized={} saved={}",
                                        arg, saved
                                    );
                                } else {
                                    let _ = write!(reply_buf, "err gw_peer_table_full");
                                }
                            } else {
                                let _ = write!(reply_buf, "err usage_gw_peer_16hex");
                            }
                        }
                        "gw_peer_del" => {
                            // KC-31: Withdraw a gateway peer designation and persist immediately.
                            if let Some(pid) = parse_hex_8(arg) {
                                let mut removed = false;
                                for slot in &mut self.gateway_peers {
                                    if *slot == Some(pid) {
                                        *slot = None;
                                        removed = true;
                                    }
                                }
                                if removed {
                                    let saved = self.save_gateway_peers();
                                    let _ = write!(
                                        reply_buf,
                                        "ok gw_peer_removed={} saved={}",
                                        arg, saved
                                    );
                                } else {
                                    let _ = write!(reply_buf, "err gw_peer_not_found");
                                }
                            } else {
                                let _ = write!(reply_buf, "err usage_gw_peer_del_16hex");
                            }
                        }
                        "bridge" => {
                            // KC-26: Allow authenticated companion to toggle opaque bridge uplink in default builds.
                            if arg == "on" || arg == "1" {
                                self.bridge_enabled = true;
                                self.node.set_bridge_uplink_enabled(true);
                                let _ = write!(reply_buf, "ok bridge=on");
                            } else if arg == "off" || arg == "0" {
                                self.bridge_enabled = false;
                                self.node.set_bridge_uplink_enabled(false);
                                let _ = write!(reply_buf, "ok bridge=off");
                            } else {
                                let _ = write!(
                                    reply_buf,
                                    "ok bridge={}",
                                    if self.node.bridge_uplink_enabled() {
                                        "on"
                                    } else {
                                        "off"
                                    }
                                );
                            }
                        }
                        "ble_bridge" => {
                            let (sub, _) = split_first_word(arg);
                            if sub.is_empty() || sub == "status" {
                                let (used_ms, cap_ms) = self.node.ble_bridge_budget_ms();
                                let _ = write!(
                                reply_buf,
                                "ok ble_bridge={} used_ms={} cap_ms={} allow={} migrated={} drop_duty={} drop_pol={} verified_peers={}",
                                if self.ble_lora_bridge_enabled {
                                    "on"
                                } else {
                                    "off"
                                },
                                used_ms,
                                cap_ms,
                                self.ble_bridge_allow_len,
                                self.ble_bridge_allow_migrated_count(),
                                self.ble_bridge_dropped_duty,
                                self.ble_bridge_dropped_policy,
                                self.piconet.verified_count()
                            );
                            } else if sub == "on" || sub == "1" || sub == "true" {
                                if self.set_ble_lora_bridge(true) {
                                    let (used_ms, cap_ms) = self.node.ble_bridge_budget_ms();
                                    let _ = write!(
                                        reply_buf,
                                        "ok ble_bridge=on saved={} used_ms={} cap_ms={} allow={}",
                                        self.storage_ok, used_ms, cap_ms, self.ble_bridge_allow_len
                                    );
                                } else {
                                    let _ = write!(reply_buf, "err ble_bridge_enable_failed");
                                }
                            } else if sub == "off" || sub == "0" || sub == "false" {
                                if self.set_ble_lora_bridge(false) {
                                    let _ = write!(
                                        reply_buf,
                                        "ok ble_bridge=off saved={}",
                                        self.storage_ok
                                    );
                                } else {
                                    let _ = write!(reply_buf, "err ble_bridge_disable_failed");
                                }
                            } else {
                                let _ = write!(reply_buf, "err usage_ble_bridge_on_off_status");
                            }
                        }
                        "ble_bridge_allow" => {
                            let (sub, rest_arg) = split_first_word(arg);
                            if sub.is_empty() || sub == "list" {
                                // Compact `*` marker + legend keeps worst-case 16 migrated entries
                                // (337 B) well inside the 512 B `COMPANION_REPLY_BUF_LEN` budget.
                                let migrated = self.ble_bridge_allow_migrated_count();
                                let _ = write!(
                                    reply_buf,
                                    "ok allow_count={} migrated={}",
                                    self.ble_bridge_allow_len, migrated
                                );
                                for entry in self
                                    .ble_bridge_allowlist
                                    .get(..self.ble_bridge_allow_len)
                                    .unwrap_or(&[])
                                {
                                    let mut h = [0u8; 16];
                                    encode_hex_8(&entry.id, &mut h);
                                    let s = core::str::from_utf8(&h).unwrap_or("?");
                                    if entry.migrated_review {
                                        let _ = write!(reply_buf, " {}*", s);
                                    } else {
                                        let _ = write!(reply_buf, " {}", s);
                                    }
                                }
                                if migrated > 0 {
                                    let _ = write!(reply_buf, " (*=migrated,review)");
                                }
                            } else if sub == "add" {
                                if let Some(pid) = parse_hex_8(rest_arg) {
                                    if self.add_ble_bridge_allow(pid) {
                                        let _ = write!(
                                            reply_buf,
                                            "ok ble_bridge_allow_added={} count={} saved={}",
                                            rest_arg, self.ble_bridge_allow_len, self.storage_ok
                                        );
                                    } else {
                                        let _ =
                                            write!(reply_buf, "err ble_bridge_allow_full_or_zero");
                                    }
                                } else {
                                    let _ =
                                        write!(reply_buf, "err usage_ble_bridge_allow_add_16hex");
                                }
                            } else if sub == "del" {
                                if let Some(pid) = parse_hex_8(rest_arg) {
                                    if self.del_ble_bridge_allow(pid) {
                                        let _ = write!(
                                            reply_buf,
                                            "ok ble_bridge_allow_removed={} count={} saved={}",
                                            rest_arg, self.ble_bridge_allow_len, self.storage_ok
                                        );
                                    } else {
                                        let _ = write!(reply_buf, "err ble_bridge_allow_not_found");
                                    }
                                } else {
                                    let _ =
                                        write!(reply_buf, "err usage_ble_bridge_allow_del_16hex");
                                }
                            } else if sub == "clear" {
                                if self.clear_ble_bridge_allow() {
                                    let _ = write!(
                                        reply_buf,
                                        "ok ble_bridge_allow_cleared saved={}",
                                        self.storage_ok
                                    );
                                } else {
                                    let _ = write!(reply_buf, "err ble_bridge_allow_clear_failed");
                                }
                            } else {
                                let _ = write!(
                                    reply_buf,
                                    "err usage_ble_bridge_allow_list_add_del_clear"
                                );
                            }
                        }
                        "mesh" => {
                            let (sub, _) = split_first_word(arg);
                            if sub.is_empty() || sub == "status" {
                                let _ = write!(
                                    reply_buf,
                                    "ok mesh={:08x} configured={}",
                                    self.effective_mesh_id(),
                                    self.configured_mesh_id.is_some()
                                );
                            } else if sub == "auto" {
                                if self.set_configured_mesh_id(None) {
                                    let _ = write!(
                                        reply_buf,
                                        "ok mesh={:08x} configured=false saved={}",
                                        self.effective_mesh_id(),
                                        self.storage_ok
                                    );
                                } else {
                                    let _ = write!(reply_buf, "err mesh_save_failed");
                                }
                            } else if sub.len() == 8 {
                                if let Ok(val) = u32::from_str_radix(sub, 16) {
                                    if val != 0 && self.set_configured_mesh_id(Some(val)) {
                                        let _ = write!(
                                            reply_buf,
                                            "ok mesh={:08x} configured=true saved={}",
                                            val, self.storage_ok
                                        );
                                    } else {
                                        let _ = write!(reply_buf, "err mesh_requires_nonzero_8hex");
                                    }
                                } else {
                                    let _ = write!(reply_buf, "err usage_mesh_8hex_or_auto");
                                }
                            } else {
                                let _ = write!(reply_buf, "err usage_mesh_8hex_or_auto");
                            }
                        }
                        "ble_uplink" => {
                            let (sub, rest_arg) = split_first_word(arg);
                            if sub.is_empty() || sub == "status" {
                                let mut th = [0u8; 16];
                                let t_str = if let Some(tid) = self.ble_uplink_target_id {
                                    encode_hex_8(&tid, &mut th);
                                    core::str::from_utf8(&th).unwrap_or("none")
                                } else {
                                    "none"
                                };
                                let _ = write!(
                                    reply_buf,
                                    "ok ble_uplink={} connected={} verified={} target={}",
                                    if self.ble_uplink_enabled { "on" } else { "off" },
                                    self.ble_uplink_connected,
                                    self.ble_uplink_verified,
                                    t_str
                                );
                            } else if sub == "off" || sub == "0" || sub == "false" {
                                if self.set_ble_uplink_target(false, None) {
                                    let _ = write!(
                                        reply_buf,
                                        "ok ble_uplink=off saved={}",
                                        self.storage_ok
                                    );
                                } else {
                                    let _ = write!(reply_buf, "err ble_uplink_disable_failed");
                                }
                            } else if sub == "on" || sub == "1" || sub == "true" {
                                let tid_arg = if rest_arg.is_empty() {
                                    None
                                } else {
                                    match parse_hex_8(rest_arg) {
                                        Some(id) => Some(id),
                                        None => {
                                            let _ = write!(
                                                reply_buf,
                                                "err usage_ble_uplink_on_16hex_node_id"
                                            );
                                            None
                                        }
                                    }
                                };
                                if reply_buf.as_str().is_empty() {
                                    if self.set_ble_uplink_target(true, tid_arg) {
                                        let mut th = [0u8; 16];
                                        let t_str = if let Some(tid) = self.ble_uplink_target_id {
                                            encode_hex_8(&tid, &mut th);
                                            core::str::from_utf8(&th).unwrap_or("none")
                                        } else {
                                            "none"
                                        };
                                        let _ = write!(
                                            reply_buf,
                                            "ok ble_uplink=on target={} saved={}",
                                            t_str, self.storage_ok
                                        );
                                    } else {
                                        let _ = write!(
                                            reply_buf,
                                            "err ble_uplink_requires_nonzero_16hex_target"
                                        );
                                    }
                                }
                            } else if let Some(id) = parse_hex_8(sub) {
                                if self.set_ble_uplink_target(true, Some(id)) {
                                    let _ = write!(
                                        reply_buf,
                                        "ok ble_uplink=on target={} saved={}",
                                        sub, self.storage_ok
                                    );
                                } else {
                                    let _ = write!(
                                        reply_buf,
                                        "err ble_uplink_requires_nonzero_16hex_target"
                                    );
                                }
                            } else {
                                let _ = write!(reply_buf, "err usage_ble_uplink_on_16hex_or_off");
                            }
                        }
                        "help" => {
                            let _ = write!(
                            reply_buf,
                            "ok cmds=status,beacon,peers,tail,dm_init,dm,re_pair,group,group_create,group_join,group_add,group_revoke,skd,rekey,pin,gw_peer,gw_peer_del,bridge,ble_bridge,ble_bridge_allow,ble_uplink,ble_id,mesh,region,txpwr,bond_list,bond_add,bond_revoke,session_add,companion_lock,recovery_set,recovery_clear,wipe,unpair,ota_check"
                        );
                        }
                        "beacon" => {
                            if self.is_tx_blocked_region_unset()
                                && self.piconet.verified_count() == 0
                            {
                                let _ = write!(reply_buf, "err region_unset_rx_only");
                            } else if self.queue_beacon(now) {
                                let _ = write!(reply_buf, "ok beacon_queued");
                            } else {
                                let _ = write!(reply_buf, "err beacon_refused");
                            }
                        }
                        "off_branding" => match arg {
                            "" => {
                                let _ = write!(
                                    reply_buf,
                                    "ok off_branding={} persisted={}",
                                    if self.off_branding { "on" } else { "off" },
                                    self.storage_ok && !self.off_branding_dirty
                                );
                            }
                            "on" | "1" | "true" => {
                                let saved = self.set_off_branding(true);
                                let _ = write!(
                                    reply_buf,
                                    "ok off_branding=on saved={} deferred={}",
                                    saved, self.off_branding_dirty
                                );
                            }
                            "off" | "0" | "false" => {
                                let saved = self.set_off_branding(false);
                                let _ = write!(
                                    reply_buf,
                                    "ok off_branding=off saved={} deferred={}",
                                    saved, self.off_branding_dirty
                                );
                            }
                            _ => {
                                let _ = write!(reply_buf, "err usage_off_branding_on_or_off");
                            }
                        },
                        "unpair" => {
                            match mode {
                                SessionMode::EphemeralSession { .. } => {
                                    // `E8` / `R1`: End only the ephemeral RAM session without touching `KCS1`!
                                    end_ephemeral_after_reply = true;
                                    self.pair_sas = None;
                                    self.display_dirty = true;
                                    let _ = write!(reply_buf, "ok session_ended");
                                }
                                SessionMode::Bonded { slot_id, .. } => {
                                    // `E5`: Remove ONLY own `slot_id` from `KCS1`; Condition 3 guards
                                    // the radio automatically if this was the last slot on an anchored radio.
                                    let mut next_slots = *self.companion.slots();
                                    let _ = next_slots.remove_by_id(slot_id);
                                    if self.persist_companion_slots(&next_slots) {
                                        drop_slot_after_reply = Some(slot_id);
                                        self.pair_sas = None;
                                        self.pairing_requested_ms = 0;
                                        self.display_dirty = true;
                                        let _ = write!(reply_buf, "ok unpaired slot={}", slot_id);
                                    } else {
                                        let _ = write!(reply_buf, "err unpair_persist_failed");
                                    }
                                }
                                _ => {
                                    let _ = write!(reply_buf, "err not_bonded");
                                }
                            }
                        }
                        "peers" => {
                            let mut n_written = 0usize;
                            for rec in self
                                .node
                                .keystore()
                                .pinned_iter()
                                .chain(self.node.keystore().observed_iter())
                            {
                                if n_written > 0 {
                                    let _ = write!(reply_buf, ",");
                                }
                                let mut ph = [0u8; 16];
                                encode_hex_8(&rec.node_id, &mut ph);
                                let ps = core::str::from_utf8(&ph).unwrap_or("?");
                                if let Some(sas) = self.node.dm_session_sas(&rec.node_id) {
                                    let _ = write!(
                                        reply_buf,
                                        "{}:ep{}:sas{:06}",
                                        ps, rec.last_beacon_epoch, sas
                                    );
                                } else {
                                    let _ = write!(reply_buf, "{}:ep{}", ps, rec.last_beacon_epoch);
                                }
                                n_written += 1;
                                if n_written >= 6 {
                                    break;
                                }
                            }
                            if n_written == 0 {
                                let _ = write!(reply_buf, "peers=none");
                            }
                        }
                        "tail" => {
                            if self.chat_count == 0 {
                                let _ = write!(reply_buf, "chat=empty");
                            } else {
                                for i in 0..self.chat_count {
                                    if let Some(entry) = self.chat_log.get(i) {
                                        if i > 0 {
                                            let _ = write!(reply_buf, " | ");
                                        }
                                        let tag =
                                            core::str::from_utf8(&entry.tag).unwrap_or("?").trim();
                                        let src = core::str::from_utf8(&entry.src_short)
                                            .unwrap_or("?")
                                            .trim();
                                        let msg = core::str::from_utf8(
                                            entry.text.get(..entry.text_len).unwrap_or(&[]),
                                        )
                                        .unwrap_or("");
                                        let _ = write!(reply_buf, "[{}:{}] {}", tag, src, msg);
                                    }
                                }
                            }
                        }
                        "dm_init" => {
                            if let Some(pid) = parse_hex_8(arg) {
                                if self.is_tx_blocked_region_unset()
                                    && self.ble_target_slot_for(&pid, now).is_none()
                                {
                                    let _ = write!(reply_buf, "err region_unset_rx_only");
                                } else if self.initiate_dm_to(pid, now) {
                                    let _ = write!(reply_buf, "ok dm_hs_queued peer={}", arg);
                                } else {
                                    let _ = write!(reply_buf, "err dm_init_failed");
                                }
                            } else if self.is_tx_blocked_region_unset() {
                                let _ = write!(reply_buf, "err region_unset_rx_only");
                            } else {
                                let _ = write!(reply_buf, "err usage_dm_init_16hex");
                            }
                        }
                        "dm" => {
                            let (peer_hex, msg) = split_first_word(arg);
                            if let Some(pid) = parse_hex_8(peer_hex) {
                                if self.is_tx_blocked_region_unset()
                                    && self.ble_target_slot_for(&pid, now).is_none()
                                    && self.active_unset_sos_rescue_peer(&pid, now).is_none()
                                {
                                    let _ = write!(reply_buf, "err region_unset_rx_only");
                                } else if !msg.is_empty() && self.send_dm_to(pid, msg, now) {
                                    let _ = write!(reply_buf, "ok dm_queued to={}", peer_hex);
                                } else {
                                    let _ = write!(reply_buf, "err dm_tx_failed");
                                }
                            } else if self.is_tx_blocked_region_unset() {
                                let _ = write!(reply_buf, "err region_unset_rx_only");
                            } else {
                                let _ = write!(reply_buf, "err usage_dm_16hex_text");
                            }
                        }
                        "group" if !arg.is_empty() => {
                            let rx_only_ble = self.is_tx_blocked_region_unset();
                            if self.fault_mode.is_some() {
                                let _ = write!(reply_buf, "err fault_mode");
                            } else if rx_only_ble && self.piconet.verified_count() == 0 {
                                let _ = write!(reply_buf, "err region_unset_rx_only");
                            } else {
                                let mut cbor = [0u8; 160];
                                if let Ok(cbor_len) = encode_text_cbor(1, arg, &mut cbor) {
                                    let payload = cbor.get(..cbor_len).unwrap_or(&[]);
                                    let mut frame = [0u8; LORA_MAX_FRAME_LEN];
                                    // RX-ONLY gates LoRa RF TX only: verified BLE piconet sends are
                                    // allowed with 0 LoRa RF TX. On a region-configured board whose
                                    // LoRa duty cycle is exhausted, fail honestly (`LV-5`) instead of
                                    // silently dropping LoRa members.
                                    let send_res = if self.ble_only || rx_only_ble {
                                        self.node
                                            .send_group_via(0, payload, 3, false, true, &mut frame)
                                            .map(|n| (n, false))
                                    } else {
                                        self.node
                                            .send_group(0, payload, 3, false, &mut frame)
                                            .map(|n| (n, true))
                                    };
                                    if let Ok((n, send_lora)) = send_res {
                                        if let Some(f) = frame.get(..n) {
                                            let queued = if send_lora {
                                                self.enqueue_tx(f, now, "GROUP_TX")
                                            } else {
                                                self.enqueue_ble_tx(f, "GROUP_TX")
                                            };
                                            if queued {
                                                self.set_headline("GROUP TX");
                                                self.set_last_msg(arg);
                                                self.push_chat(*b"TX  ", *b"SELF", arg);
                                                let _ =
                                                    write!(reply_buf, "ok group_queued len={}", n);
                                            } else {
                                                let _ = write!(reply_buf, "err tx_queue_full");
                                            }
                                        }
                                    } else {
                                        let _ = write!(reply_buf, "err group_tx_failed");
                                    }
                                }
                            }
                        }
                        "region" => {
                            if let Some(prof) = RegionProfile::from_name(arg) {
                                match self.set_region_profile(prof, now) {
                                    Ok(()) => {
                                        let _ = write!(
                                        reply_buf,
                                        "ok region={} freq={} bw={} sf={} duty_pm={} dwell_ms={}",
                                        prof.code,
                                        prof.frequency_hz,
                                        prof.bandwidth_khz as u32,
                                        prof.spreading_factor,
                                        prof.max_hourly_duty_permille,
                                        prof.max_dwell_ms
                                    );
                                    }
                                    Err(reason) => {
                                        let _ = write!(reply_buf, "err {}", reason);
                                    }
                                }
                            } else {
                                let _ = write!(
                                    reply_buf,
                                    "err usage_region_bench_us915_eu868_eu868_1_au915"
                                );
                            }
                        }
                        "ota_check" => {
                            self.handle_companion_ota_check(arg, &mut reply_buf);
                        }
                        "pin" => {
                            if let Some(pid) = parse_hex_8(arg) {
                                match self.node.keystore_mut().promote_to_pinned(pid) {
                                    Ok(true) => {
                                        let saved = if self.storage_ok {
                                            self.node.save_keystore(&mut self.storage).is_ok()
                                        } else {
                                            false
                                        };
                                        self.display_dirty = true;
                                        let _ = write!(
                                            reply_buf,
                                            "ok pinned peer={} persisted={}",
                                            arg, saved
                                        );
                                    }
                                    Ok(false) => {
                                        let _ = write!(reply_buf, "err peer_not_found");
                                    }
                                    Err(e) => {
                                        let _ = write!(reply_buf, "err pin_failed={:?}", e);
                                    }
                                }
                            } else {
                                let _ = write!(reply_buf, "err usage_pin_16hex");
                            }
                        }
                        _ => {
                            let _ = write!(reply_buf, "err unknown_companion_cmd");
                        }
                    }
                }
                let mut ct = [0u8; MAX_COMPANION_BYTES];
                match self
                    .companion
                    .encrypt_reply(reply_buf.as_str().as_bytes(), &mut ct)
                {
                    Ok(ct_len) => {
                        let mut hex = [0u8; MAX_COMPANION_HEX];
                        if let Some(hlen) = encode_hex(ct.get(..ct_len).unwrap_or(&[]), &mut hex) {
                            if let Ok(s) = core::str::from_utf8(hex.get(..hlen).unwrap_or(&[])) {
                                let _ = writeln!(ConsoleWriter(&mut self.console), "@KS MSG {}", s);
                            }
                        }
                    }
                    Err(e) => {
                        let _ = writeln!(ConsoleWriter(&mut self.console), "@KS ERR {}", e);
                    }
                }
                if let Some(slot_id) = drop_slot_after_reply {
                    let _ = self.companion.remove_bonded_slot(slot_id);
                    self.pair_sas = None;
                    self.pending_xx_started_ms = 0;
                    self.pairing_requested_ms = 0;
                } else if end_ephemeral_after_reply {
                    self.companion.end_active_session();
                    self.pair_sas = None;
                    self.pending_xx_started_ms = 0;
                    self.pairing_requested_ms = 0;
                }
            }
            CompanionReply::Error(reason) => {
                if !self.companion.has_pending_handshake() {
                    self.pending_xx_started_ms = 0;
                }
                if !self.companion.has_pending_recover_chal() {
                    self.recover_chal_started_ms = 0;
                }
                if reason == "recovery_sig_invalid" {
                    self.recover_fail_streak = self.recover_fail_streak.saturating_add(1);
                    if self.recover_fail_streak >= 2 {
                        self.recover_fail_streak = 0;
                        self.pairing_cooldown_until_ms =
                            now.saturating_add(COMPANION_PAIR_COOLDOWN_MS);
                    }
                }
                let _ = writeln!(ConsoleWriter(&mut self.console), "@KS ERR {}", reason);
            }
        }
    }

    fn handle_command(&mut self, line: &str, now: u64) {
        if line.is_empty() {
            return;
        }
        if let Some(ks_rest) = line.strip_prefix("@KS ") {
            if let Some(br_hex) = ks_rest.strip_prefix("BR_DN ") {
                self.handle_bridge_downlink(br_hex.trim(), now);
            } else {
                self.handle_companion_line(ks_rest, now);
            }
            return;
        }
        #[cfg(not(feature = "debug-plaintext-cli"))]
        {
            let _ = now;
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL ERR] plaintext_cli_disabled (use @KS Noise_XX companion)"
            );
        }
        #[cfg(feature = "debug-plaintext-cli")]
        self.handle_debug_plaintext_command(line, now);
    }

    #[cfg(feature = "debug-plaintext-cli")]
    fn handle_debug_plaintext_command(&mut self, line: &str, now: u64) {
        let (cmd, rest) = split_first_word(line);
        match cmd {
            "help" => {
                let mut w = ConsoleWriter(&mut self.console);
                #[cfg(not(feature = "slim-bench-cli"))]
                {
                    let _ = writeln!(
                        w,
                        "[KESTREL HELP] mesh: info | beacon | group <txt> | group_bridge <txt> | dm_init <id> | dm <id> <txt> | dm_bridge <id> <txt> | link_probe | routes"
                    );
                    let _ = writeln!(
                        w,
                        "[KESTREL HELP] sec:  pin <id> | skd <id> | rekey | save_peers | save_groups | save_replay | admin_allow/status/chal/role/rekey | factory_reset"
                    );
                    let _ = writeln!(
                        w,
                        "[KESTREL HELP] gw:   ble_status | ble_beacon | ble_group <txt> | ble_pair | ble_dm <txt> | ble_bridge <on|off|status> | ble_uplink <on <16hex>|off|status> | gw_bridge <on|off> | gw_rule_add/del/list | bridge <on|off>"
                    );
                    let _ = writeln!(
                        w,
                        "[KESTREL HELP] ui:   page <0..4> | theme <dark|light|toggle> | filter <all|ks|ext|ble> | loc <lat> <lon> [utc] | time <utc> | tz <auto|min> | region <id> | role | txpwr | rx_watchdog | json_state | fb_snap"
                    );
                }
                #[cfg(feature = "slim-bench-cli")]
                {
                    let _ = writeln!(
                        w,
                        "[KESTREL HELP] info | beacon | group | dm_init | dm | skd | rekey | pin | routes | region | role | txpwr | factory_reset | ble_* | page | theme | filter | gnss | rx_watchdog | json_state | fb_snap | open_* | sos_*"
                    );
                }
            }
            "info" => {
                self.print_boot_banner();
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL STATS] tx={} rx={} crc_err={} require_relayed={} uptime_ms={} chan_util_tenths={}",
                    self.radio.tx_count(),
                    self.radio.rx_count(),
                    self.radio.rx_crc_errors(),
                    self.require_relayed,
                    now,
                    self.node.channel_util_tenths_pct(now)
                );
            }
            "beacon" => {
                if self.is_tx_blocked_region_unset() && self.piconet.verified_count() == 0 {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] region_unset_rx_only (run 'region <us915|eu868|eu868_1|au915|bench>')"
                    );
                    return;
                }
                self.queue_beacon(now);
            }
            "region" => {
                if rest.is_empty() {
                    let reg_s = self.reported_region_code("UNSET(RX-ONLY)");
                    let tx_ok = self.is_rf_tx_permitted();
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL REGION] region={} tx_ok={} freq={} bw={} sf={}",
                        reg_s,
                        tx_ok,
                        self.lora_cfg.frequency_hz,
                        self.lora_cfg.bandwidth_khz as u32,
                        self.lora_cfg.spreading_factor
                    );
                } else if let Some(prof) = RegionProfile::from_name(rest) {
                    match self.set_region_profile(prof, now) {
                        Ok(()) => {
                            let tx_ok = self.is_rf_tx_permitted();
                            let _ = writeln!(
                                ConsoleWriter(&mut self.console),
                                "[KESTREL REGION] region={} tx_ok={} freq={} bw={} sf={} duty_pm={} dwell_ms={}",
                                prof.code,
                                tx_ok,
                                prof.frequency_hz,
                                prof.bandwidth_khz as u32,
                                prof.spreading_factor,
                                prof.max_hourly_duty_permille,
                                prof.max_dwell_ms
                            );
                        }
                        Err(reason) => {
                            let _ = writeln!(
                                ConsoleWriter(&mut self.console),
                                "[KESTREL ERR] region={}",
                                reason
                            );
                        }
                    }
                } else {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] usage: region <us915|eu868|eu868_1|au915|bench>"
                    );
                }
            }
            "role" => {
                let new_role = match rest {
                    "client" => Some(NodeRole::Client),
                    "backbone" => Some(NodeRole::RouterBackbone),
                    "fill" => Some(NodeRole::RouterFill),
                    "leaf" => Some(NodeRole::Leaf),
                    _ => None,
                };
                if let Some(r) = new_role {
                    if self.open_sos.is_leaf_forced() {
                        // RFC-0004 §3.2: keep active DISTRESS originator forced to Leaf until cancel.
                        self.pre_sos_role = Some(r);
                    } else {
                        self.node.set_role(r);
                    }
                    self.role_configured = true;
                    let persisted = if self.storage_ok {
                        let code = match r {
                            NodeRole::Leaf => 0u8,
                            NodeRole::Client => 1u8,
                            NodeRole::RouterBackbone => 2u8,
                            NodeRole::RouterFill => 3u8,
                        };
                        self.storage.write(ROLE_STORAGE_KEY, &[code]).is_ok()
                    } else {
                        false
                    };
                    self.display_dirty = true;
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ROLE] role={} persisted={}",
                        role_name(r),
                        persisted
                    );
                } else {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] usage: role <client|backbone|leaf>"
                    );
                }
            }
            #[cfg(not(feature = "slim-bench-cli"))]
            "relayed" => {
                if rest == "on" {
                    self.require_relayed = true;
                } else if rest == "off" {
                    self.require_relayed = false;
                }
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL RELAYED_ONLY] enabled={}",
                    self.require_relayed
                );
            }
            "factory_reset" => {
                let ok = self.storage.factory_reset().is_ok();
                self.storage_ok = false;
                self.region_configured = false;
                self.node.set_lora_tx_enabled(false);
                self.fault_mode = Some("FACTORY RESET");
                self.pending_reboot = None;
                self.pending_wipe_flush = None;
                if !ok {
                    self.finalize_wipe_outcome(
                        PendingWipeKind::DebugCli,
                        WipeOutcome::EraseErr,
                        now,
                    );
                } else {
                    match self.storage.factory_reset_flush_state() {
                        storage::WipeFlushState::Complete => {
                            self.finalize_wipe_outcome(
                                PendingWipeKind::DebugCli,
                                WipeOutcome::Durable,
                                now,
                            );
                        }
                        storage::WipeFlushState::Pending => {
                            self.fault_mode = Some("WIPING FLASH");
                            self.pending_wipe_flush = Some(PendingWipeFlush {
                                kind: PendingWipeKind::DebugCli,
                                deadline_ms: now.saturating_add(WIPE_FLUSH_TIMEOUT_MS),
                            });
                            self.write_headline_raw("WIPING FLASH...");
                            self.write_last_msg_raw("Please wait...");
                            self.display_dirty = true;
                            self.flush_display(now);
                        }
                        storage::WipeFlushState::Failed => {
                            self.finalize_wipe_outcome(
                                PendingWipeKind::DebugCli,
                                WipeOutcome::NotDurable,
                                now,
                            );
                        }
                    }
                }
            }
            "txpwr" => {
                if let Ok(dbm) = rest.parse::<i8>() {
                    let ok = self.set_tx_power_dbm(dbm);
                    let out_s = format_tenths_dbm(self.output_power_tenths_dbm());
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL TXPWR] drive={} out={} max_drive={} ok={}",
                        self.lora_cfg.tx_power_dbm,
                        out_s.as_str(),
                        self.rf_power.max_drive_dbm,
                        ok
                    );
                } else {
                    let out_s = format_tenths_dbm(self.output_power_tenths_dbm());
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL TXPWR] drive={} out={} max_drive={} pa_gain_tenths={}",
                        self.lora_cfg.tx_power_dbm,
                        out_s.as_str(),
                        self.rf_power.max_drive_dbm,
                        self.rf_power.pa_gain_tenths_db
                    );
                }
            }
            "dm_init" => {
                let Some(peer_id) = parse_hex_8(rest) else {
                    if self.is_tx_blocked_region_unset() {
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL ERR] region_unset_rx_only (run 'region <id>')"
                        );
                    } else {
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL ERR] invalid_peer_hex"
                        );
                    }
                    return;
                };
                if self.is_tx_blocked_region_unset()
                    && self.ble_target_slot_for(&peer_id, now).is_none()
                {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] region_unset_rx_only (run 'region <id>')"
                    );
                    return;
                }
                if !self.initiate_dm_to(peer_id, now) {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] peer_not_in_keystore (send beacon first)"
                    );
                }
            }
            "dm" => {
                let (peer_hex, msg) = split_first_word(rest);
                let Some(peer_id) = parse_hex_8(peer_hex) else {
                    if self.is_tx_blocked_region_unset() {
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL ERR] region_unset_rx_only (run 'region <id>')"
                        );
                    } else {
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL ERR] usage: dm <peer16hex> <text>"
                        );
                    }
                    return;
                };
                if self.is_tx_blocked_region_unset()
                    && self.ble_target_slot_for(&peer_id, now).is_none()
                    && self.active_unset_sos_rescue_peer(&peer_id, now).is_none()
                {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] region_unset_rx_only (run 'region <id>')"
                    );
                    return;
                }
                if !self.send_dm_to(peer_id, msg, now) {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] send_dm failed (establish Noise_IK via dm_init first)"
                    );
                }
            }
            "skd" => {
                let Some(peer_id) = parse_hex_8(rest) else {
                    if self.is_tx_blocked_region_unset() {
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL ERR] region_unset_rx_only (run 'region <id>')"
                        );
                    } else {
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL ERR] usage: skd <peer16hex>"
                        );
                    }
                    return;
                };
                let ble_slot = self.ble_target_slot_for(&peer_id, now);
                let via_ble = self.ble_only || ble_slot.is_some();
                if !via_ble && self.is_tx_blocked_region_unset() {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] region_unset_rx_only (run 'region <id>')"
                    );
                    return;
                }
                let mut frame = [0u8; LORA_MAX_FRAME_LEN];
                match self.node.build_sender_key_dist_dm_via(
                    0,
                    peer_id,
                    if via_ble { 1 } else { 3 },
                    true,
                    false,
                    now,
                    via_ble,
                    &mut frame,
                ) {
                    Ok(n) => {
                        if let Some(f) = frame.get(..n) {
                            if let Some(slot) = ble_slot {
                                let _ = self.enqueue_ble_tx_target(slot, f, "BLE_SKD_DM");
                            } else if via_ble {
                                let _ = self.enqueue_ble_tx(f, "BLE_SKD_DM");
                            } else {
                                self.enqueue_tx(f, now, "SKD_DM");
                            }
                            self.set_headline("SKD TX (DM)");
                            self.set_last_msg(rest);
                        }
                    }
                    Err(e) => {
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL ERR] skd={:?}",
                            e
                        );
                    }
                }
            }
            "rekey" => {
                let mut new_key = [0u8; 32];
                if self.rng.fill_bytes(&mut new_key).is_ok()
                    && self.node.rotate_own_sender_key(0, new_key).is_ok()
                {
                    new_key.zeroize();
                    self.reset_skd_reply_for_group(0);
                    let saved =
                        if self.storage_ok && self.node.save_groups(&mut self.storage).is_ok() {
                            self.node.clear_groups_dirty();
                            self.last_groups_save_ms = now;
                            self.groups_ever_saved = true;
                            true
                        } else {
                            false
                        };
                    self.set_headline("GROUP KEY ROTATED");
                    self.set_last_msg("Run skd <peer> to distribute");
                    let suffix = if self.is_tx_blocked_region_unset() {
                        " dist=deferred_rx_only"
                    } else {
                        ""
                    };
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL REKEY] grp=0 rotated=true groups_saved={}{} (send 'skd <peer16hex>' over DM to distribute)",
                        saved,
                        suffix
                    );
                }
            }
            "routes" => {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ROUTES] active_next_hops={} pending_dms={}",
                    self.node.active_route_count(now),
                    self.node.pending_reliable_dm_count()
                );
            }
            #[cfg(not(feature = "slim-bench-cli"))]
            "link_probe" => {
                if self.is_tx_blocked_region_unset() {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] region_unset_rx_only (run 'region <id>')"
                    );
                    return;
                }
                let mut frame = [0u8; LORA_MAX_FRAME_LEN];
                if let Ok(n) = self.node.send_link_probe(&mut frame) {
                    if let Some(f) = frame.get(..n) {
                        self.enqueue_tx(f, now, "LINK_PROBE");
                    }
                }
            }
            #[cfg(not(feature = "slim-bench-cli"))]
            "save_replay" => {
                let ok = if self.storage_ok {
                    self.node.save_replay_table(&mut self.storage).is_ok()
                } else {
                    false
                };
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL REPLAY_SAVE] persisted={}",
                    ok
                );
            }
            #[cfg(not(feature = "slim-bench-cli"))]
            "save_peers" => {
                let ok = if self.storage_ok {
                    self.node.save_keystore(&mut self.storage).is_ok()
                } else {
                    false
                };
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL PEERS_SAVE] persisted={}",
                    ok
                );
            }
            #[cfg(not(feature = "slim-bench-cli"))]
            "save_groups" => {
                let ok = if self.storage_ok {
                    self.node.save_groups(&mut self.storage).is_ok()
                } else {
                    false
                };
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL GROUPS_SAVE] persisted={}",
                    ok
                );
            }
            "pin" => {
                let Some(pid) = parse_hex_8(rest) else {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] usage: pin <peer16hex>"
                    );
                    return;
                };
                match self.node.keystore_mut().promote_to_pinned(pid) {
                    Ok(true) => {
                        let saved = if self.storage_ok {
                            self.node.save_keystore(&mut self.storage).is_ok()
                        } else {
                            false
                        };
                        self.set_headline("PEER PINNED");
                        self.set_last_msg(rest);
                        self.flush_display(now);
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL PIN] peer={} pinned=true persisted={}",
                            rest,
                            saved
                        );
                    }
                    Ok(false) => {
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL ERR] pin peer_not_found={}",
                            rest
                        );
                    }
                    Err(e) => {
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL ERR] pin={:?}",
                            e
                        );
                    }
                }
            }
            #[cfg(not(feature = "slim-bench-cli"))]
            "admin_allow" => {
                let Some(pid) = parse_hex_8(rest) else {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] usage: admin_allow <peer16hex>"
                    );
                    return;
                };
                let Some(peer) = self.node.keystore().get(&pid).copied() else {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] admin_allow peer_not_in_keystore"
                    );
                    return;
                };
                let _ = self.node.keystore_mut().promote_to_pinned(pid);
                if self.storage_ok {
                    let _ = self.node.save_keystore(&mut self.storage);
                }
                let ok = self.admin_gate.add_admin_pubkey(peer.ed_pub, false).is_ok();
                let saved = if ok && self.storage_ok {
                    self.admin_gate.save_state(&mut self.storage).is_ok()
                } else {
                    false
                };
                self.flush_display(now);
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ADMIN_ALLOW] peer={} ok={} persisted={}",
                    rest,
                    ok,
                    saved
                );
            }
            #[cfg(not(feature = "slim-bench-cli"))]
            "admin_status" => {
                if let Some(pid) = parse_hex_8(rest) {
                    self.send_admin_dm_cmd(pid, AdminCommand::GetStatus, now);
                }
            }
            #[cfg(not(feature = "slim-bench-cli"))]
            "admin_chal" => {
                if let Some(pid) = parse_hex_8(rest) {
                    self.send_admin_dm_cmd(pid, AdminCommand::RequestChallenge, now);
                }
            }
            #[cfg(not(feature = "slim-bench-cli"))]
            "admin_role" => {
                let (peer_hex, r_str) = split_first_word(rest);
                let role = match r_str {
                    "leaf" => Some(NodeRole::Leaf),
                    "client" => Some(NodeRole::Client),
                    "backbone" => Some(NodeRole::RouterBackbone),
                    "fill" => Some(NodeRole::RouterFill),
                    _ => None,
                };
                if let (Some(pid), Some(r)) = (parse_hex_8(peer_hex), role) {
                    self.send_admin_dm_cmd(pid, AdminCommand::SetRole(r), now);
                }
            }
            #[cfg(not(feature = "slim-bench-cli"))]
            "admin_rekey" => {
                if let Some(pid) = parse_hex_8(rest) {
                    let challenge = match self.last_admin_challenge {
                        Some((p, c)) if p == pid => c,
                        _ => [0u8; 16],
                    };
                    self.send_admin_dm_cmd(pid, AdminCommand::RotateKeys { challenge }, now);
                }
            }
            #[cfg(not(feature = "slim-bench-cli"))]
            "bridge" => {
                let en = rest == "on" || rest == "1" || rest == "true";
                self.bridge_enabled = en;
                self.node.set_bridge_uplink_enabled(en);
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL BRIDGE] enabled={}",
                    self.bridge_enabled
                );
            }
            #[cfg(not(feature = "slim-bench-cli"))]
            "group_bridge" => {
                if self.is_tx_blocked_region_unset() {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] region_unset_rx_only (run 'region <id>')"
                    );
                    return;
                }
                let mut cbor = [0u8; 128];
                let Ok(cbor_len) = encode_text_cbor(1, rest, &mut cbor) else {
                    return;
                };
                let mut frame = [0u8; LORA_MAX_FRAME_LEN];
                match self.node.send_group_via(
                    0,
                    cbor.get(..cbor_len).unwrap_or(&[]),
                    3,
                    true, // immutable ok_to_bridge = true consent!
                    self.ble_only,
                    &mut frame,
                ) {
                    Ok(n) => {
                        if let Some(f) = frame.get(..n) {
                            self.enqueue_tx(f, now, "GROUP_BRIDGE");
                            if self.bridge_enabled {
                                self.maybe_emit_bridge_uplink(f);
                            }
                            self.set_headline("GROUP TX (BRIDGE)");
                            self.set_last_msg(rest);
                            self.push_chat(*b"TX  ", *b"SELF", rest);
                        }
                    }
                    Err(e) => {
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL ERR] send_group_bridge={:?}",
                            e
                        );
                    }
                }
            }
            #[cfg(not(feature = "slim-bench-cli"))]
            "target" => {
                if rest.is_empty() || rest == "next" {
                    self.cycle_target_peer();
                } else if rest == "none" || rest == "group" {
                    self.selected_peer = None;
                    self.flush_display(now);
                } else if let Some(pid) = parse_hex_8(rest) {
                    self.selected_peer = Some(pid);
                    self.flush_display(now);
                }
                if let Some(pid) = self.selected_peer {
                    let mut ph = [0u8; 16];
                    encode_hex_8(&pid, &mut ph);
                    let ps = core::str::from_utf8(&ph).unwrap_or("?");
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL TARGET] mode=DM peer={} dm_ready={}",
                        ps,
                        self.node.has_dm_session(&pid)
                    );
                } else {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL TARGET] mode=GROUP"
                    );
                }
            }
            "page" => {
                if let Ok(p) = rest.parse::<u8>() {
                    self.set_ui_page(p);
                } else {
                    self.cycle_ui_page();
                }
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL PAGE] ui_page={}",
                    self.ui_page
                );
            }
            #[cfg(not(feature = "slim-bench-cli"))]
            "dsi_stat" => {
                let console = &mut self.console;
                self.display
                    .dump_diagnostics(false, &mut |s| console.write_str(s));
            }
            "fb_snap" => {
                let console = &mut self.console;
                self.display
                    .dump_diagnostics(true, &mut |s| console.write_str(s));
            }
            "group" => {
                let rx_only_ble = self.is_tx_blocked_region_unset();
                if rx_only_ble && self.piconet.verified_count() == 0 {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] region_unset_rx_only (run 'region <id>')"
                    );
                    return;
                }
                let mut cbor = [0u8; 128];
                let Ok(cbor_len) = encode_text_cbor(1, rest, &mut cbor) else {
                    return;
                };
                let payload = cbor.get(..cbor_len).unwrap_or(&[]);
                let mut frame = [0u8; LORA_MAX_FRAME_LEN];
                let send_res = if self.ble_only || rx_only_ble {
                    self.node
                        .send_group_via(0, payload, 3, false, true, &mut frame)
                        .map(|n| (n, false))
                } else {
                    self.node
                        .send_group(0, payload, 3, false, &mut frame)
                        .map(|n| (n, true))
                };
                match send_res {
                    Ok((n, send_lora)) => {
                        if let Some(f) = frame.get(..n) {
                            if send_lora {
                                self.enqueue_tx(f, now, "GROUP_DATA");
                            } else {
                                let _ = self.enqueue_ble_tx(f, "GROUP_DATA");
                            }
                            self.set_headline("GROUP TX");
                            self.set_last_msg(rest);
                            self.push_chat(*b"TX  ", *b"SELF", rest);
                        }
                    }
                    Err(e) => {
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL ERR] send_group={:?}",
                            e
                        );
                    }
                }
            }
            "ble_status" => {
                self.cmd_ble_status();
            }
            "ble_beacon" => {
                self.cmd_ble_beacon();
            }
            "ble_group" => {
                self.cmd_ble_group(rest);
            }
            "ble_pair" => {
                self.cmd_ble_pair(rest, now);
            }
            "ble_dm" => {
                self.cmd_ble_dm(rest, now);
            }
            "ble_skd" => {
                self.cmd_ble_skd(rest, now);
            }
            #[cfg(not(feature = "slim-bench-cli"))]
            "ble_gw" => {
                self.cmd_ble_gw(rest);
            }
            "ble_bridge" => {
                let (sub, _) = split_first_word(rest);
                if sub.is_empty() || sub == "status" {
                    let (used_ms, cap_ms) = self.node.ble_bridge_budget_ms();
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL BLE_BRIDGE] enabled={} used_ms={} cap_ms={} verified_peers={}",
                        self.ble_lora_bridge_enabled,
                        used_ms,
                        cap_ms,
                        self.piconet.verified_count()
                    );
                } else if sub == "on" || sub == "1" || sub == "true" {
                    if !self.set_ble_lora_bridge(true) {
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL ERR] ble_bridge enable_failed"
                        );
                    }
                } else if sub == "off" || sub == "0" || sub == "false" {
                    let _ = self.set_ble_lora_bridge(false);
                } else {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] usage: ble_bridge <on|off|status>"
                    );
                }
            }
            "ble_uplink" => {
                let (sub, rest_arg) = split_first_word(rest);
                if sub.is_empty() || sub == "status" {
                    let mut th = [0u8; 16];
                    let t_str = if let Some(tid) = self.ble_uplink_target_id {
                        encode_hex_8(&tid, &mut th);
                        core::str::from_utf8(&th).unwrap_or("none")
                    } else {
                        "none"
                    };
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL BLE_UPLINK] enabled={} connected={} verified={} target={}",
                        self.ble_uplink_enabled,
                        self.ble_uplink_connected,
                        self.ble_uplink_verified,
                        t_str
                    );
                } else if sub == "off" || sub == "0" || sub == "false" {
                    let _ = self.set_ble_uplink_target(false, None);
                } else if sub == "on" || sub == "1" || sub == "true" {
                    let target_opt = if rest_arg.is_empty() {
                        None
                    } else if let Some(id) = parse_hex_8(rest_arg) {
                        Some(id)
                    } else {
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL ERR] usage: ble_uplink on <peer16hex>"
                        );
                        return;
                    };
                    if !self.set_ble_uplink_target(true, target_opt) {
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL ERR] ble_uplink requires a non-zero 16-hex NodeId target"
                        );
                    }
                } else if let Some(id) = parse_hex_8(sub) {
                    if !self.set_ble_uplink_target(true, Some(id)) {
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL ERR] ble_uplink requires a non-zero 16-hex NodeId target"
                        );
                    }
                } else {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] usage: ble_uplink <on <peer16hex>|off|status>"
                    );
                }
            }
            #[cfg(not(feature = "slim-bench-cli"))]
            "gw_bridge" => {
                let en = rest == "on" || rest == "1" || rest == "true";
                self.piconet.policy_mut().set_master_enabled(en);
                let saved = if self.storage_ok {
                    self.piconet.save_policy(&mut self.storage).is_ok()
                } else {
                    false
                };
                self.display_dirty = true;
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL GW_BRIDGE] master={} persisted={}",
                    self.piconet.policy().is_master_enabled(),
                    saved
                );
            }
            "json_state" => {
                self.emit_json_state(now);
            }
            #[cfg(not(feature = "slim-bench-cli"))]
            "kb" => {
                let (sub, arg) = split_first_word(rest);
                match sub {
                    "open" | "on" | "abc" => {
                        self.ui_page = 1;
                        self.set_kb_ui(true, 0, None);
                    }
                    "shift" => {
                        self.ui_page = 1;
                        self.set_kb_ui(true, 1, None);
                    }
                    "caps" => {
                        self.ui_page = 1;
                        self.set_kb_ui(true, 2, None);
                    }
                    "123" | "num" => {
                        self.ui_page = 1;
                        self.set_kb_ui(true, 3, None);
                    }
                    "sym" => {
                        self.ui_page = 1;
                        self.set_kb_ui(true, 4, None);
                    }
                    "close" | "off" => {
                        self.set_kb_ui(false, 1, None);
                    }
                    "text" => {
                        self.set_compose_text(arg.as_bytes());
                    }
                    _ => {}
                }
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL KB] open={} layer={} compose_len={}",
                    self.kb_open,
                    self.kb_layer,
                    self.compose_len
                );
            }
            #[cfg(not(feature = "slim-bench-cli"))]
            "off_branding" => match rest {
                "" => {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL OFF_BRAND] enabled={} persisted={}",
                        self.off_branding,
                        self.storage_ok && !self.off_branding_dirty
                    );
                }
                "on" | "1" | "true" => {
                    let saved = self.set_off_branding(true);
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL OFF_BRAND] enabled=true saved={} deferred={}",
                        saved,
                        self.off_branding_dirty
                    );
                }
                "off" | "0" | "false" => {
                    let saved = self.set_off_branding(false);
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL OFF_BRAND] enabled=false saved={} deferred={}",
                        saved,
                        self.off_branding_dirty
                    );
                }
                _ => {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] usage: off_branding <on|off>"
                    );
                }
            },
            "theme" => {
                match rest {
                    "dark" => self.set_ui_theme(UiTheme::Dark),
                    "light" => self.set_ui_theme(UiTheme::Light),
                    "toggle" | "" => self.toggle_ui_theme(),
                    _ => {
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL ERR] usage: theme <dark|light|toggle>"
                        );
                        return;
                    }
                }
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL THEME] theme={} persisted={}",
                    self.ui_theme.as_str(),
                    self.storage_ok
                );
            }
            "filter" => {
                match rest {
                    "all" => self.set_chat_filter(ChatFilter::All),
                    "ks" | "kestrel" => self.set_chat_filter(ChatFilter::Kestrel),
                    "ext" | "gw" => self.set_chat_filter(ChatFilter::External),
                    "ble" => self.set_chat_filter(ChatFilter::Ble),
                    "" | "next" => self.cycle_chat_filter(),
                    _ => {
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL ERR] usage: filter <all|ks|ext|ble|next>"
                        );
                        return;
                    }
                }
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL FILTER] chat_filter={}",
                    self.chat_filter.as_str()
                );
            }
            #[cfg(not(feature = "slim-bench-cli"))]
            "loc" => {
                let (lat_s, r1) = split_first_word(rest);
                let (lon_s, utc_s) = split_first_word(r1);
                let (Some(lat), Some(lon)) = (parse_decimal_f64(lat_s), parse_decimal_f64(lon_s))
                else {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] usage: loc <lat> <lon> [utc_unix_secs]"
                    );
                    return;
                };
                let utc_opt = if utc_s.is_empty() {
                    None
                } else {
                    utc_s.parse::<i64>().ok()
                };
                let persisted = self.set_location_and_utc(lat, lon, utc_opt);
                let tz = self.geotz.current_tz();
                let off_b = format_utc_offset(tz.total_offset_min);
                let off_s = core::str::from_utf8(&off_b).unwrap_or("+00:00");
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL GEOTZ] lat={} lon={} offset_min={} utc={} dst={} manual={} persisted={}",
                    FmtDec4(lat),
                    FmtDec4(lon),
                    tz.total_offset_min,
                    off_s,
                    tz.dst_active,
                    self.geotz.is_manual(),
                    persisted
                );
            }
            #[cfg(not(feature = "slim-bench-cli"))]
            "time" => {
                let Ok(utc) = rest.parse::<i64>() else {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] usage: time <utc_unix_secs>"
                    );
                    return;
                };
                let tz = self.geotz.set_utc_clock(utc, now);
                self.display_dirty = true;
                let off_b = format_utc_offset(tz.total_offset_min);
                let off_s = core::str::from_utf8(&off_b).unwrap_or("+00:00");
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL TIME] utc={} offset_min={} tz={} dst={}",
                    utc,
                    tz.total_offset_min,
                    off_s,
                    tz.dst_active
                );
            }
            #[cfg(not(feature = "slim-bench-cli"))]
            "tz" => {
                if rest == "auto" {
                    self.geotz.set_auto(now);
                } else if let Ok(mins) = rest.parse::<i16>() {
                    self.geotz.set_manual_offset(mins);
                } else {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] usage: tz <auto|offset_minutes>"
                    );
                    return;
                }
                let saved = self.save_ui_prefs();
                self.display_dirty = true;
                let tz = self.geotz.current_tz();
                let off_b = format_utc_offset(tz.total_offset_min);
                let off_s = core::str::from_utf8(&off_b).unwrap_or("+00:00");
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL TZ] offset_min={} tz={} manual={} persisted={}",
                    tz.total_offset_min,
                    off_s,
                    self.geotz.is_manual(),
                    saved
                );
            }
            "gnss" => {
                let g = self.gnss_health;
                let tz = self.geotz.resolve(now);
                let (has_coords, lat_e5, lon_e5) = match self.geotz.coords_e5() {
                    Some((la, lo)) => (true, la, lo),
                    None => (false, 0, 0),
                };
                let hdg_d10: i32 = if g.heading_deg10 == ubx::HEADING_UNKNOWN {
                    -1
                } else {
                    i32::from(g.heading_deg10)
                };
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL GNSS] ubx={} fix={} fix_ok={} sv={} hacc_mm={} spoof={} jam={} jam_ind={} rx_err={} rx_ovf={} has_coords={} lat_e5={} lon_e5={} tz_min={} baud={} rx_ring_ovf={} alt_m={} spd_cms={} hdg_d10={}",
                    g.ubx_active,
                    g.fix_type,
                    g.fix_ok,
                    g.num_sv,
                    g.h_acc_mm,
                    g.spoof_state.as_str(),
                    g.jamming_state.as_str(),
                    g.jam_ind,
                    g.rx_err,
                    g.rx_ovf,
                    has_coords,
                    lat_e5,
                    lon_e5,
                    tz.total_offset_min,
                    g.baud_rate,
                    g.rx_ring_ovf,
                    g.alt_m,
                    g.speed_cms,
                    hdg_d10
                );
            }
            "rx_watchdog" => {
                let st = self.radio.rx_watchdog_stats();
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL RX_WATCHDOG] baseline_half_db={} inst_half_db={} restarts_floor={} restarts_preamble={} deaf_ms={}",
                    st.baseline_half_db.unwrap_or(0),
                    st.last_inst_rssi_half_db.unwrap_or(0),
                    st.restarts_floor,
                    st.restarts_preamble,
                    st.deaf_ms
                );
            }
            #[cfg(not(feature = "slim-bench-cli"))]
            "gw_rule_add" => {
                self.cmd_gw_rule_add(rest);
            }
            #[cfg(not(feature = "slim-bench-cli"))]
            "gw_rule_del" => {
                let Ok(rid) = rest.parse::<u8>() else {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] usage: gw_rule_del <rule_id:0..7>"
                    );
                    return;
                };
                let removed = self.piconet.policy_mut().delete_rule(rid);
                let saved = if self.storage_ok {
                    self.piconet.save_policy(&mut self.storage).is_ok()
                } else {
                    false
                };
                self.display_dirty = true;
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL GW_RULE_DEL] id={} removed={} persisted={}",
                    rid,
                    removed,
                    saved
                );
            }
            #[cfg(not(feature = "slim-bench-cli"))]
            "gw_rule_list" => {
                self.emit_json_state(now);
            }
            "pair_confirm" => {
                let ok = self.confirm_companion_pairing(rest == "force");
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL PAIR_CONFIRM] ok={}",
                    ok
                );
            }
            "pair_unpair" => {
                let empty_slots = CompanionSlots::new();
                let saved = self.persist_companion_slots(&empty_slots)
                    && (!self.storage_ok
                        || self
                            .storage
                            .write(COMPANION_CLIENT_STORAGE_KEY, &[])
                            .is_ok());
                if saved {
                    self.companion.unpair_bonded_client();
                    self.pair_sas = None;
                    self.pending_xx_started_ms = 0;
                    self.pairing_requested_ms = 0;
                    self.pairing_sas_visible_since = None;
                    self.pairing_hold_armed = None;
                    self.display_dirty = true;
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL PAIR_UNPAIR] ok=true persisted={}",
                        self.storage_ok
                    );
                } else {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL PAIR_UNPAIR] ok=false err=persist_failed"
                    );
                }
            }
            #[cfg(not(feature = "slim-bench-cli"))]
            "dm_bridge" => {
                if self.is_tx_blocked_region_unset() {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] region_unset_rx_only (run 'region <id>')"
                    );
                    return;
                }
                let (peer_hex, msg) = split_first_word(rest);
                let Some(peer_id) = parse_hex_8(peer_hex) else {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] usage: dm_bridge <peer16hex> <text>"
                    );
                    return;
                };
                if !self.send_dm_to_opts(peer_id, msg, true, now) {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] dm_bridge failed (establish Noise_IK via dm_init first)"
                    );
                }
            }
            "open_status" => {
                let st = self.open_sos.persisted_state();
                let arm_s = match self.sos_arm {
                    SosArmState::Idle => "idle",
                    SosArmState::Countdown { .. } => "countdown",
                    SosArmState::Active => "active",
                };
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL OPEN_STATUS] hw_band={} gen={} ep={} active={} test={} arm={} alarms={} rx={} relay_q={}",
                    self.hw_band.as_str(),
                    st.open_id_gen,
                    st.open_epoch,
                    u8::from(st.incident_active),
                    u8::from(st.incident_is_test),
                    arm_s,
                    u8::from(self.open_inbox.has_active_alarm()),
                    self.open_inbox.total_rx(),
                    self.open_sos.pending_relay_count()
                );
            }
            "open_tx" => {
                if rest.trim().is_empty() {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] empty_open_text"
                    );
                } else if !self.send_open_text(rest.trim(), false, now) {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] open_tx_blocked"
                    );
                }
            }
            "open_urgent" => {
                if rest.trim().is_empty() {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] empty_open_text"
                    );
                } else if !self.send_open_text(rest.trim(), true, now) {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] open_tx_blocked"
                    );
                }
            }
            "sos_arm" => {
                let trimmed = rest.trim();
                let parsed_test = if trimmed.is_empty() {
                    Some(false)
                } else if trimmed.eq_ignore_ascii_case("test") {
                    Some(true)
                } else {
                    None
                };
                if let Some(is_test) = parsed_test {
                    if !self.arm_sos_countdown(is_test, now) {
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL ERR] sos_arm_rejected"
                        );
                    }
                } else {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] invalid_sos_arm_arg"
                    );
                }
            }
            "sos_abort" => {
                if !self.abort_sos_countdown(now) {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] no_countdown"
                    );
                }
            }
            "sos_cancel" => {
                if !self.cancel_sos_incident(now) {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] no_active_sos"
                    );
                }
            }
            "open_silence" => {
                self.silence_open_alarms();
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL OPEN] open_alarms_silenced"
                );
            }
            "sos_drop_responder" => {
                if !self.drop_sos_responder_and_reopen(now) {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] no_active_sos"
                    );
                }
            }
            "nrf_boot" => {
                // Handled directly by the nRF52840 USB-CDC transport (`dev-1200-dfu`); accepted
                // silently here so the board transport can forward every console byte losslessly
                // without emitting `unknown_cmd=nrf_boot`.
            }
            #[cfg(not(feature = "slim-bench-cli"))]
            "panic_test" => {
                // Bench-dev-only panic-location verification trigger (`debug-plaintext-cli`);
                // compiled completely out of `prod` builds (verified 0 hits in prod ELF).
                trigger_panic_test();
            }
            _ => {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ERR] unknown_cmd={} (try 'help')",
                    cmd
                );
            }
        }
    }

    #[cfg(feature = "debug-plaintext-cli")]
    fn cmd_ble_status(&mut self) {
        let conn = self.piconet.connected_count();
        let verified = self.piconet.verified_count();
        let (bridge_used_ms, bridge_cap_ms) = self.node.ble_bridge_budget_ms();
        let mut phex = [b'0'; 16];
        let mut roles = 0u16;
        if let Some(p) = self.piconet.peer(0) {
            encode_hex_8(&p.node_id, &mut phex);
            roles = p.info.role_flags;
        }
        let pstr = core::str::from_utf8(&phex).unwrap_or("0000000000000000");
        let _ = writeln!(
            ConsoleWriter(&mut self.console),
            "[KESTREL BLE_STATUS] connected={} peers={} verified={} peer={} roles=0x{:04x} ble_bridge={} bridge_ms={}/{} uplink_en={} uplink_up={} uplink_ver={} rx={} tx={} lora_tx={} gw_master={} gw_rules={}",
            conn > 0,
            conn,
            verified,
            pstr,
            roles,
            self.ble_lora_bridge_enabled,
            bridge_used_ms,
            bridge_cap_ms,
            self.ble_uplink_enabled,
            self.ble_uplink_connected,
            self.ble_uplink_verified,
            self.ble_rx_count,
            self.ble_tx_count,
            self.radio.tx_count(),
            self.piconet.policy().is_master_enabled(),
            self.piconet.policy().rule_count()
        );
    }

    #[cfg(feature = "debug-plaintext-cli")]
    fn cmd_ble_beacon(&mut self) {
        if self.fault_mode.is_some() {
            return;
        }
        let mut meta = [0u8; 48];
        let meta_len = encode_text_cbor(0, self.board_name, &mut meta).unwrap_or(0);
        let mut frame = [0u8; LORA_MAX_FRAME_LEN];
        if let Ok(n) = self.node.send_beacon_via(
            meta.get(..meta_len).unwrap_or(&[]),
            3,
            false,
            true,
            &mut frame,
        ) {
            if let Some(f) = frame.get(..n) {
                let _ = self.enqueue_ble_tx(f, "BLE_BEACON");
            }
        }
    }

    #[cfg(feature = "debug-plaintext-cli")]
    fn cmd_ble_group(&mut self, msg: &str) {
        if self.fault_mode.is_some() {
            return;
        }
        let mut cbor = [0u8; 128];
        let Ok(cbor_len) = encode_text_cbor(1, msg, &mut cbor) else {
            return;
        };
        let mut frame = [0u8; LORA_MAX_FRAME_LEN];
        match self.node.send_group_via(
            0,
            cbor.get(..cbor_len).unwrap_or(&[]),
            3,
            false,
            true,
            &mut frame,
        ) {
            Ok(n) => {
                if let Some(f) = frame.get(..n) {
                    let _ = self.enqueue_ble_tx(f, "BLE_GROUP");
                    self.set_headline("BLE GROUP TX");
                    self.set_last_msg(msg);
                    self.push_chat(*b"BTX ", *b"SELF", msg);
                }
            }
            Err(e) => {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ERR] ble_group={:?}",
                    e
                );
            }
        }
    }

    #[cfg(feature = "debug-plaintext-cli")]
    fn resolve_ble_peer(&self, arg: &str) -> Option<[u8; 8]> {
        if let Some(pid) = parse_hex_8(arg.trim()) {
            return Some(pid);
        }
        if let Some(p) = self.piconet.peer(0) {
            return Some(p.node_id);
        }
        self.selected_peer
    }

    #[cfg(feature = "debug-plaintext-cli")]
    fn cmd_ble_pair(&mut self, rest: &str, now: u64) {
        if self.fault_mode.is_some() {
            return;
        }
        let Some(peer_id) = self.resolve_ble_peer(rest) else {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL ERR] ble_pair no_ble_peer"
            );
            return;
        };
        let Some(peer) = self.node.keystore().get(&peer_id).copied() else {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL ERR] ble_pair peer_not_in_keystore (send ble_beacon first)"
            );
            return;
        };
        let mut e_priv = [0u8; 32];
        if self.rng.fill_bytes(&mut e_priv).is_err() {
            return;
        }
        let Ok(mut hs) = NoiseHandshake::new(
            self.node.identity(),
            peer.node_id,
            peer.ed_pub,
            peer.x_pub,
            true,
            e_priv,
            None,
        ) else {
            return;
        };
        let Ok(seq) = self.node.alloc_wire_seq() else {
            return;
        };
        let hdr = FrameHeader {
            hop_limit: 1,
            transit_flags: 0,
            next_hop: 0,
            relay_id: 0,
            frame_type: FrameType::DmHandshake,
            hop_start: 1,
            want_ack: false,
            ok_to_bridge: false,
            is_broadcast: false,
            qos_class: 1,
            src_id: *self.node.identity().node_id(),
            dst_tag: [peer_id[0], peer_id[1], peer_id[2], peer_id[3]],
            epoch: self.node.epoch(),
            seq,
        };
        let mut frame = [0u8; LORA_MAX_FRAME_LEN];
        if hdr.encode(&mut frame).is_err() {
            return;
        }
        let imm_hdr = [
            frame[6], frame[7], frame[8], frame[9], frame[10], frame[11], frame[12], frame[13],
            frame[14], frame[15], frame[16], frame[17], frame[18], frame[19], frame[20], frame[21],
            frame[22], frame[23], frame[24], frame[25],
        ];
        let mut msg1 = [0u8; 160];
        let Ok(m1_len) = hs.write_msg1_bound(&imm_hdr, &[], &mut msg1) else {
            return;
        };
        let total = HEADER_LEN + 1 + m1_len;
        if let Some(s) = frame.get_mut(HEADER_LEN) {
            *s = HS_STAGE_MSG1;
        }
        if let (Some(src), Some(dst)) = (msg1.get(..m1_len), frame.get_mut(HEADER_LEN + 1..total)) {
            dst.copy_from_slice(src);
        }
        if let Some(f) = frame.get(..total) {
            self.node.record_outbound_frame(self.node.epoch(), seq, f);
            self.pending_hs = Some(PendingHandshake {
                peer_id,
                hs,
                initiated_ms: now,
            });
            let _ = self.enqueue_ble_tx(f, "BLE_HS_MSG1");
            self.set_headline("BLE NOISE_IK TX");
            self.flush_display(now);
        }
    }

    #[cfg(feature = "debug-plaintext-cli")]
    fn cmd_ble_dm(&mut self, rest: &str, now: u64) {
        if self.fault_mode.is_some() {
            return;
        }
        let Some(peer_id) = self.resolve_ble_peer("") else {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL ERR] ble_dm no_ble_peer"
            );
            return;
        };
        let mut cbor = [0u8; 160];
        let Ok(cbor_len) = encode_text_cbor(1, rest, &mut cbor) else {
            return;
        };
        let mut frame = [0u8; LORA_MAX_FRAME_LEN];
        let Ok(n) = self.node.send_dm_directed_via(
            peer_id,
            cbor.get(..cbor_len).unwrap_or(&[]),
            1,
            true,
            false,
            None,
            now,
            false,
            true,
            &mut frame,
        ) else {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL ERR] ble_dm no_session"
            );
            return;
        };
        if let Some(f) = frame.get(..n) {
            let (dm_ep, dm_seq) =
                FrameHeader::decode(f, LORA_MAX_FRAME_LEN).map_or((0, 0), |h| (h.epoch, h.seq));
            let _ = self.enqueue_ble_tx(f, "BLE_DM");
            self.set_headline("BLE DM TX");
            self.set_last_msg(rest);
            self.push_outbound_dm_chat(*b"BDM>", *b"SELF", peer_id, dm_ep, dm_seq, rest);
        }
    }

    #[cfg(feature = "debug-plaintext-cli")]
    fn cmd_ble_skd(&mut self, rest: &str, now: u64) {
        if self.fault_mode.is_some() {
            return;
        }
        let Some(peer_id) = self.resolve_ble_peer(rest) else {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL ERR] ble_skd no_ble_peer"
            );
            return;
        };
        let mut frame = [0u8; LORA_MAX_FRAME_LEN];
        match self
            .node
            .build_sender_key_dist_dm_via(0, peer_id, 1, true, false, now, true, &mut frame)
        {
            Ok(n) => {
                if let Some(f) = frame.get(..n) {
                    let _ = self.enqueue_ble_tx(f, "BLE_SKD_DM");
                    self.set_headline("BLE SKD TX");
                }
            }
            Err(e) => {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ERR] ble_skd={:?}",
                    e
                );
            }
        }
    }

    #[cfg(all(feature = "debug-plaintext-cli", not(feature = "slim-bench-cli")))]
    fn cmd_ble_gw(&mut self, rest: &str) {
        if self.fault_mode.is_some() {
            return;
        }
        // Syntax: `ble_gw <tag> <tier:1..3> <sender> <text>`
        let (tag_s, r1) = split_first_word(rest);
        let (tier_s, r2) = split_first_word(r1);
        let (sender_s, msg_s) = split_first_word(r2);
        let Ok(tier_num) = tier_s.parse::<u8>() else {
            return;
        };
        let Ok(tier) = TrustTier::from_u8(tier_num) else {
            return;
        };
        let mut src_tag = [0u8; MAX_NET_TAG_LEN];
        let tbytes = tag_s.as_bytes();
        let tlen = tbytes.len().min(MAX_NET_TAG_LEN);
        if let (Some(dst), Some(src)) = (src_tag.get_mut(..tlen), tbytes.get(..tlen)) {
            dst.copy_from_slice(src);
        }
        let mut dst_tag = [0u8; MAX_NET_TAG_LEN];
        if let Some(dst) = dst_tag.get_mut(..8) {
            dst.copy_from_slice(b"ks-bench");
        }
        let mut orig_addr = [0u8; MAX_ORIGIN_ADDR_LEN];
        if let Some(a) = orig_addr.get_mut(..4) {
            a.copy_from_slice(&[0xC0, 0xFE, 0xBA, 0xBE]);
        }
        let mut orig_lbl = [0u8; MAX_ORIGIN_LABEL_LEN];
        let sbytes = sender_s.as_bytes();
        let slen = sbytes.len().min(MAX_ORIGIN_LABEL_LEN);
        if let (Some(dst), Some(src)) = (orig_lbl.get_mut(..slen), sbytes.get(..slen)) {
            dst.copy_from_slice(src);
        }
        let mut mid = [0u8; MAX_ORIGIN_MSG_ID_LEN];
        let _ = self.rng.fill_bytes(mid.get_mut(..8).unwrap_or(&mut []));
        let mut payload = [0u8; MAX_GATEWAY_PAYLOAD_LEN];
        let mbytes = msg_s.as_bytes();
        let mlen = mbytes.len().min(96);
        if let (Some(dst), Some(src)) = (payload.get_mut(..mlen), mbytes.get(..mlen)) {
            dst.copy_from_slice(src);
        }
        let env = GatewayEnvelope {
            dir: GatewayDir::InboundFromExternal,
            src_net_family: net_family::EXT_LORA_PSK,
            src_net_tag: src_tag,
            src_net_tag_len: tlen as u8,
            dst_net_family: net_family::KESTREL,
            dst_net_tag: dst_tag,
            dst_net_tag_len: 8,
            trust_tier: tier,
            origin_addr: orig_addr,
            origin_addr_len: 4,
            origin_label: orig_lbl,
            origin_label_len: slen as u8,
            origin_msg_id: mid,
            origin_msg_id_len: 8,
            bridge_hops: 0,
            transit_mask: 0,
            payload_kind: GatewayPayloadKind::Text,
            payload,
            payload_len: mlen as u16,
            ext_rssi_dbm: Some(-72),
            ext_snr_tenths: Some(90),
        };
        let mut cbor = [0u8; 192];
        let Ok(cbor_len) = env.encode_cbor(&mut cbor) else {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL ERR] ble_gw invalid_envelope"
            );
            return;
        };
        let mut frame = [0u8; LORA_MAX_FRAME_LEN];
        match self.node.send_group_via(
            0,
            cbor.get(..cbor_len).unwrap_or(&[]),
            1,
            false,
            true,
            &mut frame,
        ) {
            Ok(n) => {
                if let Some(f) = frame.get(..n) {
                    let _ = self.enqueue_ble_tx(f, "BLE_GW_ENV");
                }
            }
            Err(e) => {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ERR] ble_gw_send={:?}",
                    e
                );
            }
        }
    }

    /// Send a Mode A `SenderKeyDist` (`app_port = 3`) over an established DM for `group_idx` (`KA-02`).
    fn send_skd_for_group(
        &mut self,
        group_idx: usize,
        peer_id: [u8; 8],
        send_at: u64,
        via_ble: bool,
    ) -> bool {
        self.send_skd_for_group_opts(group_idx, peer_id, send_at, via_ble, false)
    }

    fn send_skd_for_group_opts(
        &mut self,
        group_idx: usize,
        peer_id: [u8; 8],
        send_at: u64,
        via_ble: bool,
        is_recovery: bool,
    ) -> bool {
        let ble_slot = self.ble_target_slot_for(&peer_id, send_at);
        let effective_ble = via_ble || self.ble_only || ble_slot.is_some();
        if self.fault_mode.is_some()
            || (!effective_ble && self.is_tx_blocked_region_unset())
            || !self.node.has_dm_session(&peer_id)
        {
            return false;
        }
        let authorized = self
            .node
            .group(group_idx)
            .is_some_and(|g| g.is_member_allowed(peer_id));
        if !authorized {
            return false;
        }
        let now_s = (self.clock.now_ms() / 1_000).min(u64::from(u32::MAX)) as u32;
        // Reliable (`want_ack = true`) on recovery replies so 30%-lossy links and post-crash
        // re-requests heal cleanly; downgrade to single-shot (`want_ack = false`) while a prior
        // reliable DM to `peer_id` is still in flight or after a reliable reply exhausted unACKed
        // (until 30-min expiry, a verified ACK, non-SKD authenticated DM_DATA, responder-side
        // Noise DM_HS_MSG1, or own key rotation of a group the peer belongs to clears
        // `unacked_reply`).
        let want_ack = !is_recovery
            || (!skd_reply_ledger_is_unacked(&self.skd_reply_ledgers, peer_id, now_s)
                && !self.node.has_pending_reliable_dm_for(&peer_id));
        let mut frame = [0u8; LORA_MAX_FRAME_LEN];
        match self.node.build_sender_key_dist_dm_opts(
            group_idx,
            peer_id,
            if effective_ble { 1 } else { 3 },
            want_ack,
            false,
            send_at,
            effective_ble,
            is_recovery,
            &mut frame,
        ) {
            Ok(n) => {
                if let Some(f) = frame.get(..n) {
                    if let Some(slot) = ble_slot {
                        self.enqueue_ble_tx_target(slot, f, "BLE_SKD_DM")
                    } else if effective_ble {
                        self.enqueue_ble_tx(f, "BLE_SKD_DM")
                    } else if is_recovery {
                        self.enqueue_recovery_reply(
                            f,
                            send_at,
                            "SKD_DM",
                            peer_id,
                            group_idx.min(usize::from(u8::MAX)) as u8,
                            want_ack,
                        )
                    } else {
                        self.enqueue_tx_class(f, send_at, "SKD_DM", TxClass::Local)
                    }
                } else {
                    false
                }
            }
            Err(_) => false,
        }
    }

    /// Reset per-group `SenderKeyReq` reply cooldown streaks and per-peer ACK/mark state on own
    /// sender-key rotation for `group_idx`.
    fn reset_skd_reply_for_group(&mut self, group_idx: usize) {
        skd_req_reply_reset_group(&mut self.skd_req_reply_rates, group_idx);
        let grp = self.node.group(group_idx);
        for e in &mut self.skd_reply_ledgers {
            if !e.used {
                continue;
            }
            if grp.is_some_and(|g| g.is_member_allowed(e.peer_id)) {
                e.unacked_reply = false;
                e.mark_s = 0;
            }
        }
    }

    /// Automatically distribute Mode A sender keys to `peer_id` for all authorized shared groups (`KA-02`).
    fn distribute_shared_group_keys(
        &mut self,
        peer_id: [u8; 8],
        base_ms: u64,
        via_ble: bool,
    ) -> usize {
        let mut count = 0usize;
        for g_idx in 0..2 {
            if self.send_skd_for_group(
                g_idx,
                peer_id,
                base_ms.saturating_add((count as u64).saturating_mul(600)),
                via_ble,
            ) {
                count += 1;
            }
        }
        count
    }

    /// Redistribute own rotated Mode A sender key for `group_idx` to all authorized DM peers (`KA-02`, `KA-39`).
    fn redistribute_group_key_to_members(&mut self, group_idx: usize, now: u64) -> usize {
        let own_id = *self.node.identity().node_id();
        let mut targets: [[u8; 8]; 16] = [[0u8; 8]; 16];
        let mut t_len = 0usize;
        if let Some(grp) = self.node.group(group_idx) {
            for mid in grp.allowed_members_iter() {
                if mid != own_id && self.node.has_dm_session(&mid) {
                    if let Some(slot) = targets.get_mut(t_len) {
                        *slot = mid;
                        t_len += 1;
                    }
                }
            }
        }
        let mut sent = 0usize;
        for &pid in targets.get(..t_len).unwrap_or(&[]) {
            if self.send_skd_for_group(
                group_idx,
                pid,
                now.saturating_add((sent as u64).saturating_mul(700)),
                self.ble_only,
            ) {
                sent += 1;
            }
        }
        sent
    }

    /// Request `peer_id`'s current Mode A sender key for `group_idx` over an established DM
    /// (`KC-98`, `KA-10`, `want_ack = false`).
    fn send_skd_req_for_group(
        &mut self,
        group_idx: usize,
        peer_id: [u8; 8],
        send_at: u64,
        via_ble: bool,
    ) -> bool {
        if self.fault_mode.is_some()
            || (!via_ble && self.is_tx_blocked_region_unset())
            || !self.node.has_dm_session(&peer_id)
        {
            return false;
        }
        let effective_ble = via_ble || self.ble_only;
        let mut frame = [0u8; LORA_MAX_FRAME_LEN];
        match self.node.build_sender_key_req_dm_via(
            group_idx,
            peer_id,
            if effective_ble { 1 } else { 3 },
            false,
            send_at,
            effective_ble,
            &mut frame,
        ) {
            Ok(n) => {
                if let Some(f) = frame.get(..n) {
                    if via_ble {
                        self.enqueue_ble_tx(f, "BLE_SKD_REQ")
                    } else {
                        self.enqueue_tx_class(f, send_at, "SKD_REQ", TxClass::Recovery)
                    }
                } else {
                    false
                }
            }
            Err(_) => false,
        }
    }

    /// Draw CSPRNG-backed jitter in `[min_ms, min_ms + span_ms)` so simultaneous receivers
    /// stagger their recovery requests and SKD replies instead of colliding on the air.
    fn jitter_ms(&mut self, min_ms: u64, span_ms: u64, now: u64) -> u64 {
        if span_ms == 0 {
            return min_ms;
        }
        let mut rb = [0u8; 4];
        let r = if self.rng.fill_bytes(&mut rb).is_ok() {
            u32::from_le_bytes(rb)
        } else {
            let id = self.node.identity().node_id();
            u32::from_le_bytes([id[0], id[1], id[2], id[3]]).wrapping_add(now as u32)
        };
        min_ms.saturating_add(u64::from(r) % span_ms)
    }

    /// Queue a rate-limited automatic Mode A sender-key recovery for `(group_idx, peer_id)`
    /// (`KC-98`, `KA-10`). Enforces per-`(group, peer)` exponential backoff (`75 s -> 150 s ->
    /// 300 s -> 600 s`) with an hourly (`3600 s`) re-arm after `SKD_RECOVERY_MAX_ATTEMPTS = 5`
    /// and CSPRNG transmission jitter (`400..2800 ms`).
    fn queue_skd_recovery(
        &mut self,
        group_idx: usize,
        peer_id: [u8; 8],
        trigger_epoch: u16,
        trigger_seq: u32,
        via_ble: bool,
        now: u64,
    ) {
        let now_s = (now / 1_000).min(u64::from(u32::MAX)) as u32;
        // Always record the triggering frame's `(epoch, seq)` monotonically on any existing
        // recovery state so an outsider replaying older missed frames can never reset backoff.
        let g_u8 = group_idx.min(usize::from(u8::MAX)) as u8;
        if let Some(e) = self
            .skd_recovery_states
            .iter_mut()
            .find(|e| e.used && e.group_idx == g_u8 && e.peer_id == peer_id)
        {
            if (trigger_epoch, trigger_seq) > (e.last_trigger_epoch, e.last_trigger_seq) {
                e.last_trigger_epoch = trigger_epoch;
                e.last_trigger_seq = trigger_seq;
            }
        }
        if !skd_recovery_can_schedule(&self.skd_recovery_states, group_idx, peer_id, now_s) {
            return;
        }
        if let Some(existing) = self
            .pending_skd_recovery
            .iter_mut()
            .find(|e| e.used && e.group_idx == g_u8 && e.peer_id == peer_id)
        {
            if (trigger_epoch, trigger_seq) > (existing.trigger_epoch, existing.trigger_seq) {
                existing.trigger_epoch = trigger_epoch;
                existing.trigger_seq = trigger_seq;
            }
            return;
        }
        let delay = self.jitter_ms(400, 2_400, now);
        if let Some(slot) = self.pending_skd_recovery.iter_mut().find(|e| !e.used) {
            *slot = PendingSkdRecovery {
                used: true,
                group_idx: g_u8,
                via_ble,
                hs_started: false,
                hs_established: false,
                peer_id,
                trigger_epoch,
                trigger_seq,
                next_action_ms: now.saturating_add(delay),
                expires_ms: now.saturating_add(SKD_RECOVERY_TTL_MS),
            };
        }
    }

    /// Progress one due queued Mode A sender-key recovery item (`KC-98`, `KA-10`).
    ///
    /// - When a DM session exists and fewer than `SKD_RECOVERY_DEAD_DM_REQS` (2) requests have
    ///   gone unanswered on it, sends `SenderKeyReq` (`app_port = 3`).
    /// - When `>= 2` requests on an existing DM session went unanswered (peer evicted the session
    ///   or power-cycled), initiates a fresh recovery `Noise_IK` handshake (`is_recovery = true`,
    ///   never evicting owner private chats and NEVER destroying the old DM session before Msg2
    ///   actually authenticates).
    /// - Applies exponential backoff (`75 s -> 150 s -> 300 s -> 600 s`) strictly above the
    ///   responder's `60 s` cooldown, then an hourly (`3600 s`) probe after attempt 5.
    fn poll_skd_recovery(&mut self, now: u64) {
        // Expire stale recovery entries, stale recovery handshakes (`25 s`), AND stale unanswered
        // owner handshakes (`OWNER_PENDING_HS_TTL_MS = 120 s` — long enough for slow 60 s multi-hop
        // Msg2 replies while bounding unanswered handshakes to absent contacts).
        for item in &mut self.pending_skd_recovery {
            if item.used && now >= item.expires_ms {
                *item = PendingSkdRecovery::empty();
            }
        }
        if let Some(ref p) = self.pending_hs {
            if now.saturating_sub(p.initiated_ms) >= OWNER_PENDING_HS_TTL_MS {
                self.pending_hs = None;
            }
        }
        if let Some(ref p) = self.pending_recovery_hs {
            if now.saturating_sub(p.initiated_ms) >= RECOVERY_PENDING_HS_TTL_MS {
                self.pending_recovery_hs = None;
            }
        }
        if now.saturating_sub(self.last_skd_recovery_tx_ms) < SKD_RECOVERY_GLOBAL_PACE_MS {
            return;
        }
        let now_s = (now / 1_000).min(u64::from(u32::MAX)) as u32;
        for idx in 0..self.pending_skd_recovery.len() {
            let Some(&item) = self.pending_skd_recovery.get(idx) else {
                break;
            };
            if !item.used || now < item.next_action_ms {
                continue;
            }
            let g_idx = usize::from(item.group_idx);
            let peer_id = item.peer_id;
            let via_ble = item.via_ble;
            let has_dm = self.node.has_dm_session(&peer_id);
            if item.hs_started {
                if item.hs_established && has_dm {
                    // Enforce recovery's <= 50% duty sub-cap so owner TX always retains headroom.
                    if !via_ble && !self.ble_only && !self.node.can_transmit_recovery_airtime(105) {
                        continue;
                    }
                    if self.send_skd_req_for_group(g_idx, peer_id, now, via_ble) {
                        skd_recovery_note_post_hs_req(
                            &mut self.skd_recovery_states,
                            g_idx,
                            peer_id,
                        );
                        self.last_skd_recovery_tx_ms = now;
                        if let Some(slot) = self.pending_skd_recovery.get_mut(idx) {
                            *slot = PendingSkdRecovery::empty();
                        }
                        return;
                    }
                } else if self
                    .pending_recovery_hs
                    .as_ref()
                    .is_none_or(|p| p.peer_id != peer_id)
                    && self
                        .pending_hs
                        .as_ref()
                        .is_none_or(|p| p.peer_id != peer_id)
                {
                    // Recovery (or reused owner) handshake expired or failed without Msg2; drop
                    // pending work item cleanly without touching any existing live DM session.
                    if let Some(slot) = self.pending_skd_recovery.get_mut(idx) {
                        *slot = PendingSkdRecovery::empty();
                    }
                }
                continue;
            }
            let known_member_chain = self
                .node
                .group(g_idx)
                .is_some_and(|g| g.has_sender_chain(peer_id));
            let unanswered = skd_recovery_unanswered(&self.skd_recovery_states, g_idx, peer_id);
            if has_dm && unanswered < SKD_RECOVERY_DEAD_DM_REQS {
                // Do not burn a recovery attempt when recovery's 50% duty sub-budget forbids TX.
                if !via_ble && !self.ble_only && !self.node.can_transmit_recovery_airtime(105) {
                    continue;
                }
                if self.send_skd_req_for_group(g_idx, peer_id, now, via_ble) {
                    skd_recovery_record_attempt_opts(
                        &mut self.skd_recovery_states,
                        g_idx,
                        peer_id,
                        now_s,
                        true,
                        item.trigger_epoch,
                        item.trigger_seq,
                        known_member_chain,
                    );
                    self.last_skd_recovery_tx_ms = now;
                    if let Some(slot) = self.pending_skd_recovery.get_mut(idx) {
                        *slot = PendingSkdRecovery::empty();
                    }
                    return;
                }
            } else if self.pending_recovery_hs.is_none() {
                // Do not burn a recovery handshake attempt when recovery's 50% duty sub-budget forbids TX.
                if !via_ble && !self.ble_only && !self.node.can_transmit_recovery_airtime(130) {
                    continue;
                }
                // Keep any existing DM session intact until Msg2 actually authenticates and replaces
                // it atomically inside `install_recovery_dm_session_at`! Uses dedicated
                // `pending_recovery_hs` so an unanswered owner handshake never blocks recovery.
                match self.initiate_dm_to_via_inner(peer_id, now, via_ble, true) {
                    HsStartResult::Sent => {
                        skd_recovery_record_attempt_opts(
                            &mut self.skd_recovery_states,
                            g_idx,
                            peer_id,
                            now_s,
                            false,
                            item.trigger_epoch,
                            item.trigger_seq,
                            known_member_chain,
                        );
                        self.last_skd_recovery_tx_ms = now;
                        let wait_ms = self.jitter_ms(4_000, 1_500, now);
                        if let Some(slot) = self.pending_skd_recovery.get_mut(idx) {
                            slot.hs_started = true;
                            slot.hs_established = false;
                            slot.next_action_ms = now.saturating_add(wait_ms);
                        }
                        return;
                    }
                    HsStartResult::Reused => {
                        // Reusing an in-flight `< 25 s` handshake sends no new Msg1, so do NOT
                        // burn a recovery attempt; simply wait for its Msg2 to complete.
                        let wait_ms = self.jitter_ms(4_000, 1_500, now);
                        if let Some(slot) = self.pending_skd_recovery.get_mut(idx) {
                            slot.hs_started = true;
                            slot.hs_established = false;
                            slot.next_action_ms = now.saturating_add(wait_ms);
                        }
                        return;
                    }
                    HsStartResult::Failed => {}
                }
            }
        }
    }

    fn initiate_dm_to(&mut self, peer_id: [u8; 8], now: u64) -> bool {
        self.initiate_dm_to_via(peer_id, now, self.ble_only)
    }

    fn initiate_dm_to_via(&mut self, peer_id: [u8; 8], now: u64, via_ble: bool) -> bool {
        !matches!(
            self.initiate_dm_to_via_inner(peer_id, now, via_ble, false),
            HsStartResult::Failed
        )
    }

    fn initiate_dm_to_via_inner(
        &mut self,
        peer_id: [u8; 8],
        now: u64,
        via_ble: bool,
        is_recovery: bool,
    ) -> HsStartResult {
        let direct_ble_slot = self.piconet.verified_slot_for(&peer_id, now);
        let hub_ble_slot = if direct_ble_slot.is_none() {
            self.piconet.verified_hub_slot_for_handheld(&peer_id, now)
        } else {
            None
        };
        let ble_target_slot = direct_ble_slot.or(hub_ble_slot);
        let send_via_ble = via_ble || ble_target_slot.is_some();
        if self.fault_mode.is_some()
            || (!send_via_ble && self.is_tx_blocked_region_unset())
            || (send_via_ble && self.piconet.verified_count() == 0)
        {
            return HsStartResult::Failed;
        }
        // KC-04: Do not clobber an in-flight handshake to the same peer while waiting for Msg2
        // across multi-hop Client relays (prevents `msg2_verify_failed` during typing bursts).
        // Also never launch a second parallel Msg1 to the *same* peer across the owner and
        // recovery slots (prevents reversed-Msg2 session divergence while keeping different peers
        // completely isolated across the two slots).
        let existing_pending = if is_recovery {
            self.pending_recovery_hs.as_ref()
        } else {
            self.pending_hs.as_ref()
        };
        if let Some(p) = existing_pending {
            if p.peer_id == peer_id && now.saturating_sub(p.initiated_ms) < 25_000 {
                return HsStartResult::Reused;
            }
        }
        if is_recovery {
            if let Some(ref p) = self.pending_hs {
                if p.peer_id == peer_id && now.saturating_sub(p.initiated_ms) < 25_000 {
                    return HsStartResult::Reused;
                }
            }
        } else if let Some(ref p) = self.pending_recovery_hs {
            if p.peer_id == peer_id && now.saturating_sub(p.initiated_ms) < 25_000 {
                self.pending_hs = self.pending_recovery_hs.take();
                return HsStartResult::Reused;
            }
        }
        let Some(peer) = self.node.keystore().get(&peer_id).copied() else {
            return HsStartResult::Failed;
        };
        let mut e_priv = [0u8; 32];
        if self.rng.fill_bytes(&mut e_priv).is_err() {
            return HsStartResult::Failed;
        }
        let Ok(mut hs) = NoiseHandshake::new(
            self.node.identity(),
            peer.node_id,
            peer.ed_pub,
            peer.x_pub,
            true,
            e_priv,
            None,
        ) else {
            e_priv.zeroize();
            return HsStartResult::Failed;
        };
        e_priv.zeroize();
        let Ok(seq) = self.node.alloc_wire_seq() else {
            return HsStartResult::Failed;
        };
        let hops = if direct_ble_slot.is_some() {
            1
        } else if hub_ble_slot.is_some() {
            2
        } else {
            3
        };
        let hdr = FrameHeader {
            hop_limit: hops,
            transit_flags: 0,
            next_hop: 0,
            relay_id: 0,
            frame_type: FrameType::DmHandshake,
            hop_start: hops,
            want_ack: false,
            ok_to_bridge: false,
            is_broadcast: false,
            qos_class: 1,
            src_id: *self.node.identity().node_id(),
            dst_tag: [peer_id[0], peer_id[1], peer_id[2], peer_id[3]],
            epoch: self.node.epoch(),
            seq,
        };
        let mut frame = [0u8; LORA_MAX_FRAME_LEN];
        if hdr.encode(&mut frame).is_err() {
            return HsStartResult::Failed;
        }
        let imm_hdr = [
            frame[6], frame[7], frame[8], frame[9], frame[10], frame[11], frame[12], frame[13],
            frame[14], frame[15], frame[16], frame[17], frame[18], frame[19], frame[20], frame[21],
            frame[22], frame[23], frame[24], frame[25],
        ];
        let mut msg1 = [0u8; 160];
        let Ok(m1_len) = hs.write_msg1_bound(&imm_hdr, &[], &mut msg1) else {
            return HsStartResult::Failed;
        };
        let total = HEADER_LEN + 1 + m1_len;
        if let Some(s) = frame.get_mut(HEADER_LEN) {
            *s = HS_STAGE_MSG1;
        }
        if let (Some(src), Some(dst)) = (msg1.get(..m1_len), frame.get_mut(HEADER_LEN + 1..total)) {
            dst.copy_from_slice(src);
        }
        if let Some(f) = frame.get(..total) {
            self.node.record_outbound_frame(self.node.epoch(), seq, f);
            let pending_val = PendingHandshake {
                peer_id,
                hs,
                initiated_ms: now,
            };
            let queued = if let Some(slot) = ble_target_slot {
                self.enqueue_ble_tx_target(slot, f, "BLE_HS_MSG1")
            } else if via_ble {
                self.enqueue_ble_tx(f, "BLE_HS_MSG1")
            } else {
                let class = if is_recovery {
                    TxClass::Recovery
                } else {
                    TxClass::Local
                };
                self.enqueue_tx_class(f, now, "DM_HS_MSG1", class)
            };
            if !queued {
                self.set_headline(if send_via_ble {
                    "BLE QUEUE FULL"
                } else {
                    "TX QUEUE FULL"
                });
                return HsStartResult::Failed;
            }
            if is_recovery {
                self.pending_recovery_hs = Some(pending_val);
            } else {
                self.pending_hs = Some(pending_val);
            }
            self.set_headline(if send_via_ble {
                "BLE NOISE_IK TX"
            } else {
                "DM HANDSHAKE TX"
            });
            let mut ph = [0u8; 16];
            encode_hex_8(&peer_id, &mut ph);
            self.set_last_msg(core::str::from_utf8(&ph).unwrap_or("?"));
            HsStartResult::Sent
        } else {
            HsStartResult::Failed
        }
    }

    fn send_dm_to(&mut self, peer_id: [u8; 8], msg: &str, now: u64) -> bool {
        self.send_dm_to_opts(peer_id, msg, false, now)
    }

    fn send_dm_to_opts(
        &mut self,
        peer_id: [u8; 8],
        msg: &str,
        ok_to_bridge: bool,
        now: u64,
    ) -> bool {
        // RFC-0006 §2.3: Direct verified BLE peer (or handheld behind an owner-approved radio-less
        // hub) fast path uses 0 LoRa airtime.
        let direct_ble_slot = self.piconet.verified_slot_for(&peer_id, now);
        let hub_ble_slot = if direct_ble_slot.is_none() {
            self.piconet.verified_hub_slot_for_handheld(&peer_id, now)
        } else {
            None
        };
        let ble_target_slot = direct_ble_slot.or(hub_ble_slot);
        let via_ble = self.ble_only || ble_target_slot.is_some();
        let rescue_rf = if !via_ble {
            self.active_sos_rescue_rf_for_peer(&peer_id, now)
        } else {
            None
        };
        let use_rescue_session = self.node.has_open_rescue_dm_session(&peer_id)
            && self.open_sos.is_distress_active()
            && self.open_sos.dm_window().established_responder() == Some(peer_id);
        let use_rescue_initiator = !use_rescue_session
            && self.node.has_open_rescue_initiator_session(&peer_id)
            && self.open_inbox.has_active_rescue_rf_for_peer(&peer_id);
        let use_any_rescue = use_rescue_session || use_rescue_initiator;
        if self.fault_mode.is_some()
            || (!via_ble && self.is_tx_blocked_region_unset() && rescue_rf.is_none())
            || (use_any_rescue && !via_ble && rescue_rf.is_none())
            || (via_ble && self.piconet.verified_count() == 0)
        {
            return false;
        }
        let mut cbor = [0u8; 160];
        let Ok(cbor_len) = encode_text_cbor(1, msg, &mut cbor) else {
            return false;
        };
        // KA-13: Exercise the post-compromise-security X25519 DH ratchet periodically
        // (every 32 messages, every 24h, or after the peer stepped) using fresh TRNG keys.
        let mut dh_buf = [0u8; 32];
        let needs_dh = if use_rescue_session && !via_ble {
            self.node.open_rescue_dm_needs_dh_ratchet(&peer_id, now)
        } else if use_rescue_initiator && !via_ble {
            self.node
                .open_rescue_initiator_dm_needs_dh_ratchet(&peer_id, now)
        } else {
            self.node.dm_needs_dh_ratchet(&peer_id, now)
        };
        let new_dh =
            if needs_dh && self.rng.fill_bytes(&mut dh_buf).is_ok() && !is_degenerate_seed(&dh_buf)
            {
                Some(dh_buf)
            } else {
                None
            };
        let mut frame = [0u8; LORA_MAX_FRAME_LEN];
        let nh_before = if via_ble || use_any_rescue {
            0
        } else {
            self.node.next_hop_for(peer_id, now).unwrap_or(0)
        };
        let payload = cbor.get(..cbor_len).unwrap_or(&[]);
        let send_res = if use_rescue_session && !via_ble {
            // RFC-0004 §4.0a / RFC-0003 §6.4: Encrypt strictly on the isolated `open_x25519`
            // rescue session (`OpenRescueResponder`, `ok_to_bridge = false`, node-layer
            // `sos_protected_peers` backstop) and route on the resolved rendezvous preset!
            self.node
                .send_sos_rescue_dm(peer_id, payload, 3, true, new_dh, now, &mut frame)
                .map(|n| (n, true))
        } else if use_rescue_initiator && !via_ble {
            // DE-01 v1.5 §2.3 & §2.5: Encrypt strictly on the isolated `OpenRescueInitiator`
            // session (`ok_to_bridge = false`) and route on the incident's rendezvous preset!
            self.node
                .send_open_rescue_initiator_dm(peer_id, payload, 3, true, new_dh, now, &mut frame)
                .map(|n| (n, true))
        } else if ble_target_slot.is_some() {
            let hops = if direct_ble_slot.is_some() { 1 } else { 2 };
            self.node
                .send_dm_directed_via(
                    peer_id,
                    payload,
                    hops,
                    true,
                    ok_to_bridge,
                    new_dh,
                    now,
                    false,
                    true,
                    &mut frame,
                )
                .map(|n| (n, false))
        } else if self.ble_only {
            self.node
                .send_dm_directed_via(
                    peer_id,
                    payload,
                    3,
                    true,
                    ok_to_bridge,
                    new_dh,
                    now,
                    false,
                    true,
                    &mut frame,
                )
                .map(|n| (n, false))
        } else if !use_any_rescue
            && self.node.has_dm_session(&peer_id)
            && self.sos_group.has_active_off_home_hold_for(&peer_id, now)
        {
            // R-07 v2.2 §5.5 & v2.3 §1–2: Recipient's off-home SOS notice is held — enqueue
            // ordinary established-session private DM with `attempts_sent = 0` (zero frames aired
            // until next verified heartbeat, stand-down, DISTRESS_CANCEL, or expiry; max 2/peer).
            dh_buf.zeroize();
            match self
                .node
                .send_dm_held_for_heartbeat(peer_id, payload, 3, now, &mut frame)
            {
                Ok(_) => {
                    self.set_headline("DM HELD");
                    self.set_last_msg("WILL SEND AT CHECK-IN");
                    self.display_dirty = true;
                    return true;
                }
                Err(_) => {
                    self.set_headline("DM HELD (LIMIT)");
                    self.set_last_msg("WILL SEND AT CHECK-IN");
                    self.display_dirty = true;
                    return false;
                }
            }
        } else {
            // LoRa peer: NEVER silently fall back to BLE-only when LoRa duty cycle is spent;
            // fail honestly so the caller knows the DM was not queued for LoRa.
            self.node
                .send_dm_directed(
                    peer_id,
                    payload,
                    3,
                    true,
                    ok_to_bridge,
                    new_dh,
                    now,
                    false,
                    &mut frame,
                )
                .map(|n| (n, true))
        };
        dh_buf.zeroize();
        let Ok((n, send_lora)) = send_res else {
            return false;
        };
        let Some(f) = frame.get(..n) else {
            return false;
        };
        let queued = if let Some(slot) = ble_target_slot {
            self.enqueue_ble_tx_target(slot, f, "BLE_DM")
        } else if !send_lora {
            self.enqueue_ble_tx(f, "BLE_DM")
        } else if let Some(sos_res) = rescue_rf {
            self.enqueue_open_sos_frame(
                f,
                sos_res,
                now,
                "SOS_DM_DATA",
                TxClass::SosRescueDm,
                peer_id,
            )
        } else if use_any_rescue {
            return false;
        } else {
            self.enqueue_tx(f, now, "DM_DATA")
        };
        if !queued {
            self.set_headline(if !send_lora {
                "BLE QUEUE FULL"
            } else {
                "TX QUEUE FULL"
            });
            return false;
        }
        let (dm_ep, dm_seq) =
            FrameHeader::decode(f, LORA_MAX_FRAME_LEN).map_or((0, 0), |h| (h.epoch, h.seq));
        let mut ph = [0u8; 16];
        encode_hex_8(&peer_id, &mut ph);
        #[cfg(feature = "debug-plaintext-cli")]
        {
            let peer_hex = core::str::from_utf8(&ph).unwrap_or("?");
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL DM_TX] to={} epoch={} seq={} transport={} next_hop=0x{:04x} ok_to_bridge={} len={}",
                peer_hex,
                dm_ep,
                dm_seq,
                if send_lora { "LORA" } else { "BLE" },
                nh_before,
                ok_to_bridge,
                n
            );
        }
        #[cfg(not(feature = "debug-plaintext-cli"))]
        {
            let _ = (ok_to_bridge, n);
            let _ = writeln!(ConsoleWriter(&mut self.console), "[KESTREL DM_TX] queued=1");
        }
        self.set_headline(if !send_lora {
            "BLE DM TX"
        } else if nh_before != 0 {
            "DM TX (DIRECTED)"
        } else {
            "DM TX (NOISE_IK)"
        });
        self.set_last_msg(msg);
        let dst4 = [
            ph[0].to_ascii_uppercase(),
            ph[1].to_ascii_uppercase(),
            ph[2].to_ascii_uppercase(),
            ph[3].to_ascii_uppercase(),
        ];
        self.push_outbound_dm_chat(*b"DM> ", dst4, peer_id, dm_ep, dm_seq, msg);
        true
    }

    #[cfg(all(feature = "debug-plaintext-cli", not(feature = "slim-bench-cli")))]
    fn cmd_gw_rule_add(&mut self, rest: &str) {
        // Syntax: `gw_rule_add <id> <src_fam> <src_tag> <dst_fam> <dst_tag> <kinds_mask> <max_tier> <max_hops> <rate_per_min>`
        let (id_s, r1) = split_first_word(rest);
        let (sf_s, r2) = split_first_word(r1);
        let (st_s, r3) = split_first_word(r2);
        let (df_s, r4) = split_first_word(r3);
        let (dt_s, r5) = split_first_word(r4);
        let (km_s, r6) = split_first_word(r5);
        let (mt_s, r7) = split_first_word(r6);
        let (mh_s, r8) = split_first_word(r7);
        let (rm_s, _) = split_first_word(r8);
        let (
            Ok(rule_id),
            Ok(src_net_family),
            Ok(dst_net_family),
            Ok(allowed_kinds),
            Ok(max_trust_tier),
            Ok(max_bridge_hops),
            Ok(max_msgs_per_min),
        ) = (
            id_s.parse::<u8>(),
            sf_s.parse::<u8>(),
            df_s.parse::<u8>(),
            km_s.parse::<u8>(),
            mt_s.parse::<u8>(),
            mh_s.parse::<u8>(),
            rm_s.parse::<u16>(),
        )
        else {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL ERR] usage: gw_rule_add <id> <src_fam> <src_tag> <dst_fam> <dst_tag> <kinds> <max_tier> <max_hops> <rate>"
            );
            return;
        };
        let mut src_net_tag = [0u8; MAX_NET_TAG_LEN];
        let sb = st_s.as_bytes();
        let slen = sb.len().min(MAX_NET_TAG_LEN);
        if let (Some(src), Some(dst)) = (sb.get(..slen), src_net_tag.get_mut(..slen)) {
            dst.copy_from_slice(src);
        }
        let mut dst_net_tag = [0u8; MAX_NET_TAG_LEN];
        let db = dt_s.as_bytes();
        let dlen = db.len().min(MAX_NET_TAG_LEN);
        if let (Some(src), Some(dst)) = (db.get(..dlen), dst_net_tag.get_mut(..dlen)) {
            dst.copy_from_slice(src);
        }
        let rule = BridgePolicyRule {
            rule_id,
            enabled: true,
            src_net_family,
            src_net_tag,
            src_net_tag_len: slen as u8,
            dst_net_family,
            dst_net_tag,
            dst_net_tag_len: dlen as u8,
            allowed_kinds,
            max_trust_tier,
            max_bridge_hops,
            max_msgs_per_min,
        };
        match self.piconet.policy_mut().upsert_rule(rule) {
            Ok(()) => {
                let saved = if self.storage_ok {
                    self.piconet.save_policy(&mut self.storage).is_ok()
                } else {
                    false
                };
                self.display_dirty = true;
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL GW_RULE_ADD] id={} ok=true persisted={}",
                    rule_id,
                    saved
                );
            }
            Err(e) => {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ERR] gw_rule_add={:?}",
                    e
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_json_chat_event(
        &mut self,
        kind: &str,
        transport: &str,
        src_fam: u8,
        net_tag: &str,
        trust_tier: u8,
        sender: &str,
        hops: u8,
        rssi: i16,
        snr_tenths: i16,
        text: &str,
    ) {
        // Security (KA-28): never emit decrypted message plaintext or peer chat metadata over
        // the unauthenticated serial console in production builds; deliver via Noise_XX companion.
        #[cfg(not(feature = "debug-plaintext-cli"))]
        {
            let _ = (
                kind, transport, src_fam, net_tag, trust_tier, sender, hops, rssi, snr_tenths, text,
            );
        }
        #[cfg(feature = "debug-plaintext-cli")]
        {
            let mut w = ConsoleWriter(&mut self.console);
            let _ = write!(
            w,
            "[KESTREL_JSON] {{\"type\":\"event\",\"kind\":\"{}\",\"transport\":\"{}\",\"fam\":{},\"tag\":\"",
            kind, transport, src_fam
        );
            write_json_escaped(&mut w, net_tag);
            let _ = write!(w, "\",\"tier\":{},\"from\":\"", trust_tier);
            write_json_escaped(&mut w, sender);
            let _ = write!(
                w,
                "\",\"hops\":{},\"rssi\":{},\"snr10\":{},\"text\":\"",
                hops, rssi, snr_tenths
            );
            write_json_escaped(&mut w, text);
            let _ = writeln!(w, "\"}}");
        }
    }

    #[cfg(feature = "debug-plaintext-cli")]
    fn emit_json_state(&mut self, now: u64) {
        let mut nid_hex = [0u8; 16];
        encode_hex_8(self.node.identity().node_id(), &mut nid_hex);
        let nid_str = core::str::from_utf8(&nid_hex).unwrap_or("0000000000000000");
        let sil_str = core::str::from_utf8(&self.silicon_ver).unwrap_or("??????");
        let wd = self.radio.rx_watchdog_stats();
        let tz = self.geotz.resolve(now);
        let off_b = format_utc_offset(tz.total_offset_min);
        let off_s = core::str::from_utf8(&off_b).unwrap_or("+00:00");
        let local_dt = self.geotz.local_datetime(now).map(|(dt, _)| dt);
        let coords = self.geotz.coords_e5();
        let tx_out_tenths = self.output_power_tenths_dbm();
        let reg_str = self.reported_region_code("RX-ONLY");
        let tx_ok = self.is_rf_tx_permitted();

        let mut th = [0u8; 16];
        let uplink_target_str = if let Some(tid) = self.ble_uplink_target_id {
            encode_hex_8(&tid, &mut th);
            core::str::from_utf8(&th).unwrap_or("")
        } else {
            ""
        };
        let (bridge_used_ms, bridge_cap_ms) = self.node.ble_bridge_budget_ms();
        let mut w = ConsoleWriter(&mut self.console);
        let _ = write!(
            w,
            "[KESTREL_JSON] {{\"type\":\"state\",\"board\":\"{}\",\"build\":\"{}\",\"flavour\":\"{}\",\"node_id\":\"{}\",\"role\":\"{}\",\"epoch\":{},\"kenc\":{},\"uptime_ms\":{},\"theme\":\"{}\",\"ui_page\":{},\"chat_filter\":\"{}\",\"radio\":{{\"ok\":{},\"region\":\"{}\",\"region_set\":{},\"tx_ok\":{},\"duty_pm\":{},\"silicon\":\"{}\",\"freq_hz\":{},\"sf\":{},\"bw_khz\":{},\"cr\":{},\"sync\":\"0x{:04x}\",\"tx_dbm\":{},\"tx_drive_dbm\":{},\"tx_out_tenths\":{},\"pa_gain_tenths\":{},\"tx_max_drive_dbm\":{},\"tx\":{},\"rx\":{},\"relay\":{},\"crc_err\":{},\"rssi\":{},\"snr10\":{},\"wd_base2\":{},\"wd_inst2\":{},\"wd_floor\":{},\"wd_pre\":{},\"wd_deaf_ms\":{},\"chan_util_tenths\":{}}},\"geotz\":{{\"has_coords\":{},\"lat_e5\":{},\"lon_e5\":{},\"offset_min\":{},\"utc\":\"{}\",\"dst\":{},\"manual\":{},\"hh\":{},\"mm\":{}}},\"gnss\":{{\"ubx\":{},\"fix\":{},\"fix_ok\":{},\"sv\":{},\"hacc_mm\":{},\"spoof\":\"{}\",\"jam\":\"{}\",\"jam_ind\":{},\"rx_err\":{},\"rx_ovf\":{},\"baud\":{},\"rx_ring_ovf\":{},\"alt_m\":{},\"spd_cms\":{},\"hdg_d10\":{}}},\"ble\":{{\"connected\":{},\"only\":{},\"hub\":{},\"slots_max\":4,\"verified\":{},\"bridge_en\":{},\"bridge_used_ms\":{},\"bridge_cap_ms\":{},\"uplink_en\":{},\"uplink_up\":{},\"uplink_verified\":{},\"uplink_target\":\"",
            self.board_name,
            BUILD_COMMIT,
            BUILD_FLAVOUR,
            nid_str,
            role_name(self.node.role()),
            self.node.epoch(),
            self.storage_ok,
            now,
            self.ui_theme.as_str(),
            self.ui_page,
            self.chat_filter.as_str(),
            self.radio_ready,
            reg_str,
            self.region_configured,
            tx_ok,
            self.region.max_hourly_duty_permille,
            sil_str,
            self.lora_cfg.frequency_hz,
            self.lora_cfg.spreading_factor,
            self.lora_cfg.bandwidth_khz as u32,
            self.lora_cfg.coding_rate_denom,
            self.lora_cfg.sync_word_16,
            self.lora_cfg.tx_power_dbm,
            self.lora_cfg.tx_power_dbm,
            tx_out_tenths,
            self.rf_power.pa_gain_tenths_db,
            self.rf_power.max_drive_dbm,
            self.radio.tx_count(),
            self.radio.rx_count(),
            self.relay_count,
            self.radio.rx_crc_errors(),
            self.last_rssi,
            self.last_snr_tenths,
            wd.baseline_half_db.unwrap_or(0),
            wd.last_inst_rssi_half_db.unwrap_or(0),
            wd.restarts_floor,
            wd.restarts_preamble,
            wd.deaf_ms,
            self.node.channel_util_tenths_pct(now),
            coords.is_some(),
            coords.map_or(0, |(la, _)| la),
            coords.map_or(0, |(_, lo)| lo),
            tz.total_offset_min,
            off_s,
            tz.dst_active,
            self.geotz.is_manual(),
            local_dt.map_or(-1i16, |d| i16::from(d.hour)),
            local_dt.map_or(-1i16, |d| i16::from(d.minute)),
            self.gnss_health.ubx_active,
            self.gnss_health.fix_type,
            self.gnss_health.fix_ok,
            self.gnss_health.num_sv,
            self.gnss_health.h_acc_mm,
            self.gnss_health.spoof_state.as_str(),
            self.gnss_health.jamming_state.as_str(),
            self.gnss_health.jam_ind,
            self.gnss_health.rx_err,
            self.gnss_health.rx_ovf,
            self.gnss_health.baud_rate,
            self.gnss_health.rx_ring_ovf,
            self.gnss_health.alt_m,
            self.gnss_health.speed_cms,
            if self.gnss_health.heading_deg10 == ubx::HEADING_UNKNOWN {
                -1i32
            } else {
                i32::from(self.gnss_health.heading_deg10)
            },
            self.piconet.connected_count() > 0,
            self.ble_only,
            self.ble_hub_mode,
            self.piconet.verified_count(),
            self.ble_lora_bridge_enabled,
            bridge_used_ms,
            bridge_cap_ms,
            self.ble_uplink_enabled,
            self.ble_uplink_connected,
            self.ble_uplink_verified,
        );
        write_json_escaped(&mut w, uplink_target_str);
        let _ = write!(
            w,
            "\",\"tx\":{},\"rx\":{},\"peers\":[",
            self.ble_tx_count, self.ble_rx_count,
        );
        let mut first_ble = true;
        for slot in 0..4 {
            if let Some(p) = self.piconet.peer(slot) {
                let mut ph = [0u8; 16];
                encode_hex_8(&p.node_id, &mut ph);
                let ps = core::str::from_utf8(&ph).unwrap_or("?");
                if !first_ble {
                    let _ = write!(w, ",");
                }
                first_ble = false;
                let _ = write!(
                    w,
                    "{{\"slot\":{},\"id\":\"{}\",\"verified\":{},\"roles\":{},\"gw_mask\":{},\"rssi\":{}}}",
                    slot,
                    ps,
                    p.verified_node_id.is_some(),
                    p.info.role_flags,
                    p.info.gw_family_mask,
                    p.ble_rssi_dbm
                );
            }
        }
        let _ = write!(
            w,
            "]}},\"bridge\":{{\"opaque\":{},\"master\":{},\"allow\":{},\"drop\":{},\"rules\":[",
            self.bridge_enabled,
            self.piconet.policy().is_master_enabled(),
            self.piconet.policy().bridged_allow_count(),
            self.piconet.policy().policy_drop_count(),
        );
        let mut first_r = true;
        for rid in 0..MAX_BRIDGE_RULES as u8 {
            if let Some(r) = self.piconet.policy().get_rule(rid) {
                if !first_r {
                    let _ = write!(w, ",");
                }
                first_r = false;
                let stag = core::str::from_utf8(
                    r.src_net_tag
                        .get(..usize::from(r.src_net_tag_len))
                        .unwrap_or(&[]),
                )
                .unwrap_or("");
                let dtag = core::str::from_utf8(
                    r.dst_net_tag
                        .get(..usize::from(r.dst_net_tag_len))
                        .unwrap_or(&[]),
                )
                .unwrap_or("");
                let _ = write!(
                    w,
                    "{{\"id\":{},\"en\":{},\"sf\":{},\"st\":\"",
                    r.rule_id, r.enabled, r.src_net_family
                );
                write_json_escaped(&mut w, stag);
                let _ = write!(w, "\",\"df\":{},\"dt\":\"", r.dst_net_family);
                write_json_escaped(&mut w, dtag);
                let _ = write!(
                    w,
                    "\",\"kinds\":{},\"tier\":{},\"hops\":{},\"rate\":{}}}",
                    r.allowed_kinds, r.max_trust_tier, r.max_bridge_hops, r.max_msgs_per_min
                );
            }
        }
        let _ = write!(w, "]}},\"peers\":[");
        let mut first_p = true;
        for rec in self
            .node
            .keystore()
            .pinned_iter()
            .chain(self.node.keystore().observed_iter())
        {
            if !first_p {
                let _ = write!(w, ",");
            }
            first_p = false;
            let mut ph = [0u8; 16];
            encode_hex_8(&rec.node_id, &mut ph);
            let ps = core::str::from_utf8(&ph).unwrap_or("?");
            let nh = self.node.next_hop_for(rec.node_id, now).unwrap_or(0);
            let sas = self.node.dm_session_sas(&rec.node_id);
            let ble = self.piconet.active_slot_for(&rec.node_id, now).is_some();
            let _ = write!(
                w,
                "{{\"id\":\"{}\",\"ep\":{},\"nh\":{},\"pin\":{},\"dm\":{},\"sas\":{},\"ble\":{}}}",
                ps,
                rec.last_beacon_epoch,
                nh,
                rec.pinned,
                sas.is_some(),
                sas.map_or(-1i32, |s| s as i32),
                ble
            );
        }
        let _ = write!(w, "],\"chat\":[");
        for i in 0..self.chat_count {
            if let Some(c) = self.chat_log.get(i) {
                if i > 0 {
                    let _ = write!(w, ",");
                }
                let tag_s = core::str::from_utf8(&c.tag).unwrap_or("MSG ").trim();
                let src_s = core::str::from_utf8(&c.src_short).unwrap_or("????").trim();
                let txt_s =
                    core::str::from_utf8(c.text.get(..c.text_len).unwrap_or(&[])).unwrap_or("");
                let _ = write!(w, "{{\"tag\":\"");
                write_json_escaped(&mut w, tag_s);
                let _ = write!(w, "\",\"fam\":{},\"net\":\"", c.src_net_family);
                write_json_escaped(&mut w, c.net_tag_str());
                let _ = write!(
                    w,
                    "\",\"tier\":{},\"ble\":{},\"hops\":{},\"rssi\":{},\"snr10\":{},\"ack\":{},\"src\":\"",
                    c.trust_tier, c.via_ble, c.hops, c.rssi, c.snr_tenths, c.ack_state
                );
                write_json_escaped(&mut w, src_s);
                let _ = write!(w, "\",\"text\":\"");
                write_json_escaped(&mut w, txt_s);
                let _ = write!(w, "\"}}");
            }
        }
        let _ = writeln!(w, "]}}");
    }

    fn handle_companion_ota_check(
        &mut self,
        arg: &str,
        reply_buf: &mut FixedStr<COMPANION_REPLY_BUF_LEN>,
    ) {
        // Security (`KA-39`, `KA-54`): NEVER verify an OTA manifest against an untrusted public
        // key, board_id, or version floor supplied in the same host command! Until compile-time
        // provisioned release signing keys and an A/B `OtaFlash` backend are installed, fail
        // closed and state honestly that updates are USB flashes.
        let _ = (arg, MAX_OTA_MANIFEST_LEN);
        self.set_headline("OTA NOT PROVISIONED");
        let _ = write!(reply_buf, "err ota_release_key_unprovisioned_use_usb_flash");
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_admin_dm(
        &mut self,
        event: &RxEvent,
        pt: &[u8],
        src_str: &str,
        hops_taken: u8,
        rssi_dbm: i16,
        snr_db: f32,
        now: u64,
    ) {
        match self
            .admin_gate
            .authorize_rx(event, pt, self.node.keystore(), &mut self.rng, now)
        {
            Ok(AuthorizedAdminAction::GetStatus { admin_id }) => {
                let mut reply = FixedStr::<96>::new();
                let peers = self.node.keystore().pinned_iter().count()
                    + self.node.keystore().observed_iter().count();
                let _ = write!(
                    reply,
                    "ADMIN_OK {} ep={} role={} p={} tx={} rx={}",
                    self.board_name,
                    self.node.epoch(),
                    role_name(self.node.role()),
                    peers,
                    self.radio.tx_count(),
                    self.radio.rx_count()
                );
                self.send_dm_reply_delayed(
                    admin_id,
                    reply.as_str(),
                    now.saturating_add(1_600),
                    now,
                );
                self.set_headline("ADMIN STATUS RX");
                self.set_last_msg(src_str);
                #[cfg(all(feature = "debug-plaintext-cli", not(feature = "slim-bench-cli")))]
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ADMIN_EXEC] from={} op=GetStatus hops={} rssi={} snr={}",
                    src_str,
                    hops_taken,
                    rssi_dbm,
                    FmtDec2(snr_db)
                );
                #[cfg(not(all(feature = "debug-plaintext-cli", not(feature = "slim-bench-cli"))))]
                {
                    let _ = (hops_taken, rssi_dbm, snr_db);
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ADMIN_EXEC] op=GetStatus"
                    );
                }
            }
            Ok(AuthorizedAdminAction::ChallengeIssued {
                admin_id,
                challenge,
            }) => {
                let mut chex = [0u8; 32];
                let mut reply = FixedStr::<64>::new();
                if encode_hex(&challenge, &mut chex) == Some(32) {
                    let cs = core::str::from_utf8(&chex).unwrap_or("");
                    let _ = write!(reply, "ADMIN_CHAL {}", cs);
                    self.send_dm_reply_delayed(
                        admin_id,
                        reply.as_str(),
                        now.saturating_add(1_600),
                        now,
                    );
                }
                self.set_headline("ADMIN CHAL TX");
                self.set_last_msg(src_str);
                #[cfg(all(feature = "debug-plaintext-cli", not(feature = "slim-bench-cli")))]
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ADMIN_EXEC] from={} op=RequestChallenge hops={} rssi={} snr={}",
                    src_str,
                    hops_taken,
                    rssi_dbm,
                    FmtDec2(snr_db)
                );
                #[cfg(not(all(feature = "debug-plaintext-cli", not(feature = "slim-bench-cli"))))]
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ADMIN_EXEC] op=RequestChallenge"
                );
            }
            Ok(AuthorizedAdminAction::SetRole { admin_id, role }) => {
                if self.open_sos.is_leaf_forced() {
                    // RFC-0004 §3.2: keep active DISTRESS originator forced to Leaf until cancel.
                    self.pre_sos_role = Some(role);
                } else {
                    self.node.set_role(role);
                }
                self.role_configured = true;
                let persisted = if self.storage_ok {
                    let code = match role {
                        NodeRole::Leaf => 0u8,
                        NodeRole::Client => 1u8,
                        NodeRole::RouterBackbone => 2u8,
                        NodeRole::RouterFill => 3u8,
                    };
                    self.storage.write(ROLE_STORAGE_KEY, &[code]).is_ok()
                } else {
                    false
                };
                let mut reply = FixedStr::<48>::new();
                let _ = write!(
                    reply,
                    "ADMIN_OK role={} persisted={}",
                    role_name(role),
                    persisted
                );
                self.send_dm_reply_delayed(
                    admin_id,
                    reply.as_str(),
                    now.saturating_add(1_600),
                    now,
                );
                self.set_headline("ADMIN SET_ROLE");
                self.set_last_msg(role_name(role));
                #[cfg(all(feature = "debug-plaintext-cli", not(feature = "slim-bench-cli")))]
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ADMIN_EXEC] from={} op=SetRole role={} persisted={} hops={} rssi={} snr={}",
                    src_str,
                    role_name(role),
                    persisted,
                    hops_taken,
                    rssi_dbm,
                    FmtDec2(snr_db)
                );
                #[cfg(not(all(feature = "debug-plaintext-cli", not(feature = "slim-bench-cli"))))]
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ADMIN_EXEC] op=SetRole role={} persisted={}",
                    role_name(role),
                    persisted
                );
            }
            Ok(AuthorizedAdminAction::RotateKeys { admin_id }) => {
                let mut new_key = [0u8; 32];
                let rotated = self.rng.fill_bytes(&mut new_key).is_ok()
                    && self.node.rotate_own_sender_key(0, new_key).is_ok();
                new_key.zeroize();
                let saved = if rotated
                    && self.storage_ok
                    && self.node.save_groups(&mut self.storage).is_ok()
                {
                    self.node.clear_groups_dirty();
                    self.last_groups_save_ms = now;
                    self.groups_ever_saved = true;
                    true
                } else {
                    false
                };
                // KA-39: Immediately redistribute rotated Mode A sender key to authorized DM peers.
                let skd_sent = if rotated {
                    self.reset_skd_reply_for_group(0);
                    self.redistribute_group_key_to_members(0, now.saturating_add(400))
                } else {
                    0
                };
                let mut reply = FixedStr::<64>::new();
                let _ = write!(
                    reply,
                    "ADMIN_OK rotated={} skd={} saved={}",
                    rotated, skd_sent, saved
                );
                self.send_dm_reply_delayed(
                    admin_id,
                    reply.as_str(),
                    now.saturating_add(1_600),
                    now,
                );
                self.set_headline(if rotated {
                    "ADMIN REKEY OK"
                } else {
                    "ADMIN REKEY ERR"
                });
                self.set_last_msg(src_str);
                #[cfg(all(feature = "debug-plaintext-cli", not(feature = "slim-bench-cli")))]
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ADMIN_EXEC] from={} op=RotateKeys rotated={} skd={} hops={}",
                    src_str,
                    rotated,
                    skd_sent,
                    hops_taken
                );
                #[cfg(not(all(feature = "debug-plaintext-cli", not(feature = "slim-bench-cli"))))]
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ADMIN_EXEC] op=RotateKeys rotated={}",
                    rotated
                );
            }
            Ok(AuthorizedAdminAction::FactoryReset { admin_id }) => {
                // KA-39 / KA-54 / KC-24 / W-6: Erase KENC flash immediately; only queue `ADMIN_OK`
                // once physical flash erase is durable (`Complete`). For asynchronous backends
                // (nRF52840 MPSL), hold `pending_admin_wipe_flush` until durability is verified.
                let erased = self.storage.factory_reset().is_ok();
                // Security: `factory_reset` zeroizes the KENC DEK and poisons flash even on
                // failure; disable storage unconditionally so TX/region/sessions never stay live
                // on poisoned flash.
                self.storage_ok = false;
                let flush_state = if erased {
                    self.storage.factory_reset_flush_state()
                } else {
                    storage::WipeFlushState::Failed
                };
                match flush_state {
                    storage::WipeFlushState::Complete => {
                        self.pending_admin_wipe_flush = None;
                        self.pending_factory_reset_erased = true;
                        self.pending_factory_reset_halt_ms = Some(now.saturating_add(4_000));
                        self.send_dm_reply_delayed(
                            admin_id,
                            "ADMIN_OK factory_reset_erased",
                            now.saturating_add(400),
                            now,
                        );
                        self.set_headline("FACTORY RESETTING");
                        self.set_last_msg("Sending admin ack");
                    }
                    storage::WipeFlushState::Pending => {
                        self.pending_factory_reset_erased = false;
                        self.pending_factory_reset_halt_ms = None;
                        self.pending_admin_wipe_flush =
                            Some((admin_id, now.saturating_add(WIPE_FLUSH_TIMEOUT_MS)));
                        self.set_headline("WIPING FLASH...");
                        self.set_last_msg("Please wait...");
                    }
                    storage::WipeFlushState::Failed => {
                        self.pending_admin_wipe_flush = None;
                        self.pending_factory_reset_erased = false;
                        self.pending_factory_reset_halt_ms = Some(now.saturating_add(4_000));
                        self.send_dm_reply_delayed(
                            admin_id,
                            "ADMIN_ERR factory_reset_failed",
                            now.saturating_add(400),
                            now,
                        );
                        self.set_headline("FACTORY RESET ERR");
                        self.set_last_msg("Halting - reboot");
                    }
                }
                #[cfg(all(feature = "debug-plaintext-cli", not(feature = "slim-bench-cli")))]
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ADMIN_EXEC] from={} op=FactoryReset erased={}",
                    src_str,
                    erased
                );
                #[cfg(not(all(feature = "debug-plaintext-cli", not(feature = "slim-bench-cli"))))]
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ADMIN_EXEC] op=FactoryReset erased={}",
                    erased
                );
            }
            Ok(AuthorizedAdminAction::StageOta { admin_id, manifest }) => {
                // KA-39 & KA-54: Truthfully report that no A/B OtaFlash backend is wired yet.
                let mut reply = FixedStr::<64>::new();
                let _ = write!(
                    reply,
                    "ADMIN_ERR ota_flash_unimplemented ver={}",
                    manifest.firmware_version
                );
                self.send_dm_reply_delayed(
                    admin_id,
                    reply.as_str(),
                    now.saturating_add(1_600),
                    now,
                );
                self.set_headline("OTA UNIMPLEMENTED");
                #[cfg(all(feature = "debug-plaintext-cli", not(feature = "slim-bench-cli")))]
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ADMIN_EXEC] from={} op=StageOta unimplemented ver={}",
                    src_str,
                    manifest.firmware_version
                );
                #[cfg(not(all(feature = "debug-plaintext-cli", not(feature = "slim-bench-cli"))))]
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ADMIN_EXEC] op=StageOta unimplemented"
                );
            }
            Err(e) => {
                self.set_headline("ADMIN DENIED");
                self.set_last_msg(src_str);
                #[cfg(all(feature = "debug-plaintext-cli", not(feature = "slim-bench-cli")))]
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ADMIN_DENY] from={} err={:?} hops={}",
                    src_str,
                    e,
                    hops_taken
                );
                #[cfg(not(all(feature = "debug-plaintext-cli", not(feature = "slim-bench-cli"))))]
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ADMIN_DENY] err={:?}",
                    e
                );
            }
        }
    }

    #[cfg(all(feature = "debug-plaintext-cli", not(feature = "slim-bench-cli")))]
    fn send_admin_dm_cmd(&mut self, peer_id: [u8; 8], cmd: AdminCommand<'_>, now: u64) {
        if self.fault_mode.is_some() || self.is_tx_blocked_region_unset() {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL ERR] region_unset_rx_only (run 'region <id>')"
            );
            return;
        }
        let mut cbor = [0u8; 160];
        let Ok(cbor_len) = encode_admin_command(cmd, &mut cbor) else {
            return;
        };
        let mut frame = [0u8; LORA_MAX_FRAME_LEN];
        match self.node.send_dm_directed_via(
            peer_id,
            cbor.get(..cbor_len).unwrap_or(&[]),
            3,
            true,
            false,
            None,
            now,
            false,
            self.ble_only,
            &mut frame,
        ) {
            Ok(n) => {
                if let Some(f) = frame.get(..n) {
                    self.enqueue_tx(f, now, "ADMIN_DM");
                    self.set_headline("ADMIN DM TX");
                }
            }
            Err(e) => {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ERR] admin_dm={:?}",
                    e
                );
            }
        }
    }

    fn send_dm_reply_delayed(&mut self, peer_id: [u8; 8], msg: &str, send_at: u64, now: u64) {
        if self.fault_mode.is_some() || self.is_tx_blocked_region_unset() {
            return;
        }
        let mut cbor = [0u8; 160];
        let Ok(cbor_len) = encode_text_cbor(1, msg, &mut cbor) else {
            return;
        };
        let mut frame = [0u8; LORA_MAX_FRAME_LEN];
        if let Ok(n) = self.node.send_dm_directed_via(
            peer_id,
            cbor.get(..cbor_len).unwrap_or(&[]),
            3,
            false,
            false,
            None,
            now,
            false,
            self.ble_only,
            &mut frame,
        ) {
            if let Some(f) = frame.get(..n) {
                self.enqueue_tx(f, send_at, "ADMIN_REPLY");
            }
        }
    }

    fn maybe_emit_bridge_uplink(&mut self, frame: &[u8]) {
        if self.bridge.prepare_uplink(frame).is_ok() {
            let mut hex = [0u8; LORA_MAX_FRAME_LEN * 2];
            if let Some(hlen) = encode_hex(frame, &mut hex) {
                if let Ok(s) = core::str::from_utf8(hex.get(..hlen).unwrap_or(&[])) {
                    let _ = writeln!(ConsoleWriter(&mut self.console), "@KS BR_UP {}", s);
                }
            }
        }
    }

    fn handle_bridge_downlink(&mut self, hex_str: &str, now: u64) {
        // Security (KA-29): require bridge_enabled AND an authenticated companion session
        // (or explicit debug-plaintext-cli in lab bench-dev builds) before transmitting on RF.
        let authorized_bridge_caller =
            self.companion.is_authorized() || cfg!(feature = "debug-plaintext-cli");
        if self.fault_mode.is_some() || !self.bridge_enabled || !authorized_bridge_caller {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL BRIDGE_DN] ok=false err=UnauthorizedOrDisabled"
            );
            return;
        }
        if self.is_tx_blocked_region_unset() {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL BRIDGE_DN] ok=false err=RegionUnsetRxOnly"
            );
            return;
        }
        let mut raw = [0u8; LORA_MAX_FRAME_LEN];
        let Some(raw_len) = decode_hex(hex_str, &mut raw) else {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL BRIDGE_DN] ok=false err=InvalidHex"
            );
            return;
        };
        // Security (KA-29): enforce rolling 10 s bridge downlink airtime cap (2000 ms/10 s)
        // AND global regional duty-cycle budget before accepting the downlink frame.
        let est_airtime = kestrel_core::routing::lora_airtime_ms(
            raw_len,
            self.lora_cfg.spreading_factor,
            self.lora_cfg.bandwidth_khz,
            self.lora_cfg.coding_rate_denom,
            self.lora_cfg.preamble_syms,
        )
        .unwrap_or(500);
        if now.saturating_sub(self.bridge_dn_window_ms) >= 10_000 {
            self.bridge_dn_window_ms = now;
            self.bridge_dn_airtime_ms = 0;
        }
        if self.bridge_dn_airtime_ms.saturating_add(est_airtime) > 2_000
            || !self.node.can_transmit_airtime(raw_len, true)
        {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL BRIDGE_DN] ok=false err=AirtimeLimit"
            );
            return;
        }
        let mut dl = [0u8; LORA_MAX_FRAME_LEN];
        match self
            .bridge
            .prepare_downlink(raw.get(..raw_len).unwrap_or(&[]), now, &mut dl)
        {
            Ok(dl_len) => {
                if let Some(f) = dl.get(..dl_len) {
                    self.bridge_dn_airtime_ms =
                        self.bridge_dn_airtime_ms.saturating_add(est_airtime);
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL BRIDGE_DN] ok=true len={} hop_limit={} flags=0x{:02x}",
                        dl_len,
                        f.first().copied().unwrap_or(0),
                        f.get(1).copied().unwrap_or(0)
                    );
                    // Security (KA-29): enqueue strictly once for RF TX (duty-accounted in
                    // `drain_tx_queue`) and do NOT bounce back through `handle_rx_frame`
                    // (which previously caused self-relay duplication).
                    self.enqueue_tx(f, now, "BRIDGE_DN");
                }
            }
            Err(e) => {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL BRIDGE_DN] ok=false err={:?}",
                    e
                );
            }
        }
    }

    // =========================================================================
    // Open / SOS Integration (`RFC-0001 SG-9`, `RFC-0004 §4.0a`, PR 3)
    // =========================================================================

    /// Configure board hardware RF front-end band (`HwBand`).
    pub fn set_hw_band(&mut self, band: HwBand) {
        self.hw_band = band;
    }

    /// Configure immutable per-SKU default regulatory region (`None` on generic/DIY builds).
    pub fn set_sku_default_region(&mut self, region: Option<RegionId>) {
        self.sku_default_region = region;
    }

    /// Current board hardware RF front-end band.
    #[must_use]
    pub const fn hw_band(&self) -> HwBand {
        self.hw_band
    }

    /// Borrow standalone `OpenSosEngine`.
    #[must_use]
    pub const fn open_sos(&self) -> &OpenSosEngine {
        &self.open_sos
    }

    /// Borrow isolated amber Open/SOS inbox ring.
    #[must_use]
    pub const fn open_inbox(&self) -> &OpenInboxRing<4> {
        &self.open_inbox
    }

    /// Current hold-to-arm / 10 s cancelable SOS countdown state.
    #[must_use]
    pub const fn sos_arm_state(&self) -> SosArmState {
        self.sos_arm
    }

    /// Current never-sticks Open compose mode (`Private` or one-shot `OpenOnce`).
    #[must_use]
    pub const fn open_compose_mode(&self) -> OpenComposeMode {
        self.open_compose
    }

    /// Arm one-shot Open compose mode (automatically reverts to `Private` on send or exit).
    pub fn arm_open_compose_once(&mut self) {
        self.open_compose.arm_once();
        self.display_dirty = true;
    }

    /// Reset Open compose mode back to `Private`.
    pub fn reset_open_compose(&mut self) {
        self.open_compose.reset();
        self.display_dirty = true;
    }

    /// Acknowledge/silence all sounding inbound `DISTRESS` alarms without erasing entries.
    pub fn silence_open_alarms(&mut self) {
        self.open_inbox.silence_alarms();
        self.display_dirty = true;
    }

    /// Victim-side explicit action to drop the current rescue responder (and any pending
    /// responder sessions) and reopen the post-SOS DM window. Returns `false` if no SOS
    /// incident is active (`F-04`).
    pub fn drop_sos_responder_and_reopen(&mut self, now: u64) -> bool {
        if !self.open_sos.is_distress_active() || self.open_sos.is_trng_failed() {
            return false;
        }
        let prev_est = self.open_sos.dm_window().established_responder();
        let prev_protected = self.open_sos.dm_window().protected_responder_ids(now);
        self.open_sos.dm_window_mut().drop_responder_and_reopen(now);
        self.last_rescue_rehs_ms = 0;
        if let Some(prev_id) = prev_est {
            let _ = self.node.remove_open_rescue_dm_session(&prev_id);
        }
        for prev_id in prev_protected.into_iter().flatten() {
            if Some(prev_id) != prev_est {
                let _ = self.node.remove_open_rescue_dm_session(&prev_id);
            }
        }
        // Purge any queued rescue DM frames for the dropped responder so stale Msg2/DM/ACK
        // slots never transmit after the victim explicitly drops the responder.
        for slot in &mut self.tx_queue {
            if slot.used && slot.tx_class.is_sos_rescue_dm() {
                slot.used = false;
                slot.sos_target = SOS_TARGET_NONE;
                slot.relay_grant = RelayGrant::None;
            }
        }
        self.sync_sos_protected_peers(now);
        self.display_dirty = true;
        let _ = writeln!(
            ConsoleWriter(&mut self.console),
            "[KESTREL OPEN] sos_responder_dropped_window_reopened"
        );
        true
    }

    /// Compute ESP32-S3 DIO1 + timer light-sleep window (`None` if USB/BLE/TX/display busy).
    #[must_use]
    pub fn esp32s3_light_sleep_window_ms(&self, usb_active: bool, now: u64) -> Option<u64> {
        let tx_pending = self.tx_queue.iter().any(|s| s.used);
        dio1_light_sleep_window_ms(
            usb_active,
            self.piconet.connected_count() > 0,
            tx_pending,
            self.display_refreshing,
            None,
            now,
        )
    }

    /// Begin the mandatory 10-second cancelable SOS countdown after hold-to-arm (zero RF emitted).
    ///
    /// RFC-0004 §4.0a: On an unset LoRa board during a real SOS (not a drill), surfaces a
    /// non-gating region selection prompt (`sos_region_prompt=1`, headline `"PICK REGION / SOS 10s"`).
    /// If the user never picks a region or cannot respond, SOS activates automatically at 10 s.
    pub fn arm_sos_countdown(&mut self, is_test: bool, now: u64) -> bool {
        if self.fault_mode.is_some() {
            return false;
        }
        if !self.sos_arm.arm(now, is_test) {
            return false;
        }
        let region_prompt = !is_test && !self.ble_only && !self.region_configured;
        if region_prompt {
            self.set_headline("PICK REGION / SOS 10s");
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL OPEN] sos_region_prompt=1 reason=region_unset_auto_fallback_on_timeout"
            );
        }
        self.display_dirty = true;
        let _ = writeln!(
            ConsoleWriter(&mut self.console),
            "[KESTREL OPEN] sos_countdown_armed test={} secs=10 region_prompt={}",
            is_test,
            u8::from(region_prompt)
        );
        true
    }

    /// Abort a pending 10-second SOS countdown cleanly before any RF frame is emitted.
    pub fn abort_sos_countdown(&mut self, _now: u64) -> bool {
        if !self.sos_arm.abort_countdown() {
            return false;
        }
        self.display_dirty = true;
        let _ = writeln!(
            ConsoleWriter(&mut self.console),
            "[KESTREL OPEN] sos_countdown_aborted"
        );
        true
    }

    /// Deliberate local cancel of an active SOS incident: clears active + assumed region and
    /// schedules `3 × 60 s` signed `DISTRESS_CANCEL` frames using a volatile RAM-only RF target
    /// snapshot so `assumed_region` is never re-persisted to `open_sos.bin`.
    pub fn cancel_sos_incident(&mut self, now: u64) -> bool {
        let prev_est = self.open_sos.dm_window().established_responder();
        let cancel_target = match self.current_distress_rf_resolution_readonly(now) {
            DistressRfResolution::RegionRendezvous { region, .. } => {
                Some(CancelRfTarget::Region(region))
            }
            DistressRfResolution::CrossBandNativeFallback { .. } => Some(CancelRfTarget::Native433),
            DistressRfResolution::BleOnly => None,
        };
        let had_active_on_disk = self.open_sos.has_active_on_disk();
        let needed_clear_write = had_active_on_disk
            || (!self.open_sos.is_ephemeral_sos()
                && !self.open_sos.is_trng_failed()
                && !self.open_sos.is_restore_failed());
        let cancelled = self
            .open_sos
            .cancel_incident(now, &mut self.storage)
            .unwrap_or(false);
        if cancelled {
            // AU-01 (option b) + honest cancel durability: mirror `incident_active = false` across
            // both dual-slot banks whenever healthy OR whenever `open_sos.bin` on flash held
            // `incident_active = true` (boot-resume fault, activation commit fail, partial
            // persist-retry write, or late flush-fault revert). On async mirrored-flash backends
            // (`WriteDurabilityState::Pending`), keep `ACTIVE_ON_DISK` set and display an interim
            // `"CANCEL SAVING"` notice until `poll_open_sos_persist_retry` confirms `Clean` +
            // read-back (or surfaces `"CANCEL NOT SAVED: may resume on restart"` on `Faulted` /
            // timeout). Pure RAM-only ephemeral activations that never wrote active SOS to flash
            // skip commit and never cry wolf.
            #[derive(Clone, Copy, PartialEq, Eq)]
            enum CancelSaveState {
                Saved,
                Saving,
                NotSaved,
            }
            let mut save_state = CancelSaveState::Saved;
            if needed_clear_write {
                let write_clean = !self.open_sos.has_active_on_disk()
                    && !self.open_sos.is_cancel_awaiting_flush();
                let write_pending = self.open_sos.is_cancel_awaiting_flush();
                let commit_ok = self.storage.commit_dual_slot().is_ok();
                let durability = self.storage.write_durability_state();
                if (!write_clean && !write_pending)
                    || !commit_ok
                    || durability == kestrel_hal::WriteDurabilityState::Faulted
                {
                    self.open_sos.clear_cancel_awaiting_flush();
                    self.open_sos.mark_active_on_disk();
                    save_state = CancelSaveState::NotSaved;
                } else if write_pending || durability == kestrel_hal::WriteDurabilityState::Pending
                {
                    self.open_sos.begin_cancel_awaiting_flush(now);
                    save_state = CancelSaveState::Saving;
                } else {
                    self.open_sos.clear_cancel_awaiting_flush();
                    save_state = CancelSaveState::Saved;
                }
            }
            if let Some(prev_id) = prev_est {
                let _ = self.node.clear_open_rescue_session_local_engaged(&prev_id);
                let _ = self.node.remove_open_rescue_dm_session(&prev_id);
            }
            self.last_rescue_rehs_ms = 0;
            // D6: Purge any queued pre-cancel `DISTRESS` / `DISTRESS_KEY` / rescue DM slots so
            // cancelled beacons or stale rescue replies never air after explicit user cancel
            // (preserving any `SOS_CANCEL` frames).
            for slot in &mut self.tx_queue {
                if slot.used
                    && (slot.tx_class.is_sos_rescue_dm()
                        || slot.tag == "SOS_TX"
                        || slot.tag == "SOS_KEY"
                        || slot.tag == "SOS_INTERR"
                        || slot.tag == "SOS_INTERR_KEY")
                {
                    *slot = PendingTx::empty();
                }
            }
            self.sync_sos_protected_peers(now);
            self.cancel_rf_target = cancel_target;
            self.sos_arm = SosArmState::Idle;
            self.on_sos_group_cancelled(now);
            self.enforce_sos_leaf_role();
            self.display_dirty = true;
            match save_state {
                CancelSaveState::NotSaved => {
                    self.set_headline("CANCEL NOT SAVED");
                    self.set_last_msg("CANCEL NOT SAVED: may resume on restart");
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL WARN] sos_cancel_not_saved reason=storage_write_or_fault"
                    );
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL OPEN] sos_incident_cancelled persisted=false"
                    );
                }
                CancelSaveState::Saving => {
                    self.set_headline("CANCEL SAVING");
                    self.set_last_msg("CANCEL SAVING: WAIT BEFORE POWER OFF");
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL OPEN] sos_incident_cancelled persisted=pending"
                    );
                }
                CancelSaveState::Saved => {
                    self.set_headline("SOS CANCELLED");
                    self.set_last_msg("SOS CANCELLED");
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL OPEN] sos_incident_cancelled"
                    );
                }
            }
        }
        cancelled
    }

    /// Send a one-shot signed Open `TEXT` or `URGENT` message (`Draft 5 §11`: compose mode never
    /// sticks; strictly fail-closed when regulatory region is unset on LoRa boards).
    ///
    /// Option 2-A active-incident ruling: while an SOS incident is active and either the device
    /// is running in RAM-only ephemeral SOS mode or the live SOS key has `< 12` PoW bits, victim
    /// open text rides immediately inside an `OPEN_KIND_DISTRESS` (or `DISTRESS_TEST`) frame under
    /// the exact same incident `open_identity` (`PoW floor = 0`, 0 ms delay, zero flash writes,
    /// single victim identity shared across DISTRESS / text / CANCEL, promoted at relays on text
    /// change). Outside an active incident, flash persistence faults stay fail-closed.
    #[inline(never)]
    pub fn send_open_text(&mut self, text: &str, urgent: bool, now: u64) -> bool {
        // Never-sticks rule: unconditionally revert compose mode to Private on every send attempt.
        let _ = self.open_compose.take_for_send();
        self.display_dirty = true;

        if self.fault_mode.is_some() {
            self.console
                .write_str("[KESTREL OPEN_TX] blocked reason=fault\r\n");
            return false;
        }
        let min_pow = OPEN_TEXT_POW_MIN_BITS;
        if self.open_identity.is_none() {
            if self.open_sos.is_using_saved_rec_key() {
                let _ = self.refresh_open_identity_from_saved_rec();
            } else {
                let _ = self.refresh_open_identity_from_storage();
            }
        }

        // Option 2-A (DE-06 / DE-16 narrower form) + saved recovery key (`open_rec.bin`):
        // - If `K_rec` (full 12-bit PoW) is active on a region-configured device, both DISTRESS
        //   and ordinary Open `TEXT`/`URGENT` air directly under `K_rec` with zero flash writes.
        // - Otherwise during an active SOS incident, whenever ordinary Open TEXT would be blocked
        //   or unminted (PR #51 ephemeral floor-0 key, TRNG-fault mode, `region_configured == false`,
        //   or live SOS key `< 12` PoW bits), send victim rescue text immediately inside
        //   `OPEN_KIND_DISTRESS` / `DISTRESS_TEST` on `TxClass::SosEmergency`.
        if self.open_sos.is_distress_active() {
            let saved_rec_ready = self.open_sos.is_using_saved_rec_key()
                && !self.is_tx_blocked_region_unset()
                && self
                    .open_identity
                    .as_ref()
                    .is_some_and(|id| id.pow_bits() >= min_pow);
            if !saved_rec_ready {
                let use_distress_carrier = self.open_sos.is_ephemeral_mode()
                    || self.open_sos.is_trng_failed()
                    || self.is_tx_blocked_region_unset()
                    || self
                        .open_identity
                        .as_ref()
                        .is_none_or(|id| id.pow_bits() < min_pow);
                if use_distress_carrier {
                    return self.send_sos_distress_text(text, now);
                }
            }
        }

        if self.is_tx_blocked_region_unset() {
            self.console
                .write_str("[KESTREL OPEN_TX] blocked reason=region_unset\r\n");
            return false;
        }
        // Fault-path Open TEXT under pre-minted 12-bit `open_rec.bin` (`K_rec`): if restore
        // failed or epoch write/commit fails, switch once to `K_rec` with fresh TRNG counters
        // (zero wait). Only stay on `K_rec` while still in ephemeral/restore-failed mode so a
        // post-retry healthy boot leaves `K_rec` via `ensure_tx_epoch_ready` (D3).
        let mut using_saved_rec = self.open_sos.is_using_saved_rec_key()
            && (self.open_sos.is_ephemeral_sos() || self.open_sos.is_restore_failed());
        if !using_saved_rec
            && self.open_sos.is_restore_failed()
            && self.try_enter_saved_rec_for_open_text()
        {
            using_saved_rec = true;
        }
        if !using_saved_rec {
            let Some(ref id_pre) = self.open_identity else {
                return false;
            };
            if id_pre.pow_bits() < min_pow {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL OPEN_TX] blocked reason=pow_minting_in_progress pow={} need={}",
                    id_pre.pow_bits(),
                    min_pow
                );
                return false;
            }
            let prev_gen = self.open_sos.persisted_state().open_id_gen;
            let prev_epoch = self.open_sos.persisted_state().open_epoch;
            if self.storage_ok && self.storage.is_persistent() {
                match self.open_sos.ensure_tx_epoch_ready(&mut self.storage) {
                    Ok(true) => {
                        if self.storage.commit_dual_slot().is_err() {
                            if self.try_enter_saved_rec_for_open_text() {
                                using_saved_rec = true;
                            } else if self.open_sos.is_distress_active() {
                                return self.send_sos_distress_text(text, now);
                            } else {
                                self.console.write_str(
                                    "[KESTREL OPEN_TX] blocked reason=storage_commit_failed\r\n",
                                );
                                return false;
                            }
                        }
                    }
                    Ok(false) => {}
                    Err(_) => {
                        if self.try_enter_saved_rec_for_open_text() {
                            using_saved_rec = true;
                        } else if self.open_sos.is_distress_active() {
                            return self.send_sos_distress_text(text, now);
                        } else {
                            self.console.write_str(
                                "[KESTREL OPEN_TX] blocked reason=storage_persist_failed\r\n",
                            );
                            return false;
                        }
                    }
                }
            }
            if !using_saved_rec {
                let cur_state = self.open_sos.persisted_state();
                if cur_state.open_id_gen != prev_gen {
                    let _ = self.refresh_open_identity_from_storage();
                } else if cur_state.open_epoch != prev_epoch {
                    self.node.set_open_identity(
                        self.open_identity.as_ref().map(|id| *id.open_src_id()),
                        cur_state.open_epoch,
                    );
                }
            }
        }
        if using_saved_rec {
            self.open_rec_state |= OPEN_REC_STATE_AIRED;
        }
        let Some(ref id) = self.open_identity else {
            return false;
        };
        if id.pow_bits() < min_pow {
            return false;
        }
        let kind = if urgent {
            OPEN_KIND_URGENT
        } else {
            OPEN_KIND_TEXT
        };
        let state = self.open_sos.persisted_state();
        // F-22: Allocate Open frame sequence numbers strictly from `OpenSosEngine`'s isolated
        // counter (`open_seq`), NEVER from `KestrelNode::alloc_wire_seq()`, so an observer cannot
        // link `open_pub` to private `node_id` via consecutive header sequence numbers.
        let Ok(seq) = self.open_sos.alloc_open_seq() else {
            return false;
        };
        let params = OpenFrameParams {
            epoch: state.open_epoch,
            seq,
            hop_start: 3,
            kind,
            incident_id: [0u8; 8],
            secs_since_activation: 0,
            batt_pct: 0xFF,
            battery_critical: false,
            triage: [0, 0],
            ext: &[],
            position: None,
            gps_utc: None,
            challenge_echo: None,
            text,
            include_dh_key: false,
        };
        let mut frame = [0u8; LORA_MAX_FRAME_LEN];
        let Ok(n) = id.build_frame(&params, LORA_MAX_FRAME_LEN, &mut frame) else {
            return false;
        };
        if let Some(slice) = frame.get(..n) {
            if self.ble_only {
                self.enqueue_ble_tx(slice, "OPEN_TX")
            } else {
                self.enqueue_tx(slice, now, "OPEN_TX")
            }
        } else {
            false
        }
    }

    /// Option 2-A: send victim rescue text immediately inside an `OPEN_KIND_DISTRESS` (or
    /// `DISTRESS_TEST`) frame bound to the live incident's `open_identity` and `incident_id`
    /// over the SOS rendezvous RF target (`0 ms`, `PoW floor = 0`, zero flash writes).
    /// Opportunistically includes `position` + `open_x25519` inside `255 B` (splitting `open_x25519`
    /// to Frame 2 `DISTRESS_KEY` if needed, or safely truncating text on a UTF-8 boundary so a
    /// long rescue message is never silently dropped).
    #[inline(never)]
    fn send_sos_distress_text(&mut self, text: &str, now: u64) -> bool {
        let state = self.open_sos.persisted_state();
        if !state.incident_active {
            return false;
        }
        let resolution = self.current_distress_rf_resolution(now);
        let pos = self.current_open_position(now);
        let secs = self.open_sos.current_secs_since_activation(now);
        let kind = if state.incident_is_test {
            kestrel_core::open::OPEN_KIND_DISTRESS_TEST
        } else {
            kestrel_core::open::OPEN_KIND_DISTRESS
        };
        let Ok(seq) = self.open_sos.alloc_open_seq() else {
            return false;
        };
        let Some(ref id) = self.open_identity else {
            return false;
        };
        // Max text alongside 16 B position in 255 B without DH is 98 B (66 B with DH inline).
        let max_text_bytes = if pos.is_some() { 98 } else { 114 };
        let mut cut = text.len().min(max_text_bytes);
        while cut > 0 && !text.is_char_boundary(cut) {
            cut -= 1;
        }
        let bounded_text = text.get(..cut).unwrap_or("");
        let params = OpenFrameParams {
            epoch: state.open_epoch,
            seq,
            hop_start: 7,
            kind,
            incident_id: state.incident_id,
            secs_since_activation: secs,
            batt_pct: 0xFF,
            battery_critical: false,
            triage: [0, 0],
            ext: &[],
            position: pos,
            gps_utc: None,
            challenge_echo: None,
            text: bounded_text,
            include_dh_key: !self.open_sos.is_trng_failed(),
        };
        let mut f1 = [0u8; LORA_MAX_FRAME_LEN];
        let mut f2 = [0u8; LORA_MAX_FRAME_LEN];
        let Ok(outcome) = id.build_distress_opportunistic(&params, &mut f1, &mut f2) else {
            return false;
        };
        // Keep `open_seq` monotonic if `build_distress_opportunistic` emitted a `Pair` (`seq + 1`).
        if matches!(outcome, DistressBuildOutcome::Pair { .. }) {
            let _ = self.open_sos.alloc_open_seq();
        }
        let sent = match outcome {
            DistressBuildOutcome::Single { frame1_len, .. } => f1
                .get(..frame1_len)
                .is_some_and(|s1| self.enqueue_open_distress_frame(s1, resolution, now, "SOS_TX")),
            DistressBuildOutcome::Pair {
                frame1_len,
                frame2_len,
            } => {
                let s1_ok = f1.get(..frame1_len).is_some_and(|s1| {
                    self.enqueue_open_distress_frame(s1, resolution, now, "SOS_TX")
                });
                if s1_ok {
                    if let Some(s2) = f2.get(..frame2_len) {
                        let _ = self.enqueue_open_distress_frame(
                            s2,
                            resolution,
                            now.saturating_add(300),
                            "SOS_KEY",
                        );
                    }
                }
                s1_ok
            }
        };
        if sent {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL OPEN_TX] distress_text kind=0x{:02x} seq={} len={}",
                kind,
                seq,
                bounded_text.len()
            );
        }
        sent
    }

    /// Derive (or refresh) `open_identity` from KENC-protected `identity.bin` at the current
    /// `open_id_gen`, immediately zeroizing temporary key material on stack. Returns `true`
    /// iff `open_identity` was successfully derived from storage.
    fn refresh_open_identity_from_storage(&mut self) -> bool {
        let mut id_buf = [0u8; 64];
        if let Ok(64) = self.storage.read(IDENTITY_STORAGE_KEY, &mut id_buf) {
            let mut ed = [0u8; 32];
            let mut xs = [0u8; 32];
            ed.copy_from_slice(&id_buf[0..32]);
            xs.copy_from_slice(&id_buf[32..64]);
            id_buf.zeroize();
            let gen = self.open_sos.persisted_state().open_id_gen;
            let open_epoch = self.open_sos.persisted_state().open_epoch;
            self.open_identity = OpenIdentity::derive_from_seeds(&ed, &xs, gen).ok();
            self.node.set_open_identity(
                self.open_identity.as_ref().map(|id| *id.open_src_id()),
                open_epoch,
            );
            ed.zeroize();
            xs.zeroize();
            self.open_identity.is_some()
        } else {
            id_buf.zeroize();
            false
        }
    }

    /// Option 2 flash-fault fallback: derive an ephemeral in-RAM `open_identity` at the current
    /// TRNG corrupt-recovery `open_id_gen`, using `identity.bin` when readable and falling back
    /// to pure hardware TRNG seeds when flash reads also fail (zero stack impact on `poll_open_sos`).
    #[inline(never)]
    fn refresh_or_derive_ephemeral_open_identity(&mut self) -> bool {
        if self.refresh_open_identity_from_storage() {
            return true;
        }
        let mut ed = [0u8; 32];
        let mut xs = [0u8; 32];
        let rng_ok = self.rng.fill_bytes(&mut ed).is_ok() && self.rng.fill_bytes(&mut xs).is_ok();
        let ok = if rng_ok {
            let cur = self.open_sos.persisted_state();
            self.open_identity = OpenIdentity::derive_from_seeds(&ed, &xs, cur.open_id_gen).ok();
            self.node.set_open_identity(
                self.open_identity.as_ref().map(|id| *id.open_src_id()),
                cur.open_epoch,
            );
            self.open_identity.is_some()
        } else {
            false
        };
        ed.zeroize();
        xs.zeroize();
        ok
    }

    /// Read and strictly verify `open_rec.bin` (`KOR1`, version 1, high-bit `rec_gen`,
    /// `pow_bits >= 12`), zeroizing stack buffers immediately. Fails closed (`None`) if the
    /// storage layer is unavailable, unopened, missing, or corrupt.
    #[inline(never)]
    fn load_verified_open_rec(&mut self) -> Option<(SavedRecoveryKeyRecord, OpenIdentity)> {
        if !self.storage_ok || !self.storage.is_persistent() {
            return None;
        }
        let mut buf = [0u8; OPEN_REC_LEN];
        let res = match self.storage.read(OPEN_REC_STORAGE_KEY, &mut buf) {
            Ok(n) => SavedRecoveryKeyRecord::decode_and_verify(buf.get(..n).unwrap_or(&[])).ok(),
            Err(_) => None,
        };
        buf.zeroize();
        res
    }

    /// Load `open_identity` directly from verified `open_rec.bin` (`K_rec`) and sync `KestrelNode`.
    #[inline(never)]
    fn refresh_open_identity_from_saved_rec(&mut self) -> bool {
        if let Some((_rec, id)) = self.load_verified_open_rec() {
            let open_epoch = self.open_sos.persisted_state().open_epoch;
            self.node
                .set_open_identity(Some(*id.open_src_id()), open_epoch);
            self.open_identity = Some(id);
            true
        } else {
            false
        }
    }

    /// Enter fault-path Open `TEXT`/`URGENT` mode under pre-minted 12-bit `open_rec.bin` (`K_rec`)
    /// with fresh TRNG `(open_epoch, open_seq_start)`. Fails closed if `open_rec.bin` is missing/
    /// corrupt or if hardware TRNG draw fails (never airs `K_rec` without fresh TRNG draws).
    /// Immediately marks `USED_ROTATE_PENDING` + `commit_dual_slot()` on best-effort basis (`D4`).
    #[inline(never)]
    fn try_enter_saved_rec_for_open_text(&mut self) -> bool {
        let Some((rec, id)) = self.load_verified_open_rec() else {
            return false;
        };
        if self
            .open_sos
            .enter_saved_rec_text_mode(rec.rec_gen, &mut self.rng)
            .is_err()
        {
            return false;
        }
        let open_epoch = self.open_sos.persisted_state().open_epoch;
        self.node
            .set_open_identity(Some(*id.open_src_id()), open_epoch);
        self.open_identity = Some(id);
        self.open_rec_state = (self.open_rec_state & !OPEN_REC_STATE_READY)
            | OPEN_REC_STATE_AIRED
            | OPEN_REC_STATE_NEEDS_MINT;
        let _ = self.mark_open_rec_record_used_rotate_pending(rec);
        true
    }

    /// Persist `USED_ROTATE_PENDING` on an already-loaded `SavedRecoveryKeyRecord` and mirror
    /// immediately via `commit_dual_slot()` so a single-slot bit flip cannot revert an aired
    /// `K_rec` to unused (`D4`).
    #[inline(never)]
    fn mark_open_rec_record_used_rotate_pending(
        &mut self,
        mut rec: SavedRecoveryKeyRecord,
    ) -> bool {
        if (rec.flags & OPEN_REC_FLAG_USED_ROTATE_PENDING) == 0 {
            rec.flags |= OPEN_REC_FLAG_USED_ROTATE_PENDING;
            let mut encoded = rec.encode();
            let ok = self.storage.write(OPEN_REC_STORAGE_KEY, &encoded).is_ok()
                && self.storage.commit_dual_slot().is_ok();
            encoded.zeroize();
            ok
        } else {
            true
        }
    }

    /// Load `open_rec.bin` and persist `USED_ROTATE_PENDING` + `commit_dual_slot()`.
    #[inline(never)]
    fn mark_open_rec_used_rotate_pending(&mut self) -> bool {
        let Some((rec, _id)) = self.load_verified_open_rec() else {
            return false;
        };
        self.mark_open_rec_record_used_rotate_pending(rec)
    }

    /// Inspect `open_rec.bin` once on a healthy persistent boot to decide whether first-boot
    /// minting or proactive rotation (`USED_ROTATE_PENDING`, unclosed incident, or corrupt
    /// `open_sos.bin` recovery) is needed.
    #[inline(never)]
    fn init_open_rec_state_on_boot(&mut self) {
        if !self.storage_ok || !self.storage.is_persistent() {
            self.open_rec_state = 0;
            return;
        }
        let aired_flag = self.open_rec_state & OPEN_REC_STATE_AIRED;
        match self.load_verified_open_rec() {
            Some((rec, _id)) => {
                let needs_rotate = (rec.flags & OPEN_REC_FLAG_USED_ROTATE_PENDING) != 0
                    || (self.open_sos.is_distress_active() && !self.open_sos.is_ephemeral_sos())
                    || self.open_sos.corrupt_epoch_bumps() > 0;
                if needs_rotate {
                    if (rec.flags & OPEN_REC_FLAG_USED_ROTATE_PENDING) == 0 {
                        let _ = self.mark_open_rec_record_used_rotate_pending(rec);
                    }
                    self.open_rec_state =
                        OPEN_REC_STATE_INIT_DONE | OPEN_REC_STATE_NEEDS_MINT | aired_flag;
                } else {
                    self.open_rec_state =
                        OPEN_REC_STATE_INIT_DONE | OPEN_REC_STATE_READY | aired_flag;
                }
            }
            None => {
                self.open_rec_state =
                    OPEN_REC_STATE_INIT_DONE | OPEN_REC_STATE_NEEDS_MINT | aired_flag;
            }
        }
    }

    /// Execute one non-blocking idle background minting slice (`2` steps, paced to at most once
    /// per `100 ms` bucket) for `open_rec.bin` (`K_rec`). Honors the exact idle guard
    /// (`!fault_mode`, `storage_ok`, `NEEDS_MINT`, `!is_distress_active`, `!has_active_modal`,
    /// all TX queues empty) and holds zero unminted key material in RAM between ticks.
    #[inline(never)]
    fn poll_open_rec_mint_step(&mut self, now: u64) {
        if self.fault_mode.is_some()
            || !self.storage_ok
            || (self.open_rec_state & OPEN_REC_STATE_NEEDS_MINT) == 0
            || self.open_sos.is_distress_active()
            || self.has_active_modal()
            || !self.tx_queue.iter().all(|s| !s.used)
            || self.ble_tx_q_len != 0
            || self.ksla_tx_q_len != 0
        {
            return;
        }
        let slot = ((now / 100) & 0xFF) as u8;
        if slot == self.open_rec_mint_slot {
            return;
        }
        self.open_rec_mint_slot = slot;
        let mut ed = [0u8; 32];
        let mut xs = [0u8; 32];
        let mut gen_b = [0u8; 4];
        let rng_ok = self.rng.fill_bytes(&mut ed).is_ok()
            && self.rng.fill_bytes(&mut xs).is_ok()
            && self.rng.fill_bytes(&mut gen_b).is_ok();
        let minted = if rng_ok {
            SavedRecoveryKeyRecord::mint_slice_from_seeds(
                &ed,
                &xs,
                u32::from_le_bytes(gen_b),
                OPEN_REC_MINT_STEPS_PER_TICK,
            )
            .ok()
            .flatten()
        } else {
            None
        };
        ed.zeroize();
        xs.zeroize();
        if let Some(rec) = minted {
            let mut encoded = rec.encode();
            let saved = self.storage.write(OPEN_REC_STORAGE_KEY, &encoded).is_ok()
                && self.storage.commit_dual_slot().is_ok();
            encoded.zeroize();
            if saved {
                self.open_rec_state = OPEN_REC_STATE_INIT_DONE | OPEN_REC_STATE_READY;
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL OPEN] open_rec_minted gen=0x{:08x}",
                    rec.rec_gen
                );
            }
        }
    }

    /// Execute one due background persist-retry attempt (`30..480 s`, 5 attempts) or physical
    /// durability confirmation check for an active SOS. Clears `"SOS LIVE (UNSAVED)"` ONLY after
    /// `write` + `commit_dual_slot()` + `WriteDurabilityState::Clean` + decoded field-for-field
    /// read-back match against RAM; if an asynchronous flush fault arrives on an active SOS,
    /// reverts to ephemeral (`"SOS LIVE (UNSAVED)"`) and arms bounded retry.
    #[inline(never)]
    fn poll_open_sos_persist_retry(&mut self, now: u64) {
        if !self.storage.is_persistent() {
            return;
        }
        // Poll async physical durability for an in-flight cancel clear-write EVEN IF `storage_ok`
        // was cleared by an unrelated KENC flush fault so `"CANCEL SAVING"` always resolves to
        // either `"SOS CANCELLED"` (on `Clean` + read-back) or `"CANCEL NOT SAVED: may resume on
        // restart"` (on `Faulted`, timeout, or read-back mismatch).
        if !self.open_sos.is_distress_active() && self.open_sos.is_cancel_awaiting_flush() {
            match self.open_sos.poll_cancel_flush(now, &self.storage) {
                kestrel_node::open_sos::CancelFlushOutcome::Idle
                | kestrel_node::open_sos::CancelFlushOutcome::AwaitingFlush => {}
                kestrel_node::open_sos::CancelFlushOutcome::Saved => {
                    self.set_headline("SOS CANCELLED");
                    self.set_last_msg("SOS CANCELLED");
                    self.display_dirty = true;
                    self.console
                        .write_str("[KESTREL OPEN] sos_cancel_persisted\r\n");
                }
                kestrel_node::open_sos::CancelFlushOutcome::Failed => {
                    self.set_headline("CANCEL NOT SAVED");
                    self.set_last_msg("CANCEL NOT SAVED: may resume on restart");
                    self.display_dirty = true;
                    self.console.write_str(
                        "[KESTREL WARN] sos_cancel_not_saved reason=flush_fault_or_timeout\r\n",
                    );
                }
            }
            return;
        }
        if !self.storage_ok {
            // Even if an unrelated KENC write already cleared `storage_ok` after a flush fault,
            // never leave an active non-ephemeral SOS (or an in-flight awaiting-flush retry)
            // claiming persisted state when the backend reports `WriteDurabilityState::Faulted`.
            if self.open_sos.is_distress_active()
                && !self.open_sos.is_trng_failed()
                && self.storage.write_durability_state() == storage::WriteDurabilityState::Faulted
            {
                if !self.open_sos.is_ephemeral_sos() {
                    if self.open_sos.on_storage_flush_fault(now) {
                        self.set_headline("SOS LIVE (UNSAVED)");
                        self.set_last_msg("FLASH FAULT: KEEP POWERED");
                        self.display_dirty = true;
                        self.console
                            .write_str("[KESTREL OPEN] sos_storage_flush_fault_ephemeral\r\n");
                    }
                } else if self.open_sos.is_persist_retry_awaiting_flush() {
                    self.open_sos.fail_awaiting_flush(now);
                    let attempts = self.open_sos.persist_retry_attempts();
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL OPEN] sos_persist_retry_failed attempt={} exhausted={}",
                        attempts,
                        attempts >= kestrel_node::open_sos::PERSIST_RETRY_MAX_ATTEMPTS
                    );
                }
            }
            return;
        }
        let was_awaiting = self.open_sos.is_persist_retry_awaiting_flush();
        match self
            .open_sos
            .try_persist_retry_step(now, &mut self.storage, |st| st.commit_dual_slot())
        {
            kestrel_node::open_sos::PersistRetryOutcome::Idle => {}
            kestrel_node::open_sos::PersistRetryOutcome::AwaitingFlush => {
                if !was_awaiting {
                    self.console
                        .write_str("[KESTREL OPEN] sos_persist_retry_awaiting_flush\r\n");
                }
            }
            kestrel_node::open_sos::PersistRetryOutcome::Persisted => {
                self.set_headline("SOS ACTIVE");
                self.set_last_msg("SOS PERSISTED");
                self.display_dirty = true;
                self.console
                    .write_str("[KESTREL OPEN] sos_persist_retry_ok\r\n");
                if (self.open_rec_state & OPEN_REC_STATE_AIRED) != 0
                    || self.open_sos.is_using_saved_rec_key()
                {
                    let _ = self.mark_open_rec_used_rotate_pending();
                    self.open_rec_state = (self.open_rec_state & !OPEN_REC_STATE_READY)
                        | OPEN_REC_STATE_INIT_DONE
                        | OPEN_REC_STATE_NEEDS_MINT;
                }
            }
            kestrel_node::open_sos::PersistRetryOutcome::Failed => {
                let attempts = self.open_sos.persist_retry_attempts();
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL OPEN] sos_persist_retry_failed attempt={} exhausted={}",
                    attempts,
                    attempts >= kestrel_node::open_sos::PERSIST_RETRY_MAX_ATTEMPTS
                );
            }
            kestrel_node::open_sos::PersistRetryOutcome::RevertedToEphemeralOnFlushFault => {
                self.set_headline("SOS LIVE (UNSAVED)");
                self.set_last_msg("FLASH FAULT: KEEP POWERED");
                self.display_dirty = true;
                self.console
                    .write_str("[KESTREL OPEN] sos_storage_flush_fault_ephemeral\r\n");
            }
        }
    }

    fn clear_open_sos_state(&mut self) {
        self.open_sos = OpenSosEngine::new();
        self.open_identity = None;
        self.node.set_open_identity(None, 1);
        self.sos_arm = SosArmState::Idle;
        self.sos_activated_ms = 0;
        self.open_compose.reset();
        self.open_inbox.clear();
        self.pending_rescue_hs = None;
        self.rescue_attempt = ActiveRescueAttempt::empty();
        self.open_rec_state = 0;
        self.cancel_rf_target = None;
        self.pre_sos_lora_restore = None;
        self.pre_sos_role = None;
        self.active_sos_max_dwell_ms = 0;
        self.sos_rendezvous_buckets_10ms = [0u16; 13];
        self.sos_rendezvous_bucket_idx = 0;
        self.sos_rendezvous_last_tick_ms = 0;
        self.active_sos_duty_permille = 0;
        self.last_rescue_rehs_ms = 0;
        self.rendezvous_scan_state = RENDEZVOUS_SCAN_INACTIVE;
        self.rendezvous_scan_next_ms = 0;
        self.rendezvous_scan_until_ms = 0;
        self.rendezvous_scan_last_done_ms = 0;
        self.sos_group = SosGroupState::empty();
        self.node.set_sos_protected_peers([None; 2]);
    }

    fn sync_sos_protected_peers(&mut self, now: u64) {
        let mut protected = self.open_sos.dm_window().protected_responder_ids(now);
        // DE-01 PR B: Protect a live rescuer-side session (`ConnectedUnconfirmed` or `Live`)
        // from idle reaping and ordinary-chat eviction after 10 quiet minutes. Cleared on
        // `Left`/`Lost`/cancel/stand-down via `finish_rescuer_teardown`.
        if self.rescue_attempt.active {
            let v_id = self.rescue_attempt.peer_id;
            if self
                .open_inbox
                .find_distress_by_src_id(&v_id)
                .is_some_and(|e| {
                    matches!(
                        e.rescue_state,
                        RescueState::ConnectedUnconfirmed | RescueState::Live
                    )
                })
                && !protected.contains(&Some(v_id))
            {
                if protected[0].is_none() {
                    protected[0] = Some(v_id);
                } else if protected[1].is_none() {
                    protected[1] = Some(v_id);
                } else {
                    let _ = ConsoleWriter(&mut self.console)
                        .write_str("[KESTREL WARN] sos_protected_slots_full\n");
                }
            }
        }
        self.node.set_sos_protected_peers(protected);
    }

    fn purge_sos_emergency_tx_slots(&mut self) {
        for slot in &mut self.tx_queue {
            if slot.used && slot.tx_class.is_sos_any() {
                slot.used = false;
                slot.sos_target = SOS_TARGET_NONE;
                slot.relay_grant = RelayGrant::None;
            }
        }
    }

    /// Returns `Some(resolution)` iff this is an unset LoRa board with an active real (non-drill)
    /// `DISTRESS` incident resolved to a concrete §4.0a rendezvous preset.
    fn active_unset_sos_rf_resolution(&self, now: u64) -> Option<DistressRfResolution> {
        if self.ble_only
            || self.region_configured
            || !self.open_sos.is_distress_active()
            || self.open_sos.persisted_state().incident_is_test
        {
            return None;
        }
        let res = self.current_distress_rf_resolution_readonly(now);
        if matches!(res, DistressRfResolution::BleOnly) {
            None
        } else {
            Some(res)
        }
    }

    /// Returns `Some(resolution)` iff `peer_id` is the active real SOS incident's established
    /// rescue responder on an unset LoRa board with a resolved §4.0a rendezvous preset.
    fn active_unset_sos_rescue_peer(
        &self,
        peer_id: &[u8; 8],
        now: u64,
    ) -> Option<DistressRfResolution> {
        let res = self.active_unset_sos_rf_resolution(now)?;
        if self.open_sos.dm_window().established_responder() == Some(*peer_id)
            && self.node.has_open_rescue_dm_session(peer_id)
        {
            Some(res)
        } else {
            None
        }
    }

    /// Returns the rendezvous `DistressRfResolution` for an active rescue DM with `peer_id`:
    /// - Victim arm (existing): while local SOS is active and `peer_id` is the established
    ///   responder with an installed `OpenRescueResponder` session.
    /// - Rescuer arm (`DE-01 v1.5 §2.3 & §6 #3`): while `region_configured` and `peer_id` has an
    ///   active rescuer inbox entry (`Armed`, `Pending`, `ConnectedUnconfirmed`, or `Live`) so
    ///   Msg1, the first `DM_DATA` in `ConnectedUnconfirmed`, later DMs, and ACKs ALL go out on
    ///   the incident's rendezvous preset.
    fn active_sos_rescue_rf_for_peer(
        &self,
        peer_id: &[u8; 8],
        now: u64,
    ) -> Option<DistressRfResolution> {
        let is_victim_arm = self.open_sos.is_distress_active()
            && self.open_sos.dm_window().established_responder() == Some(*peer_id)
            && self.node.has_open_rescue_dm_session(peer_id);
        let is_rescuer_arm =
            self.region_configured && self.open_inbox.has_active_rescue_rf_for_peer(peer_id);
        if !is_victim_arm && !is_rescuer_arm {
            return None;
        }
        if is_victim_arm && !self.region_configured {
            return self.active_unset_sos_rf_resolution(now);
        }
        let res = self.current_distress_rf_resolution_readonly(now);
        if matches!(res, DistressRfResolution::BleOnly) {
            None
        } else {
            Some(res)
        }
    }

    /// Returns `true` iff this rescuer is currently parked off-home on the SOS rendezvous preset
    /// (`DE-01 v1.5 §2.3` Choice 2 stay).
    #[must_use]
    pub const fn is_rescue_rf_stay_active(&self) -> bool {
        self.rescue_attempt.rf_stay_off_home
    }

    /// Returns `true` iff the radio is currently inside an R-07 Part 2 RX-only off-home
    /// rendezvous listen-scan window.
    #[must_use]
    pub const fn is_rendezvous_scan_active(&self) -> bool {
        self.rendezvous_scan_state != RENDEZVOUS_SCAN_INACTIVE
    }

    /// Current R-07 Part 2 off-home RX-only rendezvous listen-scan timing setting.
    #[must_use]
    pub const fn rendezvous_scan_timing(&self) -> RendezvousScanTiming {
        self.rendezvous_scan_timing
    }

    /// Update the single R-07 Part 2 off-home RX-only rendezvous listen-scan timing setting.
    ///
    /// Passing `window_ms == 0` or `period_ms <= window_ms` disables periodic scanning cleanly.
    pub fn set_rendezvous_scan_timing(&mut self, timing: RendezvousScanTiming) {
        self.rendezvous_scan_timing = timing;
        self.rendezvous_scan_next_ms = 0;
    }

    /// Returns `true` iff this off-home victim is currently staying on the SOS rendezvous preset
    /// under `DE-08 Option B` (`R-07 v2.1 §3.2`).
    #[must_use]
    pub fn is_victim_on_rendezvous_stay(&self) -> bool {
        self.open_sos.is_distress_active() && self.sos_group.is_victim_on_rendezvous_stay()
    }

    /// Returns `true` iff this off-home member is currently in a bounded receive-only R4 targeted
    /// listen on its own region's SOS rendezvous preset (`R-07 v2.1 §3.5`, `M5`).
    #[must_use]
    pub const fn is_r4_targeted_listen_active(&self) -> bool {
        self.sos_group.is_r4_listen_active()
    }

    /// Monotonic count of first-notice group SOS alarms raised on this device (`R-07 v2.1 §6`).
    #[must_use]
    pub const fn sos_group_alarm_count(&self) -> u8 {
        self.sos_group.alarm_count
    }

    /// Returns `true` iff an unexpired verified SOS group notice is currently held for `peer_id`.
    #[must_use]
    pub fn has_sos_group_hold_for(&self, peer_id: &[u8; 8], now: u64) -> bool {
        let now_u32 = now as u32;
        self.sos_group.holds.iter().any(|e| {
            e.is_active()
                && !e.is_tombstone()
                && &e.sender_id == peer_id
                && !wrap_u32_reached(now_u32, e.expiry_ms)
        })
    }

    fn home_differs_from_rendezvous(&self) -> bool {
        if self.ble_only || !self.region_configured {
            return false;
        }
        let p = self.region.sos_rendezvous();
        self.region.frequency_hz != p.frequency_hz
            || self.region.spreading_factor != p.spreading_factor
            || (self.region.bandwidth_khz - p.bandwidth_khz).abs() > 0.1
            || self.region.coding_rate_denom != p.coding_rate_denom
    }

    fn home_lora_cfg(&self) -> LoRaConfig {
        let (tx_pwr, preamble) = self
            .pre_sos_lora_restore
            .unwrap_or((self.lora_cfg.tx_power_dbm, self.lora_cfg.preamble_syms));
        let mut rcfg = self.lora_cfg;
        rcfg.frequency_hz = self.region.frequency_hz;
        rcfg.bandwidth_khz = self.region.bandwidth_khz;
        rcfg.spreading_factor = self.region.spreading_factor;
        rcfg.coding_rate_denom = self.region.coding_rate_denom;
        rcfg.tx_power_dbm = tx_pwr;
        rcfg.preamble_syms = preamble;
        rcfg
    }

    #[inline(never)]
    fn restore_home_lora_cfg(&mut self, now: u64) -> bool {
        if self.ble_only || !self.region_configured {
            return false;
        }
        let rcfg = self.home_lora_cfg();
        if self.apply_lora_cfg(rcfg) {
            self.pre_sos_lora_restore = None;
            true
        } else {
            self.radio_ready = false;
            let now_s = (now / 1_000).min(u64::from(u32::MAX)) as u32;
            self.sos_radio_recovery_next_s = now_s.saturating_add(5);
            self.set_headline("RADIO FAULT");
            self.display_dirty = true;
            false
        }
    }

    #[inline(never)]
    fn exit_rendezvous_scan(&mut self, now: u64) {
        self.rendezvous_scan_state = RENDEZVOUS_SCAN_INACTIVE;
        let _ = self.restore_home_lora_cfg(now);
    }

    #[inline(never)]
    fn poll_rendezvous_scan(&mut self, now: u64) {
        let eligible = self.rendezvous_scan_timing.is_enabled()
            && self.home_differs_from_rendezvous()
            && self.fault_mode.is_none()
            && self.radio_ready
            && !self.rescue_attempt.rf_stay_off_home
            && !self.sos_group.is_r4_listen_active()
            && !self.open_sos.is_distress_active()
            && !self.open_sos.has_pending_cancel();
        if !eligible {
            self.rendezvous_scan_next_ms = 0;
            self.rendezvous_scan_last_done_ms = 0;
            if self.is_rendezvous_scan_active() {
                if !self.rescue_attempt.rf_stay_off_home
                    && !self.sos_group.is_r4_listen_active()
                    && !self.open_sos.is_distress_active()
                    && !self.open_sos.has_pending_cancel()
                    && self.region_configured
                    && !self.ble_only
                    && self.radio_ready
                {
                    self.exit_rendezvous_scan(now);
                } else {
                    self.rendezvous_scan_state = RENDEZVOUS_SCAN_INACTIVE;
                }
            }
            return;
        }
        let w_ms = u64::from(self.rendezvous_scan_timing.window_ms);
        let p_ms = u64::from(self.rendezvous_scan_timing.period_ms);
        if self.is_rendezvous_scan_active() {
            if now >= self.rendezvous_scan_until_ms {
                // Review #2: Never chop an in-flight tail DISTRESS frame on scan exit; defer up
                // to the bounded `RENDEZVOUS_SCAN_RX_DEFER_MAX_MS` (`1.4 s`) ceiling.
                let defer_cap = self
                    .rendezvous_scan_until_ms
                    .saturating_add(RENDEZVOUS_SCAN_RX_DEFER_MAX_MS);
                if now < defer_cap && self.radio.is_rx_active() {
                    return;
                }
                let win_start = self.rendezvous_scan_until_ms.saturating_sub(w_ms);
                self.exit_rendezvous_scan(now);
                self.rendezvous_scan_last_done_ms = now;
                self.rendezvous_scan_next_ms =
                    win_start.saturating_add(p_ms).max(now.saturating_add(1));
            }
            return;
        }
        if self.rendezvous_scan_next_ms == 0 {
            self.rendezvous_scan_next_ms = now.saturating_add(p_ms);
            self.rendezvous_scan_last_done_ms = now;
            return;
        }
        if now >= self.rendezvous_scan_next_ms {
            // Review #1 / v4 & Follow-up #2: Stay on home while awaiting a Noise_IK Msg2
            // (`pending_hs`, capped at `5 s` after `initiated_ms`), while inside the `2.5 s`
            // post-home-TX reply hold-off, or when a home TX is due — UNLESS no scan window has
            // completed for `3 * period_ms` (`66 s` default), in which case force a full
            // `window_ms` scan so busy home traffic can never starve SOS reception indefinitely.
            let starved = now.saturating_sub(self.rendezvous_scan_last_done_ms)
                >= p_ms.saturating_mul(RENDEZVOUS_SCAN_MAX_STARVE_PERIODS);
            let awaiting_reply = self.pending_hs.as_ref().is_some_and(|ph| {
                now.saturating_sub(ph.initiated_ms) < RENDEZVOUS_SCAN_PENDING_HS_HOLDOFF_MS
            }) || (self.last_home_tx_ms > 0
                && now.saturating_sub(self.last_home_tx_ms) < RENDEZVOUS_SCAN_POST_TX_HOLDOFF_MS);
            let home_tx_due = self.tx_queue.iter().any(|s| {
                s.used
                    && !s.tx_class.is_sos_any()
                    && s.sos_target == SOS_TARGET_NONE
                    && now >= s.send_at_ms
            });
            let blocked_by_home = awaiting_reply || home_tx_due;
            if blocked_by_home && !starved {
                self.rendezvous_scan_next_ms = now;
                return;
            }
            // Review #2/#2b: Never chop an in-flight home frame on scan entry (bounded `1.4 s`
            // cap measured from the later of `rendezvous_scan_next_ms` and any post-TX/Msg1
            // hold-off end so sparse ticks still honor the guard without starving scan entry).
            let tx_hold_end = if self.last_home_tx_ms > 0 {
                self.last_home_tx_ms
                    .saturating_add(RENDEZVOUS_SCAN_POST_TX_HOLDOFF_MS)
            } else {
                0
            };
            let hs_hold_end = self.pending_hs.as_ref().map_or(0, |ph| {
                ph.initiated_ms
                    .saturating_add(RENDEZVOUS_SCAN_PENDING_HS_HOLDOFF_MS)
            });
            let entry_defer_cap = self
                .rendezvous_scan_next_ms
                .max(tx_hold_end)
                .max(hs_hold_end)
                .saturating_add(RENDEZVOUS_SCAN_RX_DEFER_MAX_MS);
            if !(starved && blocked_by_home) && now < entry_defer_cap && self.radio.is_rx_active() {
                return;
            }
            let preset = self.region.sos_rendezvous();
            let home_drive = self
                .pre_sos_lora_restore
                .map_or(self.lora_cfg.tx_power_dbm, |(p, _)| p);
            if self.ensure_sos_rendezvous_configured_capped_drive(preset, Some(home_drive)) {
                self.rendezvous_scan_state = if starved && blocked_by_home {
                    RENDEZVOUS_SCAN_FORCED
                } else {
                    RENDEZVOUS_SCAN_ACTIVE
                };
                self.rendezvous_scan_until_ms = now.saturating_add(w_ms);
                self.rendezvous_scan_next_ms = now.saturating_add(p_ms);
            }
        }
    }

    #[inline(never)]
    fn enter_r4_targeted_listen(&mut self, entry_idx: usize, now: u64) -> bool {
        if !self.home_differs_from_rendezvous()
            || self.ble_only
            || !self.region_configured
            || !self.radio_ready
            || self.open_sos.is_distress_active()
            || self.rescue_attempt.rf_stay_off_home
            || self.sos_group.is_r4_listen_active()
        {
            return false;
        }
        let now_s = ((now / 1_000) & 0xFFFF) as u16;
        let Some(entry) = self.sos_group.holds.get_mut(entry_idx) else {
            return false;
        };
        if !entry.is_active() || entry.is_tombstone() {
            return false;
        }
        let elapsed_s = now_s.wrapping_sub(entry.listen_hour_start_s);
        let listens = if entry.listens_in_hour() == 0 || elapsed_s >= 3_600 {
            entry.listen_hour_start_s = now_s;
            0
        } else {
            entry.listens_in_hour()
        };
        if listens >= SOS_GROUP_R4_MAX_LISTENS_PER_HOUR {
            return false;
        }
        entry.set_listens_in_hour(listens.saturating_add(1));

        // M5: Receiver derives the rendezvous preset from its OWN region, never from the notice,
        // and tunes strictly receive-only without boosting operator TX power.
        let preset = self.region.sos_rendezvous();
        if self.pre_sos_lora_restore.is_none() {
            self.pre_sos_lora_restore =
                Some((self.lora_cfg.tx_power_dbm, self.lora_cfg.preamble_syms));
        }
        let mut rcfg = self.lora_cfg;
        rcfg.frequency_hz = preset.frequency_hz;
        rcfg.bandwidth_khz = preset.bandwidth_khz;
        rcfg.spreading_factor = preset.spreading_factor;
        rcfg.coding_rate_denom = preset.coding_rate_denom;
        rcfg.preamble_syms = preset.preamble_syms;
        if self.apply_lora_cfg(rcfg) {
            self.sos_group.r4_entry_idx = entry_idx as u8;
            self.sos_group.r4_until_ms = (now as u32).wrapping_add(SOS_GROUP_R4_LISTEN_MS);
            true
        } else {
            self.radio_ready = false;
            let rec_s = (now / 1_000).min(u64::from(u32::MAX)) as u32;
            self.sos_radio_recovery_next_s = rec_s.saturating_add(5);
            self.set_headline("RADIO FAULT");
            self.display_dirty = true;
            false
        }
    }

    #[inline(never)]
    fn exit_r4_targeted_listen(&mut self, now: u64) {
        if !self.sos_group.is_r4_listen_active() {
            return;
        }
        self.sos_group.r4_entry_idx = SOS_GROUP_R4_NONE;
        if !self.rescue_attempt.rf_stay_off_home && !self.open_sos.is_distress_active() {
            let _ = self.restore_home_lora_cfg(now);
        }
    }

    #[inline(never)]
    fn send_sos_group_notice_to_mask(&mut self, kind: SosGroupNoticeKind, now: u64) -> bool {
        let mask = self.sos_group.group_mask();
        let inc_id = self.sos_group.active_incident_id;
        if mask == 0 || inc_id == [0u8; 8] || self.ble_only || !self.region_configured {
            return false;
        }
        let Some(open_pub) = self.open_identity.as_ref().map(|id| *id.open_pub()) else {
            return false;
        };
        self.sos_group.seq = self.sos_group.seq.saturating_add(1);
        let secs = now
            .saturating_sub(self.sos_activated_ms)
            .min(u64::from(u32::MAX) * 1_000)
            / 1_000;
        let position = self
            .current_open_position(now)
            .map(|p| (p.lat_e7, p.lon_e7));
        let notice = SosGroupNotice {
            kind,
            incident_id: inc_id,
            open_pub,
            seq: self.sos_group.seq,
            secs_since_activation: secs as u32,
            expiry_secs: DEFAULT_SOS_GROUP_NOTICE_EXPIRY_SECS,
            off_home: self.sos_group.is_off_home(),
            position,
        };
        let mut cbor = [0u8; MAX_SOS_GROUP_NOTICE_CBOR_LEN];
        let Ok(cbor_len) = notice.encode_cbor(&mut cbor) else {
            return false;
        };
        let payload = cbor.get(..cbor_len).unwrap_or(&[]);
        let mut any_queued = false;
        let mut frame = [0u8; LORA_MAX_FRAME_LEN];
        for g_idx in 0..2usize {
            if (mask & (1u8 << g_idx)) == 0 {
                continue;
            }
            let eligible = self.node.group(g_idx).is_some_and(|g| {
                g.mode() == GroupMode::SignedSenderKeys && g.group_id() != &BENCH_GROUP_ID
            });
            if !eligible {
                continue;
            }
            if let Ok(n) = self.node.send_group(g_idx, payload, 3, false, &mut frame) {
                if let Some(f) = frame.get(..n) {
                    let tag = match kind {
                        SosGroupNoticeKind::Notice => "GROUP_SOS",
                        SosGroupNoticeKind::Heartbeat => "GROUP_SOS_HB",
                        SosGroupNoticeKind::StandDown => "GROUP_SOS_SD",
                    };
                    if self.enqueue_tx(f, now, tag) {
                        any_queued = true;
                    }
                }
            }
        }
        any_queued
    }

    #[inline(never)]
    fn on_sos_group_activated(&mut self, inc_id: [u8; 8], is_test: bool, now: u64) {
        self.sos_group.r4_entry_idx = SOS_GROUP_R4_NONE;
        self.sos_group.r4_pending_idx = SOS_GROUP_R4_NONE;
        if is_test || self.ble_only || !self.region_configured {
            self.sos_group.phase = SOS_GROUP_PHASE_IDLE;
            self.sos_group.set_group_mask(0);
            self.sos_group.set_off_home(false);
            return;
        }
        // R-07 v2.1 §3.1 & §4 need 1: up to 2 private Mode A groups; NEVER Mode B or public
        // `BENCH_GROUP_ID`.
        let mut mask = 0u8;
        for g_idx in 0..2usize {
            if self.node.group(g_idx).is_some_and(|g| {
                g.mode() == GroupMode::SignedSenderKeys && g.group_id() != &BENCH_GROUP_ID
            }) {
                mask |= 1u8 << g_idx;
            }
        }
        let off_home = self.home_differs_from_rendezvous();
        let now_u32 = now as u32;
        self.sos_group.active_incident_id = inc_id;
        self.sos_group.seq = 0;
        self.sos_group.hb_index = 0;
        self.sos_group.set_stand_down_left(0);
        self.sos_group.set_group_mask(mask);
        self.sos_group.set_off_home(off_home);
        self.sos_group.packed_ctrl &= !(1 << 7); // clear has_rescue_rx
        if mask != 0 {
            self.sos_group.phase = SOS_GROUP_PHASE_ANNOUNCING;
            self.sos_group.set_tries_left(2);
            self.sos_group.deadline_ms = now_u32.wrapping_add(SOS_GROUP_ANNOUNCE_CAP_MS);
            self.sos_group.next_try_ms = now_u32;
        } else if off_home {
            self.sos_group.phase = SOS_GROUP_PHASE_ON_RENDEZVOUS;
            self.sos_group.set_tries_left(0);
            self.sos_group.deadline_ms = now_u32.wrapping_add(SOS_GROUP_HB_FIRST_MS);
        } else {
            self.sos_group.phase = SOS_GROUP_PHASE_IDLE;
            self.sos_group.set_tries_left(0);
        }
    }

    #[inline(never)]
    fn on_sos_group_cancelled(&mut self, now: u64) {
        for slot in &mut self.tx_queue {
            if slot.used && matches!(slot.tag, "GROUP_SOS" | "GROUP_SOS_HB") {
                *slot = PendingTx::empty();
            }
        }
        if self.sos_group.is_off_home() {
            let _ = self.restore_home_lora_cfg(now);
        }
        let mask = self.sos_group.group_mask();
        let inc_id = self.sos_group.active_incident_id;
        if mask != 0 && inc_id != [0u8; 8] && !self.ble_only && self.region_configured {
            let _ = self.send_sos_group_notice_to_mask(SosGroupNoticeKind::StandDown, now);
            self.sos_group.phase = SOS_GROUP_PHASE_STAND_DOWN;
            self.sos_group.set_stand_down_left(2);
            let iv = SosGroupState::next_hb_interval_ms(self.sos_group.hb_index);
            self.sos_group.deadline_ms = (now as u32).wrapping_add(iv);
        } else {
            self.sos_group.phase = SOS_GROUP_PHASE_IDLE;
            self.sos_group.set_stand_down_left(0);
        }
    }

    #[inline(never)]
    fn poll_sos_group(&mut self, now: u64) {
        let now_u32 = now as u32;
        // 1. Expire member hold entries & tombstones using wrap-safe u32 comparisons (R-07 v2.1 §8).
        for idx in 0..SOS_GROUP_MAX_HOLD_ENTRIES {
            let expired_sender = self.sos_group.holds.get(idx).and_then(|e| {
                if (e.is_active() || e.is_tombstone()) && wrap_u32_reached(now_u32, e.expiry_ms) {
                    Some((e.sender_id, e.is_active() && !e.is_tombstone()))
                } else {
                    None
                }
            });
            if let Some((sender_id, was_active)) = expired_sender {
                if let Some(slot) = self.sos_group.holds.get_mut(idx) {
                    *slot = SosGroupHoldEntry::empty();
                }
                if self.sos_group.r4_entry_idx == idx as u8 {
                    self.exit_r4_targeted_listen(now);
                }
                if self.sos_group.r4_pending_idx == idx as u8 {
                    self.sos_group.r4_pending_idx = SOS_GROUP_R4_NONE;
                }
                if was_active {
                    let _ = self.node.release_all_held_dms_for_peer(&sender_id, now);
                }
            }
        }

        // 2. Member R4 targeted listen lifecycle (receive-only, <= 302 s, <= 3/h per incident).
        if self.sos_group.is_r4_listen_active() {
            if self.rescue_attempt.rf_stay_off_home
                || self.open_sos.is_distress_active()
                || !self.region_configured
                || self.ble_only
            {
                self.sos_group.r4_entry_idx = SOS_GROUP_R4_NONE;
            } else if wrap_u32_reached(now_u32, self.sos_group.r4_until_ms) {
                self.exit_r4_targeted_listen(now);
            }
        } else if self.sos_group.r4_pending_idx != SOS_GROUP_R4_NONE {
            let pass_pending = self
                .tx_queue
                .iter()
                .any(|s| s.used && matches!(s.tag, "GROUP_SOS_PASS" | "RELAY_LOCAL"));
            if !pass_pending {
                let idx = usize::from(self.sos_group.r4_pending_idx);
                self.sos_group.r4_pending_idx = SOS_GROUP_R4_NONE;
                let _ = self.enter_r4_targeted_listen(idx, now);
            }
        }

        // 3. Victim announce / DE-08 Option B stay / heartbeat / stand-down state machine.
        match self.sos_group.phase {
            SOS_GROUP_PHASE_ANNOUNCING => {
                if !self.open_sos.is_distress_active() {
                    self.sos_group.phase = SOS_GROUP_PHASE_IDLE;
                    return;
                }
                if wrap_u32_reached(now_u32, self.sos_group.deadline_ms) {
                    for slot in &mut self.tx_queue {
                        if slot.used && slot.tag == "GROUP_SOS" {
                            *slot = PendingTx::empty();
                        }
                    }
                    self.sos_group.set_tries_left(0);
                    self.sos_group.phase = SOS_GROUP_PHASE_ON_RENDEZVOUS;
                    self.sos_group.deadline_ms = now_u32.wrapping_add(SOS_GROUP_HB_FIRST_MS);
                    if self.sos_group.is_off_home() {
                        let preset = self.region.sos_rendezvous();
                        let _ = self.ensure_sos_rendezvous_configured(preset);
                    }
                } else if self.sos_group.tries_left() > 0
                    && wrap_u32_reached(now_u32, self.sos_group.next_try_ms)
                {
                    let _ = self.send_sos_group_notice_to_mask(SosGroupNoticeKind::Notice, now);
                    let rem = self.sos_group.tries_left().saturating_sub(1);
                    self.sos_group.set_tries_left(rem);
                    self.sos_group.next_try_ms =
                        now_u32.wrapping_add(SOS_GROUP_ANNOUNCE_RETRY_GAP_MS);
                } else if self.sos_group.tries_left() == 0
                    && !self.tx_queue.iter().any(|s| s.used && s.tag == "GROUP_SOS")
                {
                    self.sos_group.phase = SOS_GROUP_PHASE_ON_RENDEZVOUS;
                    self.sos_group.deadline_ms = now_u32.wrapping_add(SOS_GROUP_HB_FIRST_MS);
                    if self.sos_group.is_off_home() {
                        let preset = self.region.sos_rendezvous();
                        let _ = self.ensure_sos_rendezvous_configured(preset);
                    }
                }
            }
            SOS_GROUP_PHASE_ON_RENDEZVOUS => {
                if !self.open_sos.is_distress_active() {
                    self.sos_group.phase = SOS_GROUP_PHASE_IDLE;
                    return;
                }
                if self.sos_group.group_mask() != 0
                    && wrap_u32_reached(now_u32, self.sos_group.deadline_ms)
                {
                    // R-07 v2.1 §3.3 rescue-yield: never leave an active rescuer mid-conversation.
                    let rescue_live = self.open_sos.dm_window().established_responder().is_some();
                    let recent_rescue = self.sos_group.has_rescue_rx()
                        && now_u32.wrapping_sub(self.sos_group.last_rescue_rx_ms)
                            < SOS_GROUP_RESCUE_YIELD_MS;
                    if rescue_live || recent_rescue {
                        self.sos_group.deadline_ms =
                            now_u32.wrapping_add(SOS_GROUP_RESCUE_YIELD_MS);
                    } else if self.sos_group.is_off_home() {
                        if self.radio_ready && self.restore_home_lora_cfg(now) {
                            let _ = self
                                .send_sos_group_notice_to_mask(SosGroupNoticeKind::Heartbeat, now);
                            self.sos_group.phase = SOS_GROUP_PHASE_HB_LISTEN;
                            self.sos_group.deadline_ms =
                                now_u32.wrapping_add(SOS_GROUP_HB_LISTEN_MS);
                        }
                    } else {
                        let _ =
                            self.send_sos_group_notice_to_mask(SosGroupNoticeKind::Heartbeat, now);
                        self.sos_group.hb_index = self.sos_group.hb_index.saturating_add(1);
                        let iv = SosGroupState::next_hb_interval_ms(self.sos_group.hb_index);
                        self.sos_group.deadline_ms = now_u32.wrapping_add(iv);
                    }
                }
            }
            SOS_GROUP_PHASE_HB_LISTEN => {
                if !self.open_sos.is_distress_active() {
                    self.sos_group.phase = SOS_GROUP_PHASE_IDLE;
                    return;
                }
                if wrap_u32_reached(now_u32, self.sos_group.deadline_ms) {
                    if self.radio_ready {
                        let preset = self.region.sos_rendezvous();
                        let _ = self.ensure_sos_rendezvous_configured(preset);
                    }
                    self.sos_group.hb_index = self.sos_group.hb_index.saturating_add(1);
                    let iv = SosGroupState::next_hb_interval_ms(self.sos_group.hb_index);
                    self.sos_group.phase = SOS_GROUP_PHASE_ON_RENDEZVOUS;
                    self.sos_group.deadline_ms = now_u32.wrapping_add(iv);
                }
            }
            SOS_GROUP_PHASE_STAND_DOWN => {
                if self.open_sos.is_distress_active() {
                    return;
                }
                if self.sos_group.stand_down_left() > 0
                    && wrap_u32_reached(now_u32, self.sos_group.deadline_ms)
                {
                    let _ = self.send_sos_group_notice_to_mask(SosGroupNoticeKind::StandDown, now);
                    let rem = self.sos_group.stand_down_left().saturating_sub(1);
                    self.sos_group.set_stand_down_left(rem);
                    if rem == 0 {
                        self.sos_group.phase = SOS_GROUP_PHASE_IDLE;
                    } else {
                        let iv = SosGroupState::next_hb_interval_ms(self.sos_group.hb_index);
                        self.sos_group.deadline_ms = now_u32.wrapping_add(iv);
                    }
                }
            }
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    fn handle_sos_group_notice_rx(
        &mut self,
        group_idx: usize,
        src_id: [u8; 8],
        src_str: &str,
        notice: SosGroupNotice,
        raw_frame: &[u8],
        hop_limit: u8,
        already_relayed: bool,
        via_ble: bool,
        now: u64,
    ) {
        let Ok(open_src_id) = notice.open_src_id() else {
            return;
        };
        let now_u32 = now as u32;
        // R-07 v2.1 §4 / §11 item 5: refuse already-expired Notice/Heartbeat frames and bound
        // hold lifetime to 24 h (86,400 s) so a buggy/malicious notice cannot pin a slot forever.
        if notice.expiry_secs == 0 {
            return;
        }
        let clamped_expiry_s = notice.expiry_secs.min(86_400);
        let remaining_s = if notice.kind == SosGroupNoticeKind::StandDown {
            clamped_expiry_s
        } else {
            let rem = notice
                .expiry_secs
                .saturating_sub(notice.secs_since_activation);
            if rem == 0 {
                return;
            }
            rem.min(86_400)
        };
        let expiry_ms = now_u32.wrapping_add(remaining_s.saturating_mul(1_000));

        if notice.kind == SosGroupNoticeKind::StandDown {
            // §4 needs 2 & 3: act on StandDown ONLY if signed by victim X (`src_id == sender_id`)
            // and bound to the exact incident currently held (across all shared private groups);
            // convert to tombstone for expiry.
            let mut matched = false;
            for idx in 0..SOS_GROUP_MAX_HOLD_ENTRIES {
                let hit = self.sos_group.holds.get_mut(idx).is_some_and(|e| {
                    if e.is_active()
                        && !e.is_tombstone()
                        && e.sender_id == src_id
                        && e.incident_id == notice.incident_id
                    {
                        e.flags = (e.flags & !HOLD_FLAG_ACTIVE) | HOLD_FLAG_TOMBSTONE;
                        e.expiry_ms = expiry_ms;
                        true
                    } else {
                        false
                    }
                });
                if hit {
                    matched = true;
                    if self.sos_group.r4_entry_idx == idx as u8 {
                        self.exit_r4_targeted_listen(now);
                    }
                    if self.sos_group.r4_pending_idx == idx as u8 {
                        self.sos_group.r4_pending_idx = SOS_GROUP_R4_NONE;
                    }
                }
            }
            if matched {
                let _ = self.node.release_all_held_dms_for_peer(&src_id, now);
                self.set_headline("GROUP SOS CLEAR");
                self.set_last_msg(src_str);
                self.display_dirty = true;
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL GROUP_SOS] stand_down from={} grp={}",
                    src_str,
                    group_idx
                );
            }
            return;
        }

        // Reject replayed Notice/Heartbeat for an already-tombstoned incident across all shared
        // private groups (M6 / §4 need 3).
        if self.sos_group.holds.iter().any(|e| {
            e.is_tombstone()
                && e.sender_id == src_id
                && e.incident_id == notice.incident_id
                && !wrap_u32_reached(now_u32, e.expiry_ms)
        }) {
            return;
        }

        // M6: One live slot per victim `sender_id` across all shared private groups, bounded to 2
        // entries so two shared groups with the same victim never double-consume hold slots.
        let slot_idx = self
            .sos_group
            .holds
            .iter()
            .position(|e| e.is_active() && e.sender_id == src_id)
            .or_else(|| {
                self.sos_group
                    .holds
                    .iter()
                    .position(|e| !e.is_active() && !e.is_tombstone())
            })
            .or_else(|| self.sos_group.holds.iter().position(|e| e.is_tombstone()))
            .unwrap_or(0);

        let hb_seq6 = (notice.seq & 0x3F) as u8;
        let (is_new_incident, needs_reshare, is_dup_hb) =
            if let Some(e) = self.sos_group.holds.get_mut(slot_idx) {
                let same_inc = e.is_active()
                    && !e.is_tombstone()
                    && e.sender_id == src_id
                    && e.incident_id == notice.incident_id;
                if same_inc {
                    e.open_src_id = open_src_id;
                    e.expiry_ms = expiry_ms;
                    if notice.off_home {
                        e.flags |= HOLD_FLAG_OFF_HOME;
                    } else {
                        e.flags &= !HOLD_FLAG_OFF_HOME;
                    }
                    let dup_hb = notice.kind == SosGroupNoticeKind::Heartbeat
                        && e.has_hb_seen()
                        && e.last_hb_seq6() == hb_seq6;
                    if notice.kind == SosGroupNoticeKind::Heartbeat && !dup_hb {
                        e.set_hb_seq6(hb_seq6);
                    }
                    (false, false, dup_hb)
                } else {
                    let mut fl = HOLD_FLAG_ACTIVE | HOLD_FLAG_ALARMED;
                    if notice.off_home {
                        fl |= HOLD_FLAG_OFF_HOME;
                    }
                    let reshare = !already_relayed
                        && !via_ble
                        && !self.ble_only
                        && self.region_configured
                        && !self.open_sos.is_leaf_forced()
                        && !self.open_sos.is_distress_active()
                        && hop_limit > 0;
                    if reshare || already_relayed {
                        fl |= HOLD_FLAG_RESHARED;
                    }
                    let listens_and_hb_seq = if notice.kind == SosGroupNoticeKind::Heartbeat {
                        fl |= HOLD_FLAG_HB_SEEN;
                        hb_seq6 << 2
                    } else {
                        0
                    };
                    *e = SosGroupHoldEntry {
                        sender_id: src_id,
                        incident_id: notice.incident_id,
                        open_src_id,
                        expiry_ms,
                        listen_hour_start_s: ((now / 1_000) & 0xFFFF) as u16,
                        flags: fl,
                        listens_and_hb_seq,
                    };
                    (true, reshare, false)
                }
            } else {
                return;
            };

        // R-07 v2.1 §6 alarm rule: first verified notice/heartbeat for an incident sounds;
        // subsequent heartbeats for the same incident update silently.
        if is_new_incident {
            self.sos_group.alarm_count = self.sos_group.alarm_count.saturating_add(1);
            self.set_headline("GROUP SOS");
            self.set_last_msg(src_str);
            self.display_dirty = true;
        }
        let _ = writeln!(
            ConsoleWriter(&mut self.console),
            "[KESTREL GROUP_SOS] kind={} from={} grp={} off_home={} alarm={}",
            notice.kind as u8,
            src_str,
            group_idx,
            notice.off_home,
            is_new_incident
        );

        // R-07 v2.1 §3.1 member pass-on once: preserve victim's Ed25519 signature by forwarding the
        // raw Mode A frame with `hop_limit - 1` and our 16-bit `relay_id` when KestrelNode did not
        // already queue a relay. Queue under `TxClass::Relay` (respecting the 70% relay budget and
        // never eating the 30% local reserve) with 200–900 ms random CSMA jitter to clear the ACK
        // quiet gap and avoid synchronous collisions among sibling Leaf members.
        if needs_reshare && raw_frame.len() <= LORA_MAX_FRAME_LEN && !raw_frame.is_empty() {
            let mut fwd = [0u8; LORA_MAX_FRAME_LEN];
            if let Some(dst) = fwd.get_mut(..raw_frame.len()) {
                dst.copy_from_slice(raw_frame);
                let new_hl = hop_limit.saturating_sub(1);
                if let Some(b0) = dst.first_mut() {
                    *b0 = (*b0 & 0xF0) | (new_hl & 0x0F);
                }
                if let Some(rel) = dst.get_mut(4..6) {
                    let h = kestrel_core::wire::node_handle(self.node.identity().node_id())
                        .to_le_bytes();
                    rel.copy_from_slice(&h);
                }
                let mut jb = [0u8; 2];
                let jitter_ms = if self.rng.fill_bytes(&mut jb).is_ok() {
                    200 + u64::from(u16::from_le_bytes(jb) % 700)
                } else {
                    450
                };
                let _ = self.enqueue_tx_class(
                    dst,
                    now.saturating_add(jitter_ms),
                    "GROUP_SOS_PASS",
                    TxClass::Relay,
                );
            }
        }

        // R-07 v2.2 §5.5 & v2.3 §1–2: On verified Heartbeat from an off-home victim, release at
        // most ONE held ordinary DM per heartbeat window (`!is_dup_hb`) with 0–2 s random jitter
        // inside the victim's 10 s listen.
        if notice.kind == SosGroupNoticeKind::Heartbeat && notice.off_home && !is_dup_hb {
            let mut rb = [0u8; 2];
            let jitter = if self.rng.fill_bytes(&mut rb).is_ok() {
                u64::from(u16::from_le_bytes(rb) % 2_000)
            } else {
                500
            };
            let _ = self
                .node
                .release_one_held_dm_for_heartbeat(&src_id, now.saturating_add(jitter));
        }

        // R-07 v2.1 §3.5 R4 targeted listen: off-home member tunes receive-only to its own
        // region's rendezvous for up to 302 s (max 3 listens/incident/hour), letting any pass-on
        // drain on home first. Skip duplicate Notice/Heartbeat copies from a second shared group.
        if (is_new_incident || (notice.kind == SosGroupNoticeKind::Heartbeat && !is_dup_hb))
            && self.home_differs_from_rendezvous()
            && !self.open_sos.is_distress_active()
            && !self.rescue_attempt.rf_stay_off_home
            && !self.sos_group.is_r4_listen_active()
        {
            self.sos_group.r4_pending_idx = slot_idx as u8;
        }
    }

    #[inline(never)]
    fn on_sos_group_distress_rx(&mut self, open_src_id: [u8; 8], incident_id: [u8; 8], now: u64) {
        // M3 match gate: stop R4 targeted listen immediately on first verified DISTRESS matching
        // `(open_pub -> open_src_id, incident_id)`.
        if self.sos_group.is_r4_listen_active() {
            let idx = usize::from(self.sos_group.r4_entry_idx);
            let matched = self.sos_group.holds.get(idx).is_some_and(|e| {
                e.is_active()
                    && !e.is_tombstone()
                    && e.open_src_id == open_src_id
                    && e.incident_id == incident_id
            });
            if matched {
                self.exit_r4_targeted_listen(now);
            }
        }
    }

    #[inline(never)]
    fn on_sos_group_distress_cancel_rx(
        &mut self,
        open_src_id: [u8; 8],
        incident_id: [u8; 8],
        now: u64,
    ) {
        // M4 & §5.5 rule 4: verified DISTRESS_CANCEL from the victim's open key tombstones any
        // matching group hold, ends R4 listen, and releases all heartbeat-held DMs immediately.
        for idx in 0..SOS_GROUP_MAX_HOLD_ENTRIES {
            let matched_sender = self.sos_group.holds.get_mut(idx).and_then(|e| {
                if e.is_active()
                    && !e.is_tombstone()
                    && e.open_src_id == open_src_id
                    && e.incident_id == incident_id
                {
                    e.flags = (e.flags & !HOLD_FLAG_ACTIVE) | HOLD_FLAG_TOMBSTONE;
                    Some(e.sender_id)
                } else {
                    None
                }
            });
            if let Some(sender_id) = matched_sender {
                if self.sos_group.r4_entry_idx == idx as u8 {
                    self.exit_r4_targeted_listen(now);
                }
                if self.sos_group.r4_pending_idx == idx as u8 {
                    self.sos_group.r4_pending_idx = SOS_GROUP_R4_NONE;
                }
                let _ = self.node.release_all_held_dms_for_peer(&sender_id, now);
            }
        }
    }

    /// Returns `true` when the radio is currently tuned to the incident's SOS rendezvous preset
    /// (always `true` when configured home == rendezvous, or while parked on rendezvous).
    fn is_radio_on_sos_rendezvous(&self, now: u64) -> bool {
        if self.ble_only {
            return false;
        }
        let preset_opt = match self.current_distress_rf_resolution_readonly(now) {
            DistressRfResolution::RegionRendezvous { preset, .. }
            | DistressRfResolution::CrossBandNativeFallback { preset, .. } => Some(preset),
            DistressRfResolution::BleOnly => None,
        };
        let Some(preset) = preset_opt else {
            return false;
        };
        self.lora_cfg.frequency_hz == preset.frequency_hz
            && self.lora_cfg.spreading_factor == preset.spreading_factor
            && (self.lora_cfg.bandwidth_khz - preset.bandwidth_khz).abs() <= 0.1
    }

    fn random_rescuer_msg1_jitter_ms(&mut self) -> u64 {
        let span = RESCUER_MSG1_JITTER_MAX_MS.saturating_sub(RESCUER_MSG1_JITTER_MIN_MS) + 1;
        let mut rb = [0u8; 2];
        let off = if self.rng.fill_bytes(&mut rb).is_ok() {
            u64::from(u16::from_le_bytes(rb)) % span
        } else {
            1_000 % span
        };
        RESCUER_MSG1_JITTER_MIN_MS.saturating_add(off)
    }

    /// Operator explicit confirmation to contact a cached victim (`Offerable -> Armed`, or
    /// re-arm from `Lost` after the `300 s` cooldown expires, `DE-01 v1.5 §2.2 & §2.3`).
    ///
    /// Never sends Msg1 synchronously on `Armed`; schedules Msg1 after a jittered `[0.5 s, 5 s]`
    /// delay anchored to the verified direct reception (`last_direct_rx_ms`), and retunes once to
    /// the incident's rendezvous preset (staying until `Left` or `Lost`) when home != rendezvous.
    #[inline(never)]
    fn handle_companion_rescue_cmd(
        &mut self,
        cmd: &str,
        arg: &str,
        now: u64,
        reply_buf: &mut FixedStr<COMPANION_REPLY_BUF_LEN>,
    ) {
        let trimmed = arg.trim();
        let parse_peer = || {
            let mut pid = [0u8; 8];
            (decode_hex(trimmed, &mut pid) == Some(8)).then_some(pid)
        };
        let msg = match cmd {
            "rescue_status" => {
                if self.rescue_attempt.active {
                    let mut ph = [0u8; 16];
                    encode_hex_8(&self.rescue_attempt.peer_id, &mut ph);
                    let ps = core::str::from_utf8(&ph).unwrap_or("?");
                    let (st, att) = self
                        .open_inbox
                        .find_distress_by_src_id(&self.rescue_attempt.peer_id)
                        .map_or(("none", 0), |e| {
                            (e.rescue_state.as_str(), e.rescue_attempts)
                        });
                    let _ = write!(
                        reply_buf,
                        "ok rescue active=1 peer={} state={} attempts={} stay={}",
                        ps,
                        st,
                        att,
                        u8::from(self.rescue_attempt.rf_stay_off_home)
                    );
                    return;
                } else if let Some(off) = self.open_inbox.latest_offerable() {
                    let mut ph = [0u8; 16];
                    encode_hex_8(&off.src_id, &mut ph);
                    let ps = core::str::from_utf8(&ph).unwrap_or("?");
                    let _ = write!(reply_buf, "ok rescue active=0 offerable={} stay=0", ps);
                    return;
                } else {
                    "ok rescue active=0 offerable=none stay=0"
                }
            }
            "rescue_confirm" => {
                let target = if trimmed.is_empty() {
                    self.open_inbox.latest_offerable().map(|e| e.src_id)
                } else {
                    parse_peer()
                };
                match target {
                    Some(pid) if self.confirm_rescue_contact(pid, now) => "ok rescue_armed",
                    Some(_) => "err rescue_confirm_rejected",
                    None => "err rescue_not_found",
                }
            }
            _ => {
                let target = if trimmed.is_empty() {
                    self.rescue_attempt
                        .active
                        .then_some(self.rescue_attempt.peer_id)
                } else {
                    parse_peer()
                };
                if target.is_some_and(|pid| self.leave_rescue(pid, now)) {
                    "ok rescue_left"
                } else {
                    "err no_active_rescue"
                }
            }
        };
        let _ = reply_buf.write_str(msg);
    }

    #[inline(never)]
    fn notify_rescue(&mut self, headline: &str, tag: &str) {
        self.set_headline(headline);
        self.display_dirty = true;
        let mut w = ConsoleWriter(&mut self.console);
        let _ = w.write_str("[KESTREL OPEN_RESCUE] ");
        let _ = w.write_str(tag);
        let _ = w.write_str("\n");
    }

    #[inline(never)]
    fn apply_lora_cfg(&mut self, rcfg: LoRaConfig) -> bool {
        if self.radio.configure(&rcfg).is_ok() {
            self.lora_cfg = rcfg;
            self.radio_ready = true;
            self.node.set_lora_airtime_params(LoRaAirtimeParams {
                sf: rcfg.spreading_factor,
                bw_khz: rcfg.bandwidth_khz,
                cr_denom: rcfg.coding_rate_denom,
                preamble_syms: rcfg.preamble_syms,
            });
            true
        } else {
            false
        }
    }

    #[inline(never)]
    fn retry_or_lose_unconfirmed_first_dm(&mut self, peer_id: [u8; 8], now: u64) {
        let first_sent = if self.rescue_attempt.active && self.rescue_attempt.peer_id == peer_id {
            self.rescue_attempt.first_dm_sent_ms
        } else {
            0
        };
        if first_sent == 0 || now.saturating_sub(first_sent) >= RESCUER_FIRST_DM_FLOOR_MS {
            self.mark_rescuer_lost(peer_id, now, "NO ANSWER / OTHER SAR");
        } else {
            let _ = self.send_rescuer_first_dm(peer_id, now);
            self.rescue_attempt.next_msg1_ms = now.saturating_add(5_000);
        }
    }

    #[inline(never)]
    pub fn confirm_rescue_contact(&mut self, victim_open_src_id: [u8; 8], now: u64) -> bool {
        if self.fault_mode.is_some() || !self.region_configured {
            return false;
        }
        let res = self.current_distress_rf_resolution_readonly(now);
        let preset_opt = match res {
            DistressRfResolution::RegionRendezvous { preset, .. }
            | DistressRfResolution::CrossBandNativeFallback { preset, .. } => Some(preset),
            DistressRfResolution::BleOnly => None,
        };
        if !self.ble_only && preset_opt.is_none() {
            return false;
        }
        let Some(last_direct_ms) = self
            .open_inbox
            .find_distress_by_src_id(&victim_open_src_id)
            .and_then(|e| {
                (!e.cancelled
                    && !e.is_expired(now)
                    && e.has_pub_key
                    && e.has_x25519
                    && e.direct_rx_count > 0
                    && e.last_direct_rx_ms > 0
                    && (e.rescue_state == RescueState::Offerable
                        || (e.rescue_state == RescueState::Lost && !e.is_on_cooldown(now))))
                .then_some(e.last_direct_rx_ms)
            })
        else {
            return false;
        };
        // DE-01 v1.5 §2.5: Pre-flight session-table check before arming / airing Msg1 so a full
        // table never silently evicts an owner chat or wastes a victim pending slot.
        if !self
            .node
            .can_install_open_rescue_initiator_session(&victim_open_src_id, now)
        {
            self.notify_rescue("RESCUE TABLE FULL", "table_full");
            return false;
        }
        if self.rescue_attempt.active && self.rescue_attempt.peer_id != victim_open_src_id {
            // DE-01 v1.5 §2.4 & PR #60 F2: Capacity one active rescue at a time; refuse cleanly
            // and leave the second victim `Offerable` so the rescuer stays in charge.
            self.notify_rescue("ONE RESCUE AT A TIME", "one_at_a_time");
            return false;
        }
        // DE-01 v1.5 §2.3 Choice 2: If home != rendezvous, retune ONCE on entering Armed and
        // stay on rendezvous until Left or Lost; if home == rendezvous, never retune.
        let mut saved_home: Option<LoRaConfig> = None;
        let mut stay_off_home = false;
        if let Some(preset) = preset_opt {
            if !self.ble_only {
                if self.is_rendezvous_scan_active() {
                    // Already tuned to rendezvous via R-07 Part 2 scan: hand off saved home
                    // config directly to Choice 2 stay with zero retune glitch!
                    saved_home = Some(self.home_lora_cfg());
                    stay_off_home = true;
                    self.rendezvous_scan_state = RENDEZVOUS_SCAN_INACTIVE;
                    self.rendezvous_scan_next_ms = 0;
                    self.rendezvous_scan_last_done_ms = now;
                } else if !self.is_radio_on_sos_rendezvous(now) {
                    let prev_cfg = self.lora_cfg;
                    if !self.ensure_sos_rendezvous_configured(preset) {
                        return false;
                    }
                    saved_home = Some(prev_cfg);
                    stay_off_home = true;
                }
            }
        }
        let jitter = self.random_rescuer_msg1_jitter_ms();
        if let Some(ent) = self
            .open_inbox
            .find_distress_by_src_id_mut(&victim_open_src_id)
        {
            ent.rescue_state = RescueState::Armed;
            ent.rescue_attempts = 0;
            ent.cooldown_until_s = 0;
        }
        self.rescue_attempt = ActiveRescueAttempt {
            active: true,
            rf_stay_off_home: stay_off_home,
            live_dm_failures: 0,
            peer_id: victim_open_src_id,
            first_dm_sent_ms: 0,
            next_msg1_ms: last_direct_ms.max(now).saturating_add(jitter),
            last_msg1_ms: 0,
            saved_home_lora: saved_home,
        };
        self.notify_rescue("RESCUE ARMED", "armed");
        true
    }

    #[inline(never)]
    fn mark_rescuer_lost(&mut self, peer_id: [u8; 8], now: u64, headline: &str) {
        if let Some(ent) = self.open_inbox.find_distress_by_src_id_mut(&peer_id) {
            ent.rescue_state = RescueState::Lost;
            ent.cooldown_until_s =
                (now.saturating_add(RESCUER_COOLDOWN_MS) / 1_000).min(u64::from(u32::MAX)) as u32;
        }
        self.finish_rescuer_teardown(peer_id, now);
        self.notify_rescue(headline, "lost");
    }

    /// Operator explicit "leave rescue" (`DE-01 v1.5 §2.2`): transitions the entry to `Left`,
    /// tears down the isolated `OpenRescueInitiator` session / `pending_rescue_hs` / `tx_queue`
    /// slots for `victim_open_src_id`, and returns the radio to home if it was parked off-home.
    #[inline(never)]
    pub fn leave_rescue(&mut self, victim_open_src_id: [u8; 8], now: u64) -> bool {
        let matched = if let Some(ent) = self
            .open_inbox
            .find_distress_by_src_id_mut(&victim_open_src_id)
        {
            if ent.rescue_state != RescueState::Idle && ent.rescue_state != RescueState::Left {
                ent.rescue_state = RescueState::Left;
                true
            } else {
                false
            }
        } else {
            false
        };
        let was_active =
            self.rescue_attempt.active && self.rescue_attempt.peer_id == victim_open_src_id;
        if matched || was_active {
            self.finish_rescuer_teardown(victim_open_src_id, now);
            self.notify_rescue("RESCUE LEFT", "left");
            true
        } else {
            false
        }
    }

    /// Apply a verified group-scoped stand-down (`DE-01 v1.6 §2 #2`), moving any matching rescue
    /// entry to `Left` without cooldown and tearing down the rescue session & RF stay.
    #[inline(never)]
    pub fn apply_group_rescue_standdown(
        &mut self,
        victim_open_src_id: [u8; 8],
        open_ed_pub: &[u8; 32],
        incident_id: &[u8; 8],
        now: u64,
    ) -> bool {
        if self
            .open_inbox
            .apply_group_standdown(&victim_open_src_id, open_ed_pub, incident_id)
        {
            self.finish_rescuer_teardown(victim_open_src_id, now);
            self.set_headline("RESCUE STAND-DOWN");
            self.display_dirty = true;
            true
        } else {
            false
        }
    }

    #[inline(never)]
    fn release_rescue_rf_stay(&mut self, now: u64) {
        self.rescue_attempt.rf_stay_off_home = false;
        self.rendezvous_scan_next_ms = 0;
        self.rendezvous_scan_last_done_ms = now;
        if let Some(home_cfg) = self.rescue_attempt.saved_home_lora.take() {
            if !self.ble_only {
                let need_restore = self.lora_cfg.frequency_hz != home_cfg.frequency_hz
                    || self.lora_cfg.spreading_factor != home_cfg.spreading_factor
                    || (self.lora_cfg.bandwidth_khz - home_cfg.bandwidth_khz).abs() > 0.1
                    || self.lora_cfg.coding_rate_denom != home_cfg.coding_rate_denom
                    || self.lora_cfg.preamble_syms != home_cfg.preamble_syms
                    || self.lora_cfg.tx_power_dbm != home_cfg.tx_power_dbm;
                if need_restore {
                    if self.apply_lora_cfg(home_cfg) {
                        self.pre_sos_lora_restore = None;
                    } else {
                        self.radio_ready = false;
                        let now_s = (now / 1_000).min(u64::from(u32::MAX)) as u32;
                        self.sos_radio_recovery_next_s = now_s.saturating_add(5);
                        self.set_headline("RADIO FAULT");
                    }
                }
            }
        }
    }

    #[inline(never)]
    fn finish_rescuer_teardown(&mut self, peer_id: [u8; 8], now: u64) {
        let _ = self.teardown_open_rescue_initiator_session(&peer_id);
        if self.rescue_attempt.active && self.rescue_attempt.peer_id == peer_id {
            self.release_rescue_rf_stay(now);
            self.rescue_attempt = ActiveRescueAttempt::empty();
        }
        self.sync_sos_protected_peers(now);
    }

    #[inline(never)]
    fn send_rescuer_msg1(&mut self, victim_open_src_id: [u8; 8], now: u64) -> bool {
        let Some((inc_id, ed_pub, x_pub)) = self
            .open_inbox
            .find_distress_by_src_id(&victim_open_src_id)
            .and_then(|e| {
                if e.has_pub_key && !e.cancelled && e.last_direct_rx_ms > 0 {
                    e.open_x25519().map(|x| (e.incident_id, e.open_ed_pub, x))
                } else {
                    None
                }
            })
        else {
            return false;
        };
        let Some(sos_res) = self.active_sos_rescue_rf_for_peer(&victim_open_src_id, now) else {
            return false;
        };
        let mut eph = [0u8; 32];
        if self.rng.fill_bytes(&mut eph).is_err() || is_degenerate_seed(&eph) {
            return false;
        }
        let Ok(mut hs) = kestrel_core::noise::NoiseHandshake::new_open_rescue_initiator(
            self.node.identity(),
            victim_open_src_id,
            inc_id,
            ed_pub,
            x_pub,
            eph,
        ) else {
            eph.zeroize();
            return false;
        };
        eph.zeroize();
        let Ok(seq) = self.node.alloc_wire_seq() else {
            return false;
        };
        let own_id = *self.node.identity().node_id();
        let hdr = FrameHeader {
            hop_limit: 3,
            transit_flags: 0,
            next_hop: 0,
            relay_id: 0,
            frame_type: FrameType::DmHandshake,
            hop_start: 3,
            want_ack: false,
            ok_to_bridge: false,
            is_broadcast: false,
            qos_class: 0,
            src_id: own_id,
            dst_tag: [
                victim_open_src_id[0],
                victim_open_src_id[1],
                victim_open_src_id[2],
                victim_open_src_id[3],
            ],
            epoch: self.node.epoch(),
            seq,
        };
        let mut out = [0u8; LORA_MAX_FRAME_LEN];
        if hdr.encode(&mut out).is_err() {
            return false;
        }
        let mut imm_hdr = [0u8; HEADER_LEN - 6];
        if let Some(src) = out.get(6..HEADER_LEN) {
            imm_hdr.copy_from_slice(src);
        }
        if let Some(s) = out.get_mut(HEADER_LEN) {
            *s = HS_STAGE_MSG1;
        }
        let Some(body_dst) = out.get_mut(HEADER_LEN + 1..) else {
            return false;
        };
        let Ok(m1_len) = hs.write_open_rescue_msg1_bound(self.node.identity(), &imm_hdr, body_dst)
        else {
            return false;
        };
        let total = HEADER_LEN + 1 + m1_len;
        let Some(frame) = out.get(..total) else {
            return false;
        };
        if !self.enqueue_open_sos_frame(
            frame,
            sos_res,
            now,
            "SOS_DM_MSG1",
            TxClass::SosRescueDm,
            victim_open_src_id,
        ) {
            return false;
        }
        self.node
            .record_outbound_frame(self.node.epoch(), seq, frame);
        self.pending_rescue_hs = Some(PendingHandshake {
            peer_id: victim_open_src_id,
            hs,
            initiated_ms: now,
        });
        if let Some(ent) = self
            .open_inbox
            .find_distress_by_src_id_mut(&victim_open_src_id)
        {
            ent.rescue_attempts = ent.rescue_attempts.saturating_add(1);
            ent.rescue_state = RescueState::Pending;
        }
        self.rescue_attempt.last_msg1_ms = now;
        self.notify_rescue("CONTACTING VICTIM", "pending");
        true
    }

    #[inline(never)]
    fn send_rescuer_first_dm(&mut self, victim_open_src_id: [u8; 8], now: u64) -> bool {
        let Some(sos_res) = self.active_sos_rescue_rf_for_peer(&victim_open_src_id, now) else {
            return false;
        };
        let mut cbor = [0u8; 64];
        let Ok(cbor_len) = encode_text_cbor(1, RESCUER_FIRST_DM_TEXT, &mut cbor) else {
            return false;
        };
        let payload = cbor.get(..cbor_len).unwrap_or(&[]);
        let mut frame = [0u8; LORA_MAX_FRAME_LEN];
        let Ok(n) = self.node.send_open_rescue_initiator_dm(
            victim_open_src_id,
            payload,
            3,
            true,
            None,
            now,
            &mut frame,
        ) else {
            return false;
        };
        let Some(f) = frame.get(..n) else {
            return false;
        };
        self.enqueue_open_sos_frame(
            f,
            sos_res,
            now,
            "SOS_DM_DATA",
            TxClass::SosRescueDm,
            victim_open_src_id,
        )
    }

    #[inline(never)]
    fn on_rescuer_dm_acked(&mut self, peer_id: [u8; 8], _now: u64) {
        if self.rescue_attempt.active && self.rescue_attempt.peer_id == peer_id {
            self.rescue_attempt.live_dm_failures = 0;
        }
        let promoted = if let Some(ent) = self.open_inbox.find_distress_by_src_id_mut(&peer_id) {
            if ent.rescue_state == RescueState::ConnectedUnconfirmed {
                ent.rescue_state = RescueState::Live;
                true
            } else {
                false
            }
        } else {
            false
        };
        if promoted {
            if self.rescue_attempt.active && self.rescue_attempt.peer_id == peer_id {
                self.rescue_attempt.first_dm_sent_ms = 0;
            }
            self.notify_rescue("CONNECTED: CHECK SAS", "live");
        }
    }

    #[inline(never)]
    fn on_rescuer_dm_exhausted(&mut self, peer_id: [u8; 8], now: u64) {
        let state = self
            .open_inbox
            .find_distress_by_src_id(&peer_id)
            .map(|e| e.rescue_state);
        match state {
            Some(RescueState::ConnectedUnconfirmed) => {
                // DE-01 v1.6 §1 (approved 90 s floor alone, no cap): keep starting new reliable
                // DMs for the first DM_DATA until `90 s` after that DM's first send. A reliable DM
                // that ends unACKed at or after `90 s` (or with missing timestamp) ends the attempt
                // (`Lost`), tears down session + TX queue (§2.5), and applies the 300 s cooldown.
                self.retry_or_lose_unconfirmed_first_dm(peer_id, now);
            }
            Some(RescueState::Live) => {
                // DE-01 v1.5 §2.2 / v1.6 §1 & §3 Test 5: Live -> Left stays at 2 failed reliable DMs (G09).
                let fails = if self.rescue_attempt.active && self.rescue_attempt.peer_id == peer_id
                {
                    self.rescue_attempt.live_dm_failures =
                        self.rescue_attempt.live_dm_failures.saturating_add(1);
                    self.rescue_attempt.live_dm_failures
                } else {
                    RESCUER_LIVE_MAX_FAILED_DMS
                };
                if fails >= RESCUER_LIVE_MAX_FAILED_DMS {
                    if let Some(ent) = self.open_inbox.find_distress_by_src_id_mut(&peer_id) {
                        ent.rescue_state = RescueState::Left;
                    }
                    self.finish_rescuer_teardown(peer_id, now);
                    self.notify_rescue("RESCUE ENDED", "left");
                }
            }
            _ => {
                let _ = ConsoleWriter(&mut self.console)
                    .write_str("[KESTREL WARN] sos_rescue_dm_exhausted\n");
            }
        }
    }

    #[inline(never)]
    fn poll_rescuer_state(&mut self, now: u64) {
        let region_allows_tx = self.region_configured
            && !matches!(
                self.current_distress_rf_resolution_readonly(now),
                DistressRfResolution::BleOnly
            );
        self.open_inbox.recheck_offerable(region_allows_tx);

        // 1. Expire active rescue entries whose victim window closed (`30 min` since last DISTRESS).
        let mut expired_peer: Option<[u8; 8]> = None;
        for slot in self.open_inbox.slots_mut() {
            if slot.used && slot.is_expired(now) && slot.rescue_state.is_active_rf() {
                slot.rescue_state = RescueState::Left;
                expired_peer = Some(slot.src_id);
            }
        }
        if let Some(pid) = expired_peer {
            self.finish_rescuer_teardown(pid, now);
            self.set_headline("RESCUE WINDOW CLOSED");
            self.display_dirty = true;
        }
        // Batch 3 a6-3 defense-in-depth: if `rescue_attempt` ever lost its backing active-RF
        // inbox entry, tear down cleanly so `ONE RESCUE AT A TIME` can never lock up permanently.
        if self.rescue_attempt.active
            && !self
                .open_inbox
                .has_active_rescue_rf_for_peer(&self.rescue_attempt.peer_id)
        {
            let pid = self.rescue_attempt.peer_id;
            self.finish_rescuer_teardown(pid, now);
        }

        // 2. Enforce `RESCUER_MSG2_WAIT_MS` TTL on `pending_rescue_hs` (`DE-01 v1.5 §2.2 & §2.4`).
        let timed_out_peer = self.pending_rescue_hs.as_ref().and_then(|p| {
            if now.saturating_sub(p.initiated_ms) >= RESCUER_MSG2_WAIT_MS {
                Some(p.peer_id)
            } else {
                None
            }
        });
        if let Some(pid) = timed_out_peer {
            self.pending_rescue_hs = None;
            let reached_max = self
                .open_inbox
                .find_distress_by_src_id(&pid)
                .is_some_and(|e| e.rescue_attempts >= RESCUER_MAX_MSG1_ATTEMPTS);
            if reached_max {
                self.mark_rescuer_lost(pid, now, "NO ANSWER");
            } else {
                let jitter = self.random_rescuer_msg1_jitter_ms();
                if let Some(ent) = self.open_inbox.find_distress_by_src_id_mut(&pid) {
                    if ent.rescue_state == RescueState::Pending {
                        ent.rescue_state = RescueState::Armed;
                    }
                }
                if self.rescue_attempt.active && self.rescue_attempt.peer_id == pid {
                    let min_after_last = self
                        .rescue_attempt
                        .last_msg1_ms
                        .saturating_add(RESCUER_MSG1_MIN_GAP_MS);
                    self.rescue_attempt.next_msg1_ms =
                        now.saturating_add(jitter).max(min_after_last);
                }
            }
        }

        // 3. `Armed -> Pending`: emit scheduled Msg1 once jitter & 10 s minimum gap have elapsed.
        if self.rescue_attempt.active && self.pending_rescue_hs.is_none() {
            let pid = self.rescue_attempt.peer_id;
            let ready = self
                .open_inbox
                .find_distress_by_src_id(&pid)
                .is_some_and(|e| {
                    e.rescue_state == RescueState::Armed
                        && e.rescue_attempts < RESCUER_MAX_MSG1_ATTEMPTS
                        && e.last_direct_rx_ms > 0
                        && !e.cancelled
                });
            let min_gap_ok = self.rescue_attempt.last_msg1_ms == 0
                || now.saturating_sub(self.rescue_attempt.last_msg1_ms) >= RESCUER_MSG1_MIN_GAP_MS;
            if ready
                && self.rescue_attempt.next_msg1_ms > 0
                && now >= self.rescue_attempt.next_msg1_ms
                && min_gap_ok
            {
                let _ = self.send_rescuer_msg1(pid, now);
            }
        }

        // 4. `ConnectedUnconfirmed` F1 backstop: if the first reliable DM was never tracked
        //    (e.g., 8-slot `ReliableDmQueue` was full or session missing) or its timestamp is
        //    missing, retry every 5 s while `< 90 s` and fail closed to `Lost` at `>= 90 s`.
        if self.rescue_attempt.active {
            let pid = self.rescue_attempt.peer_id;
            let is_unconfirmed = self
                .open_inbox
                .find_distress_by_src_id(&pid)
                .is_some_and(|e| e.rescue_state == RescueState::ConnectedUnconfirmed);
            if is_unconfirmed
                && !self
                    .node
                    .has_pending_reliable_dm_for_kind(&pid, DmSessionKind::OpenRescueInitiator)
            {
                let first_sent = self.rescue_attempt.first_dm_sent_ms;
                if first_sent == 0
                    || now.saturating_sub(first_sent) >= RESCUER_FIRST_DM_FLOOR_MS
                    || now >= self.rescue_attempt.next_msg1_ms
                {
                    self.retry_or_lose_unconfirmed_first_dm(pid, now);
                }
            }
        }
    }

    /// RFC-0003 §6.4 (`R-01`) dedicated `open_x25519` post-SOS rescue `Noise_IK` responder.
    ///
    /// Accepts handshakes addressed to `open_identity.open_src_id()[0..4]` from ANY SAR responder
    /// who heard only the `DISTRESS` / `DISTRESS_KEY` beacon (no pre-existing keystore entry
    /// required), self-certifies `(ed_pub, x_pub)` via AEAD + Ed25519 binding signature before
    /// touching `PostSosDmWindow`, uses only the global unknown ceiling pre-auth (so spoofers
    /// cannot burn an honest rescuer's 10 s bucket), and enforces `PostSosDmWindow` uniformly on
    /// both pinned and unpinned responders.
    #[inline(never)]
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn handle_open_rescue_dm_handshake(
        &mut self,
        hdr: &FrameHeader,
        frame: &[u8],
        rssi_dbm: i16,
        snr_db: f32,
        hops_taken: u8,
        now: u64,
        ble_slot: Option<usize>,
    ) -> bool {
        if self.fault_mode.is_some()
            || !self.open_sos.is_distress_active()
            || self.open_sos.is_trng_failed()
        {
            return false;
        }
        let Some(body) = frame.get(HEADER_LEN..) else {
            return false;
        };
        let Some(&stage) = body.first() else {
            return false;
        };
        if stage != HS_STAGE_MSG1 {
            return false;
        }
        let msg = body.get(1..).unwrap_or(&[]);
        let reply_slot = self.reply_ble_slot_for(&hdr.src_id, ble_slot, now);
        let mut src_hex = [0u8; 16];
        encode_hex_8(&hdr.src_id, &mut src_hex);
        let src_str = core::str::from_utf8(&src_hex).unwrap_or("?");

        // Pre-region LoRa: require active real (non-drill) SOS with resolved §4.0a rendezvous AND
        // either an open PostSosDmWindow or a re-handshake from the already-established responder.
        let is_established_rehs =
            self.open_sos.dm_window().established_responder() == Some(hdr.src_id);
        let rf_res = if reply_slot.is_none() {
            if self.is_tx_blocked_region_unset() {
                let Some(res) = self.active_unset_sos_rf_resolution(now) else {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL RX_ONLY] ignored_open_rescue_msg1 peer={} reason=region_unset_or_drill",
                        src_str
                    );
                    return true;
                };
                if !self.open_sos.dm_window().is_open(now) && !is_established_rehs {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL HS_ERR] post_sos_window_closed peer={}",
                        src_str
                    );
                    return true;
                }
                Some(res)
            } else {
                let res = self.current_distress_rf_resolution_readonly(now);
                if matches!(res, DistressRfResolution::BleOnly) {
                    None
                } else {
                    Some(res)
                }
            }
        } else {
            None
        };

        // Pre-auth X25519 DoS ceiling: global unknown cap ONLY (never burns per-source 10 s bucket
        // pre-auth so a spoofer forging `src_id = honest_sar_id` cannot lock out the rescuer).
        if !self.node.allow_open_rescue_global_handshake(now) {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL DROP] reason=HandshakeRateLimit type=OpenRescue src={}",
                src_str
            );
            return true;
        }
        if self.node.check_peer_replay(hdr.src_id, hdr.epoch, hdr.seq)
            == kestrel_core::replay::ReplayVerdict::RejectReplay
        {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL DROP] reason=Replay type=OpenRescue src={} hops={}",
                src_str,
                hops_taken
            );
            return true;
        }
        let Some(imm_hdr) = frame.get(6..HEADER_LEN) else {
            return true;
        };
        let mut e_priv = [0u8; 32];
        if self.rng.fill_bytes(&mut e_priv).is_err() {
            return true;
        }
        let open_src_id = {
            let Some(ref oid) = self.open_identity else {
                e_priv.zeroize();
                return false;
            };
            *oid.open_src_id()
        };
        let incident_id = self.open_sos.persisted_state().incident_id;
        let hs_res = self.open_identity.as_ref().and_then(|oid| {
            NoiseHandshake::new_open_rescue_responder(oid, incident_id, hdr.src_id, e_priv).ok()
        });
        e_priv.zeroize();
        let Some(mut hs) = hs_res else {
            return false;
        };

        // Transactional Noise_IK AEAD + Ed25519 self-certification BEFORE touching PostSosDmWindow.
        let Ok((sar_ed_pub, sar_x_pub)) = hs.read_open_rescue_msg1_bound(imm_hdr, msg) else {
            self.node.record_handshake_error();
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL HS_ERR] open_rescue_msg1_verify_failed peer={}",
                src_str
            );
            return false;
        };

        // STRICTLY POST-AUTH admission:
        // - Established responder re-handshake: 10 s post-auth spacing (no drop required).
        // - All other responders (pinned OR unpinned): uniformly bounded by PostSosDmWindow!
        let mut sos_window_admitted = false;
        if is_established_rehs {
            if self.last_rescue_rehs_ms != 0
                && now.saturating_sub(self.last_rescue_rehs_ms) < 10_000
            {
                let _ = self.node.commit_peer_replay(hdr.src_id, hdr.epoch, hdr.seq);
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL HS_ERR] open_rescue_rehs_throttled peer={}",
                    src_str
                );
                return true;
            }
        } else {
            if !self.open_sos.dm_window().is_open(now)
                || !self
                    .open_sos
                    .dm_window_mut()
                    .try_admit_handshake(hdr.src_id, now)
            {
                let _ = self.node.commit_peer_replay(hdr.src_id, hdr.epoch, hdr.seq);
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL HS_ERR] post_sos_window_busy peer={}",
                    src_str
                );
                return true;
            }
            sos_window_admitted = true;
            self.sync_sos_protected_peers(now);
        }

        // Observe authenticated SAR responder into KeyStore (`Observed`, NEVER auto-pinned);
        // verifies key match if `hdr.src_id` is already known.
        if self
            .node
            .observe_open_rescue_peer(hdr.src_id, sar_ed_pub, sar_x_pub)
            .is_err()
        {
            if sos_window_admitted {
                self.open_sos
                    .dm_window_mut()
                    .release_pending_no_cooldown(hdr.src_id);
                self.sync_sos_protected_peers(now);
            }
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL HS_ERR] open_rescue_keystore_rejected peer={}",
                src_str
            );
            return true;
        }

        let Ok(seq) = self.node.alloc_open_rescue_seq() else {
            if sos_window_admitted {
                self.open_sos
                    .dm_window_mut()
                    .release_pending_no_cooldown(hdr.src_id);
                self.sync_sos_protected_peers(now);
            }
            return true;
        };
        let reply_hdr = FrameHeader {
            hop_limit: 3,
            transit_flags: 0,
            next_hop: 0,
            relay_id: 0,
            frame_type: FrameType::DmHandshake,
            hop_start: 3,
            want_ack: false,
            ok_to_bridge: false,
            is_broadcast: false,
            qos_class: 1,
            src_id: open_src_id,
            dst_tag: [hdr.src_id[0], hdr.src_id[1], hdr.src_id[2], hdr.src_id[3]],
            epoch: self.node.open_epoch(),
            seq,
        };
        let mut out = [0u8; LORA_MAX_FRAME_LEN];
        if reply_hdr.encode(&mut out).is_err() {
            if sos_window_admitted {
                self.open_sos
                    .dm_window_mut()
                    .release_pending_no_cooldown(hdr.src_id);
                self.sync_sos_protected_peers(now);
            }
            return true;
        }
        let reply_imm = [
            out[6], out[7], out[8], out[9], out[10], out[11], out[12], out[13], out[14], out[15],
            out[16], out[17], out[18], out[19], out[20], out[21], out[22], out[23], out[24],
            out[25],
        ];
        let mut msg2 = [0u8; 96];
        let Ok((m2_len, session)) = hs.write_msg2_bound(&reply_imm, &[], &mut msg2) else {
            if sos_window_admitted {
                self.open_sos
                    .dm_window_mut()
                    .release_pending_no_cooldown(hdr.src_id);
                self.sync_sos_protected_peers(now);
            }
            self.node.record_handshake_error();
            return true;
        };
        let sas = session.sas_code();
        let installed_active = match self
            .node
            .install_open_rescue_dm_session(hdr.src_id, hdr.epoch, session, now)
        {
            Ok(active) => active,
            Err(_) => {
                if sos_window_admitted {
                    self.open_sos
                        .dm_window_mut()
                        .release_pending_no_cooldown(hdr.src_id);
                    self.sync_sos_protected_peers(now);
                }
                self.set_headline("DM TABLE FULL");
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL HS_ERR] session_table_full peer={}",
                    src_str
                );
                return true;
            }
        };
        if is_established_rehs {
            self.last_rescue_rehs_ms = now;
            let _ = self
                .node
                .mark_open_rescue_session_local_engaged(&hdr.src_id, now);
        }
        let _ = self.node.commit_peer_replay(hdr.src_id, hdr.epoch, hdr.seq);
        if installed_active {
            self.last_sas = Some(sas);
            self.set_headline("SOS RESCUE LINK");
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL OPEN_RESCUE_LINK] role=responder hops={} rssi={} snr={}",
                hops_taken,
                rssi_dbm,
                FmtDec2(snr_db)
            );
        }
        let total = HEADER_LEN + 1 + m2_len;
        if let Some(s) = out.get_mut(HEADER_LEN) {
            *s = HS_STAGE_MSG2;
        }
        if let (Some(src), Some(dst)) = (msg2.get(..m2_len), out.get_mut(HEADER_LEN + 1..total)) {
            dst.copy_from_slice(src);
        }
        if let Some(f) = out.get(..total) {
            self.sos_group.note_rescue_rx(now);
            self.node
                .record_outbound_frame(self.node.open_epoch(), seq, f);
            if let Some(rs) = reply_slot {
                let _ = self.enqueue_ble_tx_target(rs, f, "BLE_SOS_MSG2");
            } else if let Some(res) = rf_res {
                let _ = self.enqueue_open_sos_frame(
                    f,
                    res,
                    now.saturating_add(780),
                    "SOS_DM_MSG2",
                    TxClass::SosRescueDm,
                    hdr.src_id,
                );
            }
        }
        true
    }

    /// Enforce `RFC-0004 §3.2`: while a local `DISTRESS` incident is active, force `KestrelNode`
    /// into `NodeRole::Leaf` so the victim relays zero third-party DMs, groups, beacons, or Open
    /// frames; restore the pre-incident role cleanly on deliberate cancel.
    fn enforce_sos_leaf_role(&mut self) {
        if self.open_sos.is_leaf_forced() {
            if self.pre_sos_role.is_none() {
                self.pre_sos_role = Some(self.node.role());
            }
            self.node.set_role(NodeRole::Leaf);
        } else if let Some(prev) = self.pre_sos_role.take() {
            self.node.set_role(prev);
        }
    }

    /// Advance the rolling 60-minute rendezvous duty ledger (`13 × 5-min` buckets = 12 closed + 1
    /// open bucket, conservative `60–65 min` window so a frame never ages out before 60 min).
    fn tick_sos_rendezvous_ledger(&mut self, now: u64) {
        const BUCKETS: usize = 13;
        const BUCKET_MS: u64 = 300_000;
        if self.sos_rendezvous_last_tick_ms == 0 {
            self.sos_rendezvous_last_tick_ms = now.max(1);
            return;
        }
        let elapsed = now.saturating_sub(self.sos_rendezvous_last_tick_ms);
        let steps = elapsed / BUCKET_MS;
        if steps == 0 {
            return;
        }
        if steps >= BUCKETS as u64 {
            self.sos_rendezvous_buckets_10ms = [0u16; BUCKETS];
            self.sos_rendezvous_bucket_idx = 0;
            self.sos_rendezvous_last_tick_ms = now.max(1);
        } else {
            for _ in 0..steps {
                self.sos_rendezvous_bucket_idx =
                    ((usize::from(self.sos_rendezvous_bucket_idx) + 1) % BUCKETS) as u8;
                if let Some(b) = self
                    .sos_rendezvous_buckets_10ms
                    .get_mut(usize::from(self.sos_rendezvous_bucket_idx))
                {
                    *b = 0;
                }
            }
            self.sos_rendezvous_last_tick_ms = self
                .sos_rendezvous_last_tick_ms
                .saturating_add(steps.saturating_mul(BUCKET_MS));
        }
    }

    /// Current rolling 60-minute rendezvous TX spend (`ms`, conservative `10 ms` ceiling).
    #[must_use]
    pub fn sos_rendezvous_used_ms(&self) -> u64 {
        let mut total = 0u64;
        for &u in &self.sos_rendezvous_buckets_10ms {
            total = total.saturating_add(u64::from(u) * 10);
        }
        total
    }

    /// Record actual transmitted rendezvous SOS/rescue airtime (`ms`) into the active 5-min bucket.
    fn record_sos_rendezvous_tx_ms(&mut self, now: u64, airtime_ms: u64) {
        self.tick_sos_rendezvous_ledger(now);
        let units = airtime_ms.div_ceil(10).min(u64::from(u16::MAX)) as u16;
        if let Some(b) = self
            .sos_rendezvous_buckets_10ms
            .get_mut(usize::from(self.sos_rendezvous_bucket_idx))
        {
            *b = b.saturating_add(units);
        }
    }

    fn current_open_position(&self, now: u64) -> Option<OpenPosition> {
        let (lat_e5, lon_e5) = self.geotz.coords_e5()?;
        let (src, alt_m, acc_m, fix_age_s) = if self.last_pos_fix_ms > 0 {
            let age_s = ((now.saturating_sub(self.last_pos_fix_ms)) / 1_000)
                .min(u64::from(u16::MAX)) as u16;
            if self.last_pos_is_gnss {
                if !self.gnss_health.fix_ok || self.gnss_health.fix_type < 3 {
                    return None;
                }
                let acc = (self.gnss_health.h_acc_mm / 1_000).min(u32::from(u16::MAX)) as u16;
                (POS_SRC_GNSS, self.gnss_health.alt_m, acc, age_s)
            } else {
                (POS_SRC_MANUAL, 0, 0, age_s)
            }
        } else if self.gnss_health.fix_ok && self.gnss_health.fix_type >= 3 {
            // Coordinates present alongside active 3D GNSS health without a tracked update timestamp:
            // report `u16::MAX` (unknown age) rather than falsely claiming `fix_age_s == 0`.
            let acc = (self.gnss_health.h_acc_mm / 1_000).min(u32::from(u16::MAX)) as u16;
            (POS_SRC_GNSS, self.gnss_health.alt_m, acc, u16::MAX)
        } else {
            return None;
        };
        let pos = OpenPosition {
            lat_e7: lat_e5.saturating_mul(100),
            lon_e7: lon_e5.saturating_mul(100),
            alt_m,
            acc_m,
            fix_age_s,
            src,
            precision_flags: 0,
        };
        if pos.validate().is_ok() {
            Some(pos)
        } else {
            None
        }
    }

    fn current_distress_rf_resolution_readonly(&self, now: u64) -> DistressRfResolution {
        // R-06 / RFC-0004 §4.0a: Unset-region emergency RF exception applies strictly to real
        // active `DISTRESS` incidents, never to `DISTRESS_TEST` drills.
        if !self.region_configured && self.open_sos.persisted_state().incident_is_test {
            return DistressRfResolution::BleOnly;
        }
        let fresh_gnss_e5 = if self.gnss_health.fix_ok && self.gnss_health.fix_type >= 3 {
            self.geotz.coords_e5()
        } else {
            None
        };
        let input = DistressCascadeInput {
            hw_band: self.hw_band,
            user_region: if self.region_configured {
                Some(self.region.id)
            } else {
                None
            },
            current_assumed: self.open_sos.assumed_region(),
            companion_region: None,
            piconet_quorum_region: None,
            fresh_gnss_e5,
            sku_default_region: self.sku_default_region,
            has_gnss_or_peers: self.gnss_health.ubx_active || self.piconet.verified_count() > 0,
            elapsed_since_activate_ms: now.saturating_sub(self.sos_activated_ms),
        };
        evaluate_distress_cascade(input)
    }

    fn current_distress_rf_resolution(&mut self, now: u64) -> DistressRfResolution {
        let res = self.current_distress_rf_resolution_readonly(now);
        // Never persist an assumed region after deliberate cancel (`!is_distress_active()`).
        if self.open_sos.is_distress_active() {
            if let DistressRfResolution::RegionRendezvous { region, source, .. } = res {
                if source != AssumedRegionSource::None
                    && self.open_sos.assumed_region() != Some((region, source))
                {
                    let _ = self
                        .open_sos
                        .set_assumed_region(region, source, &mut self.storage);
                    if !self.open_sos.is_ephemeral_sos() && !self.open_sos.is_trng_failed() {
                        let _ = self.storage.commit_dual_slot();
                    }
                }
            }
        }
        res
    }

    fn cancel_rf_resolution(&self) -> DistressRfResolution {
        match self.cancel_rf_target {
            Some(CancelRfTarget::Region(region)) => DistressRfResolution::RegionRendezvous {
                region,
                source: AssumedRegionSource::None,
                preset: RegionProfile::for_region(region).sos_rendezvous(),
            },
            Some(CancelRfTarget::Native433) => DistressRfResolution::CrossBandNativeFallback {
                hw_band: HwBand::SubGhz433,
                preset: SosRendezvousPreset::for_433_native(),
            },
            None => DistressRfResolution::BleOnly,
        }
    }

    /// Ensure the LoRa radio matches `preset` (freq, BW, SF, CR, 16-symbol preamble, and
    /// regulatory PA drive clamp). Fails closed (`radio_ready = false`, `RADIO FAULT`) on
    /// `radio.configure()` error (`F-09`).
    fn ensure_sos_rendezvous_configured(&mut self, preset: SosRendezvousPreset) -> bool {
        self.ensure_sos_rendezvous_configured_capped_drive(preset, None)
    }

    fn ensure_sos_rendezvous_configured_capped_drive(
        &mut self,
        preset: SosRendezvousPreset,
        drive_cap_dbm: Option<i8>,
    ) -> bool {
        if self.pre_sos_lora_restore.is_none() {
            self.pre_sos_lora_restore =
                Some((self.lora_cfg.tx_power_dbm, self.lora_cfg.preamble_syms));
        }
        let max_drive = self
            .rf_power
            .clamp_drive_for_max_tx_dbm(preset.max_tx_power_dbm);
        let target_drive = match drive_cap_dbm {
            Some(cap) => max_drive.min(cap),
            None => max_drive,
        };
        let need_retune = self.lora_cfg.frequency_hz != preset.frequency_hz
            || self.lora_cfg.spreading_factor != preset.spreading_factor
            || (self.lora_cfg.bandwidth_khz - preset.bandwidth_khz).abs() > 0.1
            || self.lora_cfg.coding_rate_denom != preset.coding_rate_denom
            || self.lora_cfg.preamble_syms != preset.preamble_syms
            || self.lora_cfg.tx_power_dbm != target_drive;
        if need_retune {
            let mut rcfg = self.lora_cfg;
            rcfg.frequency_hz = preset.frequency_hz;
            rcfg.bandwidth_khz = preset.bandwidth_khz;
            rcfg.spreading_factor = preset.spreading_factor;
            rcfg.coding_rate_denom = preset.coding_rate_denom;
            rcfg.preamble_syms = preset.preamble_syms;
            rcfg.tx_power_dbm = target_drive;
            if !self.apply_lora_cfg(rcfg) {
                // F-09: Fail closed if hardware reconfigure fails mid-sequence so we never emit
                // on a partially-reprogrammed radio; keep BLE delivery available below and arm
                // bounded 5 s self-recovery in `poll_open_sos` so transient SPI glitches never
                // permanently brick LoRa until reboot.
                self.radio_ready = false;
                let now_s = (self.clock.now_ms() / 1_000).min(u64::from(u32::MAX)) as u32;
                self.sos_radio_recovery_next_s = now_s.saturating_add(5);
                self.set_headline("RADIO FAULT");
                self.display_dirty = true;
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL WARN] sos_radio_retune_failed freq={}",
                    rcfg.frequency_hz
                );
                return false;
            }
        }
        self.active_sos_max_dwell_ms = preset.max_dwell_ms;
        self.active_sos_duty_permille =
            preset.max_hourly_duty_permille.min(u32::from(u16::MAX)) as u16;
        self.radio_ready
    }

    fn enqueue_open_distress_frame(
        &mut self,
        frame: &[u8],
        resolution: DistressRfResolution,
        now: u64,
        tag: &'static str,
    ) -> bool {
        self.enqueue_open_sos_frame(frame, resolution, now, tag, TxClass::SosEmergency, [0u8; 8])
    }

    /// Drop all queued `TxClass::SosRescueDm` slots bound for `peer_id` from `tx_queue`
    /// (`DE-01 v1.6 §1 & §3 Test 4`), leaving `Relay`, `SosEmergency`, and other peers' queued
    /// frames completely untouched.
    pub fn purge_sos_rescue_dm_tx_slots_for_peer(&mut self, peer_id: &[u8; 8]) -> usize {
        let mut purged = 0usize;
        for slot in &mut self.tx_queue {
            if slot.used && slot.tx_class == TxClass::SosRescueDm && slot.dst_peer_id == *peer_id {
                *slot = PendingTx::empty();
                purged = purged.saturating_add(1);
            }
        }
        purged
    }

    /// Kind-scoped rescuer-side teardown (`DE-01 v1.5 §2.5`, `v1.6 §1 & §3 Test 4`):
    /// removes ONLY the `OpenRescueInitiator` session and its reliable-DM retries for `peer_id`,
    /// clears a matching open-rescue `pending_hs`, and purges queued `TxClass::SosRescueDm` slots
    /// bound for `peer_id` from `tx_queue` while leaving private sessions, relayed frames,
    /// `SosEmergency` frames, and other peers intact.
    pub fn teardown_open_rescue_initiator_session(&mut self, peer_id: &[u8; 8]) -> bool {
        let removed = self.node.remove_open_rescue_initiator_session(peer_id);
        if self
            .pending_rescue_hs
            .as_ref()
            .is_some_and(|p| p.peer_id == *peer_id)
        {
            self.pending_rescue_hs = None;
        }
        if self
            .pending_hs
            .as_ref()
            .is_some_and(|p| p.peer_id == *peer_id && p.hs.is_open_rescue_handshake())
        {
            self.pending_hs = None;
        }
        let _ = self.purge_sos_rescue_dm_tx_slots_for_peer(peer_id);
        removed
    }

    fn enqueue_open_sos_frame(
        &mut self,
        frame: &[u8],
        resolution: DistressRfResolution,
        send_at_ms: u64,
        tag: &'static str,
        tx_class: TxClass,
        dst_peer_id: [u8; 8],
    ) -> bool {
        if self.fault_mode.is_some() || frame.is_empty() || frame.len() > LORA_MAX_FRAME_LEN {
            return false;
        }
        let preset_opt: Option<SosRendezvousPreset> = match resolution {
            DistressRfResolution::BleOnly => None,
            DistressRfResolution::RegionRendezvous { preset, .. }
            | DistressRfResolution::CrossBandNativeFallback { preset, .. } => Some(preset),
        };
        if self.ble_only || preset_opt.is_none() {
            return if self.ble_only || self.piconet.connected_count() > 0 {
                self.enqueue_ble_tx(frame, tag)
            } else {
                false
            };
        }
        let Some(preset) = preset_opt else {
            return false;
        };
        let sos_target = encode_sos_target(resolution);
        // A5 (`R-03`): When region IS configured, NEVER park the radio on the rendezvous preset
        // at enqueue time — beacons, group traffic, and ordinary DMs remain on the home preset,
        // and `drain_tx_queue` retunes per SOS slot at TX drain and returns home immediately
        // afterwards. Only pre-region nodes (with no home preset and ordinary LoRa TX locked)
        // tune immediately so they can listen for inbound `open_x25519` rescue replies.
        let radio_ok = if self.region_configured {
            self.radio_ready
        } else {
            self.ensure_sos_rendezvous_configured(preset)
        };
        if radio_ok {
            // Routes through `enqueue_tx_inner` with exact per-slot `sos_target` and `dst_peer_id`
            // binding (`F-11`, `DE-01 v1.6 §1`) so `SosEmergency` preempts non-`SosEmergency` slots,
            // mirrors once to BLE, and rescuer teardown can purge peer-specific `SosRescueDm` slots.
            self.enqueue_tx_inner(
                frame,
                send_at_ms,
                tag,
                tx_class,
                dst_peer_id,
                0,
                false,
                sos_target,
                RelayGrant::None,
            )
        } else if self.piconet.connected_count() > 0 {
            self.enqueue_ble_tx(frame, tag)
        } else {
            false
        }
    }

    #[inline(never)]
    fn restore_open_sos_from_storage(&mut self, boot_ms: u64) {
        if self.storage_ok && self.storage.is_persistent() {
            match OpenSosEngine::boot_from_storage(&mut self.storage, &mut self.rng, boot_ms) {
                Ok(eng) => {
                    self.open_sos = eng;
                    self.finish_restored_open_sos(boot_ms);
                }
                Err(_) => {
                    self.on_open_sos_restore_failed();
                }
            }
        }
    }

    #[inline(never)]
    fn finish_restored_open_sos(&mut self, boot_ms: u64) {
        let mut preloaded_rec: Option<(SavedRecoveryKeyRecord, OpenIdentity)> = None;
        if self.open_sos.was_persisted_on_boot()
            && self.storage.commit_dual_slot().is_err()
            && self.open_sos.is_distress_active()
        {
            // SF-17: dual-slot commit failed while auto-resuming an active SOS ->
            // prefer pre-minted 12-bit `open_rec.bin` (`K_rec`) with fresh random counters
            // (never airing `K_rec` if TRNG draw fails -> beacon-only TRNG-fault mode); if
            // `open_rec.bin` is missing/corrupt, fall back to PR #51's fresh floor-0 TRNG draw.
            if let Some((rec, id)) = self.load_verified_open_rec() {
                if self
                    .open_sos
                    .fallback_active_incident_to_saved_rec(rec.rec_gen, boot_ms, &mut self.rng)
                    .is_err()
                {
                    self.open_sos.enter_trng_fault_beacon_only();
                } else {
                    preloaded_rec = Some((rec, id));
                }
            } else if self
                .open_sos
                .fallback_active_incident_to_ephemeral(&mut self.rng)
                .is_err()
            {
                self.open_sos.enter_trng_fault_beacon_only();
            } else {
                self.open_sos.arm_persist_retry(boot_ms);
            }
        }
        if self.open_sos.is_distress_active() {
            self.sos_arm = SosArmState::Active;
            self.sos_activated_ms = boot_ms;
            if self.open_sos.is_ephemeral_sos() {
                let id_ok = if self.open_sos.is_using_saved_rec_key() {
                    let loaded = preloaded_rec
                        .take()
                        .or_else(|| self.load_verified_open_rec());
                    if let Some((rec, id)) = loaded {
                        let open_epoch = self.open_sos.persisted_state().open_epoch;
                        self.node
                            .set_open_identity(Some(*id.open_src_id()), open_epoch);
                        self.open_identity = Some(id);
                        self.open_rec_state |= OPEN_REC_STATE_AIRED;
                        let _ = self.mark_open_rec_record_used_rotate_pending(rec);
                        true
                    } else {
                        // N2: If `open_rec.bin` disappeared/failed to read, clear `USING_SAVED_REC`
                        // before falling back to ephemeral identity derivation.
                        self.open_sos.clear_using_saved_rec_key();
                        self.refresh_or_derive_ephemeral_open_identity()
                    }
                } else {
                    self.refresh_or_derive_ephemeral_open_identity()
                };
                if !id_ok {
                    self.open_sos.abort_ephemeral_incident();
                    self.sos_arm = SosArmState::Idle;
                    self.set_headline("SOS FLASH FAULT");
                    return;
                }
                let st = self.open_sos.persisted_state();
                self.set_headline("SOS LIVE (UNSAVED)");
                self.set_last_msg("FLASH FAULT: KEEP POWERED");
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL OPEN] sos_resumed_ephemeral_unsaved gen=0x{:08x} epoch={} warning=flash_fault_keep_powered",
                    st.open_id_gen,
                    st.open_epoch
                );
            } else if self.open_sos.is_trng_failed() {
                let _ = self.refresh_open_identity_from_storage();
                self.set_headline("SOS LIVE (NO TRNG)");
                self.set_last_msg("NO RESCUE DM");
                self.console
                    .write_str("[KESTREL OPEN] sos_resumed_trng_fault_beacon_only\r\n");
            } else {
                let _ = self.refresh_open_identity_from_storage();
            }
        }
        self.init_open_rec_state_on_boot();
        self.enforce_sos_leaf_role();
    }

    #[inline(never)]
    fn on_open_sos_restore_failed(&mut self) {
        self.open_sos.mark_restore_failed();
        self.set_headline("SOS FLASH FAULT");
        self.console
            .write_str("[KESTREL OPEN] restore_failed_fail_closed\r\n");
    }

    #[inline(never)]
    fn poll_open_sos(&mut self, now: u64) {
        // 1. Fire 10 s cancelable SOS countdown if expired.
        if let Some(is_test) = self.sos_arm.poll_fire(now) {
            let mut inc_id = [0u8; 8];
            let ok = self.rng.fill_bytes(&mut inc_id).is_ok();
            if !ok || inc_id == [0u8; 8] {
                inc_id = [0xA5, 0x5A, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
            }
            let prev_gen = self.open_sos.persisted_state().open_id_gen;
            let prev_epoch = self.open_sos.persisted_state().open_epoch;
            let mut activated_ephemeral = false;
            let mut activated_beacon_only = false;
            let activated = if self
                .open_sos
                .activate_incident(inc_id, is_test, now, &mut self.storage)
                .is_ok()
                && self.storage.commit_dual_slot().is_ok()
            {
                true
            } else if let Some((rec, id)) = self.load_verified_open_rec() {
                // Main fault path: use pre-minted 12-bit `open_rec.bin` (`K_rec`) with fresh
                // TRNG `(open_epoch, open_seq_start)`. Immediately mark `USED_ROTATE_PENDING`
                // on best-effort basis (`D4`). If TRNG fails, NEVER air `K_rec`; enter the
                // fenced beacon-only TRNG-fault path (`D5`).
                if self
                    .open_sos
                    .activate_incident_with_saved_rec(
                        inc_id,
                        is_test,
                        rec.rec_gen,
                        now,
                        &mut self.rng,
                    )
                    .is_ok()
                {
                    let ep = self.open_sos.persisted_state().open_epoch;
                    self.node.set_open_identity(Some(*id.open_src_id()), ep);
                    self.open_identity = Some(id);
                    self.open_rec_state = (self.open_rec_state & !OPEN_REC_STATE_READY)
                        | OPEN_REC_STATE_AIRED
                        | OPEN_REC_STATE_NEEDS_MINT;
                    let _ = self.mark_open_rec_record_used_rotate_pending(rec);
                    activated_ephemeral = true;
                    true
                } else if self
                    .open_sos
                    .activate_incident_trng_fault_beacon_only(inc_id, is_test, now)
                    .is_ok()
                {
                    activated_beacon_only = true;
                    true
                } else {
                    self.open_sos.abort_ephemeral_incident();
                    false
                }
            } else if self
                .open_sos
                .activate_incident_ephemeral(inc_id, is_test, now, &mut self.rng)
                .is_ok()
            {
                // Zero-dependency PR #51 backstop whenever `open_rec.bin` is missing, corrupt,
                // store-unopened, or still minting (`0 ms` wait).
                activated_ephemeral = true;
                true
            } else if self
                .open_sos
                .activate_incident_trng_fault_beacon_only(inc_id, is_test, now)
                .is_ok()
            {
                // D5 ruling: when BOTH flash persistence AND hardware TRNG fail on a new
                // activation, enter the existing fenced beacon-only path (`0x8000_0000..` seq
                // space, `dm_window` closed, non-`K_rec` deterministic identity).
                activated_beacon_only = true;
                true
            } else {
                self.open_sos.abort_ephemeral_incident();
                false
            };
            if activated {
                let cur_state = self.open_sos.persisted_state();
                let id_ok = if self.open_sos.is_using_saved_rec_key() {
                    self.open_identity.is_some()
                } else if activated_beacon_only {
                    // Never reuse a `K_rec` identity in TRNG-fault beacon-only mode: derive the
                    // deterministic non-`K_rec` identity from storage, or keep an existing
                    // non-`K_rec` identity already in RAM.
                    if self.refresh_open_identity_from_storage() {
                        true
                    } else if (self.open_rec_state & OPEN_REC_STATE_AIRED) == 0 {
                        if let Some(ref id) = self.open_identity {
                            self.node
                                .set_open_identity(Some(*id.open_src_id()), cur_state.open_epoch);
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                } else if activated_ephemeral {
                    self.refresh_or_derive_ephemeral_open_identity()
                } else if cur_state.open_id_gen != prev_gen || self.open_identity.is_none() {
                    self.refresh_open_identity_from_storage()
                } else {
                    if cur_state.open_epoch != prev_epoch {
                        self.node.set_open_identity(
                            self.open_identity.as_ref().map(|id| *id.open_src_id()),
                            cur_state.open_epoch,
                        );
                    }
                    true
                };
                if (activated_ephemeral || activated_beacon_only) && !id_ok {
                    // Both flash identity read and TRNG failed (zero signing key material exists).
                    self.open_sos.abort_ephemeral_incident();
                    self.sos_arm = SosArmState::Idle;
                    self.set_headline("SOS NOT SENT: RNG FAULT");
                    self.set_last_msg("SOS NOT SENT: flash & TRNG failed");
                    self.display_dirty = true;
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL OPEN] sos_activate_failed reason=storage_and_trng_failed"
                    );
                } else {
                    self.purge_sos_emergency_tx_slots();
                    self.cancel_rf_target = None;
                    self.sos_activated_ms = now;
                    self.on_sos_group_activated(inc_id, is_test, now);
                    self.enforce_sos_leaf_role();
                    self.sync_sos_protected_peers(now);
                    self.display_dirty = true;
                    let mut inc_hex = [0u8; 16];
                    encode_hex_8(&inc_id, &mut inc_hex);
                    let inc_s = core::str::from_utf8(&inc_hex).unwrap_or("?");
                    if activated_beacon_only {
                        self.set_headline("SOS LIVE (NO TRNG)");
                        self.set_last_msg("NO RESCUE DM");
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL OPEN] sos_activated_trng_fault_beacon_only inc={} test={}",
                            inc_s,
                            is_test
                        );
                    } else if activated_ephemeral {
                        self.set_headline("SOS LIVE (UNSAVED)");
                        self.set_last_msg("FLASH FAULT: KEEP POWERED");
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL OPEN] sos_activated_ephemeral_unsaved inc={} test={} gen={} reason=flash_fault_keep_powered",
                            inc_s,
                            is_test,
                            cur_state.open_id_gen
                        );
                    } else {
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL OPEN] sos_activated inc={} test={}",
                            inc_s,
                            is_test
                        );
                    }
                }
            } else {
                self.sos_arm = SosArmState::Idle;
                self.set_headline("SOS NOT SENT: RNG FAULT");
                self.set_last_msg("SOS NOT SENT: flash & TRNG failed");
                self.display_dirty = true;
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL OPEN] sos_activate_failed reason=storage_and_trng_failed"
                );
            }
        }

        // 2. Advance 72 h post-incident identity rotation lock while inactive.
        let dt_ms = now.saturating_sub(self.last_open_rot_tick_ms);
        if dt_ms >= 1_000 {
            let elapsed_s = (dt_ms / 1_000).min(u64::from(u32::MAX)) as u32;
            self.last_open_rot_tick_ms = now;
            self.open_sos.tick_rotation_lock(elapsed_s);
        }

        // 3. Reset rolling 1-hour Open relay, interrogate, and unset-region SOS airtime windows,
        //    and keep `KestrelNode`'s SOS protected-responder list in sync with window expiries.
        self.sync_sos_protected_peers(now);
        if now.saturating_sub(self.open_distress_relay_hour_start_ms) >= 3_600_000 {
            self.open_distress_relay_hour_start_ms = now;
            self.open_distress_relay_used_ms = 0;
            self.open_text_relay_used_ms = 0;
        }
        if now.saturating_sub(self.open_interrogate_hour_start_ms) >= 3_600_000 {
            self.open_interrogate_hour_start_ms = now;
            self.open_interrogate_used_ms = 0;
        }
        // Rolling 60..65-minute rendezvous duty ledger (`13 × 5-min` buckets = 12 closed + 1 open;
        // never reset on SOS cancel/re-activate so both >1 h SOS decay and anti-reset compliance hold).
        self.tick_sos_rendezvous_ledger(now);

        // F-09 bounded self-recovery: if a transient SOS retune/restore `radio.configure()` failed,
        // stay fail-closed (`radio_ready = false`) during the failed attempt and retry restoring
        // home configuration every 5 s so transient SPI errors never brick LoRa until reboot.
        if !self.radio_ready
            && !self.ble_only
            && self.fault_mode.is_none()
            && self.pre_sos_lora_restore.is_some()
        {
            let now_s = (now / 1_000).min(u64::from(u32::MAX)) as u32;
            if now_s >= self.sos_radio_recovery_next_s {
                let (orig_tx_pwr, orig_preamble) = self
                    .pre_sos_lora_restore
                    .unwrap_or((self.lora_cfg.tx_power_dbm, self.lora_cfg.preamble_syms));
                let mut rcfg = self.lora_cfg;
                if self.region_configured {
                    rcfg.frequency_hz = self.region.frequency_hz;
                    rcfg.bandwidth_khz = self.region.bandwidth_khz;
                    rcfg.spreading_factor = self.region.spreading_factor;
                    rcfg.coding_rate_denom = self.region.coding_rate_denom;
                }
                rcfg.tx_power_dbm = orig_tx_pwr;
                rcfg.preamble_syms = orig_preamble;
                if self.apply_lora_cfg(rcfg) {
                    self.pre_sos_lora_restore = None;
                    self.sos_radio_recovery_next_s = 0;
                    self.set_headline(if self.open_sos.is_distress_active() {
                        if self.open_sos.is_ephemeral_sos() {
                            "SOS LIVE (UNSAVED)"
                        } else if self.open_sos.is_trng_failed() {
                            "SOS LIVE (NO TRNG)"
                        } else {
                            "SOS ACTIVE"
                        }
                    } else {
                        "RADIO READY"
                    });
                    self.display_dirty = true;
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL OPEN] sos_radio_recovered freq={}",
                        rcfg.frequency_hz
                    );
                } else {
                    self.sos_radio_recovery_next_s = now_s.saturating_add(5);
                }
            }
        }

        // 4. Background persist-retry for active ephemeral SOS + idle minting for `open_rec.bin`.
        self.poll_open_sos_persist_retry(now);
        self.poll_open_rec_mint_step(now);

        // 5. Emit scheduled `DISTRESS` (or `DISTRESS_TEST`) beacons when active.
        if self.open_sos.is_distress_active() {
            let resolution = self.current_distress_rf_resolution(now);
            if self.open_identity.is_none() {
                if self.open_sos.is_using_saved_rec_key() {
                    let _ = self.refresh_open_identity_from_saved_rec();
                } else {
                    self.refresh_open_identity_from_storage();
                }
            }
            let pos = self.current_open_position(now);
            let mut f1 = [0u8; LORA_MAX_FRAME_LEN];
            let mut f2 = [0u8; LORA_MAX_FRAME_LEN];
            let outcome = if let Some(ref id) = self.open_identity {
                self.open_sos
                    .poll_scheduled_distress_tx(
                        id,
                        now,
                        7,
                        0xFF,
                        [0, 0],
                        pos,
                        None,
                        "",
                        &mut f1,
                        &mut f2,
                        &mut self.storage,
                    )
                    .ok()
                    .flatten()
            } else {
                None
            };
            if let Some(out) = outcome {
                match out {
                    DistressBuildOutcome::Single { frame1_len: n1, .. } => {
                        if let Some(s1) = f1.get(..n1) {
                            let _ = self.enqueue_open_distress_frame(s1, resolution, now, "SOS_TX");
                        }
                    }
                    DistressBuildOutcome::Pair {
                        frame1_len,
                        frame2_len,
                    } => {
                        if let Some(s1) = f1.get(..frame1_len) {
                            let _ = self.enqueue_open_distress_frame(s1, resolution, now, "SOS_TX");
                        }
                        if let Some(s2) = f2.get(..frame2_len) {
                            let _ = self.enqueue_open_distress_frame(
                                s2,
                                resolution,
                                now.saturating_add(300),
                                "SOS_KEY",
                            );
                        }
                    }
                }
            }
        }

        // 5. Emit scheduled repeated `DISTRESS_CANCEL` frames (`3 × 60 s`) using the volatile
        //    RAM-only `cancel_rf_target` snapshot (never calling `set_assumed_region` after cancel).
        let mut cancel_buf = [0u8; LORA_MAX_FRAME_LEN];
        let cancel_len = if let Some(ref id) = self.open_identity {
            self.open_sos
                .poll_cancel_tx(id, now, 7, 0xFF, "", &mut cancel_buf)
                .ok()
                .flatten()
        } else {
            None
        };
        if let Some(n) = cancel_len {
            if let Some(slice) = cancel_buf.get(..n) {
                let res = self.cancel_rf_resolution();
                let _ = self.enqueue_open_distress_frame(slice, res, now, "SOS_CANCEL");
            }
        }

        // 5b. Clear volatile cancel target and restore configured normal LoRa preset (including
        //     saved TX power and preamble length) once SOS & all cancel repeats have drained.
        if !self.open_sos.is_distress_active()
            && !self.open_sos.has_pending_cancel()
            && !self.rescue_attempt.rf_stay_off_home
            && !self.is_rendezvous_scan_active()
            && !self
                .tx_queue
                .iter()
                .any(|s| s.used && (s.tx_class.is_sos_any() || s.sos_target != SOS_TARGET_NONE))
        {
            self.cancel_rf_target = None;
            self.active_sos_max_dwell_ms = 0;
            self.active_sos_duty_permille = 0;
            if !self.ble_only
                && self.region_configured
                && !self.rescue_attempt.rf_stay_off_home
                && !self.sos_group.is_r4_listen_active()
            {
                let (target_tx_pwr, target_preamble) = self
                    .pre_sos_lora_restore
                    .unwrap_or((self.lora_cfg.tx_power_dbm, self.lora_cfg.preamble_syms));
                let target_freq = self.region.frequency_hz;
                let target_sf = self.region.spreading_factor;
                let target_bw = self.region.bandwidth_khz;
                let target_cr = self.region.coding_rate_denom;
                if self.lora_cfg.frequency_hz != target_freq
                    || self.lora_cfg.spreading_factor != target_sf
                    || (self.lora_cfg.bandwidth_khz - target_bw).abs() > 0.1
                    || self.lora_cfg.coding_rate_denom != target_cr
                    || self.lora_cfg.preamble_syms != target_preamble
                    || self.lora_cfg.tx_power_dbm != target_tx_pwr
                {
                    let mut rcfg = self.lora_cfg;
                    rcfg.frequency_hz = target_freq;
                    rcfg.bandwidth_khz = target_bw;
                    rcfg.spreading_factor = target_sf;
                    rcfg.coding_rate_denom = target_cr;
                    rcfg.preamble_syms = target_preamble;
                    rcfg.tx_power_dbm = target_tx_pwr;
                    if self.apply_lora_cfg(rcfg) {
                        self.pre_sos_lora_restore = None;
                    } else {
                        // F-09: Fail closed if restoring home preset fails mid-sequence; bounded
                        // 5 s self-recovery in `poll_open_sos` keeps retrying safely.
                        self.radio_ready = false;
                        let now_s = (now / 1_000).min(u64::from(u32::MAX)) as u32;
                        self.sos_radio_recovery_next_s = now_s.saturating_add(5);
                        self.set_headline("RADIO FAULT");
                        self.display_dirty = true;
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL WARN] sos_radio_restore_failed freq={}",
                            rcfg.frequency_hz
                        );
                    }
                } else {
                    self.pre_sos_lora_restore = None;
                }
            } else if let Some((orig_tx_pwr, orig_preamble)) = self.pre_sos_lora_restore.take() {
                // NEW-3: Restore pre-SOS drive and preamble on unset boards too so a subsequent
                // `set_region_profile` never inherits the 14 dBm SOS rendezvous drive.
                self.lora_cfg.tx_power_dbm = orig_tx_pwr;
                self.lora_cfg.preamble_syms = orig_preamble;
            }
        }

        // 6. Drain priority-queued Open relays (strictly subject to region-set & 10% cap).
        //    R2 (`RFC-0004 §4.3`): On off-rendezvous regions (`EU868_G1`), `DISTRESS`-family
        //    relays bind to the immutable SOS rendezvous preset (`869.525 MHz`, 10% / 360 s/hr
        //    ledger) at the operator's home drive (clamped <= preset max, no power boost); on
        //    home==rendezvous regions (`US915`/`AU915`/`EU868_G3`), they keep the unchanged normal
        //    relay path. Non-distress `TEXT`/`URGENT` relays track their own home airtime counter
        //    (`open_text_relay_used_ms`) so G3 SOS relays never starve G1 home text relays.
        if !self.is_tx_blocked_region_unset() && !self.open_sos.is_leaf_forced() {
            if let Some(relay) = self.open_sos.pop_next_relay() {
                let is_distress_relay = !matches!(
                    relay.tier(),
                    OpenRelayTier::UrgentOrInterrogate | OpenRelayTier::Text
                );
                if is_distress_relay && !self.ble_only && self.home_differs_from_rendezvous() {
                    let res = self.current_distress_rf_resolution_readonly(now);
                    let preset_opt = match res {
                        DistressRfResolution::RegionRendezvous { preset, .. }
                        | DistressRfResolution::CrossBandNativeFallback { preset, .. } => {
                            Some(preset)
                        }
                        DistressRfResolution::BleOnly => None,
                    };
                    if let Some(preset) = preset_opt {
                        let est_airtime_ms = u64::from(
                            kestrel_core::routing::lora_airtime_ms(
                                relay.frame_bytes().len(),
                                preset.spreading_factor,
                                preset.bandwidth_khz,
                                preset.coding_rate_denom,
                                preset.preamble_syms,
                            )
                            .unwrap_or(1)
                            .max(1),
                        );
                        let rdv_budget_ms = if preset.max_hourly_duty_permille == 0 {
                            3_600_000u64
                        } else {
                            u64::from(preset.max_hourly_duty_permille) * 3_600
                        };
                        if distress_relay_budget_allows(
                            self.open_distress_relay_used_ms,
                            est_airtime_ms,
                            rdv_budget_ms.max(36_000),
                        ) && self.enqueue_tx_inner(
                            relay.frame_bytes(),
                            now.saturating_add(120),
                            "OPEN_RELAY",
                            TxClass::Relay,
                            [0u8; 8],
                            0,
                            false,
                            encode_sos_target(res),
                            RelayGrant::None,
                        ) {
                            self.open_distress_relay_used_ms = self
                                .open_distress_relay_used_ms
                                .saturating_add(est_airtime_ms);
                        }
                    }
                } else {
                    let regional_budget_ms =
                        u64::from(self.region.max_hourly_duty_permille) * 3_600;
                    let est_airtime_ms = if self.ble_only {
                        0u64
                    } else {
                        u64::from(self.node.lora_airtime_ms(relay.frame_bytes().len()).max(1))
                    };
                    let used_ms = if is_distress_relay {
                        self.open_distress_relay_used_ms
                    } else {
                        self.open_text_relay_used_ms
                    };
                    if distress_relay_budget_allows(
                        used_ms,
                        est_airtime_ms,
                        regional_budget_ms.max(36_000),
                    ) {
                        let queued = if self.ble_only {
                            self.enqueue_ble_tx(relay.frame_bytes(), "OPEN_RELAY")
                        } else {
                            self.enqueue_tx_class(
                                relay.frame_bytes(),
                                now.saturating_add(120),
                                "OPEN_RELAY",
                                TxClass::Relay,
                            )
                        };
                        if queued {
                            if is_distress_relay {
                                self.open_distress_relay_used_ms = self
                                    .open_distress_relay_used_ms
                                    .saturating_add(est_airtime_ms);
                            } else {
                                self.open_text_relay_used_ms =
                                    self.open_text_relay_used_ms.saturating_add(est_airtime_ms);
                            }
                        }
                    }
                }
            }
        }
    }

    #[inline(never)]
    fn handle_open_rx_frame(
        &mut self,
        frame: &[u8],
        rssi_dbm: i16,
        snr_db: f32,
        now: u64,
        via_ble: bool,
    ) {
        let max_mtu = if via_ble {
            BLE_MAX_FRAME_LEN
        } else {
            LORA_MAX_FRAME_LEN
        };
        let own_id = *self.node.identity().node_id();
        let interr_res = self.current_distress_rf_resolution_readonly(now);
        let interr_preset = match interr_res {
            DistressRfResolution::RegionRendezvous { preset, .. }
            | DistressRfResolution::CrossBandNativeFallback { preset, .. } => Some(preset),
            DistressRfResolution::BleOnly => None,
        };
        let regional_budget_ms = match interr_preset {
            Some(p) if p.max_hourly_duty_permille > 0 => {
                u64::from(p.max_hourly_duty_permille) * 3_600
            }
            Some(_) => 3_600_000,
            None => (u64::from(self.region.max_hourly_duty_permille) * 3_600).max(36_000),
        };
        let interrogate_est_ms = if self.ble_only {
            0u64
        } else if let Some(p) = interr_preset {
            u64::from(
                kestrel_core::routing::lora_airtime_ms(
                    LORA_MAX_FRAME_LEN,
                    p.spreading_factor,
                    p.bandwidth_khz,
                    p.coding_rate_denom,
                    p.preamble_syms,
                )
                .unwrap_or(1)
                .max(1),
            )
        } else {
            u64::from(self.node.lora_airtime_ms(LORA_MAX_FRAME_LEN).max(1))
        };
        let interrogate_ok = interrogate_answer_budget_allows(
            self.open_interrogate_used_ms,
            interrogate_est_ms,
            regional_budget_ms,
        );
        let role = if self.open_sos.is_leaf_forced() {
            NodeRole::Leaf
        } else {
            self.node.role()
        };
        match self
            .open_sos
            .on_rx_open_frame(frame, max_mtu, now, role, &own_id, interrogate_ok)
        {
            OpenRxOutcome::Dropped(reason) => {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL OPEN_DROP] reason={:?} len={} rssi={} snr={}",
                    reason,
                    frame.len(),
                    rssi_dbm,
                    FmtDec2(snr_db)
                );
            }
            OpenRxOutcome::HopUpgraded {
                kind,
                src_id,
                relay_queued: relay_enqueued,
                ..
            } => {
                let mut src_hex = [0u8; 16];
                encode_hex_8(&src_id, &mut src_hex);
                let src_s = core::str::from_utf8(&src_hex).unwrap_or("?");
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL OPEN_UPGRADE] kind=0x{:02x} src={} relay={} rssi={}",
                    kind,
                    src_s,
                    relay_enqueued,
                    rssi_dbm
                );
            }
            OpenRxOutcome::Verified {
                kind,
                src_id,
                incident_id,
                pow_bits,
                relay_queued: relay_enqueued,
                interrogate_action,
                ..
            } => {
                let parsed_opt = parse_open_pre_verify(frame, max_mtu).ok();
                let (secs, batt_pct, pos, raw_text, open_x25519, hops_taken) = match parsed_opt {
                    Some(ref p) => (
                        p.secs_since_activation,
                        p.batt_pct,
                        p.position,
                        p.text,
                        p.open_x25519,
                        p.header.hop_start.saturating_sub(p.header.hop_limit),
                    ),
                    None => (0, 0xFF, None, "", None, 1),
                };
                // DE-01 v1.5 §2.2 ("Heard directly"): only an unrelayed (`hop_limit == hop_start`)
                // `DISTRESS` received directly on the rendezvous preset counts as a direct catch
                // (never heralds on a different home preset, relayed copies, or BLE copies).
                let direct_on_rendezvous = kind == kestrel_core::open::OPEN_KIND_DISTRESS
                    && !via_ble
                    && hops_taken == 0
                    && self.is_radio_on_sos_rendezvous(now);
                let region_allows_tx = self.region_configured
                    && !matches!(
                        self.current_distress_rf_resolution_readonly(now),
                        DistressRfResolution::BleOnly
                    );
                let push_rep = self.open_inbox.push_verified_de01_ordered(
                    kind,
                    src_id,
                    parsed_opt.as_ref().map(|p| &p.open_pub),
                    open_x25519,
                    incident_id,
                    pow_bits,
                    secs,
                    batt_pct,
                    pos,
                    raw_text,
                    now,
                    direct_on_rendezvous,
                    region_allows_tx,
                    parsed_opt.as_ref().map(|p| (p.header.epoch, p.header.seq)),
                );
                let alarm = push_rep.alarm_active;
                if kind == kestrel_core::open::OPEN_KIND_DISTRESS {
                    self.on_sos_group_distress_rx(src_id, incident_id, now);
                } else if kind == kestrel_core::open::OPEN_KIND_DISTRESS_CANCEL {
                    self.on_sos_group_distress_cancel_rx(src_id, incident_id, now);
                }
                if let Some(old_peer) = push_rep.superseded_rescue_peer {
                    self.finish_rescuer_teardown(old_peer, now);
                }
                if let Some(cancelled_peer) = push_rep.cancelled_rescue_peer {
                    self.finish_rescuer_teardown(cancelled_peer, now);
                    self.set_headline("VICTIM CANCELLED");
                    self.display_dirty = true;
                }
                if push_rep.inbox_full {
                    self.set_headline("INBOX FULL");
                    self.display_dirty = true;
                }
                let mut clean_buf = [0u8; 96];
                let clean_len = strip_bidi_controls(raw_text, &mut clean_buf);
                let clean_text =
                    core::str::from_utf8(clean_buf.get(..clean_len).unwrap_or(&[])).unwrap_or("");
                if !push_rep.stale_ignored
                    && !clean_text.is_empty()
                    && (kind == kestrel_core::open::OPEN_KIND_DISTRESS
                        || kind == kestrel_core::open::OPEN_KIND_DISTRESS_TEST
                        || kind == OPEN_KIND_TEXT
                        || kind == OPEN_KIND_URGENT)
                {
                    self.set_last_msg(clean_text);
                }
                let mut src_hex = [0u8; 16];
                encode_hex_8(&src_id, &mut src_hex);
                let src_s = core::str::from_utf8(&src_hex).unwrap_or("?");
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL OPEN_RX] kind=0x{:02x} src={} pow={} alarm={} relay={} rssi={} text={}",
                    kind,
                    src_s,
                    pow_bits,
                    alarm,
                    relay_enqueued,
                    rssi_dbm,
                    clean_text
                );
                // Answer verified INTERROGATE immediately using cached fix only (`Draft 5 §8`).
                if let InterrogateAction::EmitImmediateAnswer {
                    nonce: challenge_nonce,
                } = interrogate_action
                {
                    if kind == OPEN_KIND_INTERROGATE {
                        let cached_pos = self.current_open_position(now);
                        let res = self.current_distress_rf_resolution(now);
                        let mut f1 = [0u8; LORA_MAX_FRAME_LEN];
                        let mut f2 = [0u8; LORA_MAX_FRAME_LEN];
                        let built = if let Some(ref id) = self.open_identity {
                            self.open_sos
                                .build_interrogate_answer(
                                    id,
                                    now,
                                    7,
                                    0xFF,
                                    [0, 0],
                                    cached_pos,
                                    None,
                                    challenge_nonce,
                                    "",
                                    &mut f1,
                                    &mut f2,
                                )
                                .ok()
                        } else {
                            None
                        };
                        if let Some(out) = built {
                            match out {
                                DistressBuildOutcome::Single { frame1_len: n1, .. } => {
                                    if let Some(s1) = f1.get(..n1) {
                                        if self.enqueue_open_distress_frame(
                                            s1,
                                            res,
                                            now,
                                            "SOS_INTERR",
                                        ) && !self.ble_only
                                        {
                                            let air = match res {
                                                DistressRfResolution::RegionRendezvous {
                                                    preset,
                                                    ..
                                                }
                                                | DistressRfResolution::CrossBandNativeFallback {
                                                    preset,
                                                    ..
                                                } => u64::from(
                                                    kestrel_core::routing::lora_airtime_ms(
                                                        n1,
                                                        preset.spreading_factor,
                                                        preset.bandwidth_khz,
                                                        preset.coding_rate_denom,
                                                        preset.preamble_syms,
                                                    )
                                                    .unwrap_or(1)
                                                    .max(1),
                                                ),
                                                DistressRfResolution::BleOnly => 0,
                                            };
                                            self.open_interrogate_used_ms =
                                                self.open_interrogate_used_ms.saturating_add(air);
                                        }
                                    }
                                }
                                DistressBuildOutcome::Pair {
                                    frame1_len,
                                    frame2_len,
                                } => {
                                    if let Some(s1) = f1.get(..frame1_len) {
                                        if self.enqueue_open_distress_frame(
                                            s1,
                                            res,
                                            now,
                                            "SOS_INTERR",
                                        ) && !self.ble_only
                                        {
                                            let air1 = match res {
                                                DistressRfResolution::RegionRendezvous {
                                                    preset,
                                                    ..
                                                }
                                                | DistressRfResolution::CrossBandNativeFallback {
                                                    preset,
                                                    ..
                                                } => u64::from(
                                                    kestrel_core::routing::lora_airtime_ms(
                                                        frame1_len,
                                                        preset.spreading_factor,
                                                        preset.bandwidth_khz,
                                                        preset.coding_rate_denom,
                                                        preset.preamble_syms,
                                                    )
                                                    .unwrap_or(1)
                                                    .max(1),
                                                ),
                                                DistressRfResolution::BleOnly => 0,
                                            };
                                            self.open_interrogate_used_ms =
                                                self.open_interrogate_used_ms.saturating_add(air1);
                                        }
                                    }
                                    if let Some(s2) = f2.get(..frame2_len) {
                                        if self.enqueue_open_distress_frame(
                                            s2,
                                            res,
                                            now.saturating_add(300),
                                            "SOS_INTERR_KEY",
                                        ) && !self.ble_only
                                        {
                                            let air2 = match res {
                                                DistressRfResolution::RegionRendezvous {
                                                    preset,
                                                    ..
                                                }
                                                | DistressRfResolution::CrossBandNativeFallback {
                                                    preset,
                                                    ..
                                                } => u64::from(
                                                    kestrel_core::routing::lora_airtime_ms(
                                                        frame2_len,
                                                        preset.spreading_factor,
                                                        preset.bandwidth_khz,
                                                        preset.coding_rate_denom,
                                                        preset.preamble_syms,
                                                    )
                                                    .unwrap_or(1)
                                                    .max(1),
                                                ),
                                                DistressRfResolution::BleOnly => 0,
                                            };
                                            self.open_interrogate_used_ms =
                                                self.open_interrogate_used_ms.saturating_add(air2);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                self.display_dirty = true;
            }
        }
    }
}

fn board_id_for_name(board_name: &str) -> u32 {
    // Distinct per-board hardware IDs (`KA-39`, aligned with `kestrel-hal::BoardProfile`).
    match board_name {
        "t3-s3" => 0x4B53_0101,
        "t-deck" => 0x4B53_0102,
        "xiao-s3" => 0x4B53_0103,
        "t5s3-pro" => 0x4B53_0104,
        "station-g2" => 0x4B53_0105,
        "t-dongle-s3" => 0x4B53_0106,
        "t-display-p4" => 0x4B53_0201,
        "t-echo" => 0x4B53_0301,
        "t-echo-lite" => 0x4B53_0302,
        "nrf52840-dongle" => 0x4B53_0303,
        _ => 0x4B53_0001,
    }
}

fn is_degenerate_seed(seed: &[u8; 32]) -> bool {
    seed.iter().all(|&b| b == 0) || seed.iter().all(|&b| b == 0xFF)
}

fn rng_health_check<G: CryptoRng>(rng: &mut G) -> bool {
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    let ok = rng.fill_bytes(&mut a).is_ok()
        && rng.fill_bytes(&mut b).is_ok()
        && !is_degenerate_seed(&a)
        && !is_degenerate_seed(&b)
        && a != b;
    a.zeroize();
    b.zeroize();
    ok
}

fn is_admin_cbor(buf: &[u8]) -> bool {
    let Some(&head) = buf.first() else {
        return false;
    };
    if (head >> 5) != 5 {
        return false;
    }
    let Some(rest) = buf.get(1..) else {
        return false;
    };
    let mut r = CborReader::new(rest);
    matches!((r.read_uint(), r.read_uint()), (Ok(0), Ok(APP_PORT_ADMIN)))
}

#[cfg(feature = "insecure-bench-group")]
fn derive_bench_sender_chain(sender_id: &[u8; 8], epoch: u16) -> [u8; 32] {
    let ep_le = epoch.to_le_bytes();
    hkdf_expand_32(&BENCH_GROUP_MASTER, &[b"bench-sender", sender_id, &ep_le])
}

fn role_name(role: NodeRole) -> &'static str {
    match role {
        NodeRole::Leaf => "leaf",
        NodeRole::Client => "client",
        NodeRole::RouterFill => "fill",
        NodeRole::RouterBackbone => "backbone",
    }
}

fn encode_text_cbor(app_port: u64, text: &str, out: &mut [u8]) -> Result<usize, RadioError> {
    let mut w = CborWriter::new(out);
    w.write_map_header(2)
        .map_err(|_| RadioError::FrameTooLarge)?;
    w.write_uint(0).map_err(|_| RadioError::FrameTooLarge)?;
    w.write_uint(app_port)
        .map_err(|_| RadioError::FrameTooLarge)?;
    w.write_uint(1).map_err(|_| RadioError::FrameTooLarge)?;
    w.write_tstr(text).map_err(|_| RadioError::FrameTooLarge)?;
    Ok(w.len())
}

fn extract_text_from_cbor(buf: &[u8]) -> &str {
    let Some(&head) = buf.first() else {
        return "<empty>";
    };
    if (head >> 5) != 5 {
        return "<cbor>";
    }
    let pairs = usize::from(head & 0x1F);
    let Some(rest) = buf.get(1..) else {
        return "<cbor>";
    };
    let mut r = CborReader::new(rest);
    for _ in 0..pairs {
        let Ok(k) = r.read_uint() else {
            return "<cbor>";
        };
        if k == 1 {
            return r.read_text().unwrap_or("<utf8>");
        }
        if r.read_uint().is_err() {
            return "<cbor>";
        }
    }
    "<empty>"
}

/// Sanitize untrusted RF text before writing to single-line serial logs (`KST-01`).
/// Replaces CR/LF and all ASCII control characters (`< 0x20`, `0x7F`) with spaces.
#[cfg(feature = "debug-plaintext-cli")]
fn write_sanitized_log<W: Write>(w: &mut W, s: &str) {
    for ch in s.chars() {
        let code = ch as u32;
        if code < 0x20 || code == 0x7F {
            let _ = w.write_char(' ');
        } else {
            let _ = w.write_char(ch);
        }
    }
}

#[cfg(feature = "debug-plaintext-cli")]
fn write_json_escaped<W: Write>(w: &mut W, s: &str) {
    for ch in s.chars() {
        match ch {
            '"' => {
                let _ = w.write_str("\\\"");
            }
            '\\' => {
                let _ = w.write_str("\\\\");
            }
            '\n' => {
                let _ = w.write_str("\\n");
            }
            '\r' => {
                let _ = w.write_str("\\r");
            }
            '\t' => {
                let _ = w.write_str("\\t");
            }
            c if (c as u32) < 0x20 => {
                let _ = w.write_str(" ");
            }
            c => {
                let _ = w.write_char(c);
            }
        }
    }
}

fn split_first_word(s: &str) -> (&str, &str) {
    let trimmed = s.trim();
    match trimmed.find(' ') {
        Some(idx) => {
            let a = trimmed.get(..idx).unwrap_or(trimmed);
            let b = trimmed.get(idx + 1..).unwrap_or("").trim();
            (a, b)
        }
        None => (trimmed, ""),
    }
}

fn encode_hex_8(bytes: &[u8; 8], out: &mut [u8; 16]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (i, &b) in bytes.iter().enumerate() {
        if let (Some(hi), Some(&ch)) = (out.get_mut(i * 2), HEX.get(usize::from(b >> 4))) {
            *hi = ch;
        }
        if let (Some(lo), Some(&ch)) = (out.get_mut(i * 2 + 1), HEX.get(usize::from(b & 0x0F))) {
            *lo = ch;
        }
    }
}

fn parse_hex_8(s: &str) -> Option<[u8; 8]> {
    let bytes = s.as_bytes();
    if bytes.len() != 16 {
        return None;
    }
    let mut out = [0u8; 8];
    for i in 0..8 {
        let hi = hex_nibble(*bytes.get(i * 2)?)?;
        let lo = hex_nibble(*bytes.get(i * 2 + 1)?)?;
        if let Some(dst) = out.get_mut(i) {
            *dst = (hi << 4) | lo;
        }
    }
    Some(out)
}

fn parse_hex_32(s: &str) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    let n = decode_hex(s, &mut out)?;
    if n == 32 {
        Some(out)
    } else {
        None
    }
}

fn parse_hex_64(s: &str) -> Option<[u8; 64]> {
    let mut out = [0u8; 64];
    let n = decode_hex(s, &mut out)?;
    if n == 64 {
        Some(out)
    } else {
        None
    }
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (&x, &y)| acc | (x ^ y))
        == 0
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

struct FixedStr<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> FixedStr<N> {
    const fn new() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(self.buf.get(..self.len).unwrap_or(&[])).unwrap_or("")
    }
}

impl<const N: usize> Write for FixedStr<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        let rem = N.saturating_sub(self.len);
        let mut take = bytes.len().min(rem);
        // Security (KST-28): never split a multi-byte UTF-8 codepoint across `FixedStr` capacity.
        while take > 0 && !s.is_char_boundary(take) {
            take -= 1;
        }
        if let (Some(src), Some(dst)) = (
            bytes.get(..take),
            self.buf.get_mut(self.len..self.len + take),
        ) {
            dst.copy_from_slice(src);
            self.len += take;
        }
        Ok(())
    }
}

#[cfg(test)]
mod audit_backstops;
#[cfg(test)]
mod pr6_backstops;

#[cfg(test)]
mod fixed_fmt_tests {
    extern crate std;
    use super::{parse_decimal_f64, FmtBwKhz, FmtDec2, FmtDec4};
    use std::fmt::Write as _;
    use std::{format, string::String};

    #[test]
    fn fixed_point_formatters_match_std_float_display() {
        for q in i8::MIN..=i8::MAX {
            let v = f32::from(q) / 4.0;
            assert_eq!(format!("{}", FmtDec2(v)), format!("{v:.2}"), "q={q}");
        }
        // Tie-point & special-value exactness for FmtDec4 (including 37.00015 +/- 4 ULP).
        let special = [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            0.0,
            -0.0,
            f64::MIN_POSITIVE,
            -f64::MIN_POSITIVE,
            f64::from_bits(1),
            -f64::from_bits(1),
            0.00005,
            -0.00005,
            0.00015,
            -0.00015,
            37.00015,
            -37.00015,
            37.7749,
            -122.4194,
            180.0,
            -180.0,
            1_000_000.0,
            -1_000_000.0,
            // Exact branch boundaries for FmtDec4 (`exp = 49, 50, 51, 52, 63, 64, 100`).
            (1u64 << 49) as f64 + 0.125,
            (1u64 << 50) as f64 + 0.25,
            (1u64 << 50) as f64 + 0.5,
            (1u64 << 50) as f64 + 0.75,
            (1u64 << 51) as f64 + 0.5,
            (1u64 << 52) as f64,
            (1u64 << 63) as f64,
            -((1u64 << 63) as f64),
            18_446_744_073_709_551_616.0, // 2^64 (exp = 64 -> write_u128_dec_no_div)
            1_267_650_600_228_229_401_496_703_205_376.0, // 2^100 (exp = 100)
        ];
        for &c in &special {
            assert_eq!(format!("{}", FmtDec4(c)), format!("{c:.4}"), "c={c:?}");
            if c.is_finite() {
                let center = c.to_bits();
                for d in -4i64..=4 {
                    let v = f64::from_bits(center.wrapping_add(d as u64));
                    assert_eq!(
                        format!("{}", FmtDec4(v)),
                        format!("{v:.4}"),
                        "c={c:?} d={d} v={v:?}"
                    );
                }
            }
        }
        // Dense sweep across critical 1e-5 & tie-point neighborhood around 0, 37, and 180 deg.
        let mut a = String::with_capacity(32);
        let mut b = String::with_capacity(32);
        for &base_k in &[0i64, 370_000, 1_799_000] {
            for off in 0..=1000i64 {
                let k = base_k + off;
                let tie = (k as f64 + 0.5) / 10_000.0;
                for &sign in &[1.0_f64, -1.0_f64] {
                    let center = (tie * sign).to_bits();
                    for d in -4i64..=4 {
                        let v = f64::from_bits(center.wrapping_add(d as u64));
                        a.clear();
                        b.clear();
                        let _ = write!(a, "{}", FmtDec4(v));
                        let _ = write!(b, "{v:.4}");
                        assert_eq!(a, b, "k={k} sign={sign} d={d} v={v:?}");
                    }
                }
            }
        }
        for &bw in &[500.0_f32, 250.0, 125.0, 62.5] {
            assert_eq!(format!("{}", FmtBwKhz(bw)), format!("{bw}"), "bw={bw}");
        }
        assert_eq!(format!("{}", FmtDec2(f32::NAN)), "0.00");
        assert_eq!(format!("{}", FmtBwKhz(f32::NAN)), "0");

        // `parse_decimal_f64` parity & negative cases (replaces `core::num::dec2flt` in bench-dev).
        for s in [
            "0",
            "-0",
            "+0",
            "0.0",
            "-0.0",
            ".5",
            "-.5",
            "+.25",
            "5.",
            "-5.",
            "37.7749",
            "-122.4194",
            "+37.774912345",
            "-179.9999999999",
            "90.0000001",
            "0.000000001",
            "180",
            "-90",
        ] {
            let parsed = parse_decimal_f64(s);
            let std_parsed = s.parse::<f64>();
            assert!(
                parsed.is_some() && std_parsed.is_ok(),
                "valid decimal {s:?} must parse"
            );
            if let (Some(got), Ok(expected)) = (parsed, std_parsed) {
                assert!(
                    (got - expected).abs() < 1e-9,
                    "s={s} got={got:?} expected={expected:?}"
                );
                assert_eq!(got.is_sign_negative(), expected.is_sign_negative(), "s={s}");
            }
        }
        for bad in [
            "",
            "+",
            "-",
            ".",
            "+.",
            "-.",
            "1.2.3",
            "NaN",
            "inf",
            "-inf",
            "1e5",
            "37.7a",
            " 37.7",
            "37.7 ",
            "99999999999999999999999",
        ] {
            assert!(
                parse_decimal_f64(bad).is_none(),
                "invalid decimal {bad:?} must return None"
            );
        }
    }

    /// Full exhaustive audit gate for `FmtDec4` (`cargo test --release -- --ignored`):
    /// - every tie point `(k + 0.5) / 10^4` across +-180 deg with +-4 ULP neighbors (32.4M),
    /// - every `1e-5` step across +-180 deg (36.0M),
    /// - `10^8` random `f64` values across +-180 deg.
    #[test]
    #[ignore]
    fn fmt_dec4_exhaustive_168m_parity() {
        let mut a = String::with_capacity(32);
        let mut b = String::with_capacity(32);
        let mut check = |v: f64| {
            a.clear();
            b.clear();
            let _ = write!(a, "{}", FmtDec4(v));
            let _ = write!(b, "{v:.4}");
            assert_eq!(a, b, "mismatch for v={v:?} bits=0x{:016x}", v.to_bits());
        };
        for k in 0i64..=1_800_000 {
            let base = (k as f64 + 0.5) / 10_000.0;
            for &sign in &[1.0_f64, -1.0_f64] {
                let center = (base * sign).to_bits();
                for d in -4i64..=4 {
                    check(f64::from_bits(center.wrapping_add(d as u64)));
                }
            }
        }
        for k in -18_000_000i64..=18_000_000 {
            check((k as f64) / 100_000.0);
        }
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        for _ in 0..100_000_000u64 {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            let unit = ((z >> 11) as f64) * (1.0 / ((1u64 << 53) as f64));
            check((unit * 360.0) - 180.0);
        }
    }
}
