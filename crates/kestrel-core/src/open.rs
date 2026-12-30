// SPDX-License-Identifier: Apache-2.0 OR MIT

//! RFC-0001 SG-9, RFC-0002 §2.4, and RFC-0003 §6 Open / SOS class (`frame_type = 0x6`).
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap allocation, and fallible
//! (`Result`) error handling throughout. Implements:
//! - Unlinkable HKDF-BLAKE2s open identity derivation from persisted `(ed_seed, x_seed)` + `gen`
//! - Zero-wire-byte Option A key-ground proof-of-work (`BLAKE2s("kestrel-v1-open-pow" || open_pub)`)
//! - Strict fixed-offset v1 core encoder/decoder with append-only `ext_len` skip and UTF-8 check
//! - Opportunistic `open_x25519` carriage (`DISTRESS` inline or bound `DISTRESS_KEY` companion)
//! - Two-stage pre-verify cheap gate + `Ed25519::verify_strict` so relays never allocate or mutate
//!   dedup/quota state before signature verification succeeds.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::{
    blake2s_256_parts, hkdf_expand_32, hkdf_extract, is_low_order_x25519, x25519_public,
    CryptoError,
};
use crate::wire::{
    immutable_header_slice, FrameHeader, FrameType, HEADER_LEN, LORA_MAX_FRAME_LEN, LORA_MAX_HOPS,
    OPEN_TAG,
};

/// Wire version byte for Open/SOS v1 core layout (`RFC-0002 §2.4`).
pub const OPEN_PROTOCOL_VERSION: u8 = 0x01;

/// Domain label for `OPEN_TAG` derivation (`BLAKE2s-256(DOMAIN_OPEN_TAG)[0..4]`).
pub const DOMAIN_OPEN_TAG: &[u8] = b"kestrel-v1-open-tag";
/// Domain salt for `open_ikm = HKDF-Extract(DOMAIN_OPEN_IKM, ed_seed || x_seed)`.
pub const DOMAIN_OPEN_IKM: &[u8] = b"kestrel-v1-open-ikm";
/// Domain label for Ed25519 open identity seed (`HKDF-Expand(open_ikm, label || gen_le)`).
pub const DOMAIN_OPEN_ID: &[u8] = b"kestrel-v1-open-id";
/// Domain label for X25519 open DH seed (`HKDF-Expand(open_ikm, label || gen_le)`).
pub const DOMAIN_OPEN_DH: &[u8] = b"kestrel-v1-open-dh";
/// Domain label for 64-bit open `src_id` (`BLAKE2s-256(label || open_pub)[0..8]`).
pub const DOMAIN_OPEN_NODEID: &[u8] = b"kestrel-v1-open-nodeid";
/// Domain label for key-ground PoW digest (`BLAKE2s-256(label || open_pub)`).
pub const DOMAIN_OPEN_POW: &[u8] = b"kestrel-v1-open-pow";
/// Domain label for Ed25519 signature transcript (`label || frame[6..26] || body_without_sig`).
pub const DOMAIN_OPEN_SIG: &[u8] = b"kestrel-v1-open-sig";

/// Mandatory fixed body prefix length (`open_ver..=ext_len`, 19 bytes).
pub const OPEN_PREFIX_LEN: usize = 19;
/// Fixed length of optional position block (`16 B`).
pub const OPEN_POSITION_LEN: usize = 16;
/// Fixed length of optional `gps_utc` block (`4 B`).
pub const OPEN_GPS_UTC_LEN: usize = 4;
/// Fixed length of optional `challenge_echo` block (`4 B`).
pub const OPEN_CHALLENGE_ECHO_LEN: usize = 4;
/// Fixed length of optional `open_x25519` public key (`32 B`).
pub const OPEN_DH_KEY_LEN: usize = 32;
/// Fixed length of `open_pub` Ed25519 public key (`32 B`).
pub const OPEN_PUB_LEN: usize = 32;

/// Separate KENC storage key for the pre-minted 12-bit PoW saved recovery key (`K_rec`).
pub const OPEN_REC_STORAGE_KEY: &str = "open_rec.bin";
/// Fixed 4-byte magic prefix for `open_rec.bin` (`KOR1`).
pub const OPEN_REC_MAGIC: [u8; 4] = *b"KOR1";
/// Storage format version for `open_rec.bin`.
pub const OPEN_REC_VERSION: u8 = 1;
/// Fixed encoded byte length of `open_rec.bin`:
/// `magic(4) || version(1) || flags(1) || rec_ed_seed(32) || rec_x_seed(32) || rec_gen(4)`.
pub const OPEN_REC_LEN: usize = 74;
/// Flag bit 0 in `open_rec.bin`: `K_rec` has been aired and must be rotated/re-minted on the
/// next healthy idle opportunity (`USED_ROTATE_PENDING`).
pub const OPEN_REC_FLAG_USED_ROTATE_PENDING: u8 = 0x01;
/// Disjoint high-bit generation space base (`0x8000_0000..=0xFFFF_FFFF`) reserved for recovery /
/// corrupt-recovery generations, strictly disjoint from normal generations (`0..=0x7FFF_FFFF`).
pub const OPEN_REC_GEN_BASE: u32 = 0x8000_0000;
/// Fixed length of trailing Ed25519 signature (`64 B`).
pub const OPEN_SIG_LEN: usize = 64;
/// Minimum valid wire length of an `OPEN` frame (`26 + 19 + 32 + 64 = 141 B`).
pub const OPEN_MIN_FRAME_LEN: usize = HEADER_LEN + OPEN_PREFIX_LEN + OPEN_PUB_LEN + OPEN_SIG_LEN;

/// Maximum `hop_start` allowed for non-urgent `OPEN` kinds (`TEXT`, `URGENT`, `INTERROGATE`).
pub const OPEN_NON_URGENT_MAX_HOPS: u8 = 3;

/// Default minimum key-ground PoW leading-zero bits for `TEXT`, `URGENT`, and `INTERROGATE`.
pub const OPEN_TEXT_POW_MIN_BITS: u8 = 12;
/// Minimum key-ground PoW leading-zero bits for the `DISTRESS` family (always `0`, never blocks SOS).
pub const OPEN_DISTRESS_POW_MIN_BITS: u8 = 0;

/// Body flag bit 0: 16-byte position block is present.
pub const OPEN_FLAG_HAS_POSITION: u8 = 0x01;
/// Body flag bit 1: 4-byte `gps_utc` (`u32` LE) is present.
pub const OPEN_FLAG_HAS_GPS_TIME: u8 = 0x02;
/// Body flag bit 2: battery-critical / last-gasp indicator.
pub const OPEN_FLAG_BATTERY_CRITICAL: u8 = 0x04;
/// Body flag bit 3: 4-byte `challenge_echo` (or `INTERROGATE` challenge nonce) is present.
pub const OPEN_FLAG_HAS_CHALLENGE_ECHO: u8 = 0x08;
/// Body flag bit 4: 32-byte `open_x25519` DH public key precedes `open_pub`.
pub const OPEN_FLAG_HAS_DH_KEY: u8 = 0x10;
/// Reserved body flag bits (`5..=7`); MUST be `0` in `open_ver == 0x01`.
pub const OPEN_FLAGS_RESERVED_MASK: u8 = 0xE0;

/// Kind bit 7: distinguishes the `DISTRESS` urgent family (`0x81..=0xFF`) from non-urgent kinds.
pub const OPEN_KIND_URGENT_BIT: u8 = 0x80;
/// Open chat (`Background`, never carries position, `incident_id == 0`).
pub const OPEN_KIND_TEXT: u8 = 0x01;
/// Urgent one-shot message (`Normal`, optional position, `incident_id == 0`, no rendezvous).
pub const OPEN_KIND_URGENT: u8 = 0x02;
/// Responder liveness interrogation (`Normal`, carries `incident_id` + 4-byte challenge nonce).
pub const OPEN_KIND_INTERROGATE: u8 = 0x03;
/// Reserved for future SAR-organization attested responder announcements (`Background`).
pub const OPEN_KIND_RESPONDER_ATTESTED: u8 = 0x04;
/// Persistent emergency distress beacon (`Urgent`, rendezvous, reserved relay share).
pub const OPEN_KIND_DISTRESS: u8 = 0x81;
/// Opportunistic Frame-2 key-only companion carrying `open_x25519` bound to `incident_id`.
pub const OPEN_KIND_DISTRESS_KEY: u8 = 0x82;
/// Honest signed incident cancellation bound to `incident_id`.
pub const OPEN_KIND_DISTRESS_CANCEL: u8 = 0x83;
/// Field-drill distress test frame (same relay path/bucket, no loud alarm).
pub const OPEN_KIND_DISTRESS_TEST: u8 = 0x84;

/// Position source: no fix.
pub const POS_SRC_NONE: u8 = 0;
/// Position source: GNSS receiver fix.
pub const POS_SRC_GNSS: u8 = 1;
/// Position source: manual operator entry.
pub const POS_SRC_MANUAL: u8 = 2;

/// Minimum valid `lat_e7` (`-90.0000000` deg).
pub const MIN_LAT_E7: i32 = -900_000_000;
/// Maximum valid `lat_e7` (`+90.0000000` deg).
pub const MAX_LAT_E7: i32 = 900_000_000;
/// Minimum valid `lon_e7` (`-180.0000000` deg).
pub const MIN_LON_E7: i32 = -1_800_000_000;
/// Maximum valid `lon_e7` (`+180.0000000` deg).
pub const MAX_LON_E7: i32 = 1_800_000_000;

/// Returns `true` iff `kind` belongs to the `DISTRESS` urgent family (`bit 7 == 1`).
#[must_use]
pub const fn is_distress_kind(kind: u8) -> bool {
    (kind & OPEN_KIND_URGENT_BIT) != 0
}

/// Returns `true` iff `kind` is a structurally legal kind byte (`0x00` and `0x80` are invalid).
#[must_use]
pub const fn is_valid_open_kind(kind: u8) -> bool {
    kind != 0x00 && kind != OPEN_KIND_URGENT_BIT
}

/// Canonical `qos_class` for a known `OPEN` kind (`RFC-0002 §2.4`).
#[must_use]
pub const fn canonical_qos_for_kind(kind: u8) -> u8 {
    if is_distress_kind(kind) {
        3
    } else if kind == OPEN_KIND_URGENT || kind == OPEN_KIND_INTERROGATE {
        1
    } else {
        0
    }
}

/// Returns `true` iff `(kind, qos_class)` satisfies the `RFC-0002 §2.4` pre-crypto gate coupling.
#[must_use]
pub const fn qos_matches_open_kind(kind: u8, qos_class: u8) -> bool {
    if !is_valid_open_kind(kind) {
        return false;
    }
    if is_distress_kind(kind) {
        qos_class == 3
    } else {
        match kind {
            OPEN_KIND_TEXT | OPEN_KIND_RESPONDER_ATTESTED => qos_class == 0,
            OPEN_KIND_URGENT | OPEN_KIND_INTERROGATE => qos_class == 1,
            // Unknown non-urgent kinds accept Background (0) or Normal (1) for forward compatibility.
            _ => qos_class <= 1,
        }
    }
}

/// Validate kind-specific cross-field invariants shared by both encoder and pre-verify gate
/// (`RFC-0002 §2.4`).
const fn validate_open_kind_invariants(
    kind: u8,
    hop_start: u8,
    incident_id: [u8; 8],
    has_pos: bool,
    has_echo: bool,
    has_dh: bool,
) -> Result<(), CryptoError> {
    if !is_valid_open_kind(kind) {
        return Err(CryptoError::InvalidMetadata);
    }
    let urgent = is_distress_kind(kind);
    if (!urgent && hop_start > OPEN_NON_URGENT_MAX_HOPS) || hop_start > LORA_MAX_HOPS {
        return Err(CryptoError::InvalidMetadata);
    }
    let zero_inc = incident_id[0] == 0
        && incident_id[1] == 0
        && incident_id[2] == 0
        && incident_id[3] == 0
        && incident_id[4] == 0
        && incident_id[5] == 0
        && incident_id[6] == 0
        && incident_id[7] == 0;
    if kind == OPEN_KIND_TEXT {
        if has_pos || has_dh || !zero_inc {
            return Err(CryptoError::InvalidMetadata);
        }
    } else if kind == OPEN_KIND_URGENT {
        if has_dh || !zero_inc {
            return Err(CryptoError::InvalidMetadata);
        }
    } else if kind == OPEN_KIND_INTERROGATE {
        if !has_echo || has_dh || zero_inc {
            return Err(CryptoError::InvalidMetadata);
        }
    } else if kind == OPEN_KIND_DISTRESS_KEY {
        if !has_dh || zero_inc {
            return Err(CryptoError::InvalidMetadata);
        }
    } else if urgent {
        if zero_inc {
            return Err(CryptoError::InvalidMetadata);
        }
    } else if has_dh {
        return Err(CryptoError::InvalidMetadata);
    }
    Ok(())
}

/// Minimum key-ground PoW leading-zero bits required for `kind`.
#[must_use]
pub const fn min_pow_bits_for_kind(kind: u8, non_urgent_floor: u8) -> u8 {
    if is_distress_kind(kind) {
        OPEN_DISTRESS_POW_MIN_BITS
    } else {
        non_urgent_floor
    }
}

/// Compute `OPEN_TAG = BLAKE2s-256("kestrel-v1-open-tag")[0..4]` (equals [`OPEN_TAG`]).
#[must_use]
pub fn compute_open_tag() -> [u8; 4] {
    let d = blake2s_256_parts(&[DOMAIN_OPEN_TAG]);
    [d[0], d[1], d[2], d[3]]
}

/// Derive 64-bit self-certifying open `src_id = BLAKE2s-256("kestrel-v1-open-nodeid" || open_pub)[0..8]`.
pub fn derive_open_src_id(open_pub: &[u8; 32]) -> Result<[u8; 8], CryptoError> {
    let d = blake2s_256_parts(&[DOMAIN_OPEN_NODEID, open_pub]);
    let nid = [d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]];
    if nid == [0u8; 8] || nid == [0xFFu8; 8] {
        return Err(CryptoError::DegenerateNodeId);
    }
    Ok(nid)
}

/// Compute leading zero bits (MSB-first, `0..=256`, saturated to `u8::MAX = 255`) of
/// `BLAKE2s-256("kestrel-v1-open-pow" || open_pub)` (`RFC-0003 §6.2`, Option A zero-wire PoW).
#[must_use]
pub fn open_pow_leading_zeros(open_pub: &[u8; 32]) -> u8 {
    let digest = blake2s_256_parts(&[DOMAIN_OPEN_POW, open_pub]);
    let mut bits: u16 = 0;
    for byte in digest {
        if byte == 0 {
            bits += 8;
        } else {
            bits += u16::from(byte.leading_zeros() as u8);
            break;
        }
    }
    if bits > 255 {
        255
    } else {
        bits as u8
    }
}

/// Compact 16-byte fixed-layout position block (`RFC-0002 §2.4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenPosition {
    /// Latitude in `1e-7` degrees (`-900_000_000..=900_000_000`).
    pub lat_e7: i32,
    /// Longitude in `1e-7` degrees (`-1_800_000_000..=1_800_000_000`).
    pub lon_e7: i32,
    /// Altitude in meters MSL (signed `i16`).
    pub alt_m: i16,
    /// Horizontal accuracy estimate in meters.
    pub acc_m: u16,
    /// Fix age in seconds (`u16::MAX` saturating).
    pub fix_age_s: u16,
    /// Position source (`POS_SRC_NONE = 0`, `POS_SRC_GNSS = 1`, `POS_SRC_MANUAL = 2`).
    pub src: u8,
    /// Fix quality / staleness metadata flags only (never coarsens DISTRESS coordinates).
    pub precision_flags: u8,
}

impl OpenPosition {
    /// Validate coordinate bounds and source enum.
    pub fn validate(&self) -> Result<(), CryptoError> {
        if !(MIN_LAT_E7..=MAX_LAT_E7).contains(&self.lat_e7)
            || !(MIN_LON_E7..=MAX_LON_E7).contains(&self.lon_e7)
        {
            return Err(CryptoError::InvalidMetadata);
        }
        if self.src > POS_SRC_MANUAL {
            return Err(CryptoError::InvalidMetadata);
        }
        Ok(())
    }

    /// Encode into 16 little-endian bytes.
    pub fn encode(&self, out: &mut [u8]) -> Result<(), CryptoError> {
        self.validate()?;
        let Some(dst) = out.get_mut(..OPEN_POSITION_LEN) else {
            return Err(CryptoError::FrameTooLarge);
        };
        let lat = self.lat_e7.to_le_bytes();
        let lon = self.lon_e7.to_le_bytes();
        let alt = self.alt_m.to_le_bytes();
        let acc = self.acc_m.to_le_bytes();
        let age = self.fix_age_s.to_le_bytes();
        dst.copy_from_slice(&[
            lat[0],
            lat[1],
            lat[2],
            lat[3],
            lon[0],
            lon[1],
            lon[2],
            lon[3],
            alt[0],
            alt[1],
            acc[0],
            acc[1],
            age[0],
            age[1],
            self.src,
            self.precision_flags,
        ]);
        Ok(())
    }

    /// Decode a 16-byte position block for receiver intake (`RFC-0002 §2.4` / `@nobody` ruling):
    /// a truncated buffer still returns `Err(CryptoError::TruncatedFrame)`, whereas an out-of-range
    /// coordinate, unknown `src > POS_SRC_MANUAL`, or `src == POS_SRC_NONE (0)` costs only the
    /// position (`Ok(None)`, rendered as "no location", never `0,0`) and NEVER drops the frame.
    pub fn decode_for_rx(bytes: &[u8]) -> Result<Option<Self>, CryptoError> {
        let Some(b) = bytes.get(..OPEN_POSITION_LEN) else {
            return Err(CryptoError::TruncatedFrame);
        };
        let lat_bytes: [u8; 4] = b
            .get(0..4)
            .and_then(|s| s.try_into().ok())
            .ok_or(CryptoError::TruncatedFrame)?;
        let lon_bytes: [u8; 4] = b
            .get(4..8)
            .and_then(|s| s.try_into().ok())
            .ok_or(CryptoError::TruncatedFrame)?;
        let alt_bytes: [u8; 2] = b
            .get(8..10)
            .and_then(|s| s.try_into().ok())
            .ok_or(CryptoError::TruncatedFrame)?;
        let acc_bytes: [u8; 2] = b
            .get(10..12)
            .and_then(|s| s.try_into().ok())
            .ok_or(CryptoError::TruncatedFrame)?;
        let age_bytes: [u8; 2] = b
            .get(12..14)
            .and_then(|s| s.try_into().ok())
            .ok_or(CryptoError::TruncatedFrame)?;
        let src = *b.get(14).ok_or(CryptoError::TruncatedFrame)?;
        let precision_flags = *b.get(15).ok_or(CryptoError::TruncatedFrame)?;
        let pos = Self {
            lat_e7: i32::from_le_bytes(lat_bytes),
            lon_e7: i32::from_le_bytes(lon_bytes),
            alt_m: i16::from_le_bytes(alt_bytes),
            acc_m: u16::from_le_bytes(acc_bytes),
            fix_age_s: u16::from_le_bytes(age_bytes),
            src,
            precision_flags,
        };
        if pos.src == POS_SRC_NONE || pos.validate().is_err() {
            return Ok(None);
        }
        Ok(Some(pos))
    }

    /// Decode and validate from 16 little-endian bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        let Some(b) = bytes.get(..OPEN_POSITION_LEN) else {
            return Err(CryptoError::TruncatedFrame);
        };
        let lat_bytes: [u8; 4] = b
            .get(0..4)
            .and_then(|s| s.try_into().ok())
            .ok_or(CryptoError::TruncatedFrame)?;
        let lon_bytes: [u8; 4] = b
            .get(4..8)
            .and_then(|s| s.try_into().ok())
            .ok_or(CryptoError::TruncatedFrame)?;
        let alt_bytes: [u8; 2] = b
            .get(8..10)
            .and_then(|s| s.try_into().ok())
            .ok_or(CryptoError::TruncatedFrame)?;
        let acc_bytes: [u8; 2] = b
            .get(10..12)
            .and_then(|s| s.try_into().ok())
            .ok_or(CryptoError::TruncatedFrame)?;
        let age_bytes: [u8; 2] = b
            .get(12..14)
            .and_then(|s| s.try_into().ok())
            .ok_or(CryptoError::TruncatedFrame)?;
        let src = *b.get(14).ok_or(CryptoError::TruncatedFrame)?;
        let precision_flags = *b.get(15).ok_or(CryptoError::TruncatedFrame)?;
        let pos = Self {
            lat_e7: i32::from_le_bytes(lat_bytes),
            lon_e7: i32::from_le_bytes(lon_bytes),
            alt_m: i16::from_le_bytes(alt_bytes),
            acc_m: u16::from_le_bytes(acc_bytes),
            fix_age_s: u16::from_le_bytes(age_bytes),
            src,
            precision_flags,
        };
        pos.validate()?;
        Ok(pos)
    }
}

/// Unlinkable Open/SOS cryptographic identity derived from `(ed_seed, x_seed)` + generation `gen`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct OpenIdentity {
    #[zeroize(skip)]
    generation: u32,
    open_ed_priv: [u8; 32],
    #[zeroize(skip)]
    open_pub: [u8; 32],
    open_x_priv: [u8; 32],
    #[zeroize(skip)]
    open_x25519: [u8; 32],
    #[zeroize(skip)]
    open_src_id: [u8; 8],
    #[zeroize(skip)]
    pow_bits: u8,
}

/// Parameters for building an `OPEN` (`frame_type = 0x6`) wire frame.
#[derive(Debug, Clone, Copy)]
pub struct OpenFrameParams<'a> {
    /// Open-identity monotonic boot epoch (`>= 1`).
    pub epoch: u16,
    /// Open-identity monotonic sequence number (`>= 1`).
    pub seq: u32,
    /// Hop budget (`<= 3` for non-urgent kinds; forced to `7` for defined DISTRESS kinds `0x81..=0x84`; `<= 7` for unknown `0x85..=0xFF` kinds).
    pub hop_start: u8,
    /// Frame kind (`OPEN_KIND_*`, or unknown future kind).
    pub kind: u8,
    /// Random 64-bit incident ID (`0` for `TEXT`/`URGENT`, non-zero for `DISTRESS*`/`INTERROGATE`).
    pub incident_id: [u8; 8],
    /// Elapsed seconds since incident activation (`0` for `TEXT`/`URGENT`).
    pub secs_since_activation: u32,
    /// Battery percentage (`0..=100`, or `0xFF` = unknown).
    pub batt_pct: u8,
    /// Battery-critical / last-gasp flag.
    pub battery_critical: bool,
    /// Compact 2-byte triage code (`[0, 0]` when unused).
    pub triage: [u8; 2],
    /// Optional append-only extension bytes (covered by signature, skipped by v1 parsers).
    pub ext: &'a [u8],
    /// Optional 16-byte position block (forbidden on `TEXT`).
    pub position: Option<OpenPosition>,
    /// Optional UTC Unix timestamp (`u32` LE).
    pub gps_utc: Option<u32>,
    /// Optional 4-byte challenge echo (or `INTERROGATE` responder nonce).
    pub challenge_echo: Option<u32>,
    /// Bounded UTF-8 message text.
    pub text: &'a str,
    /// Whether to embed `open_x25519` (`32 B`) in this frame (DISTRESS family only).
    pub include_dh_key: bool,
}

/// Outcome of opportunistic `DISTRESS` DH-key framing (`§17 Line 5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DistressBuildOutcome {
    /// Single `DISTRESS` frame (carrying `open_x25519` inline, or single last-gasp frame at battery floor).
    Single {
        /// Encoded length of Frame 1 in `frame1_out`.
        frame1_len: usize,
        /// `true` iff `open_x25519` fit inline inside Frame 1.
        dh_inline: bool,
    },
    /// Two-frame opportunistic pair: Frame 1 (`DISTRESS` with text + pos, no DH) + Frame 2
    /// (`DISTRESS_KEY` with `open_x25519`, same `incident_id`, `seq + 1`).
    Pair {
        /// Encoded length of Frame 1 (`DISTRESS`) in `frame1_out`.
        frame1_len: usize,
        /// Encoded length of Frame 2 (`DISTRESS_KEY`) in `frame2_out`.
        frame2_len: usize,
    },
}

/// Parsed `OPEN` frame BEFORE Ed25519 signature verification (`RFC-0003 §6.3` steps 1–3).
///
/// Relays MUST NOT commit dedup/ring/quota state or deliver/forward until
/// [`verify_open_signature`] succeeds on this parsed view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedOpenPreVerify<'a> {
    /// Decoded wire header (`frame_type == FrameType::Open`).
    pub header: FrameHeader,
    /// Wire format version (`OPEN_PROTOCOL_VERSION = 0x01`).
    pub open_ver: u8,
    /// Frame kind byte.
    pub kind: u8,
    /// Raw body flags byte.
    pub flags: u8,
    /// 64-bit incident ID.
    pub incident_id: [u8; 8],
    /// Elapsed seconds since incident activation.
    pub secs_since_activation: u32,
    /// Battery percentage (`0..=100` or `0xFF`).
    pub batt_pct: u8,
    /// Compact 2-byte triage field.
    pub triage: [u8; 2],
    /// Opaque extension bytes skipped by v1 parsers (covered by signature).
    pub ext: &'a [u8],
    /// Optional validated position block.
    pub position: Option<OpenPosition>,
    /// Optional UTC Unix timestamp.
    pub gps_utc: Option<u32>,
    /// Optional 4-byte challenge echo / nonce.
    pub challenge_echo: Option<u32>,
    /// Validated UTF-8 text slice.
    pub text: &'a str,
    /// Optional validated `open_x25519` public key.
    pub open_x25519: Option<[u8; 32]>,
    /// Sender's Ed25519 public key (already matched to `header.src_id`).
    pub open_pub: [u8; 32],
    /// Trailing 64-byte Ed25519 signature.
    pub sig: [u8; 64],
    /// Computed key-ground PoW leading-zero bits of `open_pub`.
    pub pow_bits: u8,
}

/// Cryptographically verified `OPEN` frame (`Ed25519::verify_strict` + `src_id` + PoW floor passed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedOpenFrame<'a> {
    /// Verified parsed contents.
    pub parsed: ParsedOpenPreVerify<'a>,
}

/// Fixed 74-byte KENC record stored in `open_rec.bin` holding a pre-minted 12-bit PoW saved
/// recovery key (`K_rec`) derived from independent TRNG seeds (unlinkable to `identity.bin`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SavedRecoveryKeyRecord {
    /// Record flags (`OPEN_REC_FLAG_USED_ROTATE_PENDING`).
    #[zeroize(skip)]
    pub flags: u8,
    /// Independent 32-byte TRNG Ed25519 seed.
    pub rec_ed_seed: [u8; 32],
    /// Independent 32-byte TRNG X25519 seed.
    pub rec_x_seed: [u8; 32],
    /// Winning minted generation in `OPEN_REC_GEN_BASE..=u32::MAX`.
    #[zeroize(skip)]
    pub rec_gen: u32,
}

impl SavedRecoveryKeyRecord {
    /// Encode into the fixed 74-byte `KOR1` layout.
    #[must_use]
    pub fn encode(&self) -> [u8; OPEN_REC_LEN] {
        let mut out = [0u8; OPEN_REC_LEN];
        if let Some(dst) = out.get_mut(0..4) {
            dst.copy_from_slice(&OPEN_REC_MAGIC);
        }
        if let Some(dst) = out.get_mut(4) {
            *dst = OPEN_REC_VERSION;
        }
        if let Some(dst) = out.get_mut(5) {
            *dst = self.flags & OPEN_REC_FLAG_USED_ROTATE_PENDING;
        }
        if let Some(dst) = out.get_mut(6..38) {
            dst.copy_from_slice(&self.rec_ed_seed);
        }
        if let Some(dst) = out.get_mut(38..70) {
            dst.copy_from_slice(&self.rec_x_seed);
        }
        if let Some(dst) = out.get_mut(70..74) {
            dst.copy_from_slice(&self.rec_gen.to_le_bytes());
        }
        out
    }

    /// Strictly decode, validate (`KOR1`, version 1, reserved flags 0, high-bit `rec_gen`),
    /// re-derive [`OpenIdentity`], and verify `pow_bits >= OPEN_TEXT_POW_MIN_BITS (12)`.
    /// Any failure fails closed (temporary seeds are zeroized on drop).
    pub fn decode_and_verify(raw: &[u8]) -> Result<(Self, OpenIdentity), CryptoError> {
        if raw.len() != OPEN_REC_LEN {
            return Err(CryptoError::TruncatedFrame);
        }
        if raw.get(0..4) != Some(&OPEN_REC_MAGIC[..])
            || raw.get(4).copied() != Some(OPEN_REC_VERSION)
        {
            return Err(CryptoError::InvalidMetadata);
        }
        let flags = raw.get(5).copied().unwrap_or(0xFF);
        if (flags & !OPEN_REC_FLAG_USED_ROTATE_PENDING) != 0 {
            return Err(CryptoError::InvalidMetadata);
        }
        let mut rec_ed_seed = [0u8; 32];
        let mut rec_x_seed = [0u8; 32];
        let mut gen_bytes = [0u8; 4];
        if let Some(s) = raw.get(6..38) {
            rec_ed_seed.copy_from_slice(s);
        }
        if let Some(s) = raw.get(38..70) {
            rec_x_seed.copy_from_slice(s);
        }
        if let Some(s) = raw.get(70..74) {
            gen_bytes.copy_from_slice(s);
        }
        let rec_gen = u32::from_le_bytes(gen_bytes);
        let rec = Self {
            flags,
            rec_ed_seed,
            rec_x_seed,
            rec_gen,
        };
        rec_ed_seed.zeroize();
        rec_x_seed.zeroize();
        if (rec.rec_gen & OPEN_REC_GEN_BASE) == 0 {
            return Err(CryptoError::InvalidMetadata);
        }
        let id = OpenIdentity::derive_from_seeds(&rec.rec_ed_seed, &rec.rec_x_seed, rec.rec_gen)?;
        if id.pow_bits() < OPEN_TEXT_POW_MIN_BITS {
            return Err(CryptoError::InvalidMetadata);
        }
        Ok((rec, id))
    }

    /// Execute up to `max_steps` bounded PoW minting trials from caller-supplied independent TRNG
    /// seeds and high-bit starting generation (`start_gen | OPEN_REC_GEN_BASE`). Returns
    /// `Ok(Some(record))` on the first winning generation (`pow_bits >= OPEN_TEXT_POW_MIN_BITS`)
    /// inside the high-bit generation half (`0x8000_0000..=0xFFFF_FFFF`), or `Ok(None)` if no
    /// generation in this slice met the floor.
    pub fn mint_slice_from_seeds(
        ed_seed: &[u8; 32],
        x_seed: &[u8; 32],
        start_gen_low: u32,
        max_steps: u32,
    ) -> Result<Option<Self>, CryptoError> {
        let clamped_steps = max_steps.min(0x0001_0000);
        // Keep `start_gen..start_gen + clamped_steps` strictly inside `0x8000_0000..=0xFFFF_FFFF`.
        let start_gen = OPEN_REC_GEN_BASE | (start_gen_low & 0x7FFE_FFFF);
        let (found, winning_gen) = OpenIdentity::mint_step(
            ed_seed,
            x_seed,
            start_gen,
            OPEN_TEXT_POW_MIN_BITS,
            clamped_steps,
        )?;
        if let Some(id) = found {
            if (winning_gen & OPEN_REC_GEN_BASE) != 0 && id.pow_bits() >= OPEN_TEXT_POW_MIN_BITS {
                return Ok(Some(Self {
                    flags: 0,
                    rec_ed_seed: *ed_seed,
                    rec_x_seed: *x_seed,
                    rec_gen: winning_gen,
                }));
            }
        }
        Ok(None)
    }
}

fn derive_open_ikm(ed_seed: &[u8; 32], x_seed: &[u8; 32]) -> [u8; 32] {
    let mut ikm_concat = [0u8; 64];
    if let Some(dst) = ikm_concat.get_mut(..32) {
        dst.copy_from_slice(ed_seed);
    }
    if let Some(dst) = ikm_concat.get_mut(32..) {
        dst.copy_from_slice(x_seed);
    }
    let open_ikm = hkdf_extract(DOMAIN_OPEN_IKM, &ikm_concat);
    ikm_concat.zeroize();
    open_ikm
}

impl OpenIdentity {
    /// Derive generation `generation` of the unlinkable open identity from persisted
    /// `(ed_seed, x_seed)` (`RFC-0003 §6.1`).
    pub fn derive_from_seeds(
        ed_seed: &[u8; 32],
        x_seed: &[u8; 32],
        generation: u32,
    ) -> Result<Self, CryptoError> {
        if ed_seed.ct_eq(x_seed).unwrap_u8() != 0 {
            return Err(CryptoError::KeyReuseForbidden);
        }
        let mut open_ikm = derive_open_ikm(ed_seed, x_seed);
        let gen_le = generation.to_le_bytes();
        let open_ed_priv = hkdf_expand_32(&open_ikm, &[DOMAIN_OPEN_ID, &gen_le]);
        let signing = SigningKey::from_bytes(&open_ed_priv);
        let open_pub = signing.verifying_key().to_bytes();
        let pow_bits = open_pow_leading_zeros(&open_pub);
        let res =
            Self::finish_from_ikm_and_ed(&open_ikm, generation, open_ed_priv, open_pub, pow_bits);
        open_ikm.zeroize();
        res
    }

    /// Checkpointed incremental background key-ground PoW minter (`RFC-0003 §6.2`).
    ///
    /// Evaluates up to `max_steps` generations starting at `start_gen` (skipping any degenerate
    /// `src_id` or low-order X25519 generation). Returns `(Some(identity), winning_gen)` once a
    /// generation meets `pow_bits >= target_bits`, or `(None, next_gen_to_try)` so callers can
    /// checkpoint progress across ticks and brownouts without restarting from `0`.
    pub fn mint_step(
        ed_seed: &[u8; 32],
        x_seed: &[u8; 32],
        start_gen: u32,
        target_bits: u8,
        max_steps: u32,
    ) -> Result<(Option<Self>, u32), CryptoError> {
        if ed_seed.ct_eq(x_seed).unwrap_u8() != 0 {
            return Err(CryptoError::KeyReuseForbidden);
        }
        let mut open_ikm = derive_open_ikm(ed_seed, x_seed);
        let mut gen = start_gen;
        for _ in 0..max_steps {
            let gen_le = gen.to_le_bytes();
            let mut open_ed_priv = hkdf_expand_32(&open_ikm, &[DOMAIN_OPEN_ID, &gen_le]);
            let signing = SigningKey::from_bytes(&open_ed_priv);
            let open_pub = signing.verifying_key().to_bytes();
            let pow_bits = open_pow_leading_zeros(&open_pub);
            if pow_bits >= target_bits {
                match Self::finish_from_ikm_and_ed(&open_ikm, gen, open_ed_priv, open_pub, pow_bits)
                {
                    Ok(id) => {
                        open_ikm.zeroize();
                        return Ok((Some(id), gen));
                    }
                    Err(CryptoError::DegenerateNodeId | CryptoError::WeakX25519Key) => {}
                    Err(e) => {
                        open_ikm.zeroize();
                        return Err(e);
                    }
                }
            } else {
                open_ed_priv.zeroize();
            }
            gen = gen.wrapping_add(1);
        }
        open_ikm.zeroize();
        Ok((None, gen))
    }

    fn finish_from_ikm_and_ed(
        open_ikm: &[u8; 32],
        generation: u32,
        mut open_ed_priv: [u8; 32],
        open_pub: [u8; 32],
        pow_bits: u8,
    ) -> Result<Self, CryptoError> {
        let gen_le = generation.to_le_bytes();
        let mut open_x_priv = hkdf_expand_32(open_ikm, &[DOMAIN_OPEN_DH, &gen_le]);
        if open_ed_priv.ct_eq(&open_x_priv).unwrap_u8() != 0 {
            open_ed_priv.zeroize();
            open_x_priv.zeroize();
            return Err(CryptoError::KeyReuseForbidden);
        }
        let open_x25519 = match x25519_public(&open_x_priv) {
            Ok(pk) => pk,
            Err(e) => {
                open_ed_priv.zeroize();
                open_x_priv.zeroize();
                return Err(e);
            }
        };
        let open_src_id = match derive_open_src_id(&open_pub) {
            Ok(id) => id,
            Err(e) => {
                open_ed_priv.zeroize();
                open_x_priv.zeroize();
                return Err(e);
            }
        };
        Ok(Self {
            generation,
            open_ed_priv,
            open_pub,
            open_x_priv,
            open_x25519,
            open_src_id,
            pow_bits,
        })
    }

    /// Generation counter for this open identity.
    #[must_use]
    pub const fn generation(&self) -> u32 {
        self.generation
    }

    /// 64-bit self-certifying open `src_id`.
    #[must_use]
    pub const fn open_src_id(&self) -> &[u8; 8] {
        &self.open_src_id
    }

    /// 32-byte Ed25519 public key.
    #[must_use]
    pub const fn open_pub(&self) -> &[u8; 32] {
        &self.open_pub
    }

    /// 32-byte X25519 public key for post-SOS DM escalation.
    #[must_use]
    pub const fn open_x25519(&self) -> &[u8; 32] {
        &self.open_x25519
    }

    /// 32-byte X25519 private scalar (crate-internal only; used for RFC-0003 §6.4 `open_x25519`
    /// post-SOS `Noise_IK` rescue handshake).
    #[must_use]
    pub(crate) const fn open_x_priv(&self) -> &[u8; 32] {
        &self.open_x_priv
    }

    /// Key-ground PoW leading-zero bits of `open_pub`.
    #[must_use]
    pub const fn pow_bits(&self) -> u8 {
        self.pow_bits
    }

    /// Sign `msg` using `open_ed_priv` (crate-internal only so callers cannot use an
    /// `OpenIdentity` as an arbitrary signing oracle outside `kestrel-v1-open-sig`, N6/IC-9).
    #[must_use]
    pub(crate) fn sign(&self, msg: &[u8]) -> [u8; 64] {
        let sk = SigningKey::from_bytes(&self.open_ed_priv);
        sk.sign(msg).to_bytes()
    }

    /// Build and sign a single `OPEN` (`frame_type = 0x6`) wire frame into `out`.
    ///
    /// For defined `DISTRESS`-family kinds (`0x81..=0x84`), `hop_start` is forced to `7`
    /// (`LORA_MAX_HOPS`) per `RFC-0002 §2.4` and invalid or `POS_SRC_NONE` positions are dropped
    /// rather than failing the SOS build. All bit-7 `DISTRESS`-class kinds cleanly truncate overly
    /// long UTF-8 text at a valid UTF-8 character boundary. Non-urgent kinds return
    /// `Err(CryptoError::FrameTooLarge)` on overflow.
    pub fn build_frame(
        &self,
        params: &OpenFrameParams<'_>,
        max_mtu: usize,
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.build_frame_inner(params, max_mtu, out, is_distress_kind(params.kind))
    }

    fn build_frame_inner(
        &self,
        params: &OpenFrameParams<'_>,
        max_mtu: usize,
        out: &mut [u8],
        allow_text_truncation: bool,
    ) -> Result<usize, CryptoError> {
        // RFC-0002 §2.4 sender ruling: defined DISTRESS-family kinds (`0x81..=0x84`) MUST always
        // transmit with `hop_start = 7` (forced rather than rejected so SOS never fails to build)
        // and drop `POS_SRC_NONE` or invalid positions rather than failing the emergency build.
        let is_defined_distress = matches!(
            params.kind,
            OPEN_KIND_DISTRESS
                | OPEN_KIND_DISTRESS_KEY
                | OPEN_KIND_DISTRESS_CANCEL
                | OPEN_KIND_DISTRESS_TEST
        );
        let effective_hop_start = if is_defined_distress {
            LORA_MAX_HOPS
        } else {
            params.hop_start
        };
        let effective_position = match params.position {
            Some(p) if is_defined_distress && (p.src == POS_SRC_NONE || p.validate().is_err()) => {
                None
            }
            other => other,
        };
        validate_open_kind_invariants(
            params.kind,
            effective_hop_start,
            params.incident_id,
            effective_position.is_some(),
            params.challenge_echo.is_some(),
            params.include_dh_key,
        )?;
        if params.ext.len() > u8::MAX as usize || (params.batt_pct > 100 && params.batt_pct != 0xFF)
        {
            return Err(CryptoError::InvalidMetadata);
        }

        let (flags, opt_len) = compute_open_flags_and_opt_len(params, effective_position.is_some());
        let overhead = HEADER_LEN
            .checked_add(OPEN_PREFIX_LEN)
            .and_then(|n| n.checked_add(params.ext.len()))
            .and_then(|n| n.checked_add(opt_len))
            .and_then(|n| n.checked_add(OPEN_PUB_LEN + OPEN_SIG_LEN))
            .ok_or(CryptoError::FrameTooLarge)?;
        let budget = max_mtu.min(LORA_MAX_FRAME_LEN).min(out.len());
        if overhead > budget {
            return Err(CryptoError::FrameTooLarge);
        }
        let max_text_len = budget - overhead;
        let effective_text = if params.text.len() > max_text_len {
            if !allow_text_truncation {
                return Err(CryptoError::FrameTooLarge);
            }
            truncate_utf8_to_bytes(params.text, max_text_len)
        } else {
            params.text
        };
        let total = overhead
            .checked_add(effective_text.len())
            .ok_or(CryptoError::FrameTooLarge)?;

        let hdr = FrameHeader {
            hop_limit: effective_hop_start,
            transit_flags: 0,
            next_hop: 0,
            relay_id: 0,
            frame_type: FrameType::Open,
            hop_start: effective_hop_start,
            want_ack: false,
            ok_to_bridge: false,
            is_broadcast: true,
            qos_class: canonical_qos_for_kind(params.kind),
            src_id: self.open_src_id,
            dst_tag: OPEN_TAG,
            epoch: params.epoch,
            seq: params.seq,
        };
        hdr.encode(out).map_err(|_| CryptoError::FrameTooLarge)?;

        let mut eff_params = *params;
        eff_params.hop_start = effective_hop_start;
        eff_params.position = effective_position;
        eff_params.text = effective_text;
        let pos = write_open_body_without_sig(self, &eff_params, flags, out)?;
        debug_assert_eq!(pos + OPEN_SIG_LEN, total);

        let sig = sign_open_transcript(self, out.get(..pos).ok_or(CryptoError::FrameTooLarge)?)?;
        out.get_mut(pos..pos + OPEN_SIG_LEN)
            .ok_or(CryptoError::FrameTooLarge)?
            .copy_from_slice(&sig);

        Ok(total)
    }

    /// Build a `DISTRESS` transmission with §17 Line 5 opportunistic `open_x25519` carriage:
    /// - First attempts to fit full text + `open_x25519` inline in Frame 1 (`255 B` LoRa MTU)
    ///   without truncating text.
    /// - If text requires the space, emits Frame 1 without DH (truncating text cleanly at a UTF-8
    ///   char boundary only if text alone exceeds the `255 B` Frame-1 budget, so `DISTRESS` never
    ///   fails to build).
    /// - If `battery_critical == true` (last gasp) or `kind == OPEN_KIND_DISTRESS_TEST` (drill
    ///   ruling): stays single-frame (`Single { dh_inline: false }`) and never emits a 2-frame
    ///   `DISTRESS_KEY` pair.
    /// - Otherwise emits bound Frame 2 (`DISTRESS_KEY` with `open_x25519`, same `incident_id`,
    ///   `seq + 1`).
    pub fn build_distress_opportunistic(
        &self,
        params: &OpenFrameParams<'_>,
        frame1_out: &mut [u8],
        frame2_out: &mut [u8],
    ) -> Result<DistressBuildOutcome, CryptoError> {
        if params.kind != OPEN_KIND_DISTRESS && params.kind != OPEN_KIND_DISTRESS_TEST {
            return Err(CryptoError::InvalidMetadata);
        }
        if params.include_dh_key {
            let mut with_dh = *params;
            with_dh.include_dh_key = true;
            if let Ok(len) = self.build_frame_inner(&with_dh, LORA_MAX_FRAME_LEN, frame1_out, false)
            {
                return Ok(DistressBuildOutcome::Single {
                    frame1_len: len,
                    dh_inline: true,
                });
            }
        }

        // Inline DH disabled or did not fit with full text; build Frame 1 without DH (UTF-8
        // char-boundary truncation only if text alone exceeds the 255 B LoRa frame budget).
        let mut no_dh = *params;
        no_dh.include_dh_key = false;
        let frame1_len = self.build_frame_inner(&no_dh, LORA_MAX_FRAME_LEN, frame1_out, true)?;

        // When DH is explicitly suppressed, at battery floor / last-gasp, or for DISTRESS_TEST
        // drills, stay single-frame without a `DISTRESS_KEY` pair.
        if !params.include_dh_key
            || params.battery_critical
            || params.kind == OPEN_KIND_DISTRESS_TEST
        {
            return Ok(DistressBuildOutcome::Single {
                frame1_len,
                dh_inline: false,
            });
        }

        let next_seq = params
            .seq
            .checked_add(1)
            .ok_or(CryptoError::FrameTooLarge)?;
        let key_params = OpenFrameParams {
            epoch: params.epoch,
            seq: next_seq,
            hop_start: params.hop_start,
            kind: OPEN_KIND_DISTRESS_KEY,
            incident_id: params.incident_id,
            secs_since_activation: params.secs_since_activation,
            batt_pct: params.batt_pct,
            battery_critical: false,
            triage: [0, 0],
            ext: &[],
            position: None,
            gps_utc: None,
            challenge_echo: None,
            text: "",
            include_dh_key: true,
        };
        let frame2_len = self.build_frame(&key_params, LORA_MAX_FRAME_LEN, frame2_out)?;
        Ok(DistressBuildOutcome::Pair {
            frame1_len,
            frame2_len,
        })
    }
}

const fn compute_open_flags_and_opt_len(
    params: &OpenFrameParams<'_>,
    has_pos: bool,
) -> (u8, usize) {
    let has_gps = params.gps_utc.is_some();
    let has_echo = params.challenge_echo.is_some();
    let flags = (if has_pos { OPEN_FLAG_HAS_POSITION } else { 0 })
        | (if has_gps { OPEN_FLAG_HAS_GPS_TIME } else { 0 })
        | (if params.battery_critical {
            OPEN_FLAG_BATTERY_CRITICAL
        } else {
            0
        })
        | (if has_echo {
            OPEN_FLAG_HAS_CHALLENGE_ECHO
        } else {
            0
        })
        | (if params.include_dh_key {
            OPEN_FLAG_HAS_DH_KEY
        } else {
            0
        });
    let opt_len = (if has_pos { OPEN_POSITION_LEN } else { 0 })
        + (if has_gps { OPEN_GPS_UTC_LEN } else { 0 })
        + (if has_echo { OPEN_CHALLENGE_ECHO_LEN } else { 0 })
        + (if params.include_dh_key {
            OPEN_DH_KEY_LEN
        } else {
            0
        });
    (flags, opt_len)
}

fn truncate_utf8_to_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or("")
}

fn write_open_body_without_sig(
    id: &OpenIdentity,
    params: &OpenFrameParams<'_>,
    flags: u8,
    out: &mut [u8],
) -> Result<usize, CryptoError> {
    let mut pos = HEADER_LEN;
    let secs_le = params.secs_since_activation.to_le_bytes();
    let prefix = [
        OPEN_PROTOCOL_VERSION,
        params.kind,
        flags,
        params.incident_id[0],
        params.incident_id[1],
        params.incident_id[2],
        params.incident_id[3],
        params.incident_id[4],
        params.incident_id[5],
        params.incident_id[6],
        params.incident_id[7],
        secs_le[0],
        secs_le[1],
        secs_le[2],
        secs_le[3],
        params.batt_pct,
        params.triage[0],
        params.triage[1],
        params.ext.len() as u8,
    ];
    out.get_mut(pos..pos + OPEN_PREFIX_LEN)
        .ok_or(CryptoError::FrameTooLarge)?
        .copy_from_slice(&prefix);
    pos += OPEN_PREFIX_LEN;

    if !params.ext.is_empty() {
        out.get_mut(pos..pos + params.ext.len())
            .ok_or(CryptoError::FrameTooLarge)?
            .copy_from_slice(params.ext);
        pos += params.ext.len();
    }
    if let Some(p) = params.position {
        p.encode(
            out.get_mut(pos..pos + OPEN_POSITION_LEN)
                .ok_or(CryptoError::FrameTooLarge)?,
        )?;
        pos += OPEN_POSITION_LEN;
    }
    if let Some(utc) = params.gps_utc {
        out.get_mut(pos..pos + OPEN_GPS_UTC_LEN)
            .ok_or(CryptoError::FrameTooLarge)?
            .copy_from_slice(&utc.to_le_bytes());
        pos += OPEN_GPS_UTC_LEN;
    }
    if let Some(echo) = params.challenge_echo {
        out.get_mut(pos..pos + OPEN_CHALLENGE_ECHO_LEN)
            .ok_or(CryptoError::FrameTooLarge)?
            .copy_from_slice(&echo.to_le_bytes());
        pos += OPEN_CHALLENGE_ECHO_LEN;
    }
    if !params.text.is_empty() {
        out.get_mut(pos..pos + params.text.len())
            .ok_or(CryptoError::FrameTooLarge)?
            .copy_from_slice(params.text.as_bytes());
        pos += params.text.len();
    }
    if params.include_dh_key {
        out.get_mut(pos..pos + OPEN_DH_KEY_LEN)
            .ok_or(CryptoError::FrameTooLarge)?
            .copy_from_slice(&id.open_x25519);
        pos += OPEN_DH_KEY_LEN;
    }
    out.get_mut(pos..pos + OPEN_PUB_LEN)
        .ok_or(CryptoError::FrameTooLarge)?
        .copy_from_slice(&id.open_pub);
    pos += OPEN_PUB_LEN;
    Ok(pos)
}

fn sign_open_transcript(
    id: &OpenIdentity,
    frame_without_sig: &[u8],
) -> Result<[u8; 64], CryptoError> {
    let imm = immutable_header_slice(frame_without_sig).map_err(|_| CryptoError::TruncatedFrame)?;
    let body_without_sig = frame_without_sig
        .get(HEADER_LEN..)
        .ok_or(CryptoError::TruncatedFrame)?;
    let mut sig_buf = [0u8; DOMAIN_OPEN_SIG.len() + LORA_MAX_FRAME_LEN];
    let msg_len = DOMAIN_OPEN_SIG
        .len()
        .checked_add(imm.len())
        .and_then(|n| n.checked_add(body_without_sig.len()))
        .ok_or(CryptoError::FrameTooLarge)?;
    if msg_len > sig_buf.len() {
        return Err(CryptoError::FrameTooLarge);
    }
    let d_len = DOMAIN_OPEN_SIG.len();
    sig_buf
        .get_mut(..d_len)
        .ok_or(CryptoError::FrameTooLarge)?
        .copy_from_slice(DOMAIN_OPEN_SIG);
    sig_buf
        .get_mut(d_len..d_len + imm.len())
        .ok_or(CryptoError::FrameTooLarge)?
        .copy_from_slice(imm);
    sig_buf
        .get_mut(d_len + imm.len()..msg_len)
        .ok_or(CryptoError::FrameTooLarge)?
        .copy_from_slice(body_without_sig);
    Ok(id.sign(sig_buf.get(..msg_len).ok_or(CryptoError::FrameTooLarge)?))
}

/// Stage 1 cheap pre-verify gate (`RFC-0003 §6.3` steps 1–3):
/// validates header, body structural bounds, UTF-8 text, `ext_len` skip, optional `open_x25519`
/// low-order check, cheap `src_id` binding (`BLAKE2s`), and computes `pow_bits`.
///
/// Does **not** run `Ed25519::verify_strict`, allowing callers to run read-only `RelaySeenRing`,
/// verify-rate class buckets, PoW floor checks, and read-only open dedup before spending Ed25519
/// verify CPU.
pub fn parse_open_pre_verify(
    frame: &[u8],
    max_mtu: usize,
) -> Result<ParsedOpenPreVerify<'_>, CryptoError> {
    let hdr = FrameHeader::decode(frame, max_mtu.min(LORA_MAX_FRAME_LEN))
        .map_err(|_| CryptoError::TruncatedFrame)?;
    if hdr.frame_type != FrameType::Open {
        return Err(CryptoError::WrongFrameType);
    }
    let body = frame.get(HEADER_LEN..).ok_or(CryptoError::TruncatedFrame)?;
    if frame.len() < OPEN_MIN_FRAME_LEN
        || body.len() < OPEN_PREFIX_LEN + OPEN_PUB_LEN + OPEN_SIG_LEN
    {
        return Err(CryptoError::TruncatedFrame);
    }

    let open_ver = *body.first().ok_or(CryptoError::TruncatedFrame)?;
    if open_ver != OPEN_PROTOCOL_VERSION {
        return Err(CryptoError::InvalidMetadata);
    }
    let kind = *body.get(1).ok_or(CryptoError::TruncatedFrame)?;
    if !qos_matches_open_kind(kind, hdr.qos_class) {
        return Err(CryptoError::InvalidMetadata);
    }
    let flags = *body.get(2).ok_or(CryptoError::TruncatedFrame)?;
    if (flags & OPEN_FLAGS_RESERVED_MASK) != 0 {
        return Err(CryptoError::InvalidMetadata);
    }
    let has_pos = (flags & OPEN_FLAG_HAS_POSITION) != 0;
    let has_gps_time = (flags & OPEN_FLAG_HAS_GPS_TIME) != 0;
    let has_echo = (flags & OPEN_FLAG_HAS_CHALLENGE_ECHO) != 0;
    let has_dh = (flags & OPEN_FLAG_HAS_DH_KEY) != 0;

    let mut incident_id = [0u8; 8];
    incident_id.copy_from_slice(body.get(3..11).ok_or(CryptoError::TruncatedFrame)?);
    let secs_bytes: [u8; 4] = body
        .get(11..15)
        .and_then(|s| s.try_into().ok())
        .ok_or(CryptoError::TruncatedFrame)?;
    let secs_since_activation = u32::from_le_bytes(secs_bytes);
    let batt_pct = *body.get(15).ok_or(CryptoError::TruncatedFrame)?;
    // A2 ruling: `batt_pct` in `101..=254` is accepted on receive (authenticity comes from the
    // Ed25519 signature, not a range check on an advisory field); record the raw value and clamp
    // to `100` for display.
    let triage = [
        *body.get(16).ok_or(CryptoError::TruncatedFrame)?,
        *body.get(17).ok_or(CryptoError::TruncatedFrame)?,
    ];
    let ext_len = usize::from(*body.get(18).ok_or(CryptoError::TruncatedFrame)?);

    validate_open_kind_invariants(kind, hdr.hop_start, incident_id, has_pos, has_echo, has_dh)?;

    // Split fixed trailer (`[open_x25519(32)] || open_pub(32) || sig(64)`) using subtraction only.
    let trailer_len = OPEN_PUB_LEN + OPEN_SIG_LEN + if has_dh { OPEN_DH_KEY_LEN } else { 0 };
    if body.len() < OPEN_PREFIX_LEN + trailer_len {
        return Err(CryptoError::TruncatedFrame);
    }
    let content_end = body.len() - trailer_len;

    let (ext, position, gps_utc, challenge_echo, text) =
        parse_open_optional_content(body, content_end, ext_len, has_pos, has_gps_time, has_echo)?;

    let mut tpos = content_end;
    let open_x25519 = if has_dh {
        let mut xpk = [0u8; 32];
        xpk.copy_from_slice(
            body.get(tpos..tpos + OPEN_DH_KEY_LEN)
                .ok_or(CryptoError::TruncatedFrame)?,
        );
        if is_low_order_x25519(&xpk) {
            return Err(CryptoError::WeakX25519Key);
        }
        tpos += OPEN_DH_KEY_LEN;
        Some(xpk)
    } else {
        None
    };

    let mut open_pub = [0u8; 32];
    open_pub.copy_from_slice(
        body.get(tpos..tpos + OPEN_PUB_LEN)
            .ok_or(CryptoError::TruncatedFrame)?,
    );
    tpos += OPEN_PUB_LEN;

    let mut sig = [0u8; 64];
    sig.copy_from_slice(
        body.get(tpos..tpos + OPEN_SIG_LEN)
            .ok_or(CryptoError::TruncatedFrame)?,
    );

    // Cheap self-certifying `src_id` check BEFORE verify_strict.
    if derive_open_src_id(&open_pub)? != hdr.src_id {
        return Err(CryptoError::NodeIdMismatch);
    }

    let pow_bits = open_pow_leading_zeros(&open_pub);

    Ok(ParsedOpenPreVerify {
        header: hdr,
        open_ver,
        kind,
        flags,
        incident_id,
        secs_since_activation,
        batt_pct,
        triage,
        ext,
        position,
        gps_utc,
        challenge_echo,
        text,
        open_x25519,
        open_pub,
        sig,
        pow_bits,
    })
}

type OpenContentTuple<'a> = (
    &'a [u8],
    Option<OpenPosition>,
    Option<u32>,
    Option<u32>,
    &'a str,
);

fn parse_open_optional_content(
    body: &[u8],
    content_end: usize,
    ext_len: usize,
    has_pos: bool,
    has_gps_time: bool,
    has_echo: bool,
) -> Result<OpenContentTuple<'_>, CryptoError> {
    let mut pos = OPEN_PREFIX_LEN;
    if content_end - pos < ext_len {
        return Err(CryptoError::TruncatedFrame);
    }
    let ext = body
        .get(pos..pos + ext_len)
        .ok_or(CryptoError::TruncatedFrame)?;
    pos += ext_len;

    let position = if has_pos {
        if content_end - pos < OPEN_POSITION_LEN {
            return Err(CryptoError::TruncatedFrame);
        }
        let p = OpenPosition::decode_for_rx(
            body.get(pos..pos + OPEN_POSITION_LEN)
                .ok_or(CryptoError::TruncatedFrame)?,
        )?;
        pos += OPEN_POSITION_LEN;
        p
    } else {
        None
    };

    let gps_utc = if has_gps_time {
        if content_end - pos < OPEN_GPS_UTC_LEN {
            return Err(CryptoError::TruncatedFrame);
        }
        let u_bytes: [u8; 4] = body
            .get(pos..pos + OPEN_GPS_UTC_LEN)
            .and_then(|s| s.try_into().ok())
            .ok_or(CryptoError::TruncatedFrame)?;
        pos += OPEN_GPS_UTC_LEN;
        Some(u32::from_le_bytes(u_bytes))
    } else {
        None
    };

    let challenge_echo = if has_echo {
        if content_end - pos < OPEN_CHALLENGE_ECHO_LEN {
            return Err(CryptoError::TruncatedFrame);
        }
        let e_bytes: [u8; 4] = body
            .get(pos..pos + OPEN_CHALLENGE_ECHO_LEN)
            .and_then(|s| s.try_into().ok())
            .ok_or(CryptoError::TruncatedFrame)?;
        pos += OPEN_CHALLENGE_ECHO_LEN;
        Some(u32::from_le_bytes(e_bytes))
    } else {
        None
    };

    let text_bytes = body
        .get(pos..content_end)
        .ok_or(CryptoError::TruncatedFrame)?;
    let text = core::str::from_utf8(text_bytes).map_err(|_| CryptoError::InvalidMetadata)?;
    Ok((ext, position, gps_utc, challenge_echo, text))
}

/// Stage 2 strict Ed25519 verification (`RFC-0001 SG-9.1`, `RFC-0003 §6.3` step 5).
///
/// Rejects small-order Ed25519 keys via `VerifyingKey::verify_strict`.
pub fn verify_open_signature(
    parsed: &ParsedOpenPreVerify<'_>,
    frame: &[u8],
) -> Result<(), CryptoError> {
    if frame.len() < OPEN_MIN_FRAME_LEN || frame.len() > LORA_MAX_FRAME_LEN {
        return Err(CryptoError::TruncatedFrame);
    }
    let imm = immutable_header_slice(frame).map_err(|_| CryptoError::TruncatedFrame)?;
    let sig_start = frame.len() - OPEN_SIG_LEN;
    let body_without_sig = frame
        .get(HEADER_LEN..sig_start)
        .ok_or(CryptoError::TruncatedFrame)?;

    let mut sig_buf = [0u8; DOMAIN_OPEN_SIG.len() + LORA_MAX_FRAME_LEN];
    let d_len = DOMAIN_OPEN_SIG.len();
    let msg_len = d_len + imm.len() + body_without_sig.len();
    if msg_len > sig_buf.len() {
        return Err(CryptoError::FrameTooLarge);
    }
    sig_buf
        .get_mut(..d_len)
        .ok_or(CryptoError::FrameTooLarge)?
        .copy_from_slice(DOMAIN_OPEN_SIG);
    sig_buf
        .get_mut(d_len..d_len + imm.len())
        .ok_or(CryptoError::FrameTooLarge)?
        .copy_from_slice(imm);
    sig_buf
        .get_mut(d_len + imm.len()..msg_len)
        .ok_or(CryptoError::FrameTooLarge)?
        .copy_from_slice(body_without_sig);

    let vk =
        VerifyingKey::from_bytes(&parsed.open_pub).map_err(|_| CryptoError::InvalidSignature)?;
    let sig = Signature::from_bytes(&parsed.sig);
    vk.verify_strict(
        sig_buf.get(..msg_len).ok_or(CryptoError::FrameTooLarge)?,
        &sig,
    )
    .map_err(|_| CryptoError::InvalidSignature)
}

/// Complete verification helper: pre-verify gate + PoW class floor + `Ed25519::verify_strict`.
pub fn verify_open_frame(
    frame: &[u8],
    max_mtu: usize,
    non_urgent_pow_floor: u8,
) -> Result<VerifiedOpenFrame<'_>, CryptoError> {
    let parsed = parse_open_pre_verify(frame, max_mtu)?;
    let min_pow = min_pow_bits_for_kind(parsed.kind, non_urgent_pow_floor);
    if parsed.pow_bits < min_pow {
        return Err(CryptoError::InvalidSignature);
    }
    verify_open_signature(&parsed, frame)?;
    Ok(VerifiedOpenFrame { parsed })
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::too_many_lines
)]
mod tests {
    use super::*;

    fn test_seeds() -> ([u8; 32], [u8; 32]) {
        ([0x11u8; 32], [0x22u8; 32])
    }

    #[test]
    fn open_tag_constant_matches_blake2s() {
        assert_eq!(compute_open_tag(), OPEN_TAG);
        assert_ne!(OPEN_TAG, [0x00; 4]);
        assert_ne!(OPEN_TAG, [0xFF; 4]);
    }

    #[test]
    fn open_identity_is_unlinkable_to_private_node_id() {
        let (ed, x) = test_seeds();
        let priv_id = crate::crypto::NodeIdentity::from_seeds(ed, x).unwrap();
        let open_id = OpenIdentity::derive_from_seeds(&ed, &x, 0).unwrap();
        assert_ne!(open_id.open_src_id(), priv_id.node_id());
        assert_ne!(open_id.open_pub(), priv_id.ed_pub());
        assert_ne!(open_id.open_x25519(), priv_id.x_pub());
        let open_id_1 = OpenIdentity::derive_from_seeds(&ed, &x, 1).unwrap();
        assert_ne!(open_id_1.open_src_id(), open_id.open_src_id());
    }

    #[test]
    fn byte_budgets_match_spec_exact_integers() {
        let (ed, x) = test_seeds();
        let id = OpenIdentity::derive_from_seeds(&ed, &x, 0).unwrap();
        let mut buf = [0u8; LORA_MAX_FRAME_LEN];

        // TEXT empty => 141 B (leaving 81 B at 222 B cap).
        let text_len = id
            .build_frame(
                &OpenFrameParams {
                    epoch: 1,
                    seq: 1,
                    hop_start: 3,
                    kind: OPEN_KIND_TEXT,
                    incident_id: [0; 8],
                    secs_since_activation: 0,
                    batt_pct: 90,
                    battery_critical: false,
                    triage: [0, 0],
                    ext: &[],
                    position: None,
                    gps_utc: None,
                    challenge_echo: None,
                    text: "",
                    include_dh_key: false,
                },
                222,
                &mut buf,
            )
            .unwrap();
        assert_eq!(text_len, 141);

        let sample_pos = OpenPosition {
            lat_e7: 377_749_295,
            lon_e7: -1_224_194_155,
            alt_m: 1200,
            acc_m: 5,
            fix_age_s: 3,
            src: POS_SRC_GNSS,
            precision_flags: 0,
        };

        // DISTRESS + pos + gps_utc + open_x25519, empty text => 193 B (62 B text fits in 255 B!).
        let d_dh_len = id
            .build_frame(
                &OpenFrameParams {
                    epoch: 1,
                    seq: 2,
                    hop_start: 7,
                    kind: OPEN_KIND_DISTRESS,
                    incident_id: [0xA1; 8],
                    secs_since_activation: 0,
                    batt_pct: 85,
                    battery_critical: false,
                    triage: [1, 2],
                    ext: &[],
                    position: Some(sample_pos),
                    gps_utc: Some(1_798_155_000),
                    challenge_echo: None,
                    text: "",
                    include_dh_key: true,
                },
                LORA_MAX_FRAME_LEN,
                &mut buf,
            )
            .unwrap();
        assert_eq!(d_dh_len, 193);

        // With 4-byte challenge_echo => 197 B (58 B text fits in 255 B!).
        let d_echo_len = id
            .build_frame(
                &OpenFrameParams {
                    epoch: 1,
                    seq: 3,
                    hop_start: 7,
                    kind: OPEN_KIND_DISTRESS,
                    incident_id: [0xA1; 8],
                    secs_since_activation: 300,
                    batt_pct: 84,
                    battery_critical: false,
                    triage: [1, 2],
                    ext: &[],
                    position: Some(sample_pos),
                    gps_utc: Some(1_798_155_300),
                    challenge_echo: Some(0xDEAD_BEEF),
                    text: "",
                    include_dh_key: true,
                },
                LORA_MAX_FRAME_LEN,
                &mut buf,
            )
            .unwrap();
        assert_eq!(d_echo_len, 197);

        // DISTRESS_KEY companion => 173 B.
        let mut f1 = [0u8; LORA_MAX_FRAME_LEN];
        let mut f2 = [0u8; LORA_MAX_FRAME_LEN];
        let long_text =
            "Broken leg near ridge trail mile 14, cold wind, two people, need litter evac!";
        assert!(long_text.len() > 62 && long_text.len() <= 94);
        let outcome = id
            .build_distress_opportunistic(
                &OpenFrameParams {
                    epoch: 1,
                    seq: 10,
                    hop_start: 7,
                    kind: OPEN_KIND_DISTRESS,
                    incident_id: [0xB2; 8],
                    secs_since_activation: 12,
                    batt_pct: 77,
                    battery_critical: false,
                    triage: [2, 1],
                    ext: &[],
                    position: Some(sample_pos),
                    gps_utc: Some(1_798_155_012),
                    challenge_echo: None,
                    text: long_text,
                    include_dh_key: true,
                },
                &mut f1,
                &mut f2,
            )
            .unwrap();
        match outcome {
            DistressBuildOutcome::Pair {
                frame1_len,
                frame2_len,
            } => {
                assert_eq!(frame1_len, 161 + long_text.len());
                assert_eq!(frame2_len, 173);
                let v1 = verify_open_frame(&f1[..frame1_len], LORA_MAX_FRAME_LEN, 12).unwrap();
                let v2 = verify_open_frame(&f2[..frame2_len], LORA_MAX_FRAME_LEN, 12).unwrap();
                assert_eq!(v1.parsed.kind, OPEN_KIND_DISTRESS);
                assert!(v1.parsed.open_x25519.is_none());
                assert_eq!(v1.parsed.text, long_text);
                assert_eq!(v2.parsed.kind, OPEN_KIND_DISTRESS_KEY);
                assert_eq!(v2.parsed.open_x25519, Some(*id.open_x25519()));
                assert_eq!(v2.parsed.incident_id, [0xB2; 8]);
                assert_eq!(v2.parsed.header.seq, 11);
            }
            DistressBuildOutcome::Single { .. } => panic!("expected 2-frame opportunistic pair"),
        }

        // MW14: When `include_dh_key == false`, `build_distress_opportunistic` MUST suppress BOTH
        // inline `open_x25519` (short text) AND Frame 2 `DISTRESS_KEY` pairing (long text)!
        for (seq, text) in [(12u32, "short"), (13u32, long_text)] {
            let mut nf1 = [0u8; LORA_MAX_FRAME_LEN];
            let mut nf2 = [0u8; LORA_MAX_FRAME_LEN];
            let out_no_dh = id
                .build_distress_opportunistic(
                    &OpenFrameParams {
                        epoch: 1,
                        seq,
                        hop_start: 7,
                        kind: OPEN_KIND_DISTRESS,
                        incident_id: [0xB2; 8],
                        secs_since_activation: 12,
                        batt_pct: 77,
                        battery_critical: false,
                        triage: [2, 1],
                        ext: &[],
                        position: Some(sample_pos),
                        gps_utc: Some(1_798_155_012),
                        challenge_echo: None,
                        text,
                        include_dh_key: false,
                    },
                    &mut nf1,
                    &mut nf2,
                )
                .unwrap();
            match out_no_dh {
                DistressBuildOutcome::Single {
                    frame1_len,
                    dh_inline,
                } => {
                    assert!(!dh_inline, "include_dh_key=false must set dh_inline=false");
                    let v = verify_open_frame(&nf1[..frame1_len], LORA_MAX_FRAME_LEN, 12).unwrap();
                    assert_eq!(v.parsed.kind, OPEN_KIND_DISTRESS);
                    assert!(
                        v.parsed.open_x25519.is_none(),
                        "include_dh_key=false must omit open_x25519"
                    );
                    assert_eq!(v.parsed.text, text);
                }
                DistressBuildOutcome::Pair { .. } => {
                    panic!("include_dh_key=false must NEVER emit a DISTRESS_KEY Frame 2 pair")
                }
            }
        }
    }

    #[test]
    fn ext_bytes_skipped_and_authenticated_and_unknown_kinds_verified() {
        let (ed, x) = test_seeds();
        let id = OpenIdentity::derive_from_seeds(&ed, &x, 0).unwrap();
        let mut buf = [0u8; LORA_MAX_FRAME_LEN];
        let n = id
            .build_frame(
                &OpenFrameParams {
                    epoch: 2,
                    seq: 7,
                    hop_start: 7,
                    kind: 0x99, // unknown future urgent kind
                    incident_id: [0x55; 8],
                    secs_since_activation: 42,
                    batt_pct: 50,
                    battery_critical: false,
                    triage: [0, 0],
                    ext: &[0xDE, 0xAD, 0xBE, 0xEF],
                    position: None,
                    gps_utc: None,
                    challenge_echo: None,
                    text: "future",
                    include_dh_key: false,
                },
                LORA_MAX_FRAME_LEN,
                &mut buf,
            )
            .unwrap();

        let v = verify_open_frame(&buf[..n], LORA_MAX_FRAME_LEN, 12).unwrap();
        assert_eq!(v.parsed.kind, 0x99);
        assert_eq!(v.parsed.ext, &[0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(v.parsed.text, "future");

        // Tampering with an ext byte MUST fail signature verification.
        buf[HEADER_LEN + OPEN_PREFIX_LEN] ^= 0x01;
        assert_eq!(
            verify_open_frame(&buf[..n], LORA_MAX_FRAME_LEN, 12),
            Err(CryptoError::InvalidSignature)
        );
    }

    #[test]
    fn checkpointed_pow_minter_and_class_floors() {
        let (ed, x) = test_seeds();
        let mut cursor = 0u32;
        let minted = loop {
            let (found, next_gen) = OpenIdentity::mint_step(&ed, &x, cursor, 6, 32).unwrap();
            cursor = next_gen;
            if let Some(id) = found {
                break id;
            }
            assert!(cursor < 4096, "6-bit PoW should finish quickly");
        };
        assert!(minted.pow_bits() >= 6);
        // Re-deriving directly from the winning generation yields identical keys & PoW.
        let again = OpenIdentity::derive_from_seeds(&ed, &x, minted.generation()).unwrap();
        assert_eq!(again.open_pub(), minted.open_pub());
        assert_eq!(again.pow_bits(), minted.pow_bits());
    }
}
