// SPDX-License-Identifier: Apache-2.0 OR MIT

//! RFC-0001 SG-9, RFC-0003 §6, and RFC-0004 §1.3 / §3.2 / §4.0a Open / SOS node engine.
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap allocation, zero panics/indexing.
//! Designed to live **beside** `KestrelNode` (keeping `KestrelNode<16, 8, 2>` below its 38 KiB
//! compile-time static RAM tripwire) while enforcing complete SG-9 isolation from `KeyStore`,
//! `NeighborTable`, `NextHopTable`, and `AuthReplayTable`.

use kestrel_core::crypto::{blake2s_256_parts, CryptoError};
use kestrel_core::open::{
    is_distress_kind, min_pow_bits_for_kind, parse_open_pre_verify, verify_open_signature,
    DistressBuildOutcome, OpenFrameParams, OpenIdentity, OpenPosition, SavedRecoveryKeyRecord,
    OPEN_FLAG_HAS_CHALLENGE_ECHO, OPEN_KIND_DISTRESS, OPEN_KIND_DISTRESS_CANCEL,
    OPEN_KIND_DISTRESS_KEY, OPEN_KIND_DISTRESS_TEST, OPEN_KIND_INTERROGATE, OPEN_KIND_URGENT,
    OPEN_REC_GEN_BASE, OPEN_REC_LEN, OPEN_REC_STORAGE_KEY, OPEN_TEXT_POW_MIN_BITS,
};
use kestrel_core::routing::{NodeRole, RegionId};
use kestrel_core::wire::{
    node_handle, FrameHeader, HEADER_LEN, LORA_MAX_FRAME_LEN, MUTABLE_PREFIX_LEN,
};
use kestrel_hal::{CryptoRng, SecureStorage, StorageError, WriteDurabilityState};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

/// KENC storage key for Open/SOS persisted identity generation, epoch, and active incident state.
/// Strictly separate from `region.bin` (`RFC-0004 §4.0a`).
pub const OPEN_SOS_STORAGE_KEY: &str = "open_sos.bin";
const OPEN_SOS_MAGIC: [u8; 4] = *b"KOS1";
const OPEN_SOS_RECORD_LEN: usize = 36;

/// Activation burst schedule in seconds (`Draft 5 §8`: 0, 30, 60, 120, 180 s), then steady 300 s.
pub const DISTRESS_ACTIVATION_OFFSETS_S: [u32; 5] = [0, 30, 60, 120, 180];
/// Steady-state maximum interval between `DISTRESS` beacons (`5 min = 300 s`, never stretches).
pub const DISTRESS_STEADY_INTERVAL_MS: u64 = 300_000;
/// `DISTRESS_CANCEL` repeat count and spacing (`3 × 60 s`).
pub const DISTRESS_CANCEL_REPEATS: u8 = 3;
/// Spacing between repeated `DISTRESS_CANCEL` frames (`60 s`).
pub const DISTRESS_CANCEL_SPACING_MS: u64 = 60_000;
/// Identity rotation lock window after a `DISTRESS` incident (`72 h = 259,200 s`).
pub const OPEN_ROTATION_LOCK_SECS: u32 = 72 * 3600;
/// Post-SOS `Noise_IK` DM window anchored to the last `DISTRESS` TX (`30 min = 1,800,000 ms`).
pub const POST_SOS_DM_WINDOW_MS: u64 = 1_800_000;
/// Maximum concurrent uncompleted pending `Noise_IK` responder slots inside the post-SOS window
/// (`K = 2`, approved M-2 hybrid: defeats single-key squatting and lets two honest SAR units race
/// cleanly while bounding unpinned `SessionSlot` usage to `2/8`).
pub const POST_SOS_PENDING_SLOTS: usize = 2;
/// Uncompleted pending `Noise_IK` handshake TTL inside the post-SOS window (`120 s`), anchored to
/// first admission so a single responder cannot slide the TTL forward indefinitely via retries.
pub const POST_SOS_PENDING_HS_TTL_MS: u64 = 120_000;
/// Per-peer cooldown (`300 s`) applied after a pending responder's `120 s` TTL expires without
/// completing `DM_DATA`, after local handshake failure (`on_handshake_failed`), or after the
/// victim explicitly drops that responder via [`PostSosDmWindow::drop_responder_and_reopen`].
pub const POST_SOS_RESPONDER_COOLDOWN_MS: u64 = 300_000;
/// Minimum spacing (`10 s`) between idempotent same-ID `Noise_IK` Msg1 retries inside a live
/// pending slot, bounding single-ID Msg2 amplification while preserving lost-Msg2 recovery.
pub const POST_SOS_PENDING_RETRY_MIN_GAP_MS: u64 = 10_000;
/// Bounded per-peer cooldown table capacity (`4 × K`, = 8 entries at `K = 2`).
pub const POST_SOS_COOLDOWN_CAP: usize = POST_SOS_PENDING_SLOTS * 4;
/// High-bit disjoint generation range used for TRNG corrupt-epoch / saved recovery keys
/// (`>= 0x8000_0000`), strictly disjoint from sequential/mined generations (`0..0x7FFF_FFFF`).
pub const OPEN_CORRUPT_GEN_BASE: u32 = OPEN_REC_GEN_BASE;

/// Bounded exponential backoff schedule (`30 s -> 60 s -> 120 s -> 240 s -> 480 s`, 5 attempts
/// over ~15.5 min) for persisting an active ephemeral SOS back into `open_sos.bin`.
pub const PERSIST_RETRY_BACKOFFS_MS: [u64; 5] = [30_000, 60_000, 120_000, 240_000, 480_000];
/// Maximum persist-retry attempts per boot before stopping writes and keeping the unsaved banner.
pub const PERSIST_RETRY_MAX_ATTEMPTS: u8 = 5;
/// Maximum time (ms) to wait for an asynchronous mirrored-flash backend (e.g., nRF52840 MPSL
/// `kenc_flash_flush_task`) to confirm physical durability after `write` + `commit_dual_slot`
/// before treating the attempt as failed and advancing backoff (`10 s`, >6x `KC-122`'s `1500 ms`
/// flush budget and well below the `30 s` initial retry backoff).
pub const PERSIST_RETRY_FLUSH_TIMEOUT_MS: u64 = 10_000;

/// Result of one [`OpenSosEngine::try_persist_retry_step`] poll.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PersistRetryOutcome {
    /// No retry is due and no durability state transition occurred.
    Idle,
    /// `write` + `commit_dual_slot` + mirror read-back succeeded, but physical flash flush is
    /// still pending (`WriteDurabilityState::Pending`); incident stays ephemeral (`UNSAVED`).
    AwaitingFlush,
    /// Physical flash durability confirmed (`WriteDurabilityState::Clean`) AND read-back decoded
    /// field-for-field equal to RAM; ephemeral mode cleared and retries disarmed.
    Persisted,
    /// Write, commit, read-back, physical flush fault, or flush timeout failed; backoff advanced
    /// (or exhausted at 5 attempts) and incident remains ephemeral (`UNSAVED`).
    Failed,
    /// An active non-ephemeral SOS observed a latched asynchronous physical flush fault
    /// (`WriteDurabilityState::Faulted`); dropped back to ephemeral (`UNSAVED`) with persist-retry
    /// armed (subject to the monotonic per-boot 5-attempt cap).
    RevertedToEphemeralOnFlushFault,
}

/// Result of one [`OpenSosEngine::poll_cancel_flush`] poll for an asynchronous cancel clear-write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CancelFlushOutcome {
    /// No cancel clear-write is currently awaiting physical flash durability confirmation.
    Idle,
    /// Cancel clear-write + commit landed in RAM mirror; physical flash flush is still pending.
    AwaitingFlush,
    /// Physical flash durability confirmed (`WriteDurabilityState::Clean`) AND read-back decoded
    /// `incident_active == false`; `EPOCH_FLAG_ACTIVE_ON_DISK` is now cleared.
    Saved,
    /// Physical flash reported `Faulted`, flush timed out past `PERSIST_RETRY_FLUSH_TIMEOUT_MS`,
    /// or read-back failed to confirm `incident_active == false`; `EPOCH_FLAG_ACTIVE_ON_DISK`
    /// remains set so the user is warned that SOS may resume on restart.
    Failed,
}

/// Originator interrogation answer caps (`Draft 5 §8`, Line 8).
pub const INTERROGATE_MIN_GLOBAL_GAP_MS: u64 = 60_000;
/// Per-requester minimum spacing between interrogation answers (`5 min`).
pub const INTERROGATE_MIN_PER_PEER_GAP_MS: u64 = 300_000;
/// Maximum interrogation answers per rolling hour.
pub const INTERROGATE_MAX_PER_HOUR: usize = 6;
/// Window within which an imminent scheduled beacon absorbs the challenge echo instead of
/// emitting a separate answer frame (`30 s`, reconciling Draft 5 lines 294 & 531).
pub const INTERROGATE_FOLD_WINDOW_MS: u64 = 30_000;

/// Relay verify-rate limits (`Draft 5 §6`: 2/s DISTRESS, 2/s non-urgent, 4/s global).
pub const OPEN_VERIFY_WINDOW_MS: u64 = 1_000;
/// Reserved per-second Ed25519 verifications for DISTRESS family.
pub const OPEN_DISTRESS_VERIFIES_PER_SEC: u8 = 2;
/// Per-second Ed25519 verifications for TEXT/URGENT/INTERROGATE.
pub const OPEN_TEXT_VERIFIES_PER_SEC: u8 = 2;
/// Global per-second Ed25519 verification ceiling across all OPEN classes.
pub const OPEN_GLOBAL_VERIFIES_PER_SEC: u8 = 4;

/// Per-origin DISTRESS relay token bucket (`burst = 6, refill = 1 / 60 s`, Draft 5 lines 108, 212).
pub const DISTRESS_ORIGIN_BUCKET_BURST: u8 = 6;
/// Refill interval per DISTRESS relay token (`60 s`).
pub const DISTRESS_ORIGIN_BUCKET_REFILL_MS: u64 = 60_000;
/// Per-origin non-urgent relay token bucket (`burst = 2, refill = 1 / 120 s`).
pub const NON_URGENT_ORIGIN_BUCKET_BURST: u8 = 2;
/// Refill interval per non-urgent relay token (`120 s`).
pub const NON_URGENT_ORIGIN_BUCKET_REFILL_MS: u64 = 120_000;

/// Per-origin `DISTRESS_CANCEL` dedicated token bucket (`burst = 3` matching `3 × 60 s` honest
/// cancel, refill = `1 / 300 s`, strictly separate from the `DISTRESS` bucket so exhausted
/// DISTRESS tokens never block an honest cancel while bounding cancel spam).
pub const DISTRESS_CANCEL_ORIGIN_BURST: u8 = 3;
/// Refill interval per `DISTRESS_CANCEL` origin token (`300 s`).
pub const DISTRESS_CANCEL_ORIGIN_REFILL_MS: u64 = 300_000;
/// Maximum simultaneous `DISTRESS_CANCEL` slots protected/capped when the relay queue is under
/// load (`2` of `8`), and cancels never evict queued `DISTRESS` (`Tiers 1..=4`) frames.
pub const MAX_QUEUED_DISTRESS_CANCELS: usize = 2;
/// Maximum consecutive `DISTRESS_CANCEL` pops before yielding a turn to waiting `DISTRESS` frames.
pub const MAX_CONSECUTIVE_CANCEL_POPS: u8 = 2;
/// Threshold of consecutive Tier 0 (`DISTRESS_CANCEL`) + Tier 1 (`DistressNewIncident`) pops
/// before yielding a turn directly to waiting tracked-incident `DISTRESS` Tiers 2..=4
/// (`ChangedFixOrFirstKey`, `ChallengeEcho`, `KeepAlive`). Because `yield_cancel` is checked
/// before `yield_tier01` so `C-C-A` patterns cannot starve new-incident Tier 1, a `C, C, N`
/// sequence yields 3 consecutive Tier 0/1 pops before the T2..=4 turn — guaranteeing tracked
/// Tiers 2..=4 receive at least 1 of every 4 pops under mixed cancel + Tier 1 floods (and 1 of
/// every 3 pops under pure Tier 1 or pure Tier 0 floods).
pub const MAX_CONSECUTIVE_TIER01_POPS: u8 = 2;
/// Maximum Tier 1 (`DistressNewIncident`) slots protected against tracked-incident `DISTRESS`
/// Tiers 2..=4 (`4` of `8`), so even `2` Tier 0 cancels + `4` Tier 1 new-incident frames still
/// leave `2` reclaimable slots for tracked victims' changed fixes, challenge echoes, or
/// keep-alives. When no Tier 2..=4 frames are waiting, all 8 slots remain available to Tier 1,
/// and incoming Tier 2..=4 frames reclaim excess Tier 1 slots (`> 4`) via `ReclaimExcessTier1`.
pub const MAX_QUEUED_TIER1_NEW_INCIDENTS: usize = 4;

/// Unchanged keep-alive thinning floor per incident (`270 s` = 5 min minus 10% jitter margin).
pub const DISTRESS_KEEPALIVE_THIN_MS: u64 = 270_000;
/// First-frames window for new incidents (`180 s` claimed age, Draft 5 §7).
pub const DISTRESS_FIRST_FRAMES_WINDOW_S: u32 = 180;

/// Regional airtime budget share reserved for `DISTRESS` relays (`10%`, `RFC-0004 §3.2`).
pub const DISTRESS_RELAY_BUDGET_SHARE_PCT: u64 = 10;
/// Originator local airtime budget share ceiling for `INTERROGATE` answers (`20%`, `RFC-0004 §3.2`).
pub const INTERROGATE_ANSWER_BUDGET_SHARE_PCT: u64 = 20;

/// Returns `true` iff a verified Open frame of `kind` should trigger an audible/loud SOS alarm.
///
/// Only genuine `OPEN_KIND_DISTRESS` (`0x81`) fires an alarm: standalone `OPEN_KIND_DISTRESS_KEY`
/// (`0x82`) companions (which may belong to a split `DISTRESS_TEST` drill if Frame 2 arrives
/// first), `OPEN_KIND_DISTRESS_TEST` (`0x84`) drills, and `OPEN_KIND_DISTRESS_CANCEL` (`0x83`)
/// MUST NEVER fire a loud alarm.
#[must_use]
pub const fn triggers_distress_alarm(kind: u8) -> bool {
    kind == OPEN_KIND_DISTRESS
}

/// Returns `true` iff `distress_relay_used_ms + next_airtime_ms` stays within the `10%`
/// reserved `DISTRESS` relay share of `regional_budget_ms` (`RFC-0004 §3.2`).
#[must_use]
pub const fn distress_relay_budget_allows(
    distress_relay_used_ms: u64,
    next_airtime_ms: u64,
    regional_budget_ms: u64,
) -> bool {
    let cap = regional_budget_ms / (100 / DISTRESS_RELAY_BUDGET_SHARE_PCT);
    distress_relay_used_ms.saturating_add(next_airtime_ms) <= cap
}

/// Returns `true` iff `interrogate_used_ms + next_airtime_ms` stays within the `20%`
/// originator interrogation answer share of `local_budget_ms` (`RFC-0004 §3.2`).
#[must_use]
pub const fn interrogate_answer_budget_allows(
    interrogate_used_ms: u64,
    next_airtime_ms: u64,
    local_budget_ms: u64,
) -> bool {
    let cap = regional_budget_ms_share(local_budget_ms, INTERROGATE_ANSWER_BUDGET_SHARE_PCT);
    interrogate_used_ms.saturating_add(next_airtime_ms) <= cap
}

const fn regional_budget_ms_share(budget_ms: u64, pct: u64) -> u64 {
    budget_ms.saturating_mul(pct) / 100
}

const OPEN_SEEN_RING_CAP: usize = 64;
const OPEN_DEDUP_CAP: usize = 32;
const OPEN_ORIGIN_CAP: usize = 16;
const OPEN_INCIDENT_TRACK_CAP: usize = 12;
const OPEN_RELAY_QUEUE_CAP: usize = 8;
const INTERROGATE_PEER_CAP: usize = 8;

/// Provenance of an incident-scoped assumed region (`RFC-0004 §4.0a`).
/// Stored strictly inside `open_sos.bin`, NEVER in `region.bin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AssumedRegionSource {
    /// No assumed region active.
    None = 0,
    /// Authenticated paired companion phone (Step 1a).
    Companion = 1,
    /// Strict-majority quorum of KSLA v2-verified piconet peers (Step 1b).
    PiconetQuorum = 2,
    /// Fresh local 3D GNSS fix (Step 2 / Late Evidence).
    Gnss = 3,
    /// Per-SKU immutable market default exception (Step 4).
    SkuDefault = 4,
}

impl AssumedRegionSource {
    const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::None),
            1 => Some(Self::Companion),
            2 => Some(Self::PiconetQuorum),
            3 => Some(Self::Gnss),
            4 => Some(Self::SkuDefault),
            _ => None,
        }
    }
}

const fn encode_region_opt(reg: Option<RegionId>) -> u8 {
    match reg {
        None => 0,
        Some(RegionId::BenchUnlicensed) => 1,
        Some(RegionId::Us915Wide500k) => 2,
        Some(RegionId::Eu868SubG3) => 3,
        Some(RegionId::Eu868SubG1) => 4,
        Some(RegionId::Au915Wide500k) => 5,
    }
}

const fn decode_region_opt(code: u8) -> Result<Option<RegionId>, StorageError> {
    match code {
        0 => Ok(None),
        1 => Ok(Some(RegionId::BenchUnlicensed)),
        2 => Ok(Some(RegionId::Us915Wide500k)),
        3 => Ok(Some(RegionId::Eu868SubG3)),
        4 => Ok(Some(RegionId::Eu868SubG1)),
        5 => Ok(Some(RegionId::Au915Wide500k)),
        _ => Err(StorageError::Corrupt),
    }
}

/// Persisted Open/SOS state stored in `open_sos.bin` (36 bytes, KENC-protected).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersistedOpenState {
    /// Active open identity generation counter.
    pub open_id_gen: u32,
    /// Background key-ground PoW mint cursor (resumes cleanly across brownouts).
    pub mint_cursor_gen: u32,
    /// Persisted monotonic open boot epoch (`>= 1`).
    pub open_epoch: u16,
    /// Whether an active `DISTRESS` incident must resume automatically on boot.
    pub incident_active: bool,
    /// Whether the active incident is a `DISTRESS_TEST` drill.
    pub incident_is_test: bool,
    /// Active 64-bit random `incident_id` (`[0; 8]` when inactive).
    pub incident_id: [u8; 8],
    /// Accumulated elapsed seconds since incident activation (persisted across reboots).
    pub secs_since_activation: u32,
    /// Incident-scoped assumed region (NEVER written to `region.bin`).
    pub assumed_region: Option<RegionId>,
    /// Evidence source for `assumed_region`.
    pub assumed_source: AssumedRegionSource,
    /// Monotonic post-incident rotation lock remaining seconds (72 h unless resolved).
    pub rotation_lock_remaining_s: u32,
}

impl Default for PersistedOpenState {
    fn default() -> Self {
        Self {
            open_id_gen: 0,
            mint_cursor_gen: 0,
            open_epoch: 1,
            incident_active: false,
            incident_is_test: false,
            incident_id: [0u8; 8],
            secs_since_activation: 0,
            assumed_region: None,
            assumed_source: AssumedRegionSource::None,
            rotation_lock_remaining_s: 0,
        }
    }
}

impl PersistedOpenState {
    /// Serialize into exact 36-byte fixed record (`KOS1`).
    #[must_use]
    pub fn encode(&self) -> [u8; OPEN_SOS_RECORD_LEN] {
        let mut out = [0u8; OPEN_SOS_RECORD_LEN];
        let flags = (u8::from(self.incident_active)) | (u8::from(self.incident_is_test) << 1);
        let gen_b = self.open_id_gen.to_le_bytes();
        let cur_b = self.mint_cursor_gen.to_le_bytes();
        let ep_b = self.open_epoch.to_le_bytes();
        let secs_b = self.secs_since_activation.to_le_bytes();
        let lock_b = self.rotation_lock_remaining_s.to_le_bytes();
        let reg_code = encode_region_opt(self.assumed_region);
        let src_code = self.assumed_source as u8;

        if let Some(s) = out.get_mut(0..4) {
            s.copy_from_slice(&OPEN_SOS_MAGIC);
        }
        if let Some(b) = out.get_mut(4) {
            *b = flags;
        }
        if let Some(b) = out.get_mut(5) {
            *b = reg_code;
        }
        if let Some(b) = out.get_mut(6) {
            *b = src_code;
        }
        if let Some(b) = out.get_mut(7) {
            *b = 0; // reserved
        }
        if let Some(s) = out.get_mut(8..12) {
            s.copy_from_slice(&gen_b);
        }
        if let Some(s) = out.get_mut(12..16) {
            s.copy_from_slice(&cur_b);
        }
        if let Some(s) = out.get_mut(16..18) {
            s.copy_from_slice(&ep_b);
        }
        if let Some(s) = out.get_mut(18..26) {
            s.copy_from_slice(&self.incident_id);
        }
        if let Some(s) = out.get_mut(26..30) {
            s.copy_from_slice(&secs_b);
        }
        if let Some(s) = out.get_mut(30..34) {
            s.copy_from_slice(&lock_b);
        }
        out
    }

    /// Decode and validate a 36-byte `KOS1` record.
    pub fn decode(raw: &[u8]) -> Result<Self, StorageError> {
        if raw.len() != OPEN_SOS_RECORD_LEN {
            return Err(StorageError::Corrupt);
        }
        if raw.get(0..4) != Some(&OPEN_SOS_MAGIC[..]) {
            return Err(StorageError::Corrupt);
        }
        let flags = *raw.get(4).ok_or(StorageError::Corrupt)?;
        if (flags & !0x03) != 0 {
            return Err(StorageError::Corrupt);
        }
        let assumed_region = decode_region_opt(*raw.get(5).ok_or(StorageError::Corrupt)?)?;
        let assumed_source =
            AssumedRegionSource::from_u8(*raw.get(6).ok_or(StorageError::Corrupt)?)
                .ok_or(StorageError::Corrupt)?;
        if *raw.get(7).ok_or(StorageError::Corrupt)? != 0 {
            return Err(StorageError::Corrupt);
        }
        let gen_b: [u8; 4] = raw
            .get(8..12)
            .and_then(|s| s.try_into().ok())
            .ok_or(StorageError::Corrupt)?;
        let cur_b: [u8; 4] = raw
            .get(12..16)
            .and_then(|s| s.try_into().ok())
            .ok_or(StorageError::Corrupt)?;
        let ep_b: [u8; 2] = raw
            .get(16..18)
            .and_then(|s| s.try_into().ok())
            .ok_or(StorageError::Corrupt)?;
        let mut incident_id = [0u8; 8];
        incident_id.copy_from_slice(raw.get(18..26).ok_or(StorageError::Corrupt)?);
        let secs_b: [u8; 4] = raw
            .get(26..30)
            .and_then(|s| s.try_into().ok())
            .ok_or(StorageError::Corrupt)?;
        let lock_b: [u8; 4] = raw
            .get(30..34)
            .and_then(|s| s.try_into().ok())
            .ok_or(StorageError::Corrupt)?;
        if raw.get(34..36) != Some(&[0u8, 0u8][..]) {
            return Err(StorageError::Corrupt);
        }
        let open_epoch = u16::from_le_bytes(ep_b);
        if open_epoch == 0 {
            return Err(StorageError::Corrupt);
        }
        let incident_active = (flags & 0x01) != 0;
        let incident_is_test = (flags & 0x02) != 0;
        if incident_active && incident_id == [0u8; 8] {
            return Err(StorageError::Corrupt);
        }
        if !incident_active && incident_is_test {
            return Err(StorageError::Corrupt);
        }
        let has_assumed_source = !matches!(assumed_source, AssumedRegionSource::None);
        if assumed_region.is_some() != has_assumed_source {
            return Err(StorageError::Corrupt);
        }
        Ok(Self {
            open_id_gen: u32::from_le_bytes(gen_b),
            mint_cursor_gen: u32::from_le_bytes(cur_b),
            open_epoch,
            incident_active,
            incident_is_test,
            incident_id,
            secs_since_activation: u32::from_le_bytes(secs_b),
            assumed_region,
            assumed_source,
            rotation_lock_remaining_s: u32::from_le_bytes(lock_b),
        })
    }
}

/// Reason an inbound `OPEN` (`0x6`) frame was dropped before delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenDropReason {
    /// Failed pre-verify gate, framing, UTF-8, `src_id` binding, or low-order X25519 check.
    InvalidFrame,
    /// Failed class key-ground PoW floor (`TEXT`/`URGENT`/`INTERROGATE`).
    InsufficientPow,
    /// Exact frame already seen in `open_seen_ring` at equal or better `hop_limit`.
    RingDuplicate,
    /// Already committed in `distress_dedup` or `text_dedup`.
    ReplayDuplicate,
    /// Dropped by per-class or global Ed25519 verify rate limiter before `verify_strict`.
    VerifyRateLimited,
    /// Failed `Ed25519::verify_strict` (zero state mutated).
    InvalidSignature,
    /// Deep review a4-2: a verified DISTRESS-class frame for an incident this node saw cancelled,
    /// not newer than that cancel (a replay or a late pre-cancel copy): never re-raised or relayed.
    CancelledIncident,
}

/// Deep review a4-2: how many cancelled incidents a receiver remembers (RAM and `open_cxl.bin`).
pub const OPEN_CANCEL_MARK_CAP: usize = 8;
/// Bytes per saved cancel mark: fingerprint 8, `(epoch, seq)` order 6, minutes left 2.
const OPEN_CANCEL_MARK_LEN: usize = 16;
/// Encoded cancel marks: version byte, count byte, then 16 bytes per mark.
pub const OPEN_CANCEL_MARKS_ENCODED_LEN: usize = 2 + OPEN_CANCEL_MARK_CAP * OPEN_CANCEL_MARK_LEN;
const OPEN_CANCEL_MARKS_VERSION: u8 = 2;
/// A cancel mark is kept for 3 days of device running time (time powered off is not counted,
/// which only keeps marks longer).
pub const OPEN_CANCEL_MARK_LIFE_MIN: u16 = 3 * 24 * 60;

/// Deep review a4-2: a verified `DISTRESS_CANCEL` for one (key, incident) at `(epoch, seq)`.
///
/// 16 B with byte alignment (RAM budget). `fp` is an 8-byte fingerprint of the key and the
/// incident (all-zero means an empty slot); `order` holds `epoch` then `seq` big-endian, so
/// comparing two `order`s byte by byte is the same as comparing `(epoch, seq)`; `left_min` is
/// the minutes of life left, little-endian. The table is kept newest first, so the oldest mark
/// is always the last one and gives way first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CancelMark {
    fp: [u8; 8],
    order: [u8; 6],
    left_min: [u8; 2],
}

impl CancelMark {
    const fn empty() -> Self {
        Self {
            fp: [0; 8],
            order: [0; 6],
            left_min: [0; 2],
        }
    }

    fn is_used(&self) -> bool {
        self.fp != [0; 8]
    }

    const fn left(&self) -> u16 {
        u16::from_le_bytes(self.left_min)
    }
}

/// Deep review a4-2: `(epoch, seq)` as a big-endian key that sorts like the tuple.
fn cancel_order(epoch: u16, seq: u32) -> [u8; 6] {
    let [e0, e1] = epoch.to_be_bytes();
    let [s0, s1, s2, s3] = seq.to_be_bytes();
    [e0, e1, s0, s1, s2, s3]
}

/// Deep review a4-2: 8-byte fingerprint of (key hash, incident id); never all-zero.
///
/// Only the key holder can make a mark (cancels are signature-checked), so refusing someone
/// else's real SOS would need a (key, incident) of one's own with the same fingerprint: a
/// 2^64 search per target, after the new incident is heard.
fn cancel_fingerprint(pub_hash: &[u8; 16], incident_id: [u8; 8]) -> [u8; 8] {
    let full = blake2s_256_parts(&[b"kestrel-v1-cancel-mark", pub_hash, &incident_id]);
    let mut fp = [0u8; 8];
    if let Some(src) = full.get(..8) {
        fp.copy_from_slice(src);
    }
    if fp == [0; 8] {
        fp[7] = 1;
    }
    fp
}

/// Relay priority tier (`0` = highest, `7` = shed first under load, `RFC-0004 §3.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum OpenRelayTier {
    /// `DISTRESS_CANCEL` for an incident already tracked by this relay (bypasses the DISTRESS
    /// origin bucket; bounded by dedicated cancel bucket, non-eviction of DISTRESS, and pop fairness).
    DistressCancel = 0,
    /// First frames of a newly observed incident (`<= 180 s` claimed age or first 2 frames).
    DistressNewIncident = 1,
    /// Changed position (new/better fix) or first `DISTRESS_KEY` for this incident.
    DistressChangedFixOrFirstKey = 2,
    /// Changed challenge echo (interrogation answer).
    DistressChallengeEcho = 3,
    /// Unchanged keep-alive (or repeat `DISTRESS_KEY`), thinned to `1 / 270 s`, newest-first RR.
    DistressKeepAlive = 4,
    /// `DISTRESS_CANCEL` for an incident this relay has never tracked (ranked below all `DISTRESS`
    /// tiers so Sybil fresh-key cancels cannot preempt or evict genuine victim frames).
    DistressCancelUntracked = 5,
    /// `URGENT` and `INTERROGATE` (relayed from non-urgent share ahead of `TEXT`).
    UrgentOrInterrogate = 6,
    /// `TEXT` and unknown non-urgent (shed first).
    Text = 7,
}

/// Action requested for an inbound verified `INTERROGATE` matching our active incident.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterrogateAction {
    /// Not an interrogation for our active incident (or rate-limited).
    None,
    /// A scheduled `DISTRESS` beacon is due within `30 s` — echo folded into that beacon.
    FoldedIntoScheduledBeacon {
        /// Responder nonce stored for the imminent beacon.
        nonce: u32,
    },
    /// Emit an immediate `DISTRESS`-tier broadcast answer carrying cached position + `nonce`.
    EmitImmediateAnswer {
        /// Responder nonce to echo in `challenge_echo`.
        nonce: u32,
    },
}

/// Outcome of processing one inbound `OPEN` (`frame_type = 0x6`) frame through `OpenSosEngine`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenRxOutcome {
    /// Rejected before delivery (for `InvalidSignature`, zero dedup/ring/quota state was mutated).
    Dropped(OpenDropReason),
    /// Strictly higher-hop upgrade of an already-verified frame (either a byte-exact in-place
    /// hop upgrade of a still-queued relay frame at zero verify cost, or a strictly higher-hop
    /// copy re-verified through `Ed25519::verify_strict`). Never re-adds to the local inbox,
    /// never re-raises a silenced/cancelled alarm, and never re-triggers `INTERROGATE`.
    HopUpgraded {
        /// Verified frame kind byte.
        kind: u8,
        /// Verified sender 64-bit open `src_id`.
        src_id: [u8; 8],
        /// Whether a relay slot was upgraded in place or newly enqueued.
        relay_queued: bool,
        /// Relay tier if upgraded or enqueued.
        relay_tier: Option<OpenRelayTier>,
    },
    /// First-sighting cryptographically verified (`Ed25519::verify_strict`) frame delivered locally.
    Verified {
        /// Verified frame kind byte.
        kind: u8,
        /// Verified sender 64-bit open `src_id`.
        src_id: [u8; 8],
        /// Verified 32-byte sender Ed25519 public key.
        open_pub: [u8; 32],
        /// 64-bit incident ID (`[0; 8]` for `TEXT`/`URGENT`).
        incident_id: [u8; 8],
        /// Computed key-ground PoW bits of `open_pub`.
        pow_bits: u8,
        /// Whether the verified frame was admitted into the Open relay queue.
        relay_queued: bool,
        /// Relay tier if admitted.
        relay_tier: Option<OpenRelayTier>,
        /// Interrogation action if this verified `INTERROGATE` matched our active incident.
        interrogate_action: InterrogateAction,
    },
}

/// Pending verified `OPEN` frame queued for relay transmission.
#[derive(Clone, Copy)]
pub struct QueuedOpenRelay {
    pub_hash: [u8; 16],
    incident_id: [u8; 8],
    rr_seq: u32,
    enqueued_order: u32,
    tier: OpenRelayTier,
    pow_bits: u8,
    frame_len: u8,
    used: bool,
    frame: [u8; LORA_MAX_FRAME_LEN],
}

impl QueuedOpenRelay {
    const fn empty() -> Self {
        Self {
            pub_hash: [0u8; 16],
            incident_id: [0u8; 8],
            rr_seq: 0,
            enqueued_order: 0,
            tier: OpenRelayTier::Text,
            pow_bits: 0,
            frame_len: 0,
            used: false,
            frame: [0u8; LORA_MAX_FRAME_LEN],
        }
    }

    /// Priority tier of this queued relay.
    #[must_use]
    pub const fn tier(&self) -> OpenRelayTier {
        self.tier
    }

    /// Wire bytes ready for transmission (hop_limit already decremented, relay_id stamped).
    #[must_use]
    pub fn frame_bytes(&self) -> &[u8] {
        self.frame.get(..usize::from(self.frame_len)).unwrap_or(&[])
    }
}

#[derive(Clone, Copy)]
struct SeenRingEntry {
    digest: [u8; 12],
    last_order: u32,
    best_hop_limit: u8,
    used: bool,
}

impl SeenRingEntry {
    const fn empty() -> Self {
        Self {
            digest: [0u8; 12],
            last_order: 0,
            best_hop_limit: 0,
            used: false,
        }
    }
}

/// Compact 20-byte cryptographic dedup entry binding full `(open_pub, epoch, seq)` via
/// 128-bit domain-separated BLAKE2s-256 digest. Low 28 bits hold `last_order` (`0` = unused),
/// and top 4 bits pack `best_hop_limit` (`0..=15`) for strictly monotonic `verify_strict`-gated
/// hop upgrades (`<= 7` verifies/frame) so low-hop replays can never pre-empt a genuine
/// higher-hop copy even after seen-ring eviction (zero extra RAM).
#[derive(Clone, Copy)]
struct OpenDedupEntry {
    key_digest: [u8; 16],
    last_order_and_hop: u32,
}

impl OpenDedupEntry {
    const ORDER_MASK: u32 = 0x0FFF_FFFF;

    const fn empty() -> Self {
        Self {
            key_digest: [0u8; 16],
            last_order_and_hop: 0,
        }
    }

    fn pack(order: u32, hop_limit: u8) -> u32 {
        let ord = order & Self::ORDER_MASK;
        let ord_nz = if ord == 0 { 1 } else { ord };
        ord_nz | (u32::from(hop_limit.min(15)) << 28)
    }

    const fn is_used(&self) -> bool {
        (self.last_order_and_hop & Self::ORDER_MASK) != 0
    }

    const fn order(&self) -> u32 {
        self.last_order_and_hop & Self::ORDER_MASK
    }

    const fn best_hop_limit(&self) -> u8 {
        (self.last_order_and_hop >> 28) as u8
    }
}

#[derive(Clone, Copy)]
struct OriginBucket {
    pub_hash: [u8; 16],
    distress_last_ms: u64,
    non_urgent_last_ms: u64,
    cancel_last_ms: u64,
    last_order: u32,
    rr_count: u32,
    distress_tokens: u8,
    non_urgent_tokens: u8,
    cancel_tokens: u8,
    used: bool,
}

impl OriginBucket {
    const fn empty() -> Self {
        Self {
            pub_hash: [0u8; 16],
            distress_last_ms: 0,
            non_urgent_last_ms: 0,
            cancel_last_ms: 0,
            last_order: 0,
            rr_count: 0,
            distress_tokens: DISTRESS_ORIGIN_BUCKET_BURST,
            non_urgent_tokens: NON_URGENT_ORIGIN_BUCKET_BURST,
            cancel_tokens: DISTRESS_CANCEL_ORIGIN_BURST,
            used: false,
        }
    }
}

const INCIDENT_FLAG_USED: u8 = 0x01;
const INCIDENT_FLAG_KEY_SEEN: u8 = 0x02;
const INCIDENT_FLAG_HAS_POS: u8 = 0x04;
const INCIDENT_FLAG_HAS_ECHO: u8 = 0x08;
const INCIDENT_FLAG_HAS_TEXT: u8 = 0x10;

#[derive(Clone, Copy)]
struct IncidentTrack {
    pub_hash: [u8; 16],
    incident_id: [u8; 8],
    last_ka_relay_ms: u64,
    last_order: u32,
    last_pos_lat: i32,
    last_pos_lon: i32,
    last_echo: u32,
    frames_relayed: u16,
    last_pos_acc: u16,
    flags: u8,
    /// 24-bit domain-separated digest of the last non-empty `DISTRESS` text relayed for this
    /// incident (fits in the 3 bytes of existing tail padding: `size_of::<IncidentTrack>() == 56 B`,
    /// 0 B RAM/stack growth). Promotes changed victim text past the 270 s keep-alive thinner under
    /// the existing per-origin DISTRESS bucket (Option 2-A).
    last_text_hash: [u8; 3],
}

impl IncidentTrack {
    const fn empty() -> Self {
        Self {
            pub_hash: [0u8; 16],
            incident_id: [0u8; 8],
            last_ka_relay_ms: 0,
            last_order: 0,
            last_pos_lat: 0,
            last_pos_lon: 0,
            last_echo: 0,
            frames_relayed: 0,
            last_pos_acc: 0,
            flags: 0,
            last_text_hash: [0u8; 3],
        }
    }

    const fn is_used(&self) -> bool {
        (self.flags & INCIDENT_FLAG_USED) != 0
    }

    const fn key_frame_seen(&self) -> bool {
        (self.flags & INCIDENT_FLAG_KEY_SEEN) != 0
    }

    const fn last_pos(&self) -> Option<(i32, i32, u16)> {
        if (self.flags & INCIDENT_FLAG_HAS_POS) != 0 {
            Some((self.last_pos_lat, self.last_pos_lon, self.last_pos_acc))
        } else {
            None
        }
    }

    const fn last_echo(&self) -> Option<u32> {
        if (self.flags & INCIDENT_FLAG_HAS_ECHO) != 0 {
            Some(self.last_echo)
        } else {
            None
        }
    }

    const fn last_text_hash(&self) -> Option<[u8; 3]> {
        if (self.flags & INCIDENT_FLAG_HAS_TEXT) != 0 {
            Some(self.last_text_hash)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy)]
struct InterrogatePeerMark {
    pub_hash: [u8; 16],
    last_answer_ms: u64,
}

impl InterrogatePeerMark {
    const fn empty() -> Self {
        Self {
            pub_hash: [0u8; 16],
            last_answer_ms: u64::MAX,
        }
    }

    const fn is_used(&self) -> bool {
        self.last_answer_ms != u64::MAX
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingResponderSlot {
    responder_id: [u8; 8],
    pending_since_ms: u64,
    last_admit_ms: u64,
    used: bool,
}

impl PendingResponderSlot {
    const fn empty() -> Self {
        Self {
            responder_id: [0u8; 8],
            pending_since_ms: 0,
            last_admit_ms: 0,
            used: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ResponderCooldown {
    responder_id: [u8; 8],
    /// Expiry timestamp (`0` = unused).
    until_ms: u64,
}

impl ResponderCooldown {
    const fn empty() -> Self {
        Self {
            responder_id: [0u8; 8],
            until_ms: 0,
        }
    }
}

/// Post-SOS `Noise_IK` escalation window state (`Draft 5 §10`, approved M-2 hybrid `(a)+(b)+(d)`
/// with `K = 2` concurrent pending responder slots, anchored `120 s` TTL, `300 s` per-peer
/// cooldown on uncompleted expiry / victim drop, and first-completion establishment).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PostSosDmWindow {
    open: bool,
    dm_established: bool,
    anchor_last_distress_ms: u64,
    pending: [PendingResponderSlot; POST_SOS_PENDING_SLOTS],
    cooldowns: [ResponderCooldown; POST_SOS_COOLDOWN_CAP],
    established_responder: Option<[u8; 8]>,
    protected_until_ms: u64,
}

impl PostSosDmWindow {
    const fn closed() -> Self {
        Self {
            open: false,
            dm_established: false,
            anchor_last_distress_ms: 0,
            pending: [PendingResponderSlot::empty(); POST_SOS_PENDING_SLOTS],
            cooldowns: [ResponderCooldown::empty(); POST_SOS_COOLDOWN_CAP],
            established_responder: None,
            protected_until_ms: 0,
        }
    }

    fn record_cooldown(&mut self, responder_id: [u8; 8], until_ms: u64, now_ms: u64) {
        let clamped_until = until_ms.max(1);
        for entry in &mut self.cooldowns {
            if entry.until_ms != 0 && entry.responder_id == responder_id {
                entry.until_ms = entry.until_ms.max(clamped_until);
                return;
            }
        }
        // Prefer an unused or already-expired slot, otherwise evict the earliest-expiring entry.
        let mut target_idx = 0usize;
        let mut earliest_until = u64::MAX;
        for (i, entry) in self.cooldowns.iter().enumerate() {
            if entry.until_ms == 0 || now_ms >= entry.until_ms {
                target_idx = i;
                break;
            }
            if entry.until_ms < earliest_until {
                earliest_until = entry.until_ms;
                target_idx = i;
            }
        }
        if let Some(slot) = self.cooldowns.get_mut(target_idx) {
            slot.responder_id = responder_id;
            slot.until_ms = clamped_until;
        }
    }

    fn sweep_expired_pending(&mut self, now_ms: u64) {
        for i in 0..POST_SOS_PENDING_SLOTS {
            let expired = self.pending.get(i).and_then(|slot| {
                if slot.used
                    && now_ms.saturating_sub(slot.pending_since_ms) >= POST_SOS_PENDING_HS_TTL_MS
                {
                    let expiry_ms = slot
                        .pending_since_ms
                        .saturating_add(POST_SOS_PENDING_HS_TTL_MS);
                    Some((
                        slot.responder_id,
                        expiry_ms.saturating_add(POST_SOS_RESPONDER_COOLDOWN_MS),
                    ))
                } else {
                    None
                }
            });
            if let Some((rid, until_ms)) = expired {
                if let Some(slot) = self.pending.get_mut(i) {
                    *slot = PendingResponderSlot::empty();
                }
                self.record_cooldown(rid, until_ms, now_ms);
            }
        }
    }

    /// Returns `true` iff `responder_id` is currently blocked by per-peer cooldown at `now_ms`.
    #[must_use]
    pub fn is_on_cooldown(&self, responder_id: [u8; 8], now_ms: u64) -> bool {
        if self
            .cooldowns
            .iter()
            .any(|c| c.until_ms != 0 && c.responder_id == responder_id && now_ms < c.until_ms)
        {
            return true;
        }
        // Account for an expired-but-not-yet-swept pending slot for read-only queries.
        self.pending.iter().any(|slot| {
            if slot.used
                && slot.responder_id == responder_id
                && now_ms.saturating_sub(slot.pending_since_ms) >= POST_SOS_PENDING_HS_TTL_MS
            {
                let until_ms = slot
                    .pending_since_ms
                    .saturating_add(POST_SOS_PENDING_HS_TTL_MS)
                    .saturating_add(POST_SOS_RESPONDER_COOLDOWN_MS);
                now_ms < until_ms
            } else {
                false
            }
        })
    }

    /// Anchor or extend the post-SOS DM window on a `DISTRESS` transmission.
    ///
    /// Once a rescue DM has been established during this incident (`dm_established == true`),
    /// subsequent `DISTRESS` transmissions NEVER reopen the window — even after
    /// [`Self::release_protection`] clears Observed-partition protection (only an explicit
    /// [`Self::drop_responder_and_reopen`] or a brand-new incident reopens it).
    pub fn on_distress_tx(&mut self, now_ms: u64) {
        self.anchor_last_distress_ms = now_ms;
        if self.dm_established {
            // Keep the established rescue DM responder shielded while protection is still active.
            if self.established_responder.is_some() {
                self.protected_until_ms = now_ms.saturating_add(POST_SOS_DM_WINDOW_MS);
            }
        } else {
            self.open = true;
        }
    }

    /// Returns `true` iff the window is currently open to new responder handshakes at `now_ms`.
    #[must_use]
    pub const fn is_open(&self, now_ms: u64) -> bool {
        self.open
            && !self.dm_established
            && now_ms.saturating_sub(self.anchor_last_distress_ms) <= POST_SOS_DM_WINDOW_MS
    }

    /// Attempt to admit a responder `Noise_IK` Msg1 addressed to `open_x25519`.
    ///
    /// **Caller contract (M-2b):**
    /// - `responder_id` MUST be the cryptographically authenticated `NodeId` returned after
    ///   `NoiseHandshake::read_msg1` succeeds (never the cleartext wire `src_id`).
    /// - Rejects if the window is closed/expired, a rescue DM is already established, or
    ///   `responder_id` is on per-peer cooldown (`300 s`).
    /// - Allows up to `POST_SOS_PENDING_SLOTS` (`K = 2`) concurrent pending responders.
    /// - Allows idempotent Msg1 retries from an ALREADY-pending responder (lost Msg2 recovery)
    ///   at most once per `POST_SOS_PENDING_RETRY_MIN_GAP_MS` (`10 s`) while keeping
    ///   `pending_since_ms` anchored to first admission so one key cannot slide the `120 s`
    ///   pending TTL forward or draw Msg2 bursts at 4/s.
    /// - Expires uncompleted pending slots after `POST_SOS_PENDING_HS_TTL_MS` (`120 s`) and
    ///   records a `POST_SOS_RESPONDER_COOLDOWN_MS` (`300 s`) cooldown for each expired peer.
    pub fn try_admit_handshake(&mut self, responder_id: [u8; 8], now_ms: u64) -> bool {
        if !self.is_open(now_ms) {
            self.open = false;
            return false;
        }
        self.sweep_expired_pending(now_ms);
        // Idempotent retry from an already-live pending responder keeps `pending_since_ms` anchored
        // and enforces `POST_SOS_PENDING_RETRY_MIN_GAP_MS` (10 s) spacing between Msg2 draws.
        if let Some(slot) = self
            .pending
            .iter_mut()
            .find(|s| s.used && s.responder_id == responder_id)
        {
            if now_ms.saturating_sub(slot.last_admit_ms) < POST_SOS_PENDING_RETRY_MIN_GAP_MS {
                return false;
            }
            slot.last_admit_ms = now_ms;
            return true;
        }
        if self.is_on_cooldown(responder_id, now_ms) {
            return false;
        }
        if let Some(slot) = self.pending.iter_mut().find(|s| !s.used) {
            slot.responder_id = responder_id;
            slot.pending_since_ms = now_ms;
            slot.last_admit_ms = now_ms;
            slot.used = true;
            self.protected_until_ms = 0;
            return true;
        }
        false
    }

    /// Release a pending handshake slot immediately WITHOUT applying a `300 s` cooldown.
    ///
    /// **Caller contract (`F-03`):** Call ONLY when an already-admitted responder Msg1 aborts on a
    /// local victim-side resource error (e.g. `TableFull`, `KC-47` simultaneous tie-break, or
    /// local encode error) so an honest SAR responder is never leaked for 120 s or falsely put on
    /// a 300 s cooldown for the victim's own local resource state.
    pub fn release_pending_no_cooldown(&mut self, responder_id: [u8; 8]) {
        if self.dm_established {
            return;
        }
        for slot in &mut self.pending {
            if slot.used && slot.responder_id == responder_id {
                *slot = PendingResponderSlot::empty();
            }
        }
    }

    /// Release an uncompleted pending handshake slot immediately on local handshake failure/timeout
    /// and apply the `POST_SOS_RESPONDER_COOLDOWN_MS` (`300 s`) per-peer cooldown so a fast-failing
    /// squatter cannot bypass cooldown and immediately re-admit with a fresh `120 s` TTL.
    ///
    /// **Caller contract:** Call ONLY from a local handshake timeout or local authenticated
    /// session failure for the tracked `responder_id` — NEVER trigger from an unauthenticated
    /// wire frame (so a third party cannot clear or cool down an honest responder's pending slot).
    pub fn on_handshake_failed(&mut self, responder_id: [u8; 8], now_ms: u64) {
        if self.dm_established {
            return;
        }
        self.sweep_expired_pending(now_ms);
        let mut cleared = false;
        for slot in &mut self.pending {
            if slot.used && slot.responder_id == responder_id {
                *slot = PendingResponderSlot::empty();
                cleared = true;
            }
        }
        if cleared {
            self.record_cooldown(
                responder_id,
                now_ms.saturating_add(POST_SOS_RESPONDER_COOLDOWN_MS),
                now_ms,
            );
        }
    }

    /// Mark the post-SOS DM established — immediately closes the window to any further Msg1,
    /// clears any other pending slots, and preserves keystore LRU protection for the established
    /// rescue responder.
    ///
    /// **Caller contract (M-2b):** Call ONLY once the first authenticated `DM_DATA` decrypt
    /// succeeds (promoting a live pending responder session while the 30-min post-SOS window is
    /// still open) — NOT when sending Msg2, so a lost Msg2 on LoRa still permits an idempotent
    /// Msg1 retry from the honest responder.
    pub fn on_dm_established(&mut self, responder_id: [u8; 8], now_ms: u64) -> bool {
        if !self.is_open(now_ms) {
            self.open = false;
            return false;
        }
        self.sweep_expired_pending(now_ms);
        if self
            .pending
            .iter()
            .any(|s| s.used && s.responder_id == responder_id)
        {
            self.dm_established = true;
            self.established_responder = Some(responder_id);
            self.open = false;
            self.protected_until_ms = now_ms.saturating_add(POST_SOS_DM_WINDOW_MS);
            self.pending = [PendingResponderSlot::empty(); POST_SOS_PENDING_SLOTS];
            true
        } else {
            false
        }
    }

    /// Explicitly release responder keystore protection once the responder is pinned in
    /// `KeyStore` or the incident is resolved.
    ///
    /// **Contrast with [`Self::drop_responder_and_reopen`]:** `release_protection` is the
    /// non-punitive path (applies **no** `300 s` cooldown). If a rescue DM was established, it
    /// clears only `established_responder` and `protected_until_ms` while keeping `dm_established`
    /// set and `open = false` so subsequent `DISTRESS` transmissions NEVER reopen the window.
    /// Use [`Self::drop_responder_and_reopen`] when the victim actively rejects a responder.
    pub fn release_protection(&mut self) {
        if self.dm_established {
            self.established_responder = None;
            self.protected_until_ms = 0;
            self.open = false;
        } else {
            self.pending = [PendingResponderSlot::empty(); POST_SOS_PENDING_SLOTS];
            self.protected_until_ms = 0;
        }
    }

    /// Close the post-SOS DM escalation window on deliberate local incident cancel (`cancel_incident`).
    /// Clears pending slots and prevents further unpinned Msg1 admissions while preserving any
    /// already-installed DM session in `KestrelNode` (does not clear `dm_established`, matching
    /// the ruling that only `drop_responder_and_reopen` and `reset_for_new_incident` clear it).
    pub fn close_on_cancel(&mut self) {
        self.open = false;
        self.pending = [PendingResponderSlot::empty(); POST_SOS_PENDING_SLOTS];
        self.established_responder = None;
        self.protected_until_ms = 0;
    }

    /// Currently established rescue responder `NodeId`, if any.
    #[must_use]
    pub const fn established_responder(&self) -> Option<[u8; 8]> {
        self.established_responder
    }

    /// Victim-side explicit action (`M-2d`) to drop the current established (or any still-live
    /// pending) rescue responder, place dropped responder(s) on `300 s` cooldown, and reopen the
    /// post-SOS DM window anchored at `now_ms`.
    ///
    /// Sweeps already-expired pending slots first so stale slots receive only their anchored
    /// `expiry_ms + 300 s` cooldown rather than a fresh `now_ms + 300 s` cooldown.
    pub fn drop_responder_and_reopen(&mut self, now_ms: u64) {
        self.sweep_expired_pending(now_ms);
        let until_ms = now_ms.saturating_add(POST_SOS_RESPONDER_COOLDOWN_MS);
        if let Some(id) = self.established_responder.take() {
            self.record_cooldown(id, until_ms, now_ms);
        }
        for i in 0..POST_SOS_PENDING_SLOTS {
            let active_id = self
                .pending
                .get(i)
                .and_then(|s| s.used.then_some(s.responder_id));
            if let Some(id) = active_id {
                if let Some(slot) = self.pending.get_mut(i) {
                    *slot = PendingResponderSlot::empty();
                }
                self.record_cooldown(id, until_ms, now_ms);
            }
        }
        self.dm_established = false;
        self.protected_until_ms = 0;
        self.anchor_last_distress_ms = now_ms;
        self.open = true;
    }

    /// All responder `NodeId`s whose `Observed` keystore entries must be shielded from LRU
    /// eviction at `now_ms` (either the single established rescue responder, or up to `K = 2`
    /// live pending handshake responders).
    #[must_use]
    pub fn protected_responder_ids(
        &self,
        now_ms: u64,
    ) -> [Option<[u8; 8]>; POST_SOS_PENDING_SLOTS] {
        let mut out = [None; POST_SOS_PENDING_SLOTS];
        if self.dm_established {
            if let Some(id) = self.established_responder {
                if now_ms <= self.protected_until_ms {
                    if let Some(slot) = out.get_mut(0) {
                        *slot = Some(id);
                    }
                }
            }
            return out;
        }
        if !self.is_open(now_ms) {
            return out;
        }
        let mut idx = 0usize;
        for s in &self.pending {
            if s.used && now_ms.saturating_sub(s.pending_since_ms) < POST_SOS_PENDING_HS_TTL_MS {
                if let Some(slot) = out.get_mut(idx) {
                    *slot = Some(s.responder_id);
                    idx += 1;
                }
            }
        }
        out
    }

    /// Returns `true` iff `responder_id` is shielded from `Observed` keystore LRU eviction at `now_ms`.
    #[must_use]
    pub fn is_protected_responder(&self, responder_id: [u8; 8], now_ms: u64) -> bool {
        self.protected_responder_ids(now_ms)
            .contains(&Some(responder_id))
    }

    /// Primary protected responder `NodeId` (established responder if active, otherwise first live
    /// pending responder). Use [`Self::protected_responder_ids`] or [`Self::is_protected_responder`]
    /// to cover all `K = 2` concurrent pending slots.
    #[must_use]
    pub fn protected_responder_id(&self, now_ms: u64) -> Option<[u8; 8]> {
        self.protected_responder_ids(now_ms)
            .into_iter()
            .next()
            .flatten()
    }

    /// Reset when a brand-new incident activates.
    pub fn reset_for_new_incident(&mut self, now_ms: u64) {
        self.open = true;
        self.dm_established = false;
        self.anchor_last_distress_ms = now_ms;
        self.pending = [PendingResponderSlot::empty(); POST_SOS_PENDING_SLOTS];
        self.cooldowns = [ResponderCooldown::empty(); POST_SOS_COOLDOWN_CAP];
        self.established_responder = None;
        self.protected_until_ms = 0;
    }
}

#[derive(Clone, Copy)]
enum FirstDistressVerify {
    None,
    Attempted([u8; 16]),
    Verified([u8; 16]),
}

/// Standalone zero-heap Open/SOS node engine (`RFC-0001 SG-9`).
pub struct OpenSosEngine {
    persisted: PersistedOpenState,
    open_seq: u32,
    non_urgent_pow_floor: u8,
    // Active incident runtime scheduling
    boot_base_ms: u64,
    activation_burst_idx: usize,
    next_beacon_due_ms: Option<u64>,
    pending_first_fix_beacon: bool,
    pending_challenge_echo: Option<u32>,
    battery_critical: bool,
    cancel_repeats_remaining: u8,
    next_cancel_due_ms: Option<u64>,
    last_cancel_incident_id: [u8; 8],
    last_cancel_secs: u32,
    // Originator interrogation rate caps
    last_interrogate_answer_ms: Option<u64>,
    interrogate_hour_ts: [u64; INTERROGATE_MAX_PER_HOUR],
    interrogate_hour_count: usize,
    interrogate_peers: [InterrogatePeerMark; INTERROGATE_PEER_CAP],
    // Post-SOS DM escalation window
    dm_window: PostSosDmWindow,
    // Verify-rate limiter window (per-origin round-robin inside 2/s DISTRESS reserve)
    verify_window_start_ms: u64,
    verify_distress_count: u8,
    verify_text_count: u8,
    verify_first_distress: FirstDistressVerify,
    // Monotonic LRU / enqueue ordering counter (starts at 1; 0 reserved for unused dedup slots)
    order_clock: u32,
    // Isolated Open dedup & seen-ring (strictly separate from keyed tables)
    seen_ring: [SeenRingEntry; OPEN_SEEN_RING_CAP],
    distress_dedup: [OpenDedupEntry; OPEN_DEDUP_CAP],
    text_dedup: [OpenDedupEntry; OPEN_DEDUP_CAP],
    origins: [OriginBucket; OPEN_ORIGIN_CAP],
    incidents: [IncidentTrack; OPEN_INCIDENT_TRACK_CAP],
    relay_queue: [QueuedOpenRelay; OPEN_RELAY_QUEUE_CAP],
    // Pop-time fairness counters preventing Tier 0 cancels or fresh-key Tier 1 floods from
    // starving queued DISTRESS / tracked-incident frames.
    consecutive_cancel_pops: u8,
    consecutive_tier01_pops: u8,
    /// Bitmask tracking `NEW-E1` lazy persistence & per-boot `open_epoch` bump state (`1 B`):
    /// - bit 0 (`EPOCH_FLAG_ON_DISK`): `open_sos.bin` exists in persistent storage
    /// - bit 1 (`EPOCH_FLAG_WROTE_BOOT`): `boot_from_storage` wrote `open_sos.bin`
    /// - bit 2 (`EPOCH_FLAG_BUMPED_BOOT`): `open_epoch` is bumped & persisted for this boot
    /// - bit 3 (`EPOCH_FLAG_RESTORE_FAILED`): boot restore failed -> fail closed on flash writes
    /// - bit 4 (`EPOCH_FLAG_EPHEMERAL_MODE`): live RAM-only TRNG mode (SOS or Open TEXT) -> never persist to flash
    /// - bit 5 (`EPOCH_FLAG_TRNG_FAILED`): commit/write + TRNG double-fault beacon-only mode -> disjoint high-bit `open_seq` (`0x8000_0000..`), rescue DM window permanently closed
    /// - bit 6 (`EPOCH_FLAG_USING_SAVED_REC`): active fault path is using the pre-minted 12-bit `open_rec.bin` recovery key (`K_rec`)
    epoch_flags: u8,
    /// Bit-packed persist-retry state (`1 B`, 0 B RAM overhead):
    /// - bits 0..=6: completed failed persist-retry attempts on this boot (`0..=5`)
    /// - bit 7 (`PERSIST_RETRY_FLAG_AWAITING_FLUSH`): mirror write+commit succeeded; waiting for
    ///   physical flash flush confirmation (`WriteDurabilityState::Clean`) before clearing ephemeral
    persist_retry_state: u8,
    /// When not awaiting flush: next scheduled monotonic timestamp (ms) for ephemeral SOS
    /// persist-retry (`0` = inactive). When awaiting flush: flush confirmation deadline (ms).
    persist_retry_next_ms: u64,
    // Telemetry / audit counters
    verify_calls: u32,
    corrupt_epoch_bumps: u32,
    // Deep review a4-2: receiver-side memory of cancelled incidents (most recent first).
    cancel_marks: [CancelMark; OPEN_CANCEL_MARK_CAP],
    cancel_marks_dirty: bool,
}

const EPOCH_FLAG_ON_DISK: u8 = 0x01;
const EPOCH_FLAG_WROTE_BOOT: u8 = 0x02;
const EPOCH_FLAG_BUMPED_BOOT: u8 = 0x04;
const EPOCH_FLAG_RESTORE_FAILED: u8 = 0x08;
const EPOCH_FLAG_EPHEMERAL_MODE: u8 = 0x10;
const EPOCH_FLAG_TRNG_FAILED: u8 = 0x20;
const EPOCH_FLAG_USING_SAVED_REC: u8 = 0x40;
const EPOCH_FLAG_ACTIVE_ON_DISK: u8 = 0x80;

const PERSIST_RETRY_ATTEMPTS_MASK: u8 = 0x3F;
const PERSIST_RETRY_FLAG_CANCEL_AWAITING_FLUSH: u8 = 0x40;
const PERSIST_RETRY_FLAG_AWAITING_FLUSH: u8 = 0x80;

/// Space-preserving generation wrap (`0..=0x7FFF_FFFF` stays in the normal half;
/// `0x8000_0000..=0xFFFF_FFFF` stays in the recovery half).
#[inline]
#[must_use]
pub const fn advance_open_id_gen_same_half(gen: u32) -> u32 {
    (gen & OPEN_CORRUPT_GEN_BASE) | (gen.wrapping_add(1) & 0x7FFF_FFFF)
}

/// Disjoint high-bit `open_seq` base reserved exclusively for commit/write + TRNG double-fault
/// beacon-only recovery (`0x8000_0001..`), unreachable by normal persisted boots starting at `1..`.
pub const OPEN_TRNG_FAULT_SEQ_BASE: u32 = 0x8000_0000;

/// Returns `true` iff `seq` belongs to the disjoint high-bit TRNG-fault beacon-only sequence
/// space (`>= 0x8000_0000`, no DH key / no rescue DM window).
#[must_use]
pub const fn is_beacon_only_seq(seq: u32) -> bool {
    seq >= OPEN_TRNG_FAULT_SEQ_BASE
}

/// High bit set on random `open_epoch` values drawn by the saved recovery key (`K_rec`,
/// `open_rec.bin`, `epoch = 0x8000 | rand15`). Random counters cannot be ordered across restarts.
pub const OPEN_REC_RANDOM_EPOCH_BIT: u16 = 0x8000;

/// Returns `true` iff `(epoch, seq)` belongs to an unorderable random/beacon-only counter space
/// (`K_rec` random epoch `>= 0x8000` or double-fault beacon-only `seq >= 0x8000_0000`). Shared
/// predicate used to exempt unorderable fault paths from `(epoch, seq)` supersede ordering guards.
#[must_use]
pub const fn is_order_exempt(epoch: u16, seq: u32) -> bool {
    (epoch & OPEN_REC_RANDOM_EPOCH_BIT) != 0 || is_beacon_only_seq(seq)
}

impl OpenSosEngine {
    /// Create a fresh in-RAM Open/SOS engine (call [`Self::boot_from_storage`] on real nodes).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            persisted: PersistedOpenState {
                open_id_gen: 0,
                mint_cursor_gen: 0,
                open_epoch: 1,
                incident_active: false,
                incident_is_test: false,
                incident_id: [0u8; 8],
                secs_since_activation: 0,
                assumed_region: None,
                assumed_source: AssumedRegionSource::None,
                rotation_lock_remaining_s: 0,
            },
            open_seq: 0,
            non_urgent_pow_floor: OPEN_TEXT_POW_MIN_BITS,
            boot_base_ms: 0,
            activation_burst_idx: 0,
            next_beacon_due_ms: None,
            pending_first_fix_beacon: false,
            pending_challenge_echo: None,
            battery_critical: false,
            cancel_repeats_remaining: 0,
            next_cancel_due_ms: None,
            last_cancel_incident_id: [0u8; 8],
            last_cancel_secs: 0,
            last_interrogate_answer_ms: None,
            interrogate_hour_ts: [0u64; INTERROGATE_MAX_PER_HOUR],
            interrogate_hour_count: 0,
            interrogate_peers: [InterrogatePeerMark::empty(); INTERROGATE_PEER_CAP],
            dm_window: PostSosDmWindow::closed(),
            verify_window_start_ms: 0,
            verify_distress_count: 0,
            verify_text_count: 0,
            verify_first_distress: FirstDistressVerify::None,
            order_clock: 0,
            seen_ring: [SeenRingEntry::empty(); OPEN_SEEN_RING_CAP],
            distress_dedup: [OpenDedupEntry::empty(); OPEN_DEDUP_CAP],
            text_dedup: [OpenDedupEntry::empty(); OPEN_DEDUP_CAP],
            origins: [OriginBucket::empty(); OPEN_ORIGIN_CAP],
            incidents: [IncidentTrack::empty(); OPEN_INCIDENT_TRACK_CAP],
            relay_queue: [QueuedOpenRelay::empty(); OPEN_RELAY_QUEUE_CAP],
            consecutive_cancel_pops: 0,
            consecutive_tier01_pops: 0,
            epoch_flags: EPOCH_FLAG_BUMPED_BOOT,
            persist_retry_state: 0,
            persist_retry_next_ms: 0,
            verify_calls: 0,
            corrupt_epoch_bumps: 0,
            cancel_marks: [CancelMark::empty(); OPEN_CANCEL_MARK_CAP],
            cancel_marks_dirty: false,
        }
    }

    /// Deep review a4-2: remember a verified cancel. A known (key, incident) is raised to the
    /// newer `(epoch, seq)` and renewed; a new one goes in front, taking a free slot if there is
    /// one, otherwise the oldest mark (the last) gives way.
    fn record_cancel_mark(
        &mut self,
        pub_hash: &[u8; 16],
        incident_id: [u8; 8],
        epoch: u16,
        seq: u32,
    ) {
        let fp = cancel_fingerprint(pub_hash, incident_id);
        let mut order = cancel_order(epoch, seq);
        let at = self
            .cancel_marks
            .iter()
            .position(|m| m.is_used() && m.fp == fp)
            .or_else(|| self.cancel_marks.iter().position(|m| !m.is_used()))
            .unwrap_or(self.cancel_marks.len().saturating_sub(1));
        if let Some(old) = self.cancel_marks.get(at).copied() {
            let same = old.is_used() && old.fp == fp;
            if same && old.order > order {
                order = old.order;
            }
            if !(same && old.order == order) {
                self.cancel_marks_dirty = true;
            }
        }
        // Move the entry to the front (newest first); the slots before it shift back by one.
        self.cancel_marks.copy_within(0..at, 1);
        if let Some(first) = self.cancel_marks.first_mut() {
            *first = CancelMark {
                fp,
                order,
                left_min: OPEN_CANCEL_MARK_LIFE_MIN.to_le_bytes(),
            };
        }
    }

    /// Deep review a4-2: `true` iff (key, incident) was seen cancelled at an `(epoch, seq)`
    /// at or after this frame's. Item 3b (claude 1798786195138): a random `K_rec` epoch
    /// (`>= 0x8000`) has no order across boots, and one incident can span several of them after a
    /// failed commit on restart, so such a frame of a cancelled incident is cancelled whatever its
    /// order. A new SOS under `K_rec` draws a new incident id, so it is not affected.
    fn is_cancelled_not_newer(
        &self,
        pub_hash: &[u8; 16],
        incident_id: [u8; 8],
        epoch: u16,
        seq: u32,
    ) -> bool {
        let fp = cancel_fingerprint(pub_hash, incident_id);
        let order = cancel_order(epoch, seq);
        let random_epoch = (epoch & OPEN_REC_RANDOM_EPOCH_BIT) != 0;
        self.cancel_marks
            .iter()
            .any(|m| m.is_used() && m.fp == fp && (random_epoch || order <= m.order))
    }

    /// Deep review a4-2: age the cancel marks by `mins` whole minutes (the board counts minute
    /// boundaries on its own clock, so no carry is kept here); a mark whose 3 days are up is
    /// dropped (and the table saved), the rest keep their order. Ages are otherwise saved with
    /// the next change, so a restored mark may live a little longer, never shorter.
    pub fn tick_cancel_marks(&mut self, mins: u16) {
        if mins == 0 {
            return;
        }
        let mut kept = [CancelMark::empty(); OPEN_CANCEL_MARK_CAP];
        let mut n = 0usize;
        for m in self.cancel_marks.iter().filter(|m| m.is_used()) {
            let left = m.left().saturating_sub(mins);
            if left == 0 {
                self.cancel_marks_dirty = true;
                continue;
            }
            if let Some(slot) = kept.get_mut(n) {
                *slot = CancelMark {
                    left_min: left.to_le_bytes(),
                    ..*m
                };
                n += 1;
            }
        }
        self.cancel_marks = kept;
    }

    /// Deep review a4-2: `true` when the cancel marks changed since the board last saved them.
    #[must_use]
    pub const fn cancel_marks_dirty(&self) -> bool {
        self.cancel_marks_dirty
    }

    /// Deep review a4-2: the board saved the cancel marks; clear the dirty flag.
    pub fn clear_cancel_marks_dirty(&mut self) {
        self.cancel_marks_dirty = false;
    }

    /// Deep review a4-2: encode the cancel marks (newest first) for the board to persist.
    #[must_use]
    pub fn encode_cancel_marks(&self, out: &mut [u8; OPEN_CANCEL_MARKS_ENCODED_LEN]) -> usize {
        let mut count = 0u8;
        let mut at = 2usize;
        for mark in self.cancel_marks.iter().filter(|m| m.is_used()) {
            if let Some(dst) = out.get_mut(at..at + OPEN_CANCEL_MARK_LEN) {
                let (fp, rest) = dst.split_at_mut(8);
                let (order, left) = rest.split_at_mut(6);
                fp.copy_from_slice(&mark.fp);
                order.copy_from_slice(&mark.order);
                left.copy_from_slice(&mark.left_min);
                at += OPEN_CANCEL_MARK_LEN;
                count += 1;
            }
        }
        out[0] = OPEN_CANCEL_MARKS_VERSION;
        out[1] = count;
        at
    }

    /// Deep review a4-2: restore cancel marks the board saved (malformed input is ignored).
    /// Restores saved marks; a time left above the 3-day life is clamped to it (Duet 1798783407997).
    /// Known limits: the life counts uptime minutes only, so time powered off does not count; and
    /// a new mark can stay unsaved for up to the 10-minute save gap, so a restart inside it loses it.
    pub fn restore_cancel_marks(&mut self, buf: &[u8]) {
        let (Some(&version), Some(&count)) = (buf.first(), buf.get(1)) else {
            return;
        };
        let count = usize::from(count);
        if version != OPEN_CANCEL_MARKS_VERSION
            || count > OPEN_CANCEL_MARK_CAP
            || buf.len() != 2 + count * OPEN_CANCEL_MARK_LEN
        {
            return;
        }
        let mut marks = [CancelMark::empty(); OPEN_CANCEL_MARK_CAP];
        let recs = buf
            .get(2..)
            .unwrap_or(&[])
            .chunks_exact(OPEN_CANCEL_MARK_LEN);
        for (slot, rec) in marks.iter_mut().zip(recs) {
            let (fp, rest) = rec.split_at(8);
            let (order, left) = rest.split_at(6);
            let mut mark = CancelMark::empty();
            mark.fp.copy_from_slice(fp);
            mark.order.copy_from_slice(order);
            mark.left_min.copy_from_slice(left);
            if mark.left() > OPEN_CANCEL_MARK_LIFE_MIN {
                mark.left_min = OPEN_CANCEL_MARK_LIFE_MIN.to_le_bytes();
            }
            if mark.is_used() && mark.left() > 0 {
                *slot = mark;
            }
        }
        self.cancel_marks = marks;
        self.cancel_marks_dirty = false;
    }

    /// Boot Open/SOS engine from KENC `SecureStorage` (`Draft 5 §8` Reboot or brownout):
    /// - Loads `open_sos.bin` if present.
    /// - Increments `open_epoch` and persists BEFORE any Open TX is permitted.
    /// - On `StorageError::Corrupt` (either storage read failure or decode failure), draws 32 bits
    ///   of hardware TRNG from `rng` (failing closed with `StorageError::Io` if RNG fails)
    ///   into the disjoint high-bit generation space `0x8000_0000 | (rng & 0x7FFF_FFFF)` and sets
    ///   `mint_cursor_gen = OPEN_CORRUPT_GEN_BASE | (corrupt_gen.wrapping_add(1) & 0x7FFF_FFFF)`
    ///   ("next to try") so receivers never drop post-corruption SOS frames as `ReplayDuplicate`.
    /// - **Wiring contract (M-3b):** On dual-slot flash backends (such as `KencFlashStore`), the
    ///   caller MUST call `commit_dual_slot()` immediately after `boot_from_storage` returns `Ok`
    ///   (mirroring `node_epoch.bin` commit in firmware boot) so a power loss cannot roll back to
    ///   an older valid A/B slot.
    /// - If an incident was active before reboot, resumes it automatically (`next_beacon_due_ms = Some(now_ms)`).
    pub fn boot_from_storage<S: SecureStorage, R: CryptoRng>(
        storage: &mut S,
        rng: &mut R,
        now_ms: u64,
    ) -> Result<Self, StorageError> {
        let mut engine = Self::new();
        engine.boot_base_ms = now_ms;
        let mut buf = [0u8; OPEN_SOS_RECORD_LEN];
        let should_write;
        match storage.read(OPEN_SOS_STORAGE_KEY, &mut buf) {
            Ok(n) => match PersistedOpenState::decode(buf.get(..n).unwrap_or(&[])) {
                Ok(mut st) => {
                    engine.epoch_flags |= EPOCH_FLAG_ON_DISK;
                    if st.incident_active {
                        // AU-01 (option b, path 0): `open_sos.bin` on flash currently holds
                        // `incident_active = true`; remember this so even if the boot write fails
                        // and the engine enters ephemeral / TRNG-fault mode, a deliberate user
                        // cancel still clears `incident_active = false` on flash.
                        engine.epoch_flags |= EPOCH_FLAG_ACTIVE_ON_DISK;
                        // Active incident auto-resumes TX immediately on boot -> bump & persist now.
                        if st.open_epoch == u16::MAX {
                            st.open_id_gen = advance_open_id_gen_same_half(st.open_id_gen);
                            st.open_epoch = 1;
                        } else {
                            st.open_epoch += 1;
                        }
                        engine.epoch_flags |= EPOCH_FLAG_BUMPED_BOOT;
                        should_write = true;
                    } else {
                        // NEW-E1: Idle boot after a prior SOS/Open TX — do NOT bump `open_epoch`
                        // or write flash on boot so `open_epoch` never mirrors `node.epoch` in
                        // lockstep across reboots. Bumped & persisted lazily before first Open TX.
                        engine.epoch_flags &= !EPOCH_FLAG_BUMPED_BOOT;
                        should_write = false;
                    }
                    engine.persisted = st;
                }
                Err(StorageError::Corrupt) => {
                    // Draft 5 line 316: unreadable/corrupt open epoch store MUST NOT reuse
                    // epoch 1 on any previously used key — jump into TRNG disjoint space!
                    let corrupt_gen = draw_corrupt_recovery_gen(rng)?;
                    engine.persisted.open_id_gen = corrupt_gen;
                    engine.persisted.mint_cursor_gen =
                        OPEN_CORRUPT_GEN_BASE | (corrupt_gen.wrapping_add(1) & 0x7FFF_FFFF);
                    engine.persisted.open_epoch = 1;
                    engine.corrupt_epoch_bumps = 1;
                    engine.epoch_flags |= EPOCH_FLAG_BUMPED_BOOT;
                    should_write = true;
                }
                Err(e) => return Err(e),
            },
            Err(StorageError::NotFound) => {
                // Lazy persistence (`NEW-E1`): do NOT create `open_sos.bin` on virgin non-SOS
                // boots so `open_epoch` never mirrors private `node.epoch` in lockstep (and non-SOS
                // boots incur zero extra KENC flash wear). Persisted before first Open/SOS TX.
                engine.persisted.open_epoch = 1;
                engine.epoch_flags = EPOCH_FLAG_BUMPED_BOOT;
                should_write = false;
            }
            Err(StorageError::Corrupt) => {
                let corrupt_gen = draw_corrupt_recovery_gen(rng)?;
                engine.persisted.open_id_gen = corrupt_gen;
                engine.persisted.mint_cursor_gen =
                    OPEN_CORRUPT_GEN_BASE | (corrupt_gen.wrapping_add(1) & 0x7FFF_FFFF);
                engine.persisted.open_epoch = 1;
                engine.corrupt_epoch_bumps = 1;
                engine.epoch_flags |= EPOCH_FLAG_BUMPED_BOOT;
                should_write = true;
            }
            Err(e) => return Err(e),
        }

        if should_write {
            // Persist bumped epoch or corrupt-recovery generation BEFORE first TX after boot.
            let encoded = engine.persisted.encode();
            match storage.write(OPEN_SOS_STORAGE_KEY, &encoded) {
                Ok(()) => {
                    engine.epoch_flags |= EPOCH_FLAG_ON_DISK | EPOCH_FLAG_WROTE_BOOT;
                }
                Err(e) => {
                    if engine.persisted.incident_active {
                        // SF-17 / saved recovery key ruling: an already-active SOS incident
                        // surviving brownout/reboot MUST NOT go silent if the epoch bump write
                        // fails. Prefer pre-minted 12-bit `open_rec.bin` (`K_rec`) with fresh
                        // random `(open_epoch, open_seq_start)` when readable — never airing
                        // `K_rec` if the TRNG draw fails (falling straight to beacon-only TRNG
                        // fault mode). If `open_rec.bin` is missing/corrupt, fall back immediately
                        // to PR #51's fresh floor-0 TRNG draw (or beacon-only if TRNG also fails).
                        if let Some(rec_gen) = try_load_verified_saved_rec_gen(storage) {
                            if engine
                                .fallback_active_incident_to_saved_rec(rec_gen, now_ms, rng)
                                .is_err()
                            {
                                engine.enter_trng_fault_beacon_only();
                            }
                        } else if engine.fallback_active_incident_to_ephemeral(rng).is_err() {
                            engine.enter_trng_fault_beacon_only();
                        } else {
                            engine.arm_persist_retry(now_ms);
                        }
                    } else {
                        return Err(e);
                    }
                }
            }
        }

        if engine.persisted.incident_active {
            // Auto-resume active incident on boot immediately at steady cadence!
            engine.activation_burst_idx = DISTRESS_ACTIVATION_OFFSETS_S.len();
            engine.next_beacon_due_ms = Some(now_ms);
            if !engine.is_trng_failed() {
                engine.dm_window.on_distress_tx(now_ms);
            }
        }
        Ok(engine)
    }

    /// Persist current state to `open_sos.bin` (refuses if boot restore failed or running in
    /// ephemeral RAM-only SOS mode so flash is never overwritten with unsaved state).
    pub fn persist<S: SecureStorage>(&self, storage: &mut S) -> Result<(), StorageError> {
        if self.is_restore_failed() || self.is_ephemeral_sos() {
            return Err(StorageError::Io);
        }
        let encoded = self.persisted.encode();
        storage.write(OPEN_SOS_STORAGE_KEY, &encoded)
    }

    /// Returns `true` if `boot_from_storage` wrote `open_sos.bin` on boot (active-incident
    /// auto-resume or corrupt recovery; `false` on clean non-SOS boots where `open_epoch` is
    /// bumped and persisted lazily at the first Open/SOS TX, `NEW-E1`).
    #[must_use]
    pub const fn was_persisted_on_boot(&self) -> bool {
        (self.epoch_flags & EPOCH_FLAG_WROTE_BOOT) != 0
    }

    /// Mark that persistent boot restore (`boot_from_storage`) failed with an error so all
    /// flash writes and Open TEXT fail closed (`StorageError::Io`) rather than overwriting an
    /// unreadable `open_sos.bin` with `(gen 0, epoch 1)`, while SOS can still fall back to
    /// [`Self::activate_incident_ephemeral`] in RAM under a fresh TRNG generation.
    pub fn mark_restore_failed(&mut self) {
        self.epoch_flags = EPOCH_FLAG_RESTORE_FAILED;
    }

    /// Returns `true` iff persistent boot restore failed and flash persistence is fail-closed.
    #[must_use]
    pub const fn is_restore_failed(&self) -> bool {
        (self.epoch_flags & EPOCH_FLAG_RESTORE_FAILED) != 0
    }

    /// Returns `true` iff an unsaved RAM-only ephemeral SOS (Option 2 flash-fault fallback)
    /// was activated on this boot; `open_sos.bin` is never written for the remainder of the boot.
    #[must_use]
    pub const fn is_ephemeral_sos(&self) -> bool {
        (self.epoch_flags & EPOCH_FLAG_EPHEMERAL_MODE) != 0
    }

    /// Alias for [`Self::is_ephemeral_sos`]: `true` whenever the engine is running in RAM-only
    /// ephemeral TRNG mode after a flash fault.
    #[must_use]
    pub const fn is_ephemeral_mode(&self) -> bool {
        self.is_ephemeral_sos()
    }

    /// Returns `true` iff an active-SOS boot resume hit a write/commit + hardware TRNG double
    /// fault and is running in deterministic beacon-only mode (`open_seq >= 0x8000_0001`, rescue
    /// handshakes permanently refused, zero flash writes).
    #[must_use]
    pub const fn is_trng_failed(&self) -> bool {
        (self.epoch_flags & EPOCH_FLAG_TRNG_FAILED) != 0
    }

    /// Returns `true` iff `open_sos.bin` on flash is known to hold `incident_active = true`
    /// (loaded active on boot, written by `activate_incident`, written by `try_persist_retry_step`,
    /// or retained after a failed/faulted cancel clear-write).
    #[must_use]
    pub const fn has_active_on_disk(&self) -> bool {
        (self.epoch_flags & EPOCH_FLAG_ACTIVE_ON_DISK) != 0
    }

    /// Record that `open_sos.bin` on physical flash may still hold `incident_active = true`
    /// (e.g., when a cancel's `commit_dual_slot()` fails or durability is `Faulted` after the
    /// logical write returned `Ok`).
    pub fn mark_active_on_disk(&mut self) {
        self.epoch_flags |= EPOCH_FLAG_ACTIVE_ON_DISK;
    }

    /// Returns `true` iff the engine is currently using the pre-minted 12-bit `open_rec.bin`
    /// recovery key (`K_rec`) after an `open_sos.bin` write or restore fault.
    #[must_use]
    pub const fn is_using_saved_rec_key(&self) -> bool {
        (self.epoch_flags & EPOCH_FLAG_USING_SAVED_REC) != 0
    }

    /// Number of failed background persist-retry attempts completed on this boot (`0..=5`).
    #[must_use]
    pub const fn persist_retry_attempts(&self) -> u8 {
        self.persist_retry_state & PERSIST_RETRY_ATTEMPTS_MASK
    }

    /// Returns `true` iff a persist-retry write+commit succeeded into a mirrored RAM buffer and
    /// is awaiting physical flash durability confirmation (`WriteDurabilityState::Clean`).
    #[must_use]
    pub const fn is_persist_retry_awaiting_flush(&self) -> bool {
        (self.persist_retry_state & PERSIST_RETRY_FLAG_AWAITING_FLUSH) != 0
    }

    /// Returns `true` iff a cancel clear-write succeeded into a mirrored RAM buffer and is
    /// awaiting physical flash durability confirmation (`WriteDurabilityState::Clean`).
    #[must_use]
    pub const fn is_cancel_awaiting_flush(&self) -> bool {
        (self.persist_retry_state & PERSIST_RETRY_FLAG_CANCEL_AWAITING_FLUSH) != 0
    }

    /// Arm asynchronous physical-flush confirmation tracking for a cancel clear-write that
    /// landed in a mirrored RAM buffer (`WriteDurabilityState::Pending`), retaining
    /// `EPOCH_FLAG_ACTIVE_ON_DISK` until [`Self::poll_cancel_flush`] confirms `Clean` + read-back.
    pub fn begin_cancel_awaiting_flush(&mut self, now_ms: u64) {
        self.epoch_flags |= EPOCH_FLAG_ACTIVE_ON_DISK;
        self.persist_retry_state = (self.persist_retry_state & !PERSIST_RETRY_FLAG_AWAITING_FLUSH)
            | PERSIST_RETRY_FLAG_CANCEL_AWAITING_FLUSH;
        self.persist_retry_next_ms = now_ms.saturating_add(PERSIST_RETRY_FLUSH_TIMEOUT_MS).max(1);
    }

    /// Disarm asynchronous cancel-flush confirmation tracking (without altering
    /// `EPOCH_FLAG_ACTIVE_ON_DISK`).
    pub fn clear_cancel_awaiting_flush(&mut self) {
        self.persist_retry_state &= !PERSIST_RETRY_FLAG_CANCEL_AWAITING_FLUSH;
        if !self.persisted.incident_active {
            self.persist_retry_next_ms = 0;
        }
    }

    /// Poll physical flash durability for an in-flight SOS cancel clear-write. Clears
    /// `EPOCH_FLAG_ACTIVE_ON_DISK` ONLY after `WriteDurabilityState::Clean` AND decoded
    /// `open_sos.bin` read-back confirming `incident_active == false`.
    pub fn poll_cancel_flush<S: SecureStorage>(
        &mut self,
        now_ms: u64,
        storage: &S,
    ) -> CancelFlushOutcome {
        if self.persisted.incident_active || !self.is_cancel_awaiting_flush() {
            return CancelFlushOutcome::Idle;
        }
        match storage.write_durability_state() {
            WriteDurabilityState::Clean => {
                let mut rb = [0u8; OPEN_SOS_RECORD_LEN];
                let verified = match storage.read(OPEN_SOS_STORAGE_KEY, &mut rb) {
                    Ok(n) => PersistedOpenState::decode(rb.get(..n).unwrap_or(&[]))
                        .is_ok_and(|decoded| !decoded.incident_active),
                    Err(_) => false,
                };
                self.persist_retry_state &= !PERSIST_RETRY_FLAG_CANCEL_AWAITING_FLUSH;
                self.persist_retry_next_ms = 0;
                if verified {
                    self.epoch_flags &= !EPOCH_FLAG_ACTIVE_ON_DISK;
                    CancelFlushOutcome::Saved
                } else {
                    self.epoch_flags |= EPOCH_FLAG_ACTIVE_ON_DISK;
                    CancelFlushOutcome::Failed
                }
            }
            WriteDurabilityState::Pending => {
                if self.persist_retry_next_ms != 0 && now_ms >= self.persist_retry_next_ms {
                    self.persist_retry_state &= !PERSIST_RETRY_FLAG_CANCEL_AWAITING_FLUSH;
                    self.persist_retry_next_ms = 0;
                    self.epoch_flags |= EPOCH_FLAG_ACTIVE_ON_DISK;
                    CancelFlushOutcome::Failed
                } else {
                    CancelFlushOutcome::AwaitingFlush
                }
            }
            WriteDurabilityState::Faulted => {
                self.persist_retry_state &= !PERSIST_RETRY_FLAG_CANCEL_AWAITING_FLUSH;
                self.persist_retry_next_ms = 0;
                self.epoch_flags |= EPOCH_FLAG_ACTIVE_ON_DISK;
                CancelFlushOutcome::Failed
            }
        }
    }

    /// Monotonic timestamp (ms) of the next scheduled persist-retry attempt (or flush confirmation
    /// deadline while [`Self::is_persist_retry_awaiting_flush`] is `true`; `0` = inactive).
    #[must_use]
    pub const fn persist_retry_next_ms(&self) -> u64 {
        self.persist_retry_next_ms
    }

    /// Arm the 5-step exponential persist-retry schedule (`30..480 s`) for an active ephemeral SOS.
    /// The 5-attempt cap is monotonic **per boot** (never reset on cancel + re-arm): once 5
    /// attempts have failed in this boot, `persist_retry_next_ms` stays `0` (0 flash writes until
    /// reboot).
    pub fn arm_persist_retry(&mut self, now_ms: u64) {
        self.persist_retry_state &=
            !(PERSIST_RETRY_FLAG_AWAITING_FLUSH | PERSIST_RETRY_FLAG_CANCEL_AWAITING_FLUSH);
        if self.persisted.incident_active && self.is_ephemeral_sos() && !self.is_trng_failed() {
            let attempts = self.persist_retry_attempts();
            if let Some(&backoff_ms) = PERSIST_RETRY_BACKOFFS_MS.get(usize::from(attempts)) {
                self.persist_retry_next_ms = now_ms.saturating_add(backoff_ms).max(1);
            } else {
                self.persist_retry_next_ms = 0;
            }
        }
    }

    fn record_persist_retry_failure(&mut self, now_ms: u64) {
        let next_attempts = self
            .persist_retry_attempts()
            .saturating_add(1)
            .min(PERSIST_RETRY_MAX_ATTEMPTS);
        self.persist_retry_state = next_attempts;
        if let Some(&backoff_ms) = PERSIST_RETRY_BACKOFFS_MS.get(usize::from(next_attempts)) {
            self.persist_retry_next_ms = now_ms.saturating_add(backoff_ms).max(1);
        } else {
            // 5th attempt failed: stop writing until reboot; keep unsaved banner latched.
            self.persist_retry_next_ms = 0;
        }
    }

    /// Revert an active non-ephemeral SOS back to ephemeral mode when an asynchronous storage
    /// backend latches `WriteDurabilityState::Faulted`, re-arming persist-retry under the
    /// monotonic per-boot 5-attempt cap. Returns `true` iff a transition occurred.
    pub fn on_storage_flush_fault(&mut self, now_ms: u64) -> bool {
        if !self.persisted.incident_active || self.is_trng_failed() || self.is_ephemeral_sos() {
            return false;
        }
        self.epoch_flags |= EPOCH_FLAG_EPHEMERAL_MODE;
        self.arm_persist_retry(now_ms);
        true
    }

    /// Fail an in-flight `awaiting_flush` persist-retry attempt (e.g., when storage reports
    /// `WriteDurabilityState::Faulted` after another write already cleared `storage_ok`).
    pub fn fail_awaiting_flush(&mut self, now_ms: u64) {
        if self.is_persist_retry_awaiting_flush() {
            self.record_persist_retry_failure(now_ms);
        }
    }

    /// Clear `EPOCH_FLAG_USING_SAVED_REC` if the caller fell back away from `open_rec.bin` (`K_rec`).
    pub fn clear_using_saved_rec_key(&mut self) {
        self.epoch_flags &= !EPOCH_FLAG_USING_SAVED_REC;
    }

    /// Returns `true` iff a background persist-retry write attempt is currently due at `now_ms`.
    #[must_use]
    pub const fn is_persist_retry_due(&self, now_ms: u64) -> bool {
        self.persisted.incident_active
            && self.is_ephemeral_sos()
            && !self.is_trng_failed()
            && !self.is_persist_retry_awaiting_flush()
            && self.persist_retry_attempts() < PERSIST_RETRY_MAX_ATTEMPTS
            && self.persist_retry_next_ms != 0
            && now_ms >= self.persist_retry_next_ms
    }

    /// Execute one background persist-retry / durability-confirmation poll:
    ///
    /// - If an active non-ephemeral SOS observes [`WriteDurabilityState::Faulted`], drops back
    ///   to ephemeral (`"SOS LIVE (UNSAVED)"`), arms persist-retry under the per-boot cap, and
    ///   returns [`PersistRetryOutcome::RevertedToEphemeralOnFlushFault`].
    /// - If a prior retry write+commit is awaiting asynchronous physical flush, checks
    ///   [`SecureStorage::write_durability_state`]:
    ///   - [`WriteDurabilityState::Clean`]: re-reads `open_sos.bin`, compares every decoded field
    ///     against RAM, and ONLY on exact match clears `EPOCH_FLAG_EPHEMERAL_MODE` and
    ///     `EPOCH_FLAG_RESTORE_FAILED` and returns [`PersistRetryOutcome::Persisted`].
    ///   - [`WriteDurabilityState::Pending`]: stays ephemeral (`AwaitingFlush`) with zero extra
    ///     flash writes until `Clean`, `Faulted`, or `PERSIST_RETRY_FLUSH_TIMEOUT_MS` elapses.
    ///   - [`WriteDurabilityState::Faulted`]: increments attempts, schedules next backoff (or
    ///     exhausts at 5), keeps ephemeral latched, and returns [`PersistRetryOutcome::Failed`].
    /// - Otherwise, when due (`30 -> 60 -> 120 -> 240 -> 480 s`), runs `write` -> `commit_fn` ->
    ///   decoded field-for-field read-back -> `write_durability_state()` check.
    pub fn try_persist_retry_step<S: SecureStorage, F>(
        &mut self,
        now_ms: u64,
        storage: &mut S,
        commit_fn: F,
    ) -> PersistRetryOutcome
    where
        F: FnOnce(&mut S) -> Result<(), StorageError>,
    {
        if !self.persisted.incident_active || self.is_trng_failed() {
            return PersistRetryOutcome::Idle;
        }
        if !self.is_ephemeral_sos() {
            if storage.write_durability_state() == WriteDurabilityState::Faulted {
                self.epoch_flags |= EPOCH_FLAG_EPHEMERAL_MODE;
                self.arm_persist_retry(now_ms);
                return PersistRetryOutcome::RevertedToEphemeralOnFlushFault;
            }
            return PersistRetryOutcome::Idle;
        }
        if self.is_persist_retry_awaiting_flush() {
            return match storage.write_durability_state() {
                WriteDurabilityState::Clean => {
                    let mut rb = [0u8; OPEN_SOS_RECORD_LEN];
                    let verified = match storage.read(OPEN_SOS_STORAGE_KEY, &mut rb) {
                        Ok(n) => PersistedOpenState::decode(rb.get(..n).unwrap_or(&[]))
                            .is_ok_and(|decoded| decoded == self.persisted),
                        Err(_) => false,
                    };
                    if verified {
                        self.epoch_flags &=
                            !(EPOCH_FLAG_EPHEMERAL_MODE | EPOCH_FLAG_RESTORE_FAILED);
                        self.epoch_flags |=
                            EPOCH_FLAG_ON_DISK | EPOCH_FLAG_BUMPED_BOOT | EPOCH_FLAG_ACTIVE_ON_DISK;
                        self.persist_retry_state &= !PERSIST_RETRY_FLAG_AWAITING_FLUSH;
                        self.persist_retry_next_ms = 0;
                        PersistRetryOutcome::Persisted
                    } else {
                        self.record_persist_retry_failure(now_ms);
                        PersistRetryOutcome::Failed
                    }
                }
                WriteDurabilityState::Pending => {
                    if self.persist_retry_next_ms != 0 && now_ms >= self.persist_retry_next_ms {
                        self.record_persist_retry_failure(now_ms);
                        PersistRetryOutcome::Failed
                    } else {
                        PersistRetryOutcome::AwaitingFlush
                    }
                }
                WriteDurabilityState::Faulted => {
                    self.record_persist_retry_failure(now_ms);
                    PersistRetryOutcome::Failed
                }
            };
        }
        if !self.is_persist_retry_due(now_ms) {
            return PersistRetryOutcome::Idle;
        }
        let mut expected = self.persisted;
        expected.secs_since_activation = self.current_secs_since_activation(now_ms);
        let encoded = expected.encode();
        let write_ok = storage.write(OPEN_SOS_STORAGE_KEY, &encoded).is_ok();
        if write_ok {
            // AU-01 (option b, path 2): record that an active-incident write landed on flash
            // BEFORE commit/read-back/durability so a subsequent cancel still clears
            // `incident_active` on flash even if commit, read-back, or async flush fails and the
            // engine stays ephemeral.
            self.epoch_flags |= EPOCH_FLAG_ON_DISK | EPOCH_FLAG_ACTIVE_ON_DISK;
        }
        let mirror_ok = if write_ok && commit_fn(storage).is_ok() {
            let mut rb = [0u8; OPEN_SOS_RECORD_LEN];
            match storage.read(OPEN_SOS_STORAGE_KEY, &mut rb) {
                Ok(n) => PersistedOpenState::decode(rb.get(..n).unwrap_or(&[]))
                    .is_ok_and(|decoded| decoded == expected),
                Err(_) => false,
            }
        } else {
            false
        };
        if !mirror_ok {
            self.record_persist_retry_failure(now_ms);
            return PersistRetryOutcome::Failed;
        }
        match storage.write_durability_state() {
            WriteDurabilityState::Clean => {
                self.persisted = expected;
                self.boot_base_ms = now_ms;
                self.epoch_flags &= !(EPOCH_FLAG_EPHEMERAL_MODE | EPOCH_FLAG_RESTORE_FAILED);
                self.epoch_flags |=
                    EPOCH_FLAG_ON_DISK | EPOCH_FLAG_BUMPED_BOOT | EPOCH_FLAG_ACTIVE_ON_DISK;
                self.persist_retry_state &= !PERSIST_RETRY_FLAG_AWAITING_FLUSH;
                self.persist_retry_next_ms = 0;
                PersistRetryOutcome::Persisted
            }
            WriteDurabilityState::Pending => {
                self.persisted = expected;
                self.boot_base_ms = now_ms;
                self.persist_retry_state |= PERSIST_RETRY_FLAG_AWAITING_FLUSH;
                self.persist_retry_next_ms =
                    now_ms.saturating_add(PERSIST_RETRY_FLUSH_TIMEOUT_MS).max(1);
                PersistRetryOutcome::AwaitingFlush
            }
            WriteDurabilityState::Faulted => {
                self.record_persist_retry_failure(now_ms);
                PersistRetryOutcome::Failed
            }
        }
    }

    /// Enter deterministic beacon-only recovery mode when BOTH persistence (`write`/`commit`) AND
    /// hardware TRNG fail during boot auto-resume or new SOS activation: starts `open_seq` in the
    /// disjoint high-bit range (`0x8000_0000..`, never reached by normal persisted boots starting
    /// at `1..`), disables normal flash writes (`EPOCH_FLAG_RESTORE_FAILED`), and closes
    /// `dm_window` permanently for this boot (Noise `IK` ephemeral keys require working TRNG).
    pub fn enter_trng_fault_beacon_only(&mut self) {
        // B1 (D5): Keep `open_seq` monotonic across cancel + re-arm or beacon-only resume within
        // the same boot so a second beacon-only incident never repeats `(open_pub, epoch, seq)`
        // and gets dropped by receivers' dedup as `ReplayDuplicate`.
        self.open_seq = self.open_seq.max(OPEN_TRNG_FAULT_SEQ_BASE);
        self.epoch_flags |= EPOCH_FLAG_RESTORE_FAILED | EPOCH_FLAG_TRNG_FAILED;
        self.epoch_flags &=
            !(EPOCH_FLAG_WROTE_BOOT | EPOCH_FLAG_USING_SAVED_REC | EPOCH_FLAG_EPHEMERAL_MODE);
        self.persist_retry_state &= !PERSIST_RETRY_FLAG_AWAITING_FLUSH;
        self.persist_retry_next_ms = 0;
        self.dm_window.close_on_cancel();
    }

    /// Activate a new live SOS incident directly in deterministic TRNG-fault beacon-only mode
    /// (`D5` ruling: when BOTH flash persistence AND hardware TRNG fail on a new activation,
    /// transmit fenced beacon-only frames under the deterministic non-`K_rec` identity in the
    /// disjoint `0x8000_0000..` seq space with `dm_window` permanently closed for this boot).
    pub fn activate_incident_trng_fault_beacon_only(
        &mut self,
        incident_id: [u8; 8],
        is_test: bool,
        now_ms: u64,
    ) -> Result<(), StorageError> {
        if incident_id == [0u8; 8] {
            return Err(StorageError::Corrupt);
        }
        if self.persisted.open_epoch == 0 {
            self.persisted.open_epoch = 1;
        }
        self.enter_trng_fault_beacon_only();
        // Fix (a) + DF v3: Mix both monotonic boot uptime (`now_ms`) and the within-boot
        // beacon-only `open_seq` offset via BLAKE2s-256 into `mixed_id` (0 B RAM) so two
        // double-fault activations — either cancel+re-arm within one boot OR across two boots
        // triggered at different uptimes — derive distinct non-zero `incident_id`s.
        let seq_offset = self.open_seq.wrapping_sub(OPEN_TRNG_FAULT_SEQ_BASE);
        let now_le = now_ms.to_le_bytes();
        let off_be = seq_offset.to_be_bytes();
        let full =
            blake2s_256_parts(&[b"kestrel-v1-trng-fault-inc", &incident_id, &now_le, &off_be]);
        let mut mixed_id = incident_id;
        if let Some(src) = full.get(..8) {
            mixed_id.copy_from_slice(src);
        }
        if mixed_id == self.last_cancel_incident_id {
            mixed_id[7] ^= 0xFF;
        }
        if mixed_id == [0u8; 8] {
            mixed_id[0] = 0xA5;
        }
        self.persisted.incident_active = true;
        self.persisted.incident_is_test = is_test;
        self.persisted.incident_id = mixed_id;
        self.persisted.secs_since_activation = 0;
        self.persisted.assumed_region = None;
        self.persisted.assumed_source = AssumedRegionSource::None;
        self.persisted.rotation_lock_remaining_s = OPEN_ROTATION_LOCK_SECS;
        self.boot_base_ms = now_ms;
        self.activation_burst_idx = 0;
        self.next_beacon_due_ms = Some(now_ms);
        self.pending_first_fix_beacon = false;
        self.pending_challenge_echo = None;
        self.cancel_repeats_remaining = 0;
        self.next_cancel_due_ms = None;
        self.persist_retry_state &= !PERSIST_RETRY_FLAG_CANCEL_AWAITING_FLUSH;
        Ok(())
    }

    /// Pure calculation of the next persisted state if a lazy per-boot `open_epoch` bump (or a
    /// post-`K_rec` recovery advance off the one-use recovery generation) is owed. Does NOT mutate
    /// `self` so flash write errors leave RAM intact.
    fn next_bumped_state(&self) -> (PersistedOpenState, bool) {
        let mut next = self.persisted;
        if (self.epoch_flags & EPOCH_FLAG_USING_SAVED_REC) != 0 {
            // D3: Once a prior `K_rec` incident persisted via retry and ended, a subsequent
            // healthy activation or Open TX MUST leave `K_rec` behind (advancing `open_id_gen`
            // in-half and resetting `open_epoch = 1`) rather than reusing `K_rec`.
            next.open_id_gen = advance_open_id_gen_same_half(next.open_id_gen);
            next.mint_cursor_gen = advance_open_id_gen_same_half(next.open_id_gen);
            next.open_epoch = 1;
            return (next, true);
        }
        let on_disk = (self.epoch_flags & EPOCH_FLAG_ON_DISK) != 0;
        let bumped = (self.epoch_flags & EPOCH_FLAG_BUMPED_BOOT) != 0;
        if on_disk && !bumped {
            if next.open_epoch == u16::MAX {
                next.open_id_gen = advance_open_id_gen_same_half(next.open_id_gen);
                next.open_epoch = 1;
            } else {
                next.open_epoch += 1;
            }
            return (next, true);
        }
        (next, false)
    }

    /// Lazily bump `open_epoch` (once per boot if `open_sos.bin` already existed on flash) and
    /// persist `open_sos.bin` BEFORE the first Open/SOS TX of this boot (`NEW-E1`), returning
    /// `Ok(true)` whenever a flash write occurred so dual-slot callers can call `commit_dual_slot`.
    ///
    /// Transactional: if `storage.write` fails (or if boot restore failed), neither `persisted`,
    /// `open_seq`, nor `epoch_flags` is mutated, so callers fail closed and later retries still
    /// attempt the bump + persist.
    pub fn ensure_tx_epoch_ready<S: SecureStorage>(
        &mut self,
        storage: &mut S,
    ) -> Result<bool, StorageError> {
        if self.is_restore_failed() || self.is_ephemeral_sos() {
            return Err(StorageError::Io);
        }
        let ready = EPOCH_FLAG_ON_DISK | EPOCH_FLAG_BUMPED_BOOT;
        let leaving_saved_rec = (self.epoch_flags & EPOCH_FLAG_USING_SAVED_REC) != 0;
        if (self.epoch_flags & ready) == ready && !leaving_saved_rec {
            return Ok(false);
        }
        let (next, did_bump) = self.next_bumped_state();
        let encoded = next.encode();
        storage.write(OPEN_SOS_STORAGE_KEY, &encoded)?;
        self.persisted = next;
        if did_bump {
            self.open_seq = 0;
        }
        self.epoch_flags |= ready;
        self.epoch_flags &= !EPOCH_FLAG_USING_SAVED_REC;
        Ok(true)
    }

    /// Alias for [`Self::ensure_tx_epoch_ready`] preserving backward compatibility.
    pub fn ensure_persisted<S: SecureStorage>(
        &mut self,
        storage: &mut S,
    ) -> Result<bool, StorageError> {
        self.ensure_tx_epoch_ready(storage)
    }

    /// Current persisted state snapshot.
    #[must_use]
    pub const fn persisted_state(&self) -> PersistedOpenState {
        self.persisted
    }

    /// Configure non-urgent (`TEXT`/`URGENT`/`INTERROGATE`) PoW bit floor (`DISTRESS` is always 0).
    pub fn set_non_urgent_pow_floor(&mut self, bits: u8) {
        self.non_urgent_pow_floor = bits;
    }

    /// Returns `true` iff a `DISTRESS` incident is active.
    #[must_use]
    pub const fn is_distress_active(&self) -> bool {
        self.persisted.incident_active
    }

    /// Active incident forces `LEAF` mode (stops relaying for others to save battery/airtime).
    #[must_use]
    pub const fn is_leaf_forced(&self) -> bool {
        self.persisted.incident_active
    }

    /// Current incident-scoped assumed region (never stored in `region.bin`).
    #[must_use]
    pub const fn assumed_region(&self) -> Option<(RegionId, AssumedRegionSource)> {
        match self.persisted.assumed_region {
            Some(r) => Some((r, self.persisted.assumed_source)),
            None => None,
        }
    }

    /// Set or update the incident-scoped assumed region (e.g., Step 1/2/4 cascade or late GNSS).
    /// Refuses `AssumedRegionSource::None` so `open_sos.bin` can never persist an inconsistent
    /// `(Some(region), None)` state that `PersistedOpenState::decode` would reject on reboot (N-1).
    pub fn set_assumed_region<S: SecureStorage>(
        &mut self,
        region: RegionId,
        source: AssumedRegionSource,
        storage: &mut S,
    ) -> Result<(), StorageError> {
        if source == AssumedRegionSource::None {
            return Err(StorageError::Corrupt);
        }
        if !self.persisted.incident_active {
            return Ok(());
        }
        if self.is_ephemeral_sos() {
            // Option 2 ephemeral SOS: update assumed region in RAM only; never write flash.
            self.persisted.assumed_region = Some(region);
            self.persisted.assumed_source = source;
            return Ok(());
        }
        if self.is_restore_failed() {
            return Err(StorageError::Io);
        }
        let mut next = self.persisted;
        next.assumed_region = Some(region);
        next.assumed_source = source;
        let encoded = next.encode();
        storage.write(OPEN_SOS_STORAGE_KEY, &encoded)?;
        self.persisted = next;
        Ok(())
    }

    /// Returns `true` iff user-triggered open-identity rotation is permitted right now
    /// (blocked during active incident and for 72 h after unless resolved, Draft 5 line 54).
    #[must_use]
    pub const fn can_rotate_identity(&self) -> bool {
        !self.persisted.incident_active && self.persisted.rotation_lock_remaining_s == 0
    }

    /// Explicitly mark the post-incident period resolved, lifting the 72 h rotation lock.
    pub fn resolve_post_incident_lock<S: SecureStorage>(
        &mut self,
        storage: &mut S,
    ) -> Result<(), StorageError> {
        if self.is_restore_failed() || self.is_ephemeral_sos() {
            return Err(StorageError::Io);
        }
        if !self.persisted.incident_active {
            let mut next = self.persisted;
            next.rotation_lock_remaining_s = 0;
            let encoded = next.encode();
            storage.write(OPEN_SOS_STORAGE_KEY, &encoded)?;
            self.persisted = next;
        }
        Ok(())
    }

    /// Advance the post-incident 72 h rotation lock countdown by `elapsed_s` while inactive.
    pub fn tick_rotation_lock(&mut self, elapsed_s: u32) {
        if !self.persisted.incident_active && self.persisted.rotation_lock_remaining_s > 0 {
            self.persisted.rotation_lock_remaining_s = self
                .persisted
                .rotation_lock_remaining_s
                .saturating_sub(elapsed_s);
        }
    }

    /// Promote a newly minted background PoW generation (strictly forbidden mid-incident and
    /// requires monotonic advancement `winning_gen > open_id_gen` so `(open_epoch, open_seq)`
    /// can never reset on a live or previously used generation).
    pub fn promote_minted_generation<S: SecureStorage>(
        &mut self,
        winning_gen: u32,
        storage: &mut S,
    ) -> Result<bool, StorageError> {
        if self.is_restore_failed() || self.is_ephemeral_sos() {
            return Err(StorageError::Io);
        }
        if !self.can_rotate_identity() || winning_gen <= self.persisted.open_id_gen {
            return Ok(false);
        }
        let mut next = self.persisted;
        next.open_id_gen = winning_gen;
        next.mint_cursor_gen = advance_open_id_gen_same_half(winning_gen);
        next.open_epoch = 1;
        let encoded = next.encode();
        storage.write(OPEN_SOS_STORAGE_KEY, &encoded)?;
        self.persisted = next;
        self.open_seq = 0;
        self.epoch_flags |= EPOCH_FLAG_ON_DISK | EPOCH_FLAG_BUMPED_BOOT;
        Ok(true)
    }

    /// Checkpoint background PoW mint cursor without touching active `open_id_gen`.
    pub fn checkpoint_mint_cursor<S: SecureStorage>(
        &mut self,
        cursor_gen: u32,
        storage: &mut S,
    ) -> Result<(), StorageError> {
        if self.is_restore_failed() || self.is_ephemeral_sos() {
            return Err(StorageError::Io);
        }
        let mut next = self.persisted;
        next.mint_cursor_gen = cursor_gen;
        let encoded = next.encode();
        storage.write(OPEN_SOS_STORAGE_KEY, &encoded)?;
        self.persisted = next;
        Ok(())
    }

    /// Activate a new persistent `DISTRESS` (or `DISTRESS_TEST`) incident and persist to `open_sos.bin`.
    ///
    /// Transactional: if `storage.write` fails (or if boot restore failed / ephemeral SOS mode is
    /// active), neither `persisted`, `open_seq`, `epoch_flags`, nor runtime beacon/window state is
    /// mutated. Callers MUST fall back to [`Self::activate_incident_ephemeral`] on flash failure
    /// so SOS still transmits under a fresh unsaved TRNG generation (`Option 2`).
    pub fn activate_incident<S: SecureStorage>(
        &mut self,
        incident_id: [u8; 8],
        is_test: bool,
        now_ms: u64,
        storage: &mut S,
    ) -> Result<(), StorageError> {
        if incident_id == [0u8; 8] {
            return Err(StorageError::Corrupt);
        }
        if self.is_restore_failed() || self.is_ephemeral_sos() {
            return Err(StorageError::Io);
        }
        let (mut next, did_bump) = self.next_bumped_state();
        next.incident_active = true;
        next.incident_is_test = is_test;
        next.incident_id = incident_id;
        next.secs_since_activation = 0;
        next.rotation_lock_remaining_s = OPEN_ROTATION_LOCK_SECS;
        let encoded = next.encode();
        storage.write(OPEN_SOS_STORAGE_KEY, &encoded)?;
        self.persisted = next;
        if did_bump {
            self.open_seq = 0;
        }
        self.boot_base_ms = now_ms;
        self.activation_burst_idx = 0;
        self.next_beacon_due_ms = Some(now_ms);
        self.pending_first_fix_beacon = false;
        self.pending_challenge_echo = None;
        self.cancel_repeats_remaining = 0;
        self.next_cancel_due_ms = None;
        self.dm_window.reset_for_new_incident(now_ms);
        self.epoch_flags |= EPOCH_FLAG_ON_DISK | EPOCH_FLAG_BUMPED_BOOT | EPOCH_FLAG_ACTIVE_ON_DISK;
        self.epoch_flags &= !EPOCH_FLAG_USING_SAVED_REC;
        self.persist_retry_state &=
            !(PERSIST_RETRY_FLAG_AWAITING_FLUSH | PERSIST_RETRY_FLAG_CANCEL_AWAITING_FLUSH);
        self.persist_retry_next_ms = 0;
        Ok(())
    }

    /// Option 2 flash-fault fallback: activate a live RAM-only `DISTRESS` incident under a fresh
    /// TRNG generation drawn in the disjoint corrupt-recovery space (`0x8000_0000 | rng`), NEVER
    /// persisting to `open_sos.bin` so no later boot can repeat `(open_pub, epoch, seq)` and any
    /// stored flash record remains untouched. Fails closed only if `incident_id` is zero or the
    /// hardware TRNG fails.
    pub fn activate_incident_ephemeral<R: CryptoRng>(
        &mut self,
        incident_id: [u8; 8],
        is_test: bool,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<u32, StorageError> {
        if incident_id == [0u8; 8] {
            return Err(StorageError::Corrupt);
        }
        let mut ephemeral_gen = draw_corrupt_recovery_gen(rng)?;
        if ephemeral_gen == self.persisted.open_id_gen {
            ephemeral_gen = OPEN_CORRUPT_GEN_BASE | (ephemeral_gen.wrapping_add(1) & 0x7FFF_FFFF);
        }
        self.persisted.open_id_gen = ephemeral_gen;
        self.persisted.open_epoch = 1;
        self.persisted.incident_active = true;
        self.persisted.incident_is_test = is_test;
        self.persisted.incident_id = incident_id;
        self.persisted.secs_since_activation = 0;
        self.persisted.assumed_region = None;
        self.persisted.assumed_source = AssumedRegionSource::None;
        self.persisted.rotation_lock_remaining_s = OPEN_ROTATION_LOCK_SECS;
        self.open_seq = 0;
        self.boot_base_ms = now_ms;
        self.activation_burst_idx = 0;
        self.next_beacon_due_ms = Some(now_ms);
        self.pending_first_fix_beacon = false;
        self.pending_challenge_echo = None;
        self.cancel_repeats_remaining = 0;
        self.next_cancel_due_ms = None;
        self.dm_window.reset_for_new_incident(now_ms);
        self.epoch_flags |= EPOCH_FLAG_EPHEMERAL_MODE;
        self.epoch_flags &= !EPOCH_FLAG_USING_SAVED_REC;
        self.arm_persist_retry(now_ms);
        Ok(ephemeral_gen)
    }

    /// Activate a new live SOS incident on an `open_sos.bin` write/restore fault using the
    /// pre-minted 12-bit PoW recovery key (`open_rec.bin`, `rec_gen >= 0x8000_0000`) with fresh
    /// random 15-bit `open_epoch` (`0x8000..=0xFFFF`) and 31-bit `open_seq` start (`1..=0x7FFF_FFFF`).
    ///
    /// **Fail-closed TRNG rule:** returns `Err(StorageError::Io)` without mutating state if the
    /// hardware TRNG fails to draw fresh counters; callers MUST NEVER air `K_rec` with fixed counters.
    pub fn activate_incident_with_saved_rec<R: CryptoRng>(
        &mut self,
        incident_id: [u8; 8],
        is_test: bool,
        rec_gen: u32,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), StorageError> {
        if incident_id == [0u8; 8] || (rec_gen & OPEN_CORRUPT_GEN_BASE) == 0 {
            return Err(StorageError::Corrupt);
        }
        let (open_epoch, seq_start) = draw_saved_rec_fresh_counters(rng)?;
        self.persisted.open_id_gen = rec_gen;
        self.persisted.mint_cursor_gen = advance_open_id_gen_same_half(rec_gen);
        self.persisted.open_epoch = open_epoch;
        self.persisted.incident_active = true;
        self.persisted.incident_is_test = is_test;
        self.persisted.incident_id = incident_id;
        self.persisted.secs_since_activation = 0;
        self.persisted.assumed_region = None;
        self.persisted.assumed_source = AssumedRegionSource::None;
        self.persisted.rotation_lock_remaining_s = OPEN_ROTATION_LOCK_SECS;
        self.open_seq = seq_start.saturating_sub(1);
        self.boot_base_ms = now_ms;
        self.activation_burst_idx = 0;
        self.next_beacon_due_ms = Some(now_ms);
        self.pending_first_fix_beacon = false;
        self.pending_challenge_echo = None;
        self.cancel_repeats_remaining = 0;
        self.next_cancel_due_ms = None;
        self.dm_window.reset_for_new_incident(now_ms);
        self.epoch_flags |=
            EPOCH_FLAG_EPHEMERAL_MODE | EPOCH_FLAG_USING_SAVED_REC | EPOCH_FLAG_BUMPED_BOOT;
        self.arm_persist_retry(now_ms);
        Ok(())
    }

    /// Switch an already-active incident (`SF-17` boot-resume write or dual-slot commit failure)
    /// onto the pre-minted 12-bit PoW recovery key (`open_rec.bin`, `rec_gen >= 0x8000_0000`) with
    /// fresh random `(open_epoch, open_seq_start)`, preserving `incident_id`, `incident_is_test`,
    /// `secs_since_activation`, and `assumed_region`, and arming background persist-retry.
    ///
    /// **Fail-closed TRNG rule:** returns `Err(StorageError::Io)` without mutating state if the
    /// hardware TRNG fails; callers fall directly to [`Self::enter_trng_fault_beacon_only`].
    pub fn fallback_active_incident_to_saved_rec<R: CryptoRng>(
        &mut self,
        rec_gen: u32,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<(), StorageError> {
        if (rec_gen & OPEN_CORRUPT_GEN_BASE) == 0 {
            return Err(StorageError::Corrupt);
        }
        let (open_epoch, seq_start) = draw_saved_rec_fresh_counters(rng)?;
        self.persisted.open_id_gen = rec_gen;
        self.persisted.mint_cursor_gen = advance_open_id_gen_same_half(rec_gen);
        self.persisted.open_epoch = open_epoch;
        self.open_seq = seq_start.saturating_sub(1);
        self.epoch_flags |= EPOCH_FLAG_RESTORE_FAILED
            | EPOCH_FLAG_EPHEMERAL_MODE
            | EPOCH_FLAG_USING_SAVED_REC
            | EPOCH_FLAG_BUMPED_BOOT;
        self.epoch_flags &= !EPOCH_FLAG_WROTE_BOOT;
        self.arm_persist_retry(now_ms);
        Ok(())
    }

    /// Enter fault-path Open `TEXT`/`URGENT` mode under the pre-minted 12-bit PoW recovery key
    /// (`open_rec.bin`) with fresh random `(open_epoch, open_seq_start)` and zero flash writes.
    /// Fails closed if `rec_gen` is out of range or hardware TRNG fails.
    pub fn enter_saved_rec_text_mode<R: CryptoRng>(
        &mut self,
        rec_gen: u32,
        rng: &mut R,
    ) -> Result<(), StorageError> {
        if (rec_gen & OPEN_CORRUPT_GEN_BASE) == 0 {
            return Err(StorageError::Corrupt);
        }
        let (open_epoch, seq_start) = draw_saved_rec_fresh_counters(rng)?;
        self.persisted.open_id_gen = rec_gen;
        self.persisted.mint_cursor_gen = advance_open_id_gen_same_half(rec_gen);
        self.persisted.open_epoch = open_epoch;
        self.open_seq = seq_start.saturating_sub(1);
        self.epoch_flags |=
            EPOCH_FLAG_EPHEMERAL_MODE | EPOCH_FLAG_USING_SAVED_REC | EPOCH_FLAG_BUMPED_BOOT;
        Ok(())
    }

    /// Switch an already-active incident (e.g., on brownout auto-resume write or dual-slot commit
    /// failure, `SF-17`) into RAM-only ephemeral SOS mode under a fresh disjoint TRNG generation
    /// (`0x8000_0000 | rng`, `open_epoch = 1`, zero flash writes), preserving `incident_id`,
    /// `incident_is_test`, `secs_since_activation`, and `assumed_region`.
    pub fn fallback_active_incident_to_ephemeral<R: CryptoRng>(
        &mut self,
        rng: &mut R,
    ) -> Result<u32, StorageError> {
        let eph_gen = draw_corrupt_recovery_gen(rng)?;
        self.persisted.open_id_gen = eph_gen;
        self.persisted.mint_cursor_gen = advance_open_id_gen_same_half(eph_gen);
        self.persisted.open_epoch = 1;
        self.open_seq = 0;
        self.epoch_flags |=
            EPOCH_FLAG_RESTORE_FAILED | EPOCH_FLAG_EPHEMERAL_MODE | EPOCH_FLAG_BUMPED_BOOT;
        self.epoch_flags &= !(EPOCH_FLAG_WROTE_BOOT | EPOCH_FLAG_USING_SAVED_REC);
        Ok(eph_gen)
    }

    /// Abort an ephemeral SOS activation cleanly in RAM (used only if deriving an ephemeral
    /// identity also failed after flash read failure, before any beacon is emitted).
    pub fn abort_ephemeral_incident(&mut self) {
        self.persisted.incident_active = false;
        self.persisted.incident_is_test = false;
        self.persisted.incident_id = [0u8; 8];
        self.next_beacon_due_ms = None;
        self.cancel_repeats_remaining = 0;
        self.next_cancel_due_ms = None;
        self.persist_retry_state &= !PERSIST_RETRY_FLAG_AWAITING_FLUSH;
        self.persist_retry_next_ms = 0;
        self.dm_window.close_on_cancel();
    }

    /// Deliberate local user cancel (`§17 Line 7` honest cancel / `AU-01` option b): clears
    /// `active` + `assumed_region` in RAM, schedules 3 signed `DISTRESS_CANCEL` frames spaced 60 s
    /// apart, and persists `incident_active = false` to `open_sos.bin` on a best-effort basis in
    /// ALL modes (normal, ephemeral, restore-failed, and TRNG-fault beacon-only) so any prior
    /// active-incident record on flash (boot-resume fault, partial activation write, or partial
    /// persist-retry write) is cleared whenever flash accepts writes, without ever blocking local
    /// cancel or RF cancel repeats if flash is currently broken.
    pub fn cancel_incident<S: SecureStorage>(
        &mut self,
        now_ms: u64,
        storage: &mut S,
    ) -> Result<bool, StorageError> {
        if !self.persisted.incident_active {
            return Ok(false);
        }
        let elapsed = self.current_secs_since_activation(now_ms);
        self.last_cancel_incident_id = self.persisted.incident_id;
        self.last_cancel_secs = elapsed;
        self.persisted.incident_active = false;
        self.persisted.incident_is_test = false;
        self.persisted.incident_id = [0u8; 8];
        self.persisted.secs_since_activation = 0;
        self.persisted.assumed_region = None;
        self.persisted.assumed_source = AssumedRegionSource::None;
        self.persisted.rotation_lock_remaining_s = OPEN_ROTATION_LOCK_SECS;
        self.next_beacon_due_ms = None;
        self.pending_first_fix_beacon = false;
        self.pending_challenge_echo = None;
        self.cancel_repeats_remaining = DISTRESS_CANCEL_REPEATS;
        self.next_cancel_due_ms = Some(now_ms);
        self.persist_retry_state &=
            !(PERSIST_RETRY_FLAG_AWAITING_FLUSH | PERSIST_RETRY_FLAG_CANCEL_AWAITING_FLUSH);
        self.persist_retry_next_ms = 0;
        self.dm_window.close_on_cancel();
        // AU-01 (option b) + honest cancel durability: persist `incident_active = false` on a
        // best-effort basis whenever either the engine is healthy OR `open_sos.bin` on flash is
        // known to hold `incident_active = true` (`EPOCH_FLAG_ACTIVE_ON_DISK`). Clear
        // `EPOCH_FLAG_ACTIVE_ON_DISK` ONLY when `write` succeeded AND durability is already
        // `Clean`; on `Pending`, keep `EPOCH_FLAG_ACTIVE_ON_DISK` set and arm async flush
        // confirmation (`PERSIST_RETRY_FLAG_CANCEL_AWAITING_FLUSH`).
        if (!self.is_ephemeral_sos() && !self.is_trng_failed() && !self.is_restore_failed())
            || (self.epoch_flags & EPOCH_FLAG_ACTIVE_ON_DISK) != 0
        {
            let encoded = self.persisted.encode();
            let write_ok = storage.write(OPEN_SOS_STORAGE_KEY, &encoded).is_ok();
            let durability = storage.write_durability_state();
            if write_ok && durability == WriteDurabilityState::Clean {
                self.epoch_flags &= !EPOCH_FLAG_ACTIVE_ON_DISK;
            } else {
                self.epoch_flags |= EPOCH_FLAG_ACTIVE_ON_DISK;
                if write_ok && durability == WriteDurabilityState::Pending {
                    self.persist_retry_state |= PERSIST_RETRY_FLAG_CANCEL_AWAITING_FLUSH;
                    self.persist_retry_next_ms =
                        now_ms.saturating_add(PERSIST_RETRY_FLUSH_TIMEOUT_MS).max(1);
                }
            }
        }
        Ok(true)
    }

    /// Returns `true` while signed `DISTRESS_CANCEL` repeats are still scheduled for TX.
    #[must_use]
    pub const fn has_pending_cancel(&self) -> bool {
        self.cancel_repeats_remaining > 0
    }

    /// Notify that a first GNSS fix arrived during an active incident (triggers 1 immediate beacon).
    pub fn notify_first_fix(&mut self) {
        if self.persisted.incident_active {
            self.pending_first_fix_beacon = true;
        }
    }

    /// Set battery-critical / last-gasp flag (reverts opportunistic DISTRESS to single frame).
    pub fn set_battery_critical(&mut self, critical: bool) {
        self.battery_critical = critical;
    }

    /// Whether battery-critical / last-gasp mode is currently active.
    #[must_use]
    pub const fn is_battery_critical(&self) -> bool {
        self.battery_critical
    }

    /// Current elapsed seconds since incident activation (persisted base + uptime since boot/activate).
    #[must_use]
    pub const fn current_secs_since_activation(&self, now_ms: u64) -> u32 {
        let delta_s = now_ms.saturating_sub(self.boot_base_ms) / 1_000;
        let capped = if delta_s > u32::MAX as u64 {
            u32::MAX
        } else {
            delta_s as u32
        };
        self.persisted.secs_since_activation.saturating_add(capped)
    }

    /// Allocate the next monotonic Open-channel sequence number (`open_seq`), strictly isolated
    /// from `KestrelNode`'s private `next_seq` so `open_pub` frames can never be correlated with
    /// private `node_id` traffic (`F-22`, `SG-9`).
    pub fn alloc_open_seq(&mut self) -> Result<u32, CryptoError> {
        self.alloc_seq()
    }

    /// Post-SOS `Noise_IK` DM window handle.
    #[must_use]
    pub const fn dm_window(&self) -> &PostSosDmWindow {
        &self.dm_window
    }

    /// Mutable Post-SOS `Noise_IK` DM window handle.
    pub fn dm_window_mut(&mut self) -> &mut PostSosDmWindow {
        &mut self.dm_window
    }

    /// Total `Ed25519::verify_strict` calls executed (diagnostic/audit metric).
    #[must_use]
    pub const fn verify_calls(&self) -> u32 {
        self.verify_calls
    }

    /// Number of corrupt-epoch generation bumps recorded on boot.
    #[must_use]
    pub const fn corrupt_epoch_bumps(&self) -> u32 {
        self.corrupt_epoch_bumps
    }

    /// Allocate next monotonic `open_seq` (`>= 1`).
    fn alloc_seq(&mut self) -> Result<u32, CryptoError> {
        let next = self
            .open_seq
            .checked_add(1)
            .ok_or(CryptoError::FrameTooLarge)?;
        self.open_seq = next;
        Ok(next)
    }

    /// Poll and build any due scheduled `DISTRESS` (or first-fix) beacon, advancing the cadence
    /// (`0, 30, 60, 120, 180 s`, then steady `300 s`, never stretching) and persisting updated
    /// `secs_since_activation`.
    #[allow(clippy::too_many_arguments)]
    pub fn poll_scheduled_distress_tx<S: SecureStorage>(
        &mut self,
        id: &OpenIdentity,
        now_ms: u64,
        hop_start: u8,
        batt_pct: u8,
        triage: [u8; 2],
        position: Option<OpenPosition>,
        gps_utc: Option<u32>,
        text: &str,
        frame1_out: &mut [u8],
        frame2_out: &mut [u8],
        storage: &mut S,
    ) -> Result<Option<DistressBuildOutcome>, CryptoError> {
        if !self.persisted.incident_active {
            return Ok(None);
        }
        let due_by_schedule = self.next_beacon_due_ms.is_some_and(|t| now_ms >= t);
        if !due_by_schedule && !self.pending_first_fix_beacon {
            return Ok(None);
        }
        let seq = self
            .open_seq
            .checked_add(1)
            .ok_or(CryptoError::FrameTooLarge)?;
        let secs = self.current_secs_since_activation(now_ms);
        let kind = if self.persisted.incident_is_test {
            OPEN_KIND_DISTRESS_TEST
        } else {
            OPEN_KIND_DISTRESS
        };
        let echo = self.pending_challenge_echo;
        let params = OpenFrameParams {
            epoch: self.persisted.open_epoch,
            seq,
            hop_start,
            kind,
            incident_id: self.persisted.incident_id,
            secs_since_activation: secs,
            batt_pct,
            battery_critical: self.battery_critical,
            triage,
            ext: &[],
            position,
            gps_utc,
            challenge_echo: echo,
            text,
            include_dh_key: !self.is_trng_failed(),
        };
        let outcome = match id.build_distress_opportunistic(&params, frame1_out, frame2_out) {
            Ok(out) => out,
            Err(_) if echo.is_some() => {
                // M-3 fallback: a folded INTERROGATE challenge_echo must NEVER stall scheduled
                // SOS beacons even if caller buffer/overhead constraints reject the +4 B echo.
                let mut no_echo = params;
                no_echo.challenge_echo = None;
                id.build_distress_opportunistic(&no_echo, frame1_out, frame2_out)?
            }
            Err(e) => return Err(e),
        };
        // Commit sequence, echo consumption, and schedule ONLY after build succeeds.
        self.open_seq = if matches!(outcome, DistressBuildOutcome::Pair { .. }) {
            seq.saturating_add(1)
        } else {
            seq
        };
        self.pending_challenge_echo = None;

        self.pending_first_fix_beacon = false;
        if due_by_schedule {
            self.advance_distress_schedule(now_ms);
        }
        if !self.is_trng_failed() {
            self.dm_window.on_distress_tx(now_ms);
        }

        // Persist latest elapsed seconds so a brownout right after TX resumes accurately
        // (skipped in Option 2 RAM-only ephemeral SOS mode, which never writes flash).
        self.persisted.secs_since_activation = secs;
        self.boot_base_ms = now_ms;
        if !self.is_ephemeral_sos() && !self.is_trng_failed() {
            let _ = self.persist(storage);
        }
        Ok(Some(outcome))
    }

    fn advance_distress_schedule(&mut self, now_ms: u64) {
        if self.activation_burst_idx + 1 < DISTRESS_ACTIVATION_OFFSETS_S.len() {
            let cur = DISTRESS_ACTIVATION_OFFSETS_S
                .get(self.activation_burst_idx)
                .copied()
                .unwrap_or(0);
            self.activation_burst_idx += 1;
            let next = DISTRESS_ACTIVATION_OFFSETS_S
                .get(self.activation_burst_idx)
                .copied()
                .unwrap_or(cur);
            let gap_ms = u64::from(next.saturating_sub(cur)) * 1_000;
            self.next_beacon_due_ms = Some(now_ms.saturating_add(gap_ms));
        } else {
            self.activation_burst_idx = DISTRESS_ACTIVATION_OFFSETS_S.len();
            self.next_beacon_due_ms = Some(now_ms.saturating_add(DISTRESS_STEADY_INTERVAL_MS));
        }
    }

    /// Build an immediate `DISTRESS`-tier broadcast answer to a verified `INTERROGATE` (Line 8).
    #[allow(clippy::too_many_arguments)]
    pub fn build_interrogate_answer(
        &mut self,
        id: &OpenIdentity,
        now_ms: u64,
        hop_start: u8,
        batt_pct: u8,
        triage: [u8; 2],
        cached_position: Option<OpenPosition>,
        cached_gps_utc: Option<u32>,
        challenge_nonce: u32,
        text: &str,
        frame1_out: &mut [u8],
        frame2_out: &mut [u8],
    ) -> Result<DistressBuildOutcome, CryptoError> {
        if !self.persisted.incident_active {
            return Err(CryptoError::InvalidHandshakeState);
        }
        let seq = self.alloc_seq()?;
        let secs = self.current_secs_since_activation(now_ms);
        let kind = if self.persisted.incident_is_test {
            OPEN_KIND_DISTRESS_TEST
        } else {
            OPEN_KIND_DISTRESS
        };
        let params = OpenFrameParams {
            epoch: self.persisted.open_epoch,
            seq,
            hop_start,
            kind,
            incident_id: self.persisted.incident_id,
            secs_since_activation: secs,
            batt_pct,
            battery_critical: self.battery_critical,
            triage,
            ext: &[],
            position: cached_position,
            gps_utc: cached_gps_utc,
            challenge_echo: Some(challenge_nonce),
            text,
            include_dh_key: !self.is_trng_failed(),
        };
        let outcome = id.build_distress_opportunistic(&params, frame1_out, frame2_out)?;
        if matches!(outcome, DistressBuildOutcome::Pair { .. }) {
            self.open_seq = seq.saturating_add(1);
        }
        if !self.is_trng_failed() {
            self.dm_window.on_distress_tx(now_ms);
        }
        Ok(outcome)
    }

    /// Poll and build any due repeated signed `DISTRESS_CANCEL` frame (`3 × 60 s`).
    pub fn poll_cancel_tx(
        &mut self,
        id: &OpenIdentity,
        now_ms: u64,
        hop_start: u8,
        batt_pct: u8,
        text: &str,
        out: &mut [u8],
    ) -> Result<Option<usize>, CryptoError> {
        if self.cancel_repeats_remaining == 0 {
            return Ok(None);
        }
        if self.next_cancel_due_ms.is_none_or(|t| now_ms < t) {
            return Ok(None);
        }
        let seq = self.alloc_seq()?;
        let params = OpenFrameParams {
            epoch: self.persisted.open_epoch,
            seq,
            hop_start,
            kind: OPEN_KIND_DISTRESS_CANCEL,
            incident_id: self.last_cancel_incident_id,
            secs_since_activation: self.last_cancel_secs,
            batt_pct,
            battery_critical: false,
            triage: [0, 0],
            ext: &[],
            position: None,
            gps_utc: None,
            challenge_echo: None,
            text,
            include_dh_key: false,
        };
        let n = id.build_frame(&params, LORA_MAX_FRAME_LEN, out)?;
        self.cancel_repeats_remaining -= 1;
        if self.cancel_repeats_remaining > 0 {
            self.next_cancel_due_ms = Some(now_ms.saturating_add(DISTRESS_CANCEL_SPACING_MS));
        } else {
            self.next_cancel_due_ms = None;
        }
        Ok(Some(n))
    }

    /// Strict SG-9 verify-before-record RX & relay admission pipeline (`RFC-0003 §6.3`, `RFC-0004 §1.3`).
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn on_rx_open_frame(
        &mut self,
        raw: &[u8],
        max_mtu: usize,
        now_ms: u64,
        node_role: NodeRole,
        our_node_id: &[u8; 8],
        local_tx_interrogate_budget_ok: bool,
    ) -> OpenRxOutcome {
        // Step 1: Cheap pre-verify gate + structural bounds + UTF-8 + low-order X25519 + src_id + PoW.
        let Ok(parsed) = parse_open_pre_verify(raw, max_mtu) else {
            return OpenRxOutcome::Dropped(OpenDropReason::InvalidFrame);
        };

        // Step 2: Class PoW floor BEFORE verify_strict (`DISTRESS` floor == 0).
        let min_pow = min_pow_bits_for_kind(parsed.kind, self.non_urgent_pow_floor);
        if parsed.pow_bits < min_pow {
            return OpenRxOutcome::Dropped(OpenDropReason::InsufficientPow);
        }

        // Step 3: Read-only `open_seen_ring` check (multi-path echoes never spend verify budget).
        let digest = compute_open_frame_digest(raw);
        if self.seen_ring_has_equal_or_better(&digest, parsed.header.hop_limit) {
            return OpenRxOutcome::Dropped(OpenDropReason::RingDuplicate);
        }

        let urgent = is_distress_kind(parsed.kind);
        let pub_hash = compute_open_pub_hash(&parsed.open_pub);
        let dedup_key = compute_open_dedup_key(
            &parsed.open_pub,
            parsed.header.epoch,
            parsed.header.seq,
            parsed.kind,
            parsed.incident_id,
            parsed.secs_since_activation,
        );
        let can_relay = !self.is_leaf_forced()
            && node_role != NodeRole::Leaf
            && parsed.header.hop_limit > 0
            && raw.len() <= LORA_MAX_FRAME_LEN;

        // Step 3b: Verify-free in-place hop upgrade ONLY for a byte-identical (`raw[6..]`)
        // frame already verified and still waiting in `relay_queue` at a strictly lower hop.
        // Never relies on truncated hash equality, never re-adds to the local inbox, and never
        // re-triggers INTERROGATE.
        if can_relay {
            if let Some(tier) = self.try_upgrade_queued_relay_hop(raw, parsed.header.hop_limit - 1)
            {
                self.record_seen_ring(digest, parsed.header.hop_limit);
                self.record_dedup(urgent, dedup_key, parsed.header.hop_limit);
                return OpenRxOutcome::HopUpgraded {
                    kind: parsed.kind,
                    src_id: parsed.header.src_id,
                    relay_queued: true,
                    relay_tier: Some(tier),
                };
            }
        }

        // Step 4: Read-only isolated class dedup check (`distress_dedup` vs `text_dedup`).
        // Monotonic on `best_hop_limit`: equal-or-lower hops drop pre-crypto as `ReplayDuplicate`;
        // strictly higher hops proceed through `verify_strict` (bounded at <= 7 verifies/frame).
        if self.dedup_has_equal_or_better(urgent, &dedup_key, parsed.header.hop_limit) {
            return OpenRxOutcome::Dropped(OpenDropReason::ReplayDuplicate);
        }
        let is_hop_upgrade = self.dedup_contains(urgent, &dedup_key);

        // Step 5: Split per-class Ed25519 verify-rate limiter (DISTRESS 2/s RR, non-urgent 2/s, global 4/s).
        if !self.try_admit_verify_budget(urgent, parsed.kind, &pub_hash, now_ms) {
            return OpenRxOutcome::Dropped(OpenDropReason::VerifyRateLimited);
        }

        // Step 6: Strict Ed25519 verification (`verify_strict`, rejects small-order keys).
        self.verify_calls = self.verify_calls.saturating_add(1);
        if verify_open_signature(&parsed, raw).is_err() {
            return OpenRxOutcome::Dropped(OpenDropReason::InvalidSignature);
        }
        if urgent && self.verify_distress_count == 1 {
            if let FirstDistressVerify::Attempted(first_pub) = self.verify_first_distress {
                if first_pub == pub_hash {
                    self.verify_first_distress = FirstDistressVerify::Verified(pub_hash);
                }
            }
        }

        // Step 7: ONLY AFTER valid signature — commit seen-ring & class dedup!
        self.record_seen_ring(digest, parsed.header.hop_limit);
        self.record_dedup(urgent, dedup_key, parsed.header.hop_limit);

        // Deep review a4-2: remember verified cancels, and never re-raise or relay a cancelled
        // incident with a DISTRESS-class frame that is not newer than the cancel (a replay or a
        // late pre-cancel copy). A new incident id, or the same incident resumed under a newer
        // `(epoch, seq)` after a reboot, still goes through; a random `K_rec` epoch has no order, so
        // it never counts as newer (item 3b). A beacon-only seq
        // (`>= OPEN_TRNG_FAULT_SEQ_BASE`) restarts at the base after every boot, so it cannot
        // be ordered against the cancel and is exempt (duet-two 1798777317424).
        if urgent && parsed.incident_id != [0u8; 8] {
            if parsed.kind == OPEN_KIND_DISTRESS_CANCEL {
                self.record_cancel_mark(
                    &pub_hash,
                    parsed.incident_id,
                    parsed.header.epoch,
                    parsed.header.seq,
                );
            } else if parsed.header.seq < OPEN_TRNG_FAULT_SEQ_BASE
                && self.is_cancelled_not_newer(
                    &pub_hash,
                    parsed.incident_id,
                    parsed.header.epoch,
                    parsed.header.seq,
                )
            {
                return OpenRxOutcome::Dropped(OpenDropReason::CancelledIncident);
            }
        }

        // Interrogation handling (SG-9.3 sole automatic reply exception; NEVER alters active schedule,
        // and higher-hop upgrades of an already-seen frame NEVER re-trigger INTERROGATE).
        let interrogate_action = if !is_hop_upgrade && parsed.kind == OPEN_KIND_INTERROGATE {
            self.handle_verified_interrogate(
                &pub_hash,
                parsed.incident_id,
                parsed.challenge_echo,
                now_ms,
                local_tx_interrogate_budget_ok,
            )
        } else {
            InterrogateAction::None
        };

        // Relay decision: active incident forces LEAF (no relaying); LEAF role never relays;
        // hop_limit == 0 never relays.
        let mut relay_queued = false;
        let mut relay_tier = None;
        if can_relay {
            if let Some(tier) =
                self.peek_relay_admission(&parsed, &pub_hash, now_ms, is_hop_upgrade)
            {
                if self.enqueue_verified_relay(
                    raw,
                    &parsed.header,
                    pub_hash,
                    parsed.incident_id,
                    tier,
                    parsed.pow_bits,
                    now_ms,
                    node_handle(our_node_id),
                ) {
                    self.commit_relay_admission(&parsed, &pub_hash, tier, now_ms);
                    relay_queued = true;
                    relay_tier = Some(tier);
                }
            }
        }

        if is_hop_upgrade {
            OpenRxOutcome::HopUpgraded {
                kind: parsed.kind,
                src_id: parsed.header.src_id,
                relay_queued,
                relay_tier,
            }
        } else {
            OpenRxOutcome::Verified {
                kind: parsed.kind,
                src_id: parsed.header.src_id,
                open_pub: parsed.open_pub,
                incident_id: parsed.incident_id,
                pow_bits: parsed.pow_bits,
                relay_queued,
                relay_tier,
                interrogate_action,
            }
        }
    }

    /// If an identical immutable frame (`raw[6..]`) is still waiting in `relay_queue` at a
    /// strictly lower `hop_limit`, upgrade its outbound `hop_limit` in place without consuming
    /// an extra slot, origin token, or `verify_strict` call.
    fn try_upgrade_queued_relay_hop(
        &mut self,
        raw: &[u8],
        upgraded_hop: u8,
    ) -> Option<OpenRelayTier> {
        let imm = raw.get(MUTABLE_PREFIX_LEN..)?;
        for slot in &mut self.relay_queue {
            if slot.used
                && usize::from(slot.frame_len) == raw.len()
                && slot.frame.get(MUTABLE_PREFIX_LEN..raw.len()) == Some(imm)
            {
                if let Some(b0) = slot.frame.first_mut() {
                    if *b0 < upgraded_hop {
                        *b0 = upgraded_hop;
                        return Some(slot.tier);
                    }
                }
                return None;
            }
        }
        None
    }

    /// Pop the highest-priority verified Open relay ready for TX (`0 = tracked CANCEL` first,
    /// `7 = TEXT` last; within the same tier, higher `pow_bits` first, then round-robin fairness,
    /// and newest-first for keep-alives per Draft 5 line 238 / Departure C6).
    ///
    /// Enforces pop-time fairness caps (M-1):
    /// - After `MAX_CONSECUTIVE_CANCEL_POPS` (`2`) consecutive cancel pops, yields a turn to any
    ///   waiting `DISTRESS` (`Tiers 1..=4`) frame so a 1-cancel-per-pop flood cannot starve SOS.
    /// - After `MAX_CONSECUTIVE_TIER01_POPS` (`2`) consecutive Tier 0 + Tier 1 pops, yields a
    ///   turn to any waiting tracked-incident `DISTRESS` (`Tiers 2..=4`) frame so fresh-key
    ///   Tier-1 or mixed cancel + Tier-1 floods cannot starve changed fixes, challenge echoes,
    ///   or keep-alives.
    pub fn pop_next_relay(&mut self) -> Option<QueuedOpenRelay> {
        let has_distress = self
            .relay_queue
            .iter()
            .any(|s| s.used && is_active_distress_tier(s.tier));
        let has_tracked_distress_2_4 = self
            .relay_queue
            .iter()
            .any(|s| s.used && is_tracked_distress_2_4_tier(s.tier));
        let yield_cancel =
            self.consecutive_cancel_pops >= MAX_CONSECUTIVE_CANCEL_POPS && has_distress;
        let yield_tier01 = !yield_cancel
            && self.consecutive_tier01_pops >= MAX_CONSECUTIVE_TIER01_POPS
            && has_tracked_distress_2_4;

        let mut best_idx: Option<usize> = None;
        for (i, slot) in self.relay_queue.iter().enumerate() {
            if !slot.used {
                continue;
            }
            if yield_tier01
                && (is_cancel_tier(slot.tier)
                    || matches!(slot.tier, OpenRelayTier::DistressNewIncident))
            {
                continue;
            }
            if yield_cancel && is_cancel_tier(slot.tier) {
                continue;
            }
            let better = match best_idx.and_then(|b| self.relay_queue.get(b)) {
                None => true,
                Some(cur) => is_higher_relay_priority(slot, cur),
            };
            if better {
                best_idx = Some(i);
            }
        }
        let idx = best_idx?;
        let slot = self.relay_queue.get_mut(idx)?;
        let out = *slot;
        slot.used = false;
        if is_cancel_tier(out.tier) {
            self.consecutive_cancel_pops = self.consecutive_cancel_pops.saturating_add(1);
            self.consecutive_tier01_pops = self.consecutive_tier01_pops.saturating_add(1);
        } else if matches!(out.tier, OpenRelayTier::DistressNewIncident) {
            self.consecutive_cancel_pops = 0;
            self.consecutive_tier01_pops = self.consecutive_tier01_pops.saturating_add(1);
        } else {
            self.consecutive_cancel_pops = 0;
            self.consecutive_tier01_pops = 0;
        }
        Some(out)
    }

    /// Current number of pending verified relays queued.
    #[must_use]
    pub fn pending_relay_count(&self) -> usize {
        self.relay_queue.iter().filter(|s| s.used).count()
    }

    fn next_order(&mut self) -> u32 {
        self.order_clock = self.order_clock.wrapping_add(1);
        if self.order_clock == 0 {
            self.order_clock = 1;
        }
        self.order_clock
    }

    fn handle_verified_interrogate(
        &mut self,
        requester_pub_hash: &[u8; 16],
        incident_id: [u8; 8],
        challenge_nonce: Option<u32>,
        now_ms: u64,
        local_tx_budget_ok: bool,
    ) -> InterrogateAction {
        if !self.persisted.incident_active || !local_tx_budget_ok {
            return InterrogateAction::None;
        }
        if incident_id.ct_eq(&self.persisted.incident_id).unwrap_u8() == 0 {
            return InterrogateAction::None;
        }
        let Some(nonce) = challenge_nonce else {
            return InterrogateAction::None;
        };

        // Draft 5 lines 294 & 531 reconciled: if a scheduled beacon is due within 30 s,
        // fold the challenge echo into that imminent beacon instead of emitting a separate answer.
        // First verified requester wins the imminent slot so later frames cannot clobber it.
        if let Some(due_ms) = self.next_beacon_due_ms {
            if due_ms.saturating_sub(now_ms) <= INTERROGATE_FOLD_WINDOW_MS {
                if self.pending_challenge_echo.is_none() {
                    self.pending_challenge_echo = Some(nonce);
                    return InterrogateAction::FoldedIntoScheduledBeacon { nonce };
                }
                return InterrogateAction::None;
            }
        }

        // Global 1/min cap.
        if let Some(last) = self.last_interrogate_answer_ms {
            if now_ms.saturating_sub(last) < INTERROGATE_MIN_GLOBAL_GAP_MS {
                return InterrogateAction::None;
            }
        }
        // Per-requester 1/5min cap.
        for peer in &self.interrogate_peers {
            if peer.is_used()
                && peer.pub_hash == *requester_pub_hash
                && now_ms.saturating_sub(peer.last_answer_ms) < INTERROGATE_MIN_PER_PEER_GAP_MS
            {
                return InterrogateAction::None;
            }
        }
        // Rolling 6/hour cap.
        let recent = self
            .interrogate_hour_ts
            .iter()
            .take(self.interrogate_hour_count)
            .filter(|&&ts| now_ms.saturating_sub(ts) < 3_600_000)
            .count();
        if recent >= INTERROGATE_MAX_PER_HOUR {
            return InterrogateAction::None;
        }

        // Record answer marks.
        self.last_interrogate_answer_ms = Some(now_ms);
        if self.interrogate_hour_count < INTERROGATE_MAX_PER_HOUR {
            if let Some(slot) = self
                .interrogate_hour_ts
                .get_mut(self.interrogate_hour_count)
            {
                *slot = now_ms;
                self.interrogate_hour_count += 1;
            }
        } else {
            // Evict oldest hourly timestamp.
            let mut oldest_idx = 0usize;
            let mut oldest_ts = u64::MAX;
            for (i, &ts) in self.interrogate_hour_ts.iter().enumerate() {
                if ts < oldest_ts {
                    oldest_ts = ts;
                    oldest_idx = i;
                }
            }
            if let Some(slot) = self.interrogate_hour_ts.get_mut(oldest_idx) {
                *slot = now_ms;
            }
        }
        self.record_interrogate_peer(*requester_pub_hash, now_ms);

        InterrogateAction::EmitImmediateAnswer { nonce }
    }

    fn record_interrogate_peer(&mut self, pub_hash: [u8; 16], now_ms: u64) {
        if let Some(slot) = self
            .interrogate_peers
            .iter_mut()
            .find(|p| p.is_used() && p.pub_hash == pub_hash)
        {
            slot.last_answer_ms = now_ms;
            return;
        }
        let target_idx = self
            .interrogate_peers
            .iter()
            .position(|p| !p.is_used())
            .unwrap_or_else(|| {
                self.interrogate_peers
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, p)| p.last_answer_ms)
                    .map_or(0, |(i, _)| i)
            });
        if let Some(slot) = self.interrogate_peers.get_mut(target_idx) {
            *slot = InterrogatePeerMark {
                pub_hash,
                last_answer_ms: now_ms,
            };
        }
    }

    fn try_admit_verify_budget(
        &mut self,
        urgent: bool,
        kind: u8,
        pub_hash: &[u8; 16],
        now_ms: u64,
    ) -> bool {
        if now_ms.saturating_sub(self.verify_window_start_ms) >= OPEN_VERIFY_WINDOW_MS {
            self.verify_window_start_ms = now_ms;
            self.verify_distress_count = 0;
            self.verify_text_count = 0;
            self.verify_first_distress = FirstDistressVerify::None;
        }
        let total = self
            .verify_distress_count
            .saturating_add(self.verify_text_count);
        if total >= OPEN_GLOBAL_VERIFIES_PER_SEC {
            return false;
        }
        if urgent {
            if self.verify_distress_count >= OPEN_DISTRESS_VERIFIES_PER_SEC {
                return false;
            }
            // Per-origin round-robin fairness inside the 2/s DISTRESS reserve (Draft 5 line 203):
            // a single origin cannot consume both slots in the same second EXCEPT for a companion
            // `DISTRESS_KEY` immediately following its own verified `DISTRESS` frame.
            if self.verify_distress_count == 1 {
                let blocked_same_origin = match self.verify_first_distress {
                    FirstDistressVerify::None => false,
                    FirstDistressVerify::Attempted(first_pub) => first_pub == *pub_hash,
                    FirstDistressVerify::Verified(first_pub) => {
                        first_pub == *pub_hash && kind != OPEN_KIND_DISTRESS_KEY
                    }
                };
                if blocked_same_origin {
                    return false;
                }
            }
            if self.verify_distress_count == 0 {
                self.verify_first_distress = FirstDistressVerify::Attempted(*pub_hash);
            }
            self.verify_distress_count += 1;
            true
        } else {
            if self.verify_text_count >= OPEN_TEXT_VERIFIES_PER_SEC {
                return false;
            }
            self.verify_text_count += 1;
            true
        }
    }

    fn seen_ring_has_equal_or_better(&self, digest: &[u8; 12], hop_limit: u8) -> bool {
        self.seen_ring
            .iter()
            .any(|e| e.used && e.digest == *digest && e.best_hop_limit >= hop_limit)
    }

    fn record_seen_ring(&mut self, digest: [u8; 12], hop_limit: u8) {
        let ord = self.next_order();
        if let Some(slot) = self
            .seen_ring
            .iter_mut()
            .find(|e| e.used && e.digest == digest)
        {
            if hop_limit > slot.best_hop_limit {
                slot.best_hop_limit = hop_limit;
            }
            slot.last_order = ord;
            return;
        }
        let idx = self
            .seen_ring
            .iter()
            .position(|e| !e.used)
            .unwrap_or_else(|| {
                self.seen_ring
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, e)| e.last_order)
                    .map_or(0, |(i, _)| i)
            });
        if let Some(slot) = self.seen_ring.get_mut(idx) {
            *slot = SeenRingEntry {
                digest,
                last_order: ord,
                best_hop_limit: hop_limit,
                used: true,
            };
        }
    }

    fn dedup_contains(&self, urgent: bool, key_digest: &[u8; 16]) -> bool {
        let table = if urgent {
            &self.distress_dedup
        } else {
            &self.text_dedup
        };
        table
            .iter()
            .any(|e| e.is_used() && e.key_digest == *key_digest)
    }

    fn dedup_has_equal_or_better(
        &self,
        urgent: bool,
        key_digest: &[u8; 16],
        hop_limit: u8,
    ) -> bool {
        let table = if urgent {
            &self.distress_dedup
        } else {
            &self.text_dedup
        };
        table
            .iter()
            .any(|e| e.is_used() && e.key_digest == *key_digest && e.best_hop_limit() >= hop_limit)
    }

    fn record_dedup(&mut self, urgent: bool, key_digest: [u8; 16], hop_limit: u8) {
        let ord = self.next_order();
        let table = if urgent {
            &mut self.distress_dedup
        } else {
            &mut self.text_dedup
        };
        if let Some(slot) = table
            .iter_mut()
            .find(|e| e.is_used() && e.key_digest == key_digest)
        {
            let best = slot.best_hop_limit().max(hop_limit);
            slot.last_order_and_hop = OpenDedupEntry::pack(ord, best);
            return;
        }
        let idx = table.iter().position(|e| !e.is_used()).unwrap_or_else(|| {
            table
                .iter()
                .enumerate()
                .min_by_key(|(_, e)| e.order())
                .map_or(0, |(i, _)| i)
        });
        if let Some(slot) = table.get_mut(idx) {
            *slot = OpenDedupEntry {
                key_digest,
                last_order_and_hop: OpenDedupEntry::pack(ord, hop_limit),
            };
        }
    }

    fn get_or_insert_origin_idx(&mut self, pub_hash: [u8; 16], now_ms: u64) -> usize {
        let ord = self.next_order();
        if let Some(idx) = self
            .origins
            .iter()
            .position(|o| o.used && o.pub_hash == pub_hash)
        {
            if let Some(slot) = self.origins.get_mut(idx) {
                slot.last_order = ord;
            }
            return idx;
        }
        let idx = self
            .origins
            .iter()
            .position(|o| !o.used)
            .unwrap_or_else(|| {
                self.origins
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, o)| o.last_order)
                    .map_or(0, |(i, _)| i)
            });
        if let Some(slot) = self.origins.get_mut(idx) {
            *slot = OriginBucket {
                pub_hash,
                distress_last_ms: now_ms,
                non_urgent_last_ms: now_ms,
                cancel_last_ms: now_ms,
                last_order: ord,
                rr_count: 0,
                distress_tokens: DISTRESS_ORIGIN_BUCKET_BURST,
                non_urgent_tokens: NON_URGENT_ORIGIN_BUCKET_BURST,
                cancel_tokens: DISTRESS_CANCEL_ORIGIN_BURST,
                used: true,
            };
        }
        idx
    }

    fn peek_cancel_token(&self, pub_hash: &[u8; 16], now_ms: u64) -> bool {
        let Some(bucket) = self
            .origins
            .iter()
            .find(|o| o.used && o.pub_hash == *pub_hash)
        else {
            return true;
        };
        let (tokens, _) = compute_refilled_bucket(
            bucket.cancel_tokens,
            bucket.cancel_last_ms,
            now_ms,
            DISTRESS_CANCEL_ORIGIN_BURST,
            DISTRESS_CANCEL_ORIGIN_REFILL_MS,
        );
        tokens > 0
    }

    fn consume_cancel_token(&mut self, pub_hash: [u8; 16], now_ms: u64) {
        let idx = self.get_or_insert_origin_idx(pub_hash, now_ms);
        if let Some(bucket) = self.origins.get_mut(idx) {
            let (tokens, last_ms) = compute_refilled_bucket(
                bucket.cancel_tokens,
                bucket.cancel_last_ms,
                now_ms,
                DISTRESS_CANCEL_ORIGIN_BURST,
                DISTRESS_CANCEL_ORIGIN_REFILL_MS,
            );
            bucket.cancel_last_ms = last_ms;
            bucket.cancel_tokens = tokens.saturating_sub(1);
        }
    }

    fn peek_origin_token(&self, pub_hash: &[u8; 16], urgent: bool, now_ms: u64) -> bool {
        let Some(bucket) = self
            .origins
            .iter()
            .find(|o| o.used && o.pub_hash == *pub_hash)
        else {
            return true;
        };
        if urgent {
            let (tokens, _) = compute_refilled_bucket(
                bucket.distress_tokens,
                bucket.distress_last_ms,
                now_ms,
                DISTRESS_ORIGIN_BUCKET_BURST,
                DISTRESS_ORIGIN_BUCKET_REFILL_MS,
            );
            tokens > 0
        } else {
            let (tokens, _) = compute_refilled_bucket(
                bucket.non_urgent_tokens,
                bucket.non_urgent_last_ms,
                now_ms,
                NON_URGENT_ORIGIN_BUCKET_BURST,
                NON_URGENT_ORIGIN_BUCKET_REFILL_MS,
            );
            tokens > 0
        }
    }

    fn consume_origin_token(&mut self, pub_hash: [u8; 16], urgent: bool, now_ms: u64) {
        let idx = self.get_or_insert_origin_idx(pub_hash, now_ms);
        if let Some(bucket) = self.origins.get_mut(idx) {
            if urgent {
                let (tokens, last_ms) = compute_refilled_bucket(
                    bucket.distress_tokens,
                    bucket.distress_last_ms,
                    now_ms,
                    DISTRESS_ORIGIN_BUCKET_BURST,
                    DISTRESS_ORIGIN_BUCKET_REFILL_MS,
                );
                bucket.distress_last_ms = last_ms;
                bucket.distress_tokens = tokens.saturating_sub(1);
            } else {
                let (tokens, last_ms) = compute_refilled_bucket(
                    bucket.non_urgent_tokens,
                    bucket.non_urgent_last_ms,
                    now_ms,
                    NON_URGENT_ORIGIN_BUCKET_BURST,
                    NON_URGENT_ORIGIN_BUCKET_REFILL_MS,
                );
                bucket.non_urgent_last_ms = last_ms;
                bucket.non_urgent_tokens = tokens.saturating_sub(1);
            }
        }
    }

    /// Pure read-only relay admission peek (M-1b, M-1c, M-4): classifies tier, enforces `< 270 s`
    /// thinning, checks tracked-incident cancel seen-check, and checks origin token availability
    /// WITHOUT charging tokens or mutating `IncidentTrack` until enqueue succeeds.
    fn peek_relay_admission(
        &self,
        parsed: &kestrel_core::open::ParsedOpenPreVerify<'_>,
        pub_hash: &[u8; 16],
        now_ms: u64,
        allow_thinning_bypass: bool,
    ) -> Option<OpenRelayTier> {
        if parsed.kind == OPEN_KIND_DISTRESS_CANCEL {
            if !self.peek_cancel_token(pub_hash, now_ms) {
                return None;
            }
            let tracked = self.incidents.iter().any(|t| {
                t.is_used() && t.pub_hash == *pub_hash && t.incident_id == parsed.incident_id
            });
            return Some(if tracked {
                OpenRelayTier::DistressCancel
            } else {
                OpenRelayTier::DistressCancelUntracked
            });
        }

        let urgent = is_distress_kind(parsed.kind);
        if !urgent {
            if !self.peek_origin_token(pub_hash, false, now_ms) {
                return None;
            }
            return if parsed.kind == OPEN_KIND_URGENT || parsed.kind == OPEN_KIND_INTERROGATE {
                Some(OpenRelayTier::UrgentOrInterrogate)
            } else {
                Some(OpenRelayTier::Text)
            };
        }

        let existing_track = self.incidents.iter().find(|t| {
            t.is_used() && t.pub_hash == *pub_hash && t.incident_id == parsed.incident_id
        });
        let tier = match classify_distress_relay_tier(parsed, existing_track, now_ms) {
            Some(t) => t,
            None if allow_thinning_bypass => OpenRelayTier::DistressKeepAlive,
            None => return None,
        };
        if !self.peek_origin_token(pub_hash, true, now_ms) {
            return None;
        }
        Some(tier)
    }

    /// Commit origin token debit and `IncidentTrack` updates ONLY AFTER `enqueue_verified_relay`
    /// actually admitted the frame (M-1c, M-4).
    fn commit_relay_admission(
        &mut self,
        parsed: &kestrel_core::open::ParsedOpenPreVerify<'_>,
        pub_hash: &[u8; 16],
        tier: OpenRelayTier,
        now_ms: u64,
    ) {
        if parsed.kind == OPEN_KIND_DISTRESS_CANCEL {
            self.consume_cancel_token(*pub_hash, now_ms);
            return;
        }
        let urgent = is_distress_kind(parsed.kind);
        if !urgent {
            self.consume_origin_token(*pub_hash, false, now_ms);
            return;
        }
        self.consume_origin_token(*pub_hash, true, now_ms);
        let tr_idx = self.get_or_insert_incident_track(*pub_hash, parsed.incident_id);
        let Some(tr) = self.incidents.get_mut(tr_idx) else {
            return;
        };
        tr.frames_relayed = tr.frames_relayed.saturating_add(1);
        if parsed.kind == OPEN_KIND_DISTRESS_KEY {
            tr.flags |= INCIDENT_FLAG_KEY_SEEN;
        }
        if let Some(p) = parsed.position {
            if matches!(
                tier,
                OpenRelayTier::DistressNewIncident | OpenRelayTier::DistressChangedFixOrFirstKey
            ) {
                tr.last_pos_lat = p.lat_e7;
                tr.last_pos_lon = p.lon_e7;
                tr.last_pos_acc = p.acc_m;
                tr.flags |= INCIDENT_FLAG_HAS_POS;
            }
        }
        if !parsed.text.is_empty()
            && matches!(
                tier,
                OpenRelayTier::DistressNewIncident | OpenRelayTier::DistressChangedFixOrFirstKey
            )
        {
            tr.last_text_hash = compute_open_text_hash(parsed.text);
            tr.flags |= INCIDENT_FLAG_HAS_TEXT;
        }
        if let Some(e) = parsed.challenge_echo {
            if matches!(
                tier,
                OpenRelayTier::DistressNewIncident | OpenRelayTier::DistressChallengeEcho
            ) {
                tr.last_echo = e;
                tr.flags |= INCIDENT_FLAG_HAS_ECHO;
            }
        }
        if !matches!(
            (parsed.kind, tier),
            (
                OPEN_KIND_DISTRESS_KEY,
                OpenRelayTier::DistressChangedFixOrFirstKey
            )
        ) {
            tr.last_ka_relay_ms = now_ms;
        }
    }

    fn get_or_insert_incident_track(&mut self, pub_hash: [u8; 16], incident_id: [u8; 8]) -> usize {
        let ord = self.next_order();
        if let Some(idx) = self
            .incidents
            .iter()
            .position(|t| t.is_used() && t.pub_hash == pub_hash && t.incident_id == incident_id)
        {
            if let Some(slot) = self.incidents.get_mut(idx) {
                slot.last_order = ord;
            }
            return idx;
        }
        let idx = self
            .incidents
            .iter()
            .position(|t| !t.is_used())
            .unwrap_or_else(|| {
                self.incidents
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, t)| t.last_order)
                    .map_or(0, |(i, _)| i)
            });
        if let Some(slot) = self.incidents.get_mut(idx) {
            *slot = IncidentTrack {
                pub_hash,
                incident_id,
                last_ka_relay_ms: 0,
                last_order: ord,
                last_pos_lat: 0,
                last_pos_lon: 0,
                last_echo: 0,
                frames_relayed: 0,
                last_pos_acc: 0,
                flags: INCIDENT_FLAG_USED,
                last_text_hash: [0u8; 3],
            };
        }
        idx
    }

    #[allow(clippy::too_many_arguments)]
    fn enqueue_verified_relay(
        &mut self,
        raw: &[u8],
        hdr: &FrameHeader,
        pub_hash: [u8; 16],
        incident_id: [u8; 8],
        tier: OpenRelayTier,
        pow_bits: u8,
        now_ms: u64,
        our_handle: u16,
    ) -> bool {
        if raw.len() < HEADER_LEN || raw.len() > LORA_MAX_FRAME_LEN || hdr.hop_limit == 0 {
            return false;
        }
        let enqueued_order = self.next_order();

        let mut candidate = QueuedOpenRelay {
            pub_hash,
            incident_id,
            rr_seq: 0,
            enqueued_order,
            tier,
            pow_bits,
            frame_len: raw.len() as u8,
            used: true,
            frame: [0u8; LORA_MAX_FRAME_LEN],
        };
        if let Some(dst) = candidate.frame.get_mut(..raw.len()) {
            dst.copy_from_slice(raw);
        } else {
            return false;
        }
        // Mutate ONLY the mutable per-hop prefix (frame[0..6]); frame[6..] stays byte-identical!
        if let Some(b0) = candidate.frame.first_mut() {
            *b0 = hdr.hop_limit - 1;
        }
        let rh = our_handle.to_le_bytes();
        if let Some(dst) = candidate.frame.get_mut(4..6) {
            dst.copy_from_slice(&rh);
        }

        // 0a. Supersede an already-queued `DistressKeepAlive` from the same origin in place
        //     (newest first within an origin, preserving its round-robin turn without burning rr_count).
        if matches!(tier, OpenRelayTier::DistressKeepAlive) {
            if let Some(existing) = self.relay_queue.iter_mut().find(|s| {
                s.used
                    && matches!(s.tier, OpenRelayTier::DistressKeepAlive)
                    && s.pub_hash == pub_hash
            }) {
                candidate.rr_seq = existing.rr_seq;
                *existing = candidate;
                return true;
            }
        }

        // 0b. Supersede an already-queued cancel for the same `(pub_hash, incident_id)`
        //     in place so repeated cancels never occupy multiple queue slots.
        if is_cancel_tier(tier) {
            if let Some(existing) = self.relay_queue.iter_mut().find(|s| {
                s.used
                    && is_cancel_tier(s.tier)
                    && s.pub_hash == pub_hash
                    && s.incident_id == incident_id
            }) {
                candidate.rr_seq = existing.rr_seq;
                candidate.enqueued_order = existing.enqueued_order;
                *existing = candidate;
                return true;
            }
        }

        // 0c. When a tracked `DistressCancel` arrives, purge any stale queued `DISTRESS`
        //     frames (`Tiers 1..=4`) belonging to that exact cancelled `(pub_hash, incident_id)`.
        if matches!(tier, OpenRelayTier::DistressCancel) {
            self.purge_cancelled_incident_relays(&pub_hash, incident_id);
        }

        // Read candidate `rr_seq` without bumping `rr_count` until insertion actually succeeds!
        candidate.rr_seq = self
            .origins
            .iter()
            .find(|o| o.used && o.pub_hash == pub_hash)
            .map_or(0, |b| b.rr_count);

        let inserted = self.insert_or_replace_relay_slot(&candidate);
        if inserted {
            let origin_idx = self.get_or_insert_origin_idx(pub_hash, now_ms);
            if let Some(b) = self.origins.get_mut(origin_idx) {
                b.rr_count = b.rr_count.wrapping_add(1);
            }
        }
        inserted
    }

    fn purge_cancelled_incident_relays(&mut self, pub_hash: &[u8; 16], incident_id: [u8; 8]) {
        for slot in &mut self.relay_queue {
            if slot.used
                && is_active_distress_tier(slot.tier)
                && slot.pub_hash == *pub_hash
                && slot.incident_id == incident_id
            {
                slot.used = false;
            }
        }
    }

    fn insert_or_replace_relay_slot(&mut self, candidate: &QueuedOpenRelay) -> bool {
        let tier = candidate.tier;
        if is_cancel_tier(tier) {
            let cancel_count = self
                .relay_queue
                .iter()
                .filter(|s| s.used && is_cancel_tier(s.tier))
                .count();
            if let Some(idx) = self.relay_queue.iter().position(|s| !s.used) {
                if matches!(tier, OpenRelayTier::DistressCancel)
                    || cancel_count < MAX_QUEUED_DISTRESS_CANCELS
                {
                    if let Some(slot) = self.relay_queue.get_mut(idx) {
                        *slot = *candidate;
                        return true;
                    }
                    return false;
                }
                return self
                    .try_replace_worst_relay(candidate, RelayReplacePolicy::CancelOrNonUrgent);
            }
            // Queue full: cancels may ONLY replace another cancel or non-urgent frame,
            // NEVER a queued DISTRESS (`Tiers 1..=4`) frame!
            return self.try_replace_worst_relay(candidate, RelayReplacePolicy::CancelOrNonUrgent);
        }

        if let Some(idx) = self.relay_queue.iter().position(|s| !s.used) {
            if let Some(slot) = self.relay_queue.get_mut(idx) {
                *slot = *candidate;
                return true;
            }
            return false;
        }
        // Queue full for DISTRESS or non-urgent:
        // 1. For any active DISTRESS arrival, ALWAYS evict a lower-priority non-DISTRESS slot
        //    (URGENT, TEXT, or untracked cancel) BEFORE reclaiming excess tracked cancels (> 2)
        //    or excess Tier 1 (> 4), so an honest new-incident SOS or tracked cancel is never
        //    evicted while URGENT/TEXT frames remain queued.
        let cancel_count = self
            .relay_queue
            .iter()
            .filter(|s| s.used && is_cancel_tier(s.tier))
            .count();
        let tier1_count = self
            .relay_queue
            .iter()
            .filter(|s| s.used && matches!(s.tier, OpenRelayTier::DistressNewIncident))
            .count();
        if is_active_distress_tier(tier) {
            if self.try_replace_worst_relay(candidate, RelayReplacePolicy::NonDistressOnly) {
                return true;
            }
            if cancel_count > MAX_QUEUED_DISTRESS_CANCELS {
                return self
                    .try_replace_worst_relay(candidate, RelayReplacePolicy::ReclaimExcessCancel);
            }
            if is_tracked_distress_2_4_tier(tier) && tier1_count > MAX_QUEUED_TIER1_NEW_INCIDENTS {
                return self
                    .try_replace_worst_relay(candidate, RelayReplacePolicy::ReclaimExcessTier1);
            }
            if matches!(tier, OpenRelayTier::DistressNewIncident)
                && tier1_count >= MAX_QUEUED_TIER1_NEW_INCIDENTS
            {
                return self.try_replace_worst_relay(
                    candidate,
                    RelayReplacePolicy::ProtectTrackedDistress24,
                );
            }
        }
        self.try_replace_worst_relay(candidate, RelayReplacePolicy::StrictPriority)
    }

    fn try_replace_worst_relay(
        &mut self,
        candidate: &QueuedOpenRelay,
        policy: RelayReplacePolicy,
    ) -> bool {
        let mut worst_idx: Option<usize> = None;
        for (i, slot) in self.relay_queue.iter().enumerate() {
            if !slot.used {
                continue;
            }
            let eligible = match policy {
                RelayReplacePolicy::StrictPriority => true,
                RelayReplacePolicy::CancelOrNonUrgent => !is_active_distress_tier(slot.tier),
                RelayReplacePolicy::NonDistressOnly => {
                    !is_active_distress_tier(slot.tier)
                        && !matches!(slot.tier, OpenRelayTier::DistressCancel)
                }
                RelayReplacePolicy::ReclaimExcessCancel => is_cancel_tier(slot.tier),
                RelayReplacePolicy::ReclaimExcessTier1 => {
                    matches!(slot.tier, OpenRelayTier::DistressNewIncident)
                }
                RelayReplacePolicy::ProtectTrackedDistress24 => {
                    !is_tracked_distress_2_4_tier(slot.tier)
                }
            };
            if !eligible {
                continue;
            }
            let is_worse = match worst_idx.and_then(|w| self.relay_queue.get(w)) {
                None => true,
                Some(cur_worst) => is_higher_relay_priority(cur_worst, slot),
            };
            if is_worse {
                worst_idx = Some(i);
            }
        }
        if let Some(w_idx) = worst_idx {
            if let Some(worst) = self.relay_queue.get_mut(w_idx) {
                let allowed = match policy {
                    RelayReplacePolicy::ReclaimExcessCancel
                    | RelayReplacePolicy::ReclaimExcessTier1 => true,
                    RelayReplacePolicy::StrictPriority
                    | RelayReplacePolicy::CancelOrNonUrgent
                    | RelayReplacePolicy::NonDistressOnly
                    | RelayReplacePolicy::ProtectTrackedDistress24 => {
                        is_higher_relay_priority(candidate, worst)
                    }
                };
                if allowed {
                    *worst = *candidate;
                    return true;
                }
            }
        }
        false
    }
}

#[derive(Clone, Copy)]
enum RelayReplacePolicy {
    StrictPriority,
    CancelOrNonUrgent,
    NonDistressOnly,
    ReclaimExcessCancel,
    ReclaimExcessTier1,
    ProtectTrackedDistress24,
}

const fn is_cancel_tier(tier: OpenRelayTier) -> bool {
    matches!(
        tier,
        OpenRelayTier::DistressCancel | OpenRelayTier::DistressCancelUntracked
    )
}

const fn is_active_distress_tier(tier: OpenRelayTier) -> bool {
    matches!(
        tier,
        OpenRelayTier::DistressNewIncident
            | OpenRelayTier::DistressChangedFixOrFirstKey
            | OpenRelayTier::DistressChallengeEcho
            | OpenRelayTier::DistressKeepAlive
    )
}

const fn is_tracked_distress_2_4_tier(tier: OpenRelayTier) -> bool {
    matches!(
        tier,
        OpenRelayTier::DistressChangedFixOrFirstKey
            | OpenRelayTier::DistressChallengeEcho
            | OpenRelayTier::DistressKeepAlive
    )
}

fn compute_refilled_bucket(
    tokens: u8,
    last_ms: u64,
    now_ms: u64,
    burst: u8,
    refill_ms: u64,
) -> (u8, u64) {
    if tokens >= burst {
        return (burst, now_ms);
    }
    let elapsed = now_ms.saturating_sub(last_ms);
    let refill = (elapsed / refill_ms).min(u64::from(burst)) as u8;
    if refill == 0 {
        return (tokens, last_ms);
    }
    let next_tokens = tokens.saturating_add(refill).min(burst);
    let next_last = if next_tokens >= burst {
        now_ms
    } else {
        last_ms.saturating_add(u64::from(refill) * refill_ms)
    };
    (next_tokens, next_last)
}

fn draw_corrupt_recovery_gen<R: CryptoRng>(rng: &mut R) -> Result<u32, StorageError> {
    let mut raw = [0u8; 4];
    rng.fill_bytes(&mut raw).map_err(|_| StorageError::Io)?;
    Ok(OPEN_CORRUPT_GEN_BASE | (u32::from_le_bytes(raw) & 0x7FFF_FFFF))
}

/// Draw fresh independent random `(open_epoch, open_seq_start)` for a fault boot airing the
/// pre-minted recovery key (`K_rec`):
/// - `open_epoch` in `0x8000..=0xFFFF` (15 random bits, never `0`),
/// - `open_seq_start` in `1..=0x7FFF_FFFF` (31 random bits, leaving `>= 2^31` frames before `u32::MAX`).
///
/// Fails closed (`StorageError::Io`) if the hardware TRNG fails.
fn draw_saved_rec_fresh_counters<R: CryptoRng>(rng: &mut R) -> Result<(u16, u32), StorageError> {
    let mut raw = [0u8; 6];
    rng.fill_bytes(&mut raw).map_err(|_| StorageError::Io)?;
    let ep_low = u16::from_le_bytes([raw[0], raw[1]]) & 0x7FFF;
    let open_epoch = 0x8000u16 | ep_low;
    let seq_raw = u32::from_le_bytes([raw[2], raw[3], raw[4], raw[5]]) & 0x7FFF_FFFF;
    let seq_start = if seq_raw == 0 { 1 } else { seq_raw };
    Ok((open_epoch, seq_start))
}

/// Read and strictly verify `open_rec.bin` (`KOR1`, version 1, high-bit `rec_gen`, `pow_bits >= 12`),
/// returning its `rec_gen` and zeroizing all temporary buffers immediately.
fn try_load_verified_saved_rec_gen<S: SecureStorage>(storage: &mut S) -> Option<u32> {
    let mut buf = [0u8; OPEN_REC_LEN];
    let res = match storage.read(OPEN_REC_STORAGE_KEY, &mut buf) {
        Ok(n) => SavedRecoveryKeyRecord::decode_and_verify(buf.get(..n).unwrap_or(&[]))
            .ok()
            .map(|(rec, _id)| rec.rec_gen),
        Err(_) => None,
    };
    buf.zeroize();
    res
}

/// Pure read-only tier classification & `< 270 s` thinning check for DISTRESS-family frames
/// (runs BEFORE charging the per-origin token bucket so thinned frames never drain victim tokens).
fn classify_distress_relay_tier(
    parsed: &kestrel_core::open::ParsedOpenPreVerify<'_>,
    existing: Option<&IncidentTrack>,
    now_ms: u64,
) -> Option<OpenRelayTier> {
    let frames_relayed = existing.map_or(0, |t| t.frames_relayed);
    if frames_relayed == 0
        || (frames_relayed < 2 && parsed.secs_since_activation <= DISTRESS_FIRST_FRAMES_WINDOW_S)
    {
        return Some(OpenRelayTier::DistressNewIncident);
    }
    let last_ka_ms = existing.map_or(0, |t| t.last_ka_relay_ms);
    if parsed.kind == OPEN_KIND_DISTRESS_KEY {
        let key_seen = existing.is_some_and(IncidentTrack::key_frame_seen);
        if !key_seen {
            return Some(OpenRelayTier::DistressChangedFixOrFirstKey);
        }
        return if now_ms.saturating_sub(last_ka_ms) < DISTRESS_KEEPALIVE_THIN_MS {
            None
        } else {
            Some(OpenRelayTier::DistressKeepAlive)
        };
    }
    let last_pos = existing.and_then(IncidentTrack::last_pos);
    let pos_changed = parsed.position.is_some_and(|p| match last_pos {
        None => true,
        Some((lat, lon, acc)) => p.lat_e7 != lat || p.lon_e7 != lon || p.acc_m < acc,
    });
    let text_changed = !parsed.text.is_empty()
        && existing.and_then(IncidentTrack::last_text_hash)
            != Some(compute_open_text_hash(parsed.text));
    if pos_changed || text_changed {
        return Some(OpenRelayTier::DistressChangedFixOrFirstKey);
    }
    let last_echo = existing.and_then(IncidentTrack::last_echo);
    let echo_changed = (parsed.flags & OPEN_FLAG_HAS_CHALLENGE_ECHO) != 0
        && parsed.challenge_echo.is_some()
        && parsed.challenge_echo != last_echo;
    if echo_changed {
        return Some(OpenRelayTier::DistressChallengeEcho);
    }
    if now_ms.saturating_sub(last_ka_ms) < DISTRESS_KEEPALIVE_THIN_MS {
        None
    } else {
        Some(OpenRelayTier::DistressKeepAlive)
    }
}

impl Default for OpenSosEngine {
    fn default() -> Self {
        Self::new()
    }
}

fn compute_open_text_hash(text: &str) -> [u8; 3] {
    let full = blake2s_256_parts(&[b"kestrel-v1-open-text", text.as_bytes()]);
    [full[0], full[1], full[2]]
}

fn compute_open_frame_digest(raw: &[u8]) -> [u8; 12] {
    let imm = raw.get(MUTABLE_PREFIX_LEN..).unwrap_or(&[]);
    let full = blake2s_256_parts(&[imm]);
    let mut out = [0u8; 12];
    if let Some(src) = full.get(..12) {
        out.copy_from_slice(src);
    }
    out
}

fn compute_open_pub_hash(open_pub: &[u8; 32]) -> [u8; 16] {
    let full = blake2s_256_parts(&[b"kestrel-v1-open-pub", open_pub]);
    let mut out = [0u8; 16];
    if let Some(src) = full.get(..16) {
        out.copy_from_slice(src);
    }
    out
}

fn compute_open_dedup_key(
    open_pub: &[u8; 32],
    epoch: u16,
    seq: u32,
    kind: u8,
    incident_id: [u8; 8],
    secs_since_activation: u32,
) -> [u8; 16] {
    let ep = epoch.to_le_bytes();
    let sq = seq.to_le_bytes();
    let full = if is_beacon_only_seq(seq) {
        // Double-fault v3: beacon-only TRNG-fault reboots restart `seq` at
        // `OPEN_TRNG_FAULT_SEQ_BASE + 1` under the same `(open_pub, epoch)`. Keying on
        // `(kind, incident_id, secs_since_activation)` as well keeps multi-path mesh echoes
        // deduplicated at Step 4 while letting Boot 2's frames pass (and never colliding
        // across `DISTRESS` vs `DISTRESS_CANCEL` at the same `seq`). Strictly verify-before-record
        // (Step 7 commits ONLY after Step 6 `verify_open_signature` passes).
        let kb = [kind];
        let sc = secs_since_activation.to_le_bytes();
        blake2s_256_parts(&[
            b"kestrel-v1-open-dedup-bo",
            open_pub,
            &ep,
            &sq,
            &kb,
            &incident_id,
            &sc,
        ])
    } else {
        blake2s_256_parts(&[b"kestrel-v1-open-dedup", open_pub, &ep, &sq])
    };
    let mut out = [0u8; 16];
    if let Some(src) = full.get(..16) {
        out.copy_from_slice(src);
    }
    out
}

/// Strict weak order (total among live queue slots because `enqueued_order` is unique):
/// 1. Lower numeric `tier` (`DistressCancel=0` > ... > `Text=7`)
/// 2. Higher `pow_bits` within the same tier (Line 6)
/// 3. Lower `rr_seq` (round-robin fairness across origins; in-place supersede guarantees at most
///    one queued keep-alive per origin, keeping newest first within an origin without cycles)
/// 4. For keep-alives, newest first (`enqueued_order` descending); otherwise oldest first.
const fn is_higher_relay_priority(a: &QueuedOpenRelay, b: &QueuedOpenRelay) -> bool {
    if (a.tier as u8) != (b.tier as u8) {
        return (a.tier as u8) < (b.tier as u8);
    }
    if a.pow_bits != b.pow_bits {
        return a.pow_bits > b.pow_bits;
    }
    if a.rr_seq != b.rr_seq {
        return a.rr_seq < b.rr_seq;
    }
    if matches!(a.tier, OpenRelayTier::DistressKeepAlive) {
        a.enqueued_order > b.enqueued_order
    } else {
        a.enqueued_order < b.enqueued_order
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn key(i: u8) -> [u8; 16] {
        [i; 16]
    }

    fn inc(i: u8) -> [u8; 8] {
        [i.wrapping_add(0x40); 8]
    }

    /// Deep review a4-2: eight cancelled incidents are all remembered; a ninth pushes out only
    /// the oldest.
    #[test]
    fn a4_2_cancel_marks_hold_eight_and_the_oldest_gives_way() {
        let mut e = OpenSosEngine::new();
        for i in 1..=8u8 {
            e.record_cancel_mark(&key(i), inc(i), 1, 10);
        }
        for i in 1..=8u8 {
            assert!(
                e.is_cancelled_not_newer(&key(i), inc(i), 1, 10),
                "mark {i} held"
            );
        }
        e.record_cancel_mark(&key(9), inc(9), 1, 10);
        assert!(
            !e.is_cancelled_not_newer(&key(1), inc(1), 1, 10),
            "oldest gave way"
        );
        for i in 2..=9u8 {
            assert!(
                e.is_cancelled_not_newer(&key(i), inc(i), 1, 10),
                "mark {i} kept"
            );
        }
    }

    /// Deep review a4-2 (Duet's case 2): a real cancel that arrives after eight quick fakes
    /// takes the oldest fake's place at once. Known limit: eight fakes after a real cancel
    /// push it out; only a time in the frames closes that.
    #[test]
    fn a4_2_real_cancel_after_eight_quick_fakes_is_kept() {
        let mut e = OpenSosEngine::new();
        for i in 1..=8u8 {
            e.record_cancel_mark(&key(i), inc(i), 1, 10);
        }
        e.record_cancel_mark(&key(0xAA), inc(0xAA), 4, 700);
        assert!(e.is_cancelled_not_newer(&key(0xAA), inc(0xAA), 4, 650));
        assert!(!e.is_cancelled_not_newer(&key(1), inc(1), 1, 10));
        // A repeat of a known cancel renews it to the front, so the next newcomer evicts
        // the next-oldest instead.
        e.record_cancel_mark(&key(2), inc(2), 1, 10);
        e.record_cancel_mark(&key(0xBB), inc(0xBB), 1, 10);
        assert!(
            e.is_cancelled_not_newer(&key(2), inc(2), 1, 10),
            "renewed mark kept"
        );
        assert!(
            !e.is_cancelled_not_newer(&key(3), inc(3), 1, 10),
            "next-oldest gave way"
        );
    }

    /// Deep review a4-2 (Duet's case 1): the fingerprint covers key and incident only, so a
    /// copy from before a restart (older epoch) is still refused after a later cancel, while
    /// the same incident resumed under a newer (epoch, seq) goes through.
    #[test]
    fn a4_2_pre_restart_copy_refused_after_later_cancel_and_resume_passes() {
        let mut e = OpenSosEngine::new();
        e.record_cancel_mark(&key(5), inc(5), 2, 3);
        assert!(
            e.is_cancelled_not_newer(&key(5), inc(5), 1, 50),
            "pre-restart copy refused"
        );
        assert!(
            e.is_cancelled_not_newer(&key(5), inc(5), 2, 3),
            "the cancel's own point"
        );
        assert!(
            !e.is_cancelled_not_newer(&key(5), inc(5), 2, 4),
            "newer seq passes"
        );
        assert!(
            !e.is_cancelled_not_newer(&key(5), inc(5), 3, 1),
            "resume after restart passes"
        );
        assert!(
            !e.is_cancelled_not_newer(&key(5), inc(6), 1, 1),
            "another incident passes"
        );
        assert!(
            !e.is_cancelled_not_newer(&key(6), inc(5), 1, 1),
            "another key passes"
        );
        // A later cancel raises the mark; an older one never lowers it.
        e.record_cancel_mark(&key(5), inc(5), 3, 9);
        e.record_cancel_mark(&key(5), inc(5), 1, 1);
        assert!(e.is_cancelled_not_newer(&key(5), inc(5), 3, 9));
        assert!(!e.is_cancelled_not_newer(&key(5), inc(5), 3, 10));
    }

    /// Deep review a4-2: marks live 3 days of running time, survive a save and restore with
    /// their remaining life, and an expiry marks the table for saving.
    #[test]
    fn a4_2_cancel_marks_expire_after_three_days_and_survive_restore() {
        let mut e = OpenSosEngine::new();
        e.record_cancel_mark(&key(7), inc(7), 1, 10);
        e.clear_cancel_marks_dirty();
        e.tick_cancel_marks(OPEN_CANCEL_MARK_LIFE_MIN - 1);
        assert!(e.is_cancelled_not_newer(&key(7), inc(7), 1, 10));
        assert!(
            !e.cancel_marks_dirty(),
            "ageing alone does not force a save"
        );
        let mut buf = [0u8; OPEN_CANCEL_MARKS_ENCODED_LEN];
        let n = e.encode_cancel_marks(&mut buf);
        assert_eq!(n, 2 + OPEN_CANCEL_MARK_LEN);
        let mut r = OpenSosEngine::new();
        r.restore_cancel_marks(&buf[..n]);
        assert!(
            r.is_cancelled_not_newer(&key(7), inc(7), 1, 10),
            "restored with life left"
        );
        r.tick_cancel_marks(1);
        assert!(
            !r.is_cancelled_not_newer(&key(7), inc(7), 1, 10),
            "expired after 3 days"
        );
        assert!(r.cancel_marks_dirty(), "an expiry is saved");
        // A buffer in another version or length is ignored.
        let mut old = buf;
        old[0] = 1;
        let mut z = OpenSosEngine::new();
        z.restore_cancel_marks(&old[..n]);
        assert!(!z.is_cancelled_not_newer(&key(7), inc(7), 1, 10));
    }

    /// Duet 1798783407997 item 3: a well-formed but damaged file cannot keep a mark past its life.
    #[test]
    fn a4_2_restored_mark_life_is_clamped_to_three_days() {
        let mut e = OpenSosEngine::new();
        e.record_cancel_mark(&key(8), inc(8), 1, 10);
        let mut buf = [0u8; OPEN_CANCEL_MARKS_ENCODED_LEN];
        let n = e.encode_cancel_marks(&mut buf);
        buf[n - 2..n].copy_from_slice(&u16::MAX.to_le_bytes());
        let mut r = OpenSosEngine::new();
        r.restore_cancel_marks(&buf[..n]);
        assert!(r.is_cancelled_not_newer(&key(8), inc(8), 1, 10), "restored");
        r.tick_cancel_marks(OPEN_CANCEL_MARK_LIFE_MIN);
        assert!(
            !r.is_cancelled_not_newer(&key(8), inc(8), 1, 10),
            "item 3: a damaged time left MUST NOT outlive the 3-day life"
        );
    }

    #[test]
    fn persisted_open_state_round_trip_and_corrupt_rejection() {
        let st = PersistedOpenState {
            open_id_gen: 326,
            mint_cursor_gen: 400,
            open_epoch: 7,
            incident_active: true,
            incident_is_test: false,
            incident_id: [0xA1; 8],
            secs_since_activation: 905,
            assumed_region: Some(RegionId::Eu868SubG3),
            assumed_source: AssumedRegionSource::Gnss,
            rotation_lock_remaining_s: OPEN_ROTATION_LOCK_SECS,
        };
        let enc = st.encode();
        assert_eq!(enc.len(), OPEN_SOS_RECORD_LEN);
        assert_eq!(PersistedOpenState::decode(&enc), Ok(st));

        // Corrupt magic rejected.
        let mut bad = enc;
        bad[0] ^= 0xFF;
        assert_eq!(PersistedOpenState::decode(&bad), Err(StorageError::Corrupt));

        // Zero epoch rejected.
        let mut bad_ep = enc;
        bad_ep[16] = 0;
        bad_ep[17] = 0;
        assert_eq!(
            PersistedOpenState::decode(&bad_ep),
            Err(StorageError::Corrupt)
        );

        // Non-zero trailing reserved bytes [34..36] rejected.
        let mut bad_tail = enc;
        bad_tail[34] = 1;
        assert_eq!(
            PersistedOpenState::decode(&bad_tail),
            Err(StorageError::Corrupt)
        );

        // Inconsistent inactive + test flag rejected.
        let bad_test = PersistedOpenState {
            incident_is_test: true,
            ..PersistedOpenState::default()
        };
        assert_eq!(
            PersistedOpenState::decode(&bad_test.encode()),
            Err(StorageError::Corrupt)
        );

        // Inconsistent assumed_region vs assumed_source rejected.
        let bad_reg = PersistedOpenState {
            assumed_region: Some(RegionId::Us915Wide500k),
            ..PersistedOpenState::default()
        };
        assert_eq!(
            PersistedOpenState::decode(&bad_reg.encode()),
            Err(StorageError::Corrupt)
        );
    }

    #[test]
    fn open_sos_engine_static_footprint_is_bounded() {
        let sz = core::mem::size_of::<OpenSosEngine>();
        // Deep review a4-2 adds the receiver's cancel marks (4 x 24 B + a flag, within 128 B).
        assert!(
            sz <= 7168 + 128,
            "OpenSosEngine static footprint grew unexpectedly: {sz} bytes"
        );
    }
}
