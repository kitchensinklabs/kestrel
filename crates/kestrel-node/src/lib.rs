// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Unified `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap Kestrel mesh node engine.
//!
//! Connects `kestrel-core` framing, cryptography, isolated deduplication/replay,
//! CSMA/CA, and 70/30 duty-cycle enforcement with `kestrel-hal` storage and radio traits.

#![no_std]
#![forbid(unsafe_code)]

pub mod admin;
pub mod bridge;
pub mod open_sos;
pub mod piconet;

use kestrel_core::crypto::{
    hkdf_expand_32, verify_beacon, verify_link_probe, CryptoError, KeyStore, KeyStoreError,
    NodeIdentity, PeerRecord, BLE_FIRST_RELAY_MARK_TTL_SECS,
};
use kestrel_core::group::{
    GroupChannel, GroupMode, SenderKeyDist, SenderKeyReq, MAX_SENDER_KEY_DIST_CBOR_LEN,
    MAX_SENDER_KEY_REQ_CBOR_LEN,
};
use kestrel_core::noise::{DmSession, PendingDmSession, VerifiedAck, SKIPPED_KEY_TTL_MS};
use kestrel_core::replay::{ReplayVerdict, ReplayWindow};
pub use kestrel_core::routing::DmSessionKind;
use kestrel_core::routing::{
    compute_ack_hop_budget, csma_rebroadcast_window, lora_airtime_ms, should_emit_error_or_ack,
    ChannelOccupancyMeter, DutyCycleTracker, HandshakeAdmissionLimiter, Ka25Decision, Ka25Gate,
    LastHopEvidence, NeighborOutcome, NeighborRole, NeighborTable, NextHopTable, NodeRole,
    OpaqueRelayLimiter, RelayGrant, RelaySeenRing, ReliableDmQueue, ReliableRetryTx, SlotWindow,
    WatermarkStore, DEFAULT_LAST_HOP_EVIDENCE_CAP, KA25_WINDOW_MS, MAX_LOCAL_PENDING_DM,
    MAX_NEIGHBORS, MAX_WATERMARK_TOMBSTONES, NEIGHBOR_FRESH_MS, NEIGHBOR_ROUTE_TTL_MS,
    OPAQUE_RELAY_RFC_DEFAULT_MAX_GLOBAL, ROUTE_TTL_MS,
};
use kestrel_core::wire::{
    node_handle, FrameHeader, FrameType, WireError, HEADER_LEN, LORA_MAX_FRAME_LEN, LORA_MAX_HOPS,
    TRANSIT_FALLBACK_FLOOD,
};
use kestrel_hal::{SecureStorage, StorageError};
use zeroize::Zeroize;

const EPOCH_STORAGE_KEY: &str = "node_epoch.bin";
const REPLAY_STORAGE_KEY: &str = "replay_tbl.bin";
const PEERS_STORAGE_KEY: &str = "peers.bin";
const GROUPS_STORAGE_KEY: &str = "groups.bin";
const REPLAY_BLOB_MAGIC: [u8; 4] = *b"KRPL";
const REPLAY_ENTRY_BYTES: usize = 22;
const PEERS_BLOB_MAGIC: [u8; 4] = *b"KPRS";
/// Per-peer persisted layout: `flags(1) || node_id(8) || ed_pub(32) || x_pub(32) || epoch(2) || seq(4)`.
const PEER_ENTRY_BYTES: usize = 79;
const GROUPS_BLOB_MAGIC: [u8; 4] = *b"KGRP";
const GROUPS_BLOB_MAGIC_V2: [u8; 4] = *b"KGR2";
const GROUPS_BLOB_MAGIC_V3: [u8; 4] = *b"KGR3";
const MAX_PERSISTED_GROUPS: usize = 2;
const MAX_PERSISTED_CHAINS_PER_GROUP: usize = 16;
const GROUP_CHAIN_BYTES: usize = 40; // v1: sender_id(8) || chain_key(32)
const GROUP_CHAIN_BYTES_V2: usize = 74; // v2/v3: sender_id(8) || sender_epoch(2) || chain_key(32) || epoch_root(32)
const MAX_GROUPS_BLOB_BYTES: usize = 3072;
const REPLAY_TABLE_CAP: usize = 32;
/// Idle unpinned DM session eviction TTL (1 hour, `KA-12`).
const IDLE_UNPINNED_SESSION_TTL_MS: u64 = 3_600_000;
/// Protection window for active locally-engaged unpinned DM sessions (`KC-01`, `KC-44`).
const RECENT_UNPINNED_SESSION_PROTECT_MS: u64 = 10 * 60 * 1000;
/// Grace window (2 min) protecting a calmly-paired session before its first DM from being evicted
/// by a rapid burst of throwaway stranger handshakes (`KC-49`).
const NEW_SESSION_GRACE_MS: u64 = 120_000;
/// Per-window cap on first-seen unpinned beacon relays (`KA-25`).
const MAX_NEW_UNPINNED_BEACON_RELAYS_PER_WINDOW: u8 = 4;
/// Stride interval for automatic dirty-flag replay persistence (`KA-22`, `KC-53`).
const REPLAY_PERSIST_STRIDE: u32 = 128;
/// Stride interval for persisting group chain/TX watermark advances (`< 64` Mode B reserve and
/// `< MAX_SENDER_RATCHET_SKIP = 128` Mode A lookahead, `KA-10`, `KC-53`).
const GROUP_CHAIN_PERSIST_STRIDE: u32 = 48;
/// Reserved-ahead sequence stride persisted for Mode B TX watermark (`KA-26`).
const MODE_B_TX_RESERVE_STRIDE: u32 = 64;

/// Node operation error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeError {
    /// Cryptographic or authentication failure.
    Crypto(CryptoError),
    /// Key store error.
    KeyStore(KeyStoreError),
    /// Wire framing error.
    Wire(WireError),
    /// Persistent storage error (fail closed on corrupt epoch).
    Storage(StorageError),
    /// Monotonic epoch or sequence space exhausted (requires key rotation).
    CounterExhausted,
    /// Fixed session or group table full.
    TableFull,
    /// No active DM session or group matching target.
    NotFound,
    /// Blocked by regional hourly duty-cycle limit.
    DutyCycleExceeded,
    /// Invalid caller arguments (e.g., `want_ack = true` with `now_ms == 0`, which cannot track retries).
    InvalidInput,
}

/// High-level outcome of processing one inbound RF/bridge frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RxEvent {
    /// Verified self-certifying `BEACON_IDENTITY` stored/updated.
    BeaconAccepted {
        /// Originator 64-bit `NodeId`.
        src_id: [u8; 8],
    },
    /// Decrypted & replay-verified forward-secret `DM_DATA`.
    DmDelivered {
        /// Originator 64-bit `NodeId`.
        src_id: [u8; 8],
        /// Decrypted CBOR byte length written into `pt_out`.
        plaintext_len: usize,
    },
    /// Mode A `SenderKeyDist` (`app_port = 3`) received over forward-secret DM and auto-installed.
    SenderKeyInstalled {
        /// Installed group slot index.
        group_idx: usize,
        /// Originator 64-bit `NodeId` whose Mode A sender chain was updated.
        src_id: [u8; 8],
        /// Sender boot epoch bound to the distributed chain key.
        sender_epoch: u16,
    },
    /// Mode A `SenderKeyDist` (`app_port = 3`) received over forward-secret DM that matched the
    /// already-installed chain state (`KC-60`, `KC-16`): plaintext zeroized, zero flash write,
    /// never surfaced as a chat DM.
    SenderKeyUnchanged {
        /// Matching group slot index.
        group_idx: usize,
        /// Originator 64-bit `NodeId`.
        src_id: [u8; 8],
        /// Sender boot epoch carried in the SKD.
        sender_epoch: u16,
    },
    /// Mode A `SenderKeyReq` (`app_port = 3`, DM-only) received from an authorized group member
    /// requesting our current sender chain key (`KC-98`, `KA-10`).
    SenderKeyRequested {
        /// Matching group slot index.
        group_idx: usize,
        /// Authorized member `NodeId` requesting our current sender key.
        src_id: [u8; 8],
    },
    /// Decrypted & replay-verified `GROUP_DATA`.
    GroupDelivered {
        /// Group slot index.
        group_idx: usize,
        /// Originator 64-bit `NodeId`.
        src_id: [u8; 8],
        /// Decrypted CBOR byte length written into `pt_out`.
        plaintext_len: usize,
        /// True for Mode A (Ed25519-signed sender), false for Mode B.
        individually_signed: bool,
    },
    /// End-to-end authenticated `ACK_RECEIPT` verified.
    AckVerified(VerifiedAck),
    /// 1-hop Ed25519-authenticated `LINK_CONTROL` neighbor probe verified (`RFC-0004 §2.3 #2`).
    LinkProbeAccepted {
        /// Direct 1-hop neighbor `NodeId`.
        src_id: [u8; 8],
        /// Neighbor's 16-bit routing handle.
        peer_handle: u16,
        /// Neighbor's advertised role byte (`0=Leaf, 1=Client, 2=RouterBackbone, 3=RouterFill`).
        peer_role_byte: u8,
    },
    /// Frame was an echo of our own locally originated transmission.
    OwnEcho,
    /// Valid opaque third-party frame (not addressed to us / unknown group); relay decision still applies.
    OpaqueTransit,
    /// Frame dropped for a concrete security/validation reason.
    Dropped(DropReason),
}

/// Explicit security/protocol drop reason (`KA-53`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    /// Malformed or invariant-violating wire header (`RFC-0002 §2.3`).
    InvalidHeader,
    /// Stale or duplicate `(epoch, seq)` in `AuthReplayTable`.
    Replay,
    /// Cryptographic tag, signature, or key-binding failure.
    AuthFailed,
    /// Generic key store rejection.
    KeyStoreRejected,
    /// Incoming beacon key conflicted with a known peer's persisted identity (`RFC-0003 §2.3`, `KA-53`).
    KeyConflict,
    /// Beacon `(epoch, seq)` was not strictly fresher than stored beacon (`KA-53`).
    StaleBeacon,
    /// Beacon public key collided with a different `NodeId` (`KA-53`).
    DuplicateKey,
    /// Group sender was not in the explicit per-group member allowlist (`KA-33`).
    UnauthorizedMember,
    /// No active session or group key.
    UnknownContext,
}

/// Cumulative security and reliability telemetry counters exposed to UI, companion, and admin (`KA-53`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SecurityCounters {
    /// Frames dropped due to failed AEAD tag, Ed25519 signature, or header validation.
    pub auth_failures: u32,
    /// Frames rejected by `AuthReplayTable`.
    pub replay_drops: u32,
    /// Distinct `KeyStoreError::KeyConflict` events observed (`RFC-0003 §2.3`).
    pub key_conflicts: u32,
    /// Frames denied by opaque relay or handshake rate limiters.
    pub rate_limit_drops: u32,
    /// Local or relay TX attempts refused by duty-cycle budget.
    pub duty_cycle_refusals: u32,
    /// Insertions rejected due to full fixed tables (sessions, keystore, reliable DM queue).
    pub table_full_drops: u32,
    /// Handshake verification or state errors.
    pub handshake_errors: u32,
    /// Group frames or SKDs rejected from non-allowlisted senders (`KA-33`).
    pub unauthorized_members: u32,
    /// Hop-0 LoRa newcomers refused because `NeighborTable` was full or lost reservoir rank (`O1`).
    pub neighbor_refusals: u32,
    /// `NeighborTable` entries evicted (expired, probationary, or protected displacement, `O1`).
    pub neighbor_evictions: u32,
    /// Probationary `NeighborTable` entries displaced by keyed-reservoir sampling (`O1`).
    pub neighbor_probationary_churn: u32,
    /// `KA-36` 16-bit handle collisions observed across fresh `NeighborTable` entries (`K1`, `O1`).
    pub neighbor_handle_collisions: u32,
}

/// Full deterministic report returned by `KestrelNode::on_rx_frame`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RxReport {
    /// Primary delivery / drop event.
    pub event: RxEvent,
    /// Length of authenticated `ACK_RECEIPT` written to `ack_out` (`0` if none).
    pub ack_len: usize,
    /// Length of mutated relay frame written to `relay_out` (`0` if not relaying).
    pub relay_len: usize,
    /// CSMA/CA backoff slot window for `relay_out` when `relay_len > 0`.
    pub relay_window: Option<SlotWindow>,
    /// True iff bridge uplink is enabled AND immutable `ok_to_bridge == 1`.
    pub bridge_uplink_allowed: bool,
    /// Set to `Some((group_idx, src_id))` when an Ed25519-authenticated Mode A `GROUP_DATA` frame
    /// from an allow-listed, non-revoked member could not be decrypted because its sender chain
    /// is missing or out of sync (`KC-98`, `KA-10`), while still relaying as `OpaqueTransit` (`KA-03`).
    pub group_key_sync_needed: Option<(usize, [u8; 8])>,
    /// Number of pending `ReliableDmQueue` entries cleared by a verified `ACK_RECEIPT`
    /// (primary plus same-epoch 16-bit SACK matches; `0` for non-ACK events or already-cleared DMs).
    pub ack_cleared_count: u8,
    /// Neighbor-table admission/refresh outcome for hop-0 frames (`Draft 3.1 A4`), kept separate
    /// from `RxEvent` so beacon relay, bridge, BLE-first, and KA-54 paths remain unchanged.
    pub neighbor_outcome: NeighborOutcome,
    /// `RelaySeenRing` allowance granted when admitting `relay_out` (`N2-1`), so callers can
    /// call [`KestrelNode::rollback_relay_grant`] if the queued relay is cancelled or dropped
    /// before transmitting.
    pub relay_grant: RelayGrant,
    /// True iff `relay_len > 0` and the inbound frame was explicitly directed to our handle
    /// (`inbound hdr.next_hop == our_handle` without `TRANSIT_FALLBACK_FLOOD`, `N2-2`), meaning
    /// we are the sole designated carrier and must not cancel this relay on overheard copies.
    pub relay_directed_to_us: bool,
}

#[derive(Clone, Copy)]
struct OutboundEcho {
    used: bool,
    epoch: u16,
    seq: u32,
    digest8: [u8; 8],
}

impl OutboundEcho {
    const fn empty() -> Self {
        Self {
            used: false,
            epoch: 0,
            seq: 0,
            digest8: [0u8; 8],
        }
    }
}

#[inline]
fn node_ble_mark_now_s(now_ms: u64) -> u32 {
    u32::try_from(now_ms / 1000)
        .unwrap_or(u32::MAX - 1)
        .saturating_add(1)
}

#[derive(Clone, Copy)]
struct ReplaySlot {
    used: bool,
    ble_first_mask: u32,
    ble_first_sec: u32,
    peer_id: [u8; 8],
    window: ReplayWindow,
    last_touch: u32,
}

impl ReplaySlot {
    const fn empty() -> Self {
        Self {
            used: false,
            ble_first_mask: 0,
            ble_first_sec: 0,
            peer_id: [0u8; 8],
            window: ReplayWindow::new(),
            last_touch: 0,
        }
    }
}

#[derive(Clone, Copy)]
struct SkdWatermark {
    used: bool,
    group_idx: u8,
    peer_id: [u8; 8],
    sender_epoch: u16,
    chain_seq: u32,
}

impl SkdWatermark {
    const fn empty() -> Self {
        Self {
            used: false,
            group_idx: 0,
            peer_id: [0u8; 8],
            sender_epoch: 0,
            chain_seq: 0,
        }
    }
}

/// Active LoRa modem timing parameters used for regional duty-cycle airtime accounting (`KST-15`).
#[derive(Debug, Clone, Copy)]
pub struct LoRaAirtimeParams {
    /// Spreading factor (`7..=12`).
    pub sf: u8,
    /// Bandwidth in kHz (`125.0`, `250.0`, `500.0`).
    pub bw_khz: f32,
    /// Coding rate denominator (`5..=8` for `4/5..4/8`).
    pub cr_denom: u8,
    /// Preamble symbol count.
    pub preamble_syms: u16,
}

impl Default for LoRaAirtimeParams {
    fn default() -> Self {
        Self {
            sf: 11,
            bw_khz: 250.0,
            cr_denom: 5,
            preamble_syms: 16,
        }
    }
}

/// Minimum cooldown (ms) between duplicate re-ACK emissions for a direct 0-hop DM (`KA-06`).
const REACK_COOLDOWN_MS: u64 = 1_500;
/// Additional per-hop re-ACK cooldown (ms) for multi-hop DMs (`N2-4`) so an attacker near the
/// receiver cannot burn both `MAX_REACKS` allowances in `~3.1 s` before honest multi-hop retries.
const REACK_PER_HOP_COOLDOWN_MS: u64 = 2_000;
/// Maximum number of additional re-ACKs emitted for a single already-delivered DM (`KA-06`).
const MAX_REACKS: u8 = 2;

const fn reack_cooldown_for_hops(hops_obs: u8) -> u64 {
    let clamped = if hops_obs > LORA_MAX_HOPS {
        LORA_MAX_HOPS
    } else {
        hops_obs
    };
    REACK_COOLDOWN_MS.saturating_add((clamped as u64).saturating_mul(REACK_PER_HOP_COOLDOWN_MS))
}

#[derive(Clone, Copy)]
struct RecentAckEntry {
    used: bool,
    peer_id: [u8; 8],
    epoch: u16,
    seq: u32,
    digest: [u8; 12],
    last_ack_ms: u64,
    reack_count: u8,
    hops_obs: u8,
}

impl RecentAckEntry {
    const fn empty() -> Self {
        Self {
            used: false,
            peer_id: [0u8; 8],
            epoch: 0,
            seq: 0,
            digest: [0u8; 12],
            last_ack_ms: 0,
            reack_count: 0,
            hops_obs: 0,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DmTrafficKind {
    User,
    ControlSkd,
    RecoverySkdReply,
    SosRescue,
    SosRescueInitiator,
}

const _: () = assert!(core::mem::size_of::<DmSessionKind>() == 1);

struct SessionSlot {
    peer_id: [u8; 8],
    active: DmSession,
    /// Per-slot compact pending responder session (`KC-43`, `KA-11`, `KA-51`) — ~312 B, zero
    /// cross-peer eviction, pinned peers immune.
    pending: Option<(PendingDmSession, u64)>,
    created_ms: u64,
    last_activity_ms: u64,
    /// Timestamp of the most recent non-SKD user DM sent or received on a locally-engaged
    /// session (`KC-01`, `KC-97`). Protected for 10 min against group-member and background
    /// recovery handshakes.
    user_dm_activity_ms: u64,
    /// `true` only when the local node initiated the handshake, sent an outbound DM, or
    /// owner-authorized this peer in a shared group (`KC-44`, `KC-97`).
    local_engaged: bool,
    exchanged_dm: bool,
    /// Three-way isolation class (`Private`, victim `OpenRescueResponder`, or rescuer
    /// `OpenRescueInitiator`, `RFC-0003 §6.4`, `DE-01 §2.5`). Kept `#[repr(u8)]` (1 B, 0 B RAM
    /// growth over `bool`). Strictly isolates rescue sessions from private sessions on both RX
    /// dispatch and TX encryption.
    session_kind: DmSessionKind,
    /// Peer's authenticated wire epoch from its most recent handshake (`KC-06`).
    peer_hs_epoch: u16,
    /// Most recent authenticated hop count observed from this peer (`0` = direct link, `KC-03`, `KC-51`).
    last_rx_hops: Option<u8>,
    unacked_failures: u8,
    decrypt_failures: u8,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RelayAuthClass {
    /// Unauthenticated transit frame (opaque DM/ACK/handshake/foreign group): subject to
    /// `opaque_limiter` with known-vs-unknown global split (`N2-3b`, narrowed not closed).
    Opaque,
    /// Locally decrypted insider group frame (`GroupDelivered`): dedicated `group_relay_limiter`
    /// isolated from both unauthenticated opaque floods and self-certifying beacons (`N2-3a`).
    Group,
    /// Locally signature-verified beacon (`BeaconAccepted`): dedicated `beacon_relay_limiter`
    /// (`1/60s` per source, `20/60s` global) isolated from both opaque and group traffic (`N2-3a`).
    Beacon,
}

/// Default observed-peer `KeyStore` capacity (`N2-6 Option B`), decoupled from `MAX_PEERS`.
pub const DEFAULT_MAX_OBSERVED_KEYS: usize = 128;
/// Default per-source `OpaqueRelayLimiter` tracking table capacity (`N2-6 Option B` / `A1`).
///
/// Sized to `48 >= 2 * OPAQUE_RELAY_RFC_DEFAULT_MAX_GLOBAL (40)` because buckets are only created
/// after the global tumbling window passes, so at most `2 * max_global` buckets can be live across
/// a window boundary. Any future D2 governor MUST NOT raise `max_global` above `24` without
/// growing `DEFAULT_MAX_OPAQUE_SOURCES` accordingly.
pub const DEFAULT_MAX_OPAQUE_SOURCES: usize = 48;
/// Default authenticated `NextHopTable` route capacity (`N2-6 Option B`).
pub const DEFAULT_MAX_ROUTES: usize = 64;
/// Global beacon relay cap (`20` frames / `60 s`, `N2-3a`).
pub const BEACON_RELAY_MAX_GLOBAL: u16 = 20;
/// Per-source `group_relay_limiter` tracking table capacity (`N2-3a` / PR #30 follow-up).
///
/// Sized to `40 == 2 * OPAQUE_RELAY_RFC_DEFAULT_MAX_GLOBAL` so at most `2 * max_global` live
/// buckets across a `10 s` tumbling window boundary can never evict an active source early.
pub const DEFAULT_MAX_GROUP_RELAY_SOURCES: usize = 40;
/// Per-source `beacon_relay_limiter` tracking table capacity (`N2-3a` / PR #30 follow-up).
///
/// Sized to `40 == 2 * BEACON_RELAY_MAX_GLOBAL` so at most `2 * max_global` live buckets across a
/// `60 s` tumbling window boundary can never evict an active source early.
pub const DEFAULT_MAX_BEACON_RELAY_SOURCES: usize = 40;
/// Number of `KestrelNode::sessions` slots reserved exclusively for pinned peers.
pub const PINNED_SESSION_RESERVE: usize = 2;
/// Maximum simultaneous `sos_protected_peers` (active post-SOS rescue responders).
pub const SOS_PROTECTED_PEER_CAP: usize = 2;

const _: () =
    assert!(DEFAULT_MAX_OPAQUE_SOURCES >= 2 * (OPAQUE_RELAY_RFC_DEFAULT_MAX_GLOBAL as usize));
const _: () =
    assert!(DEFAULT_MAX_GROUP_RELAY_SOURCES >= 2 * (OPAQUE_RELAY_RFC_DEFAULT_MAX_GLOBAL as usize));
const _: () = assert!(DEFAULT_MAX_BEACON_RELAY_SOURCES >= 2 * (BEACON_RELAY_MAX_GLOBAL as usize));
const _: () = assert!(
    8usize.saturating_sub(PINNED_SESSION_RESERVE)
        >= SOS_PROTECTED_PEER_CAP + kestrel_core::routing::MAX_HELD_DMS_TOTAL
);

/// Unified zero-heap Kestrel mesh node state machine.
#[allow(clippy::struct_excessive_bools)]
pub struct KestrelNode<
    const MAX_PEERS: usize,
    const MAX_SESSIONS: usize,
    const MAX_GROUPS: usize,
    const MAX_OBSERVED: usize = DEFAULT_MAX_OBSERVED_KEYS,
    const MAX_OPAQUE: usize = DEFAULT_MAX_OPAQUE_SOURCES,
    const MAX_ROUTES: usize = DEFAULT_MAX_ROUTES,
> {
    identity: NodeIdentity,
    role: NodeRole,
    epoch: u16,
    next_seq: u32,
    local_max_hops: u8,
    bridge_uplink_enabled: bool,
    keystore: KeyStore<MAX_PEERS, MAX_OBSERVED>,
    replay: [ReplaySlot; REPLAY_TABLE_CAP],
    replay_clock: u32,
    replay_dirty: bool,
    group_replay_dirty: bool,
    replay_commits_since_save: u32,
    groups_dirty: bool,
    groups_advances_since_save: u32,
    keystore_dirty: bool,
    ka25_gate: Ka25Gate,
    new_peer_relays_in_window: u8,
    relay_ring: RelaySeenRing<128>,
    last_hop_evidence: LastHopEvidence<DEFAULT_LAST_HOP_EVIDENCE_CAP>,
    neighbors: NeighborTable<MAX_NEIGHBORS>,
    neighbor_tombstones: WatermarkStore<MAX_WATERMARK_TOMBSTONES>,
    next_hops: NextHopTable<MAX_ROUTES>,
    reliable_dm: ReliableDmQueue<MAX_LOCAL_PENDING_DM>,
    recently_acked: [RecentAckEntry; MAX_PEERS],
    recent_ack_cursor: usize,
    opaque_limiter: OpaqueRelayLimiter<MAX_OPAQUE>,
    group_relay_limiter: OpaqueRelayLimiter<DEFAULT_MAX_GROUP_RELAY_SOURCES>,
    beacon_relay_limiter: OpaqueRelayLimiter<DEFAULT_MAX_BEACON_RELAY_SOURCES>,
    hs_limiter: HandshakeAdmissionLimiter<MAX_PEERS>,
    outbound: [OutboundEcho; 32],
    outbound_cursor: usize,
    sessions: [Option<SessionSlot>; MAX_SESSIONS],
    groups: [Option<GroupChannel<MAX_PEERS>>; MAX_GROUPS],
    skd_watermarks: [SkdWatermark; MAX_PEERS],
    revoked_group_members: [Option<(u8, [u8; 8])>; MAX_PEERS],
    airtime_params: LoRaAirtimeParams,
    duty_cycle: DutyCycleTracker,
    channel_occupancy: ChannelOccupancyMeter,
    last_duty_tick_ms: Option<u64>,
    defer_tx_accounting: bool,
    lora_tx_enabled: bool,
    last_promoted_peer: Option<[u8; 8]>,
    /// 2-slot FIFO of evicted/reclaimed heartbeat-held `Private` DM peers `(peer_id, session_evict)`
    /// (`R-07 Part 1 v4b Q1` rescue reclaim + Round 3 Tier-4 session-table eviction), drained via
    /// [`Self::take_next_held_dm_eviction`] / [`Self::take_last_reclaimed_held_dm_peer`].
    reclaimed_held_dm_peers: [Option<([u8; 8], bool)>; 2],
    /// Count of older held-DM eviction notices overwritten in the 2-slot FIFO before draining.
    reclaimed_held_dm_drops: u32,
    /// Optional caller-supplied protected peer IDs (e.g., active post-SOS rescue responders)
    /// shielded from `KeyStore` `Observed` LRU eviction, `NeighborTable` eviction, and DM session
    /// eviction/idle reaping (`F-05`, zero coupling to `open_sos`).
    sos_protected_peers: [Option<[u8; 8]>; SOS_PROTECTED_PEER_CAP],
    /// Optional unlinkable `open_src_id` for RFC-0003 §6.4 (`R-01`) `open_x25519` rescue DM
    /// dispatch (`dst_tag == open_src_id[0..4]` routes strictly to `is_open_rescue == true` slots).
    open_src_id: Option<[u8; 8]>,
    /// Unlinkable `open_epoch` paired with `open_src_id` so rescue unicast headers (`Msg2`,
    /// `DM_DATA`, `ACK_RECEIPT`) NEVER leak private `self.epoch` or `self.next_seq`.
    open_epoch: u16,
    /// Strictly monotonic unicast sequence counter for `open_src_id` rescue frames under
    /// `open_epoch` (completely independent of private `self.next_seq`).
    open_rescue_seq: u32,
    security_counters: SecurityCounters,
    #[cfg(test)]
    ack_route_effect_calls: u32,
    #[cfg(test)]
    beacon_verify_calls: u32,
    #[cfg(test)]
    ka25_test_override: Option<(u16, u32)>,
}

impl<
        const MAX_PEERS: usize,
        const MAX_SESSIONS: usize,
        const MAX_GROUPS: usize,
        const MAX_OBSERVED: usize,
        const MAX_OPAQUE: usize,
        const MAX_ROUTES: usize,
    > KestrelNode<MAX_PEERS, MAX_SESSIONS, MAX_GROUPS, MAX_OBSERVED, MAX_OPAQUE, MAX_ROUTES>
{
    /// Create a node with an explicit initial `epoch` (must be `>= 1`).
    pub fn new(
        identity: NodeIdentity,
        role: NodeRole,
        epoch: u16,
        max_hourly_duty_permille: u32,
    ) -> Result<Self, NodeError> {
        Self::new_with_boot_secret(identity, role, epoch, max_hourly_duty_permille, None)
    }

    /// Create a node with an explicit initial `epoch` (`>= 1`) and an optional per-boot 32-byte
    /// hardware TRNG secret for Draft 3.4 `A7` keyed-phase / pacing and `NeighborTable` reservoir
    /// sampling (mixed via domain-separated keyed BLAKE2s; never logged or exposed; zeroized on drop).
    pub fn new_with_boot_secret(
        identity: NodeIdentity,
        role: NodeRole,
        epoch: u16,
        max_hourly_duty_permille: u32,
        boot_trng_secret: Option<[u8; 32]>,
    ) -> Result<Self, NodeError> {
        if epoch == 0 {
            return Err(NodeError::CounterExhausted);
        }
        Ok(Self::new_clamped_with_boot_secret(
            identity,
            role,
            epoch,
            max_hourly_duty_permille,
            boot_trng_secret,
        ))
    }

    /// Create a node with `epoch` clamped to `>= 1` using inline `const` table initializers so
    /// embedded targets write `KestrelNode` straight into the caller's static task pool without
    /// materializing a `~37 KiB` stack temporary.
    #[allow(clippy::inline_always)]
    #[inline(always)]
    #[must_use]
    pub fn new_clamped(
        identity: NodeIdentity,
        role: NodeRole,
        epoch: u16,
        max_hourly_duty_permille: u32,
    ) -> Self {
        Self::new_clamped_with_boot_secret(identity, role, epoch, max_hourly_duty_permille, None)
    }

    /// Like [`Self::new_clamped`], mixing a per-boot 32-byte hardware TRNG secret into the
    /// domain-separated `A7` KA-25 keyed-phase/pacing secret and `NeighborTable` reservoir key.
    ///
    /// Both derived secrets live strictly inline inside `KestrelNode` in internal SRAM (never
    /// PSRAM), are zeroized on drop, and are never logged or exposed via any accessor.
    #[allow(clippy::inline_always)]
    #[inline(always)]
    #[must_use]
    pub fn new_clamped_with_boot_secret(
        identity: NodeIdentity,
        role: NodeRole,
        epoch: u16,
        max_hourly_duty_permille: u32,
        mut boot_trng_secret: Option<[u8; 32]>,
    ) -> Self {
        const {
            assert!(MAX_SESSIONS >= 2, "KestrelNode requires MAX_SESSIONS >= 2");
        }
        let clamped_epoch = if epoch == 0 { 1 } else { epoch };
        let mut id_res_key =
            identity.derive_boot_domain_key(b"kestrel-v1-neighbor-reservoir", clamped_epoch);
        let mut id_ka25_key =
            identity.derive_boot_domain_key(b"kestrel-v1-ka25-boot", clamped_epoch);
        let (mut reservoir_key, mut ka25_secret) = if let Some(ref trng) = boot_trng_secret {
            let ep_le = clamped_epoch.to_le_bytes();
            let res = hkdf_expand_32(
                trng,
                &[b"kestrel-v1-neighbor-reservoir-trng", &ep_le, &id_res_key],
            );
            let ka25 = hkdf_expand_32(trng, &[b"kestrel-v1-ka25-trng", &ep_le, &id_ka25_key]);
            (res, ka25)
        } else {
            (id_res_key, id_ka25_key)
        };
        if let Some(ref mut trng) = boot_trng_secret {
            trng.zeroize();
        }
        id_res_key.zeroize();
        id_ka25_key.zeroize();

        let mut node = Self {
            identity,
            role,
            epoch: clamped_epoch,
            next_seq: 1,
            local_max_hops: 3,
            bridge_uplink_enabled: false,
            keystore: const { KeyStore::new() },
            replay: const { [ReplaySlot::empty(); REPLAY_TABLE_CAP] },
            replay_clock: 0,
            replay_dirty: false,
            group_replay_dirty: false,
            replay_commits_since_save: 0,
            groups_dirty: false,
            groups_advances_since_save: 0,
            keystore_dirty: false,
            ka25_gate: Ka25Gate::new(ka25_secret),
            new_peer_relays_in_window: 0,
            // All-zero `const` initializers lower to `memset(0)` (zero `.rodata` flash bloat and
            // zero stack inflation), with non-zero window/cap scalars applied right below.
            relay_ring: const { RelaySeenRing::new(0) },
            last_hop_evidence: const { LastHopEvidence::new() },
            neighbors: const { NeighborTable::new_with_windows(0, 0) },
            neighbor_tombstones: const { WatermarkStore::new() },
            next_hops: const { NextHopTable::new(0) },
            reliable_dm: const { ReliableDmQueue::new() },
            recently_acked: const { [RecentAckEntry::empty(); MAX_PEERS] },
            recent_ack_cursor: 0,
            opaque_limiter: const { OpaqueRelayLimiter::new(0, 0, 0) },
            group_relay_limiter: const { OpaqueRelayLimiter::new(0, 0, 0) },
            beacon_relay_limiter: const { OpaqueRelayLimiter::new(0, 0, 0) },
            hs_limiter: const { HandshakeAdmissionLimiter::new_zeroed() },
            outbound: const { [OutboundEcho::empty(); 32] },
            outbound_cursor: 0,
            sessions: const { [const { None }; MAX_SESSIONS] },
            groups: const { [const { None }; MAX_GROUPS] },
            skd_watermarks: const { [SkdWatermark::empty(); MAX_PEERS] },
            revoked_group_members: const { [None; MAX_PEERS] },
            airtime_params: LoRaAirtimeParams::default(),
            duty_cycle: DutyCycleTracker::new(max_hourly_duty_permille, 70),
            channel_occupancy: ChannelOccupancyMeter::new(),
            last_duty_tick_ms: Some(0),
            defer_tx_accounting: false,
            lora_tx_enabled: true,
            last_promoted_peer: None,
            reclaimed_held_dm_peers: [None; 2],
            reclaimed_held_dm_drops: 0,
            sos_protected_peers: [None; SOS_PROTECTED_PEER_CAP],
            open_src_id: None,
            open_epoch: 1,
            open_rescue_seq: 0,
            security_counters: SecurityCounters::default(),
            #[cfg(test)]
            ack_route_effect_calls: 0,
            #[cfg(test)]
            beacon_verify_calls: 0,
            #[cfg(test)]
            ka25_test_override: None,
        };
        node.relay_ring.set_ttl_ms(600_000);
        node.neighbors
            .set_windows_ms(NEIGHBOR_FRESH_MS, NEIGHBOR_ROUTE_TTL_MS);
        node.next_hops.set_ttl_ms(ROUTE_TTL_MS);
        node.opaque_limiter.configure_rfc_default();
        node.group_relay_limiter.configure_rfc_default();
        node.beacon_relay_limiter
            .configure(60_000, 1, BEACON_RELAY_MAX_GLOBAL);
        node.hs_limiter.configure_rfc_default();
        node.neighbors.set_reservoir_key(reservoir_key);
        reservoir_key.zeroize();
        ka25_secret.zeroize();
        node
    }
}

// Compile-time KA-51 / KC-19 / M3 / RFC-0001 unified A1 RAM tripwires enforced on EVERY target
// (host + ARM/Xtensa/RISC-V): 41 / 52 / 99 KiB, alongside per-component asserts on
// `NeighborTable<128>` (`<= 3,200 B`), `WatermarkStore<128>` (`<= 2,064 B`), and
// `LastHopEvidence<64>` (`== 768 B`).
const _: () = assert!(core::mem::size_of::<KestrelNode<16, 8, 2, 16, 16, 16>>() <= 41 * 1024);
const _: () = assert!(core::mem::size_of::<KestrelNode<16, 8, 2>>() <= 52 * 1024);
const _: () = assert!(core::mem::size_of::<KestrelNode<64, 16, 4>>() <= 99 * 1024);

impl<
        const MAX_PEERS: usize,
        const MAX_SESSIONS: usize,
        const MAX_GROUPS: usize,
        const MAX_OBSERVED: usize,
        const MAX_OPAQUE: usize,
        const MAX_ROUTES: usize,
    > KestrelNode<MAX_PEERS, MAX_SESSIONS, MAX_GROUPS, MAX_OBSERVED, MAX_OPAQUE, MAX_ROUTES>
{
    /// Return immutable security and reliability telemetry counters (`KA-53`).
    #[must_use]
    pub const fn security_counters(&self) -> &SecurityCounters {
        &self.security_counters
    }

    /// Return the established LoRa neighbor count (`O1` / `G3`), or `None` during post-boot
    /// warm-up (`now_ms < NEIGHBOR_WARMUP_MS`) so consumers never mistake boot for a sparse mesh.
    #[must_use]
    pub fn lora_neighbor_count(&self, now_ms: u64) -> Option<usize> {
        self.neighbors.lora_neighbor_count(now_ms)
    }

    /// Diagnostic/test-only raw established LoRa neighbor count (`< 30 min`, `Draft 3.2 E3`)
    /// without boot warm-up. Density and governor consumers MUST use [`Self::lora_neighbor_count`].
    #[must_use]
    pub fn established_lora_neighbor_count(&self, now_ms: u64) -> usize {
        self.neighbors.established_count(now_ms)
    }

    /// Immutable access to the verified 1-hop LoRa neighbor table (`Draft 3.1`).
    #[must_use]
    pub const fn neighbor_table(&self) -> &NeighborTable<MAX_NEIGHBORS> {
        &self.neighbors
    }

    /// Immutable access to the departed-neighbor watermark tombstone store (`Draft 3.1 A3`).
    #[must_use]
    pub const fn neighbor_tombstones(&self) -> &WatermarkStore<MAX_WATERMARK_TOMBSTONES> {
        &self.neighbor_tombstones
    }

    /// Read-only observability access to the `Draft 3.4 A7` KA-25 gate counters and slot state
    /// (secret key is never exposed or logged).
    #[must_use]
    pub const fn ka25_gate(&self) -> &Ka25Gate {
        &self.ka25_gate
    }

    /// Test-only counter of `verify_beacon` invocations (used to verify zero-verify equal-seq
    /// replay rejection after A2 LoRa confirmation).
    #[cfg(test)]
    #[must_use]
    pub const fn beacon_verify_calls(&self) -> u32 {
        self.beacon_verify_calls
    }

    /// Increment the handshake error counter from firmware handshake handlers (`KA-53`).
    pub fn record_handshake_error(&mut self) {
        self.security_counters.handshake_errors =
            self.security_counters.handshake_errors.saturating_add(1);
    }

    /// Increment the rate-limit drop counter (`KA-53`).
    pub fn record_rate_limit_drop(&mut self) {
        self.security_counters.rate_limit_drops =
            self.security_counters.rate_limit_drops.saturating_add(1);
    }

    /// Increment the unauthorized-member drop counter when a forbidden control payload (`Admin`,
    /// `GatewayEnvelope`, `SenderKeyDist`, or `SenderKeyReq`) arrives on an isolated rescue DM
    /// session (`DE-01 §2.5`, 0 B RAM growth by reusing `SecurityCounters::unauthorized_members`).
    pub fn record_rescue_isolation_drop(&mut self) {
        self.security_counters.unauthorized_members = self
            .security_counters
            .unauthorized_members
            .saturating_add(1);
    }

    /// Returns `true` when authenticated replay state has dirty updates ready to persist (`KA-22`).
    #[must_use]
    pub const fn replay_needs_persist(&self) -> bool {
        self.replay_dirty
    }

    /// Returns `true` when verified allow-listed group RX dirtied replay state (`KA-22`).
    #[must_use]
    pub const fn group_replay_needs_persist(&self) -> bool {
        self.group_replay_dirty
    }

    /// Returns `true` when authenticated replay commits crossed the stride threshold (`KA-22`).
    #[must_use]
    pub const fn replay_crossed_stride(&self) -> bool {
        self.replay_commits_since_save >= REPLAY_PERSIST_STRIDE
    }

    /// Mark replay state clean after persisting to flash (`KA-22`).
    pub fn clear_replay_dirty(&mut self) {
        self.replay_dirty = false;
        self.group_replay_dirty = false;
        self.replay_commits_since_save = 0;
    }

    /// Returns `true` when Mode A sender chains or Mode B group state has unpersisted advances (`KA-10`, `KC-16`).
    #[must_use]
    pub const fn groups_needs_persist(&self) -> bool {
        self.groups_dirty
    }

    /// Returns `true` when Mode A chain advances reached the persistence stride (`< 32`, `KA-10`).
    #[must_use]
    pub const fn groups_crossed_stride(&self) -> bool {
        self.groups_advances_since_save >= GROUP_CHAIN_PERSIST_STRIDE
    }

    /// Mark group state dirty for debounced persistence (`KC-16`).
    pub fn mark_groups_dirty(&mut self) {
        self.groups_dirty = true;
    }

    /// Mark group state clean after persisting `groups.bin` to flash (`KA-10`).
    pub fn clear_groups_dirty(&mut self) {
        self.groups_dirty = false;
        self.groups_advances_since_save = 0;
    }

    /// Returns `true` when protected peer keys (pinned, allowlisted group, or DM) need persisting (`KC-09`).
    #[must_use]
    pub const fn keystore_needs_persist(&self) -> bool {
        self.keystore_dirty
    }

    /// Mark protected peer keystore clean after persisting `peers.bin` (`KC-09`).
    pub fn clear_keystore_dirty(&mut self) {
        self.keystore_dirty = false;
    }

    /// Advance time-driven node maintenance from the monotonic clock (`KA-01`, `KA-09`, `KA-11`, `KA-12`).
    ///
    /// Rolls `DutyCycleTracker` minute buckets forward for every elapsed 60 s interval,
    /// expires skipped DM keys older than 15 minutes, expires unconfirmed pending responder
    /// sessions after 2 minutes, and reaps idle unpinned DM sessions after 1 hour.
    pub fn tick(&mut self, now_ms: u64) {
        if let Some(prev) = self.last_duty_tick_ms {
            let elapsed = now_ms.saturating_sub(prev);
            if elapsed >= 60_000 {
                let mins = elapsed / 60_000;
                let advance = mins.min(60);
                for _ in 0..advance {
                    self.duty_cycle.advance_minute();
                }
                self.last_duty_tick_ms = Some(prev.saturating_add(mins.saturating_mul(60_000)));
            }
        } else {
            self.last_duty_tick_ms = Some(now_ms);
        }

        // Expire skipped DM keys and reap idle unpinned sessions (`KA-09`, `KA-12`, `KC-48`).
        // KC-02 / KC-48: Never drop a fresh pending responder session when the OLD active session
        // hits the 1-hour idle TTL — promote the fresh pending session instead, and only reap the
        // slot when BOTH active and pending are idle >= 1 hour.
        let mut reaped_peers: [([u8; 8], DmSessionKind); MAX_SESSIONS] =
            [([0u8; 8], DmSessionKind::Private); MAX_SESSIONS];
        let mut reaped_len = 0usize;
        for slot in &mut self.sessions {
            let mut drop_slot = false;
            if let Some(st) = slot.as_mut() {
                st.active.expire_skipped_keys(now_ms, SKIPPED_KEY_TTL_MS);
                let pinned = self.keystore.get(&st.peer_id).is_some_and(|r| r.pinned);
                let sos_protected = self.sos_protected_peers.contains(&Some(st.peer_id));
                let has_held_dm = st.session_kind == DmSessionKind::Private
                    && self.reliable_dm.has_held_or_deferred_for(&st.peer_id);
                if !pinned
                    && !sos_protected
                    && !has_held_dm
                    && st.last_activity_ms > 0
                    && now_ms.saturating_sub(st.last_activity_ms) >= IDLE_UNPINNED_SESSION_TTL_MS
                {
                    let fresh_pending = st.pending.as_ref().is_some_and(|(_, pts)| {
                        *pts > 0 && now_ms.saturating_sub(*pts) < IDLE_UNPINNED_SESSION_TTL_MS
                    });
                    if fresh_pending {
                        if let Some((pend, pts)) = st.pending.take() {
                            st.active = pend.to_dm_session();
                            st.created_ms = pts;
                            st.last_activity_ms = pts;
                            st.user_dm_activity_ms = 0;
                            st.exchanged_dm = false;
                            st.unacked_failures = 0;
                            st.decrypt_failures = 0;
                            if let Some(dst) = reaped_peers.get_mut(reaped_len) {
                                *dst = (st.peer_id, st.session_kind);
                                reaped_len += 1;
                            }
                        }
                    } else {
                        drop_slot = true;
                    }
                }
            }
            if drop_slot {
                if let Some(st) = slot.take() {
                    if let Some(dst) = reaped_peers.get_mut(reaped_len) {
                        *dst = (st.peer_id, st.session_kind);
                        reaped_len += 1;
                    }
                }
            }
        }
        for &(pid, kind) in reaped_peers.get(..reaped_len).unwrap_or(&[]) {
            self.reliable_dm.purge_peer_session_kind(&pid, kind);
        }
    }

    /// Configure whether TX airtime is recorded lazily at actual radio TX-done (`true`)
    /// instead of speculatively at frame-build time (`false`, default for standalone node tests).
    ///
    /// When enabled, frame builders still verify the budget before allocating sequence numbers,
    /// and the caller MUST invoke [`Self::record_tx_airtime`] on every completed RF TX (`KA-41`).
    pub fn set_defer_tx_accounting(&mut self, defer: bool) {
        self.defer_tx_accounting = defer;
    }

    /// Check whether a frame of `frame_len` bytes fits within the current regional duty budget
    /// and LoRa RF TX gate (`RFC-0004 §4.0`).
    #[must_use]
    pub fn can_transmit_airtime(&self, frame_len: usize, is_local: bool) -> bool {
        if !self.lora_tx_enabled {
            return false;
        }
        let airtime = self.estimate_airtime_ms(frame_len);
        self.duty_cycle.can_transmit(airtime, is_local)
    }

    /// Check whether a background SKD recovery frame fits within BOTH recovery's own rolling 50%
    /// duty sub-budget AND the node's overall hourly duty budget.
    #[must_use]
    /// Check whether a background recovery frame (`SKD_REQ` or recovery `DM_HS_MSG1`) fits
    /// within recovery's dedicated rolling `<= 50%` sub-budget AND overall `<= 90%` (preserving
    /// `>= 10%` reserve for owner texts/beacons).
    pub fn can_transmit_recovery_airtime(&self, frame_len: usize) -> bool {
        let airtime = self.estimate_airtime_ms(frame_len);
        self.duty_cycle.can_transmit_recovery(airtime, 50)
    }

    /// Check whether a `SenderKeyReq` reply (or its reliable retry) fits within responder
    /// replies' `<= 35%` sub-cap, total recovery `<= 50%`, AND overall `<= 75%` (leaving
    /// `>= 15%` own-recovery headroom up to `90%` against relays + replies and `>= 10%`
    /// headroom for `TxClass::Local`).
    #[must_use]
    pub fn can_transmit_recovery_reply_airtime(&self, frame_len: usize) -> bool {
        let airtime = self.estimate_airtime_ms(frame_len);
        self.duty_cycle.can_transmit_recovery_reply(airtime, 35, 50)
    }

    /// Estimated LoRa airtime (ms) for a frame of `frame_len` bytes under the active modem config.
    #[must_use]
    pub fn lora_airtime_ms(&self, frame_len: usize) -> u32 {
        self.estimate_airtime_ms(frame_len)
    }

    /// Per-requester sliding 3,600 s `SenderKeyReq` reply airtime cap (`1/3` of the `35%` reply
    /// sub-cap = `4,200 ms` on EU 1%) — reliable replies may cross once by at most one in-flight
    /// copy (`<= cap + 1 frame`, `4,265 ms` on EU 1%) so honest two-group and repeat post-outage
    /// recovery complete promptly while bounding any single insider across groups.
    #[must_use]
    pub fn recovery_reply_peer_cap_ms(&self) -> u32 {
        ((u64::from(self.duty_cycle.max_hourly_ms()) * 35 / 100) / 3) as u32
    }

    /// Record completed RF TX airtime for a frame of `frame_len` bytes (`KA-01`, `KA-41`).
    pub fn record_tx_airtime(&mut self, frame_len: usize) {
        let airtime = self.estimate_airtime_ms(frame_len);
        self.duty_cycle.record_tx(airtime);
    }

    fn mark_ble_first_replay_pending(
        &mut self,
        peer_id: [u8; 8],
        epoch: u16,
        seq: u32,
        now_ms: u64,
    ) {
        let cur_sec = node_ble_mark_now_s(now_ms);
        for slot in &mut self.replay {
            if slot.used && slot.peer_id == peer_id {
                let (max_ep, max_seq, _) = slot.window.raw_parts();
                if max_ep == epoch && seq <= max_seq {
                    if slot.ble_first_sec != 0
                        && cur_sec.saturating_sub(slot.ble_first_sec)
                            >= BLE_FIRST_RELAY_MARK_TTL_SECS
                    {
                        slot.ble_first_mask = 0;
                    }
                    let diff = max_seq - seq;
                    if diff < 32 {
                        slot.ble_first_mask |= 1u32 << diff;
                        slot.ble_first_sec = cur_sec;
                    }
                }
                return;
            }
        }
    }

    fn has_ble_first_replay_pending(
        &self,
        peer_id: [u8; 8],
        epoch: u16,
        seq: u32,
        now_ms: u64,
    ) -> bool {
        let cur_sec = node_ble_mark_now_s(now_ms);
        for slot in &self.replay {
            if slot.used && slot.peer_id == peer_id {
                if slot.ble_first_sec == 0
                    || cur_sec.saturating_sub(slot.ble_first_sec) >= BLE_FIRST_RELAY_MARK_TTL_SECS
                {
                    return false;
                }
                let (max_ep, max_seq, _) = slot.window.raw_parts();
                if max_ep == epoch && seq <= max_seq {
                    let diff = max_seq - seq;
                    return diff < 32 && (slot.ble_first_mask & (1u32 << diff)) != 0;
                }
                return false;
            }
        }
        false
    }

    fn take_ble_first_replay_pending(
        &mut self,
        peer_id: [u8; 8],
        epoch: u16,
        seq: u32,
        now_ms: u64,
    ) -> bool {
        let cur_sec = node_ble_mark_now_s(now_ms);
        for slot in &mut self.replay {
            if slot.used && slot.peer_id == peer_id {
                if slot.ble_first_sec == 0
                    || cur_sec.saturating_sub(slot.ble_first_sec) >= BLE_FIRST_RELAY_MARK_TTL_SECS
                {
                    slot.ble_first_mask = 0;
                    slot.ble_first_sec = 0;
                    return false;
                }
                let (max_ep, max_seq, _) = slot.window.raw_parts();
                if max_ep == epoch && seq <= max_seq {
                    let diff = max_seq - seq;
                    if diff < 32 {
                        let bit = 1u32 << diff;
                        if (slot.ble_first_mask & bit) != 0 {
                            slot.ble_first_mask &= !bit;
                            if slot.ble_first_mask == 0 {
                                slot.ble_first_sec = 0;
                            }
                            return true;
                        }
                    }
                }
                return false;
            }
        }
        false
    }

    /// Check whether a BLE->LoRa bridged frame of `frame_len` bytes fits within BOTH the
    /// dedicated 20% BLE bridge sub-budget and the overall 70% non-local relay ceiling (`RFC-0006 §2.3.4`),
    /// AND the LoRa RF TX gate (`RFC-0004 §4.0`).
    #[must_use]
    pub fn can_transmit_ble_bridge_airtime(&self, frame_len: usize) -> bool {
        if !self.lora_tx_enabled {
            return false;
        }
        let airtime = self.estimate_airtime_ms(frame_len);
        self.duty_cycle.can_transmit_ble_bridge(airtime)
    }

    /// Record completed BLE->LoRa bridged RF TX airtime into both the overall rolling window
    /// and the dedicated bridge sub-budget window (`RFC-0006 §2.3.4`).
    pub fn record_ble_bridge_tx_airtime(&mut self, frame_len: usize) {
        let airtime = self.estimate_airtime_ms(frame_len);
        self.duty_cycle.record_ble_bridge_tx(airtime);
    }

    /// Return `(used_ms, cap_ms)` for the rolling 60-minute BLE->LoRa bridge sub-budget.
    #[must_use]
    pub fn ble_bridge_budget_ms(&self) -> (u32, u32) {
        (
            self.duty_cycle.total_bridge_tx_ms(),
            self.duty_cycle.bridge_budget_ms(),
        )
    }

    /// Return `(total_tx_ms, relay_cap_ms, max_hourly_ms)` for the rolling 60-minute LoRa budget.
    #[must_use]
    pub fn lora_duty_budget_ms(&self) -> (u32, u32, u32) {
        (
            self.duty_cycle.total_tx_ms(),
            self.duty_cycle.relay_budget_ms(),
            self.duty_cycle.max_hourly_ms(),
        )
    }

    /// Admit and rewrite a cryptographically verified BLE peer's 0-hop frame for BLE->LoRa
    /// bridging under the dedicated 20% bridge sub-budget, `OpaqueRateLimiter`, and `RelaySeenRing`.
    pub fn build_ble_bridge_lora_relay(
        &mut self,
        raw: &[u8],
        now_ms: u64,
        relay_out: &mut [u8],
    ) -> (usize, Option<SlotWindow>) {
        if !self.lora_tx_enabled || self.role == NodeRole::Leaf || raw.len() > LORA_MAX_FRAME_LEN {
            return (0, None);
        }
        let Ok(hdr) = FrameHeader::decode(raw, LORA_MAX_FRAME_LEN) else {
            return (0, None);
        };
        if hdr.hop_limit == 0
            || hdr.src_id == *self.identity.node_id()
            || hdr.frame_type == FrameType::LinkControl
            || hdr.frame_type == FrameType::Open
        {
            return (0, None);
        }
        if self.relay_ring.would_suppress(raw, now_ms) {
            return (0, None);
        }
        if !self.opaque_limiter.allow(hdr.src_id, now_ms) {
            self.security_counters.rate_limit_drops =
                self.security_counters.rate_limit_drops.saturating_add(1);
            return (0, None);
        }
        if !self.relay_ring.evaluate_relay(raw, now_ms) {
            return (0, None);
        }
        let airtime = self.estimate_airtime_ms(raw.len());
        if !self.duty_cycle.can_transmit_ble_bridge(airtime) {
            self.security_counters.duty_cycle_refusals =
                self.security_counters.duty_cycle_refusals.saturating_add(1);
            return (0, None);
        }
        let Some(dst) = relay_out.get_mut(..raw.len()) else {
            return (0, None);
        };
        dst.copy_from_slice(raw);
        let our_handle = node_handle(self.identity.node_id());
        if let Some(h) = dst.first_mut() {
            *h = hdr.hop_limit.saturating_sub(1);
        }
        let handle_le = our_handle.to_le_bytes();
        if let Some(r) = dst.get_mut(4..6) {
            r.copy_from_slice(&handle_le);
        }
        if !self.defer_tx_accounting {
            self.duty_cycle.record_ble_bridge_tx(airtime);
        }
        (raw.len(), csma_rebroadcast_window(self.role, 0.0))
    }

    /// Record completed RF TX airtime for an own recovery frame (`SKD_REQ` or recovery handshake)
    /// in recovery's dedicated rolling hourly counter.
    pub fn record_recovery_tx_airtime(&mut self, frame_len: usize) {
        let airtime = self.estimate_airtime_ms(frame_len);
        self.duty_cycle.record_recovery_tx(airtime);
    }

    /// Record completed RF TX airtime for a `SenderKeyReq` reply (or its reliable retry) in both
    /// the reply sub-counter (`<= 35%`) and total recovery counter (`<= 50%`).
    pub fn record_recovery_reply_tx_airtime(&mut self, frame_len: usize) {
        let airtime = self.estimate_airtime_ms(frame_len);
        self.duty_cycle.record_recovery_reply_tx(airtime);
    }

    /// Current rolling 60-minute `SenderKeyReq` reply airtime (ms).
    #[must_use]
    pub fn recovery_reply_tx_airtime_ms(&self) -> u32 {
        self.duty_cycle.recovery_reply_tx_ms()
    }

    /// Return recovery's own rolling 60-minute TX airtime in milliseconds.
    #[must_use]
    pub fn recovery_tx_airtime_ms(&self) -> u32 {
        self.duty_cycle.recovery_tx_ms()
    }

    /// Configure active LoRa modem parameters for accurate regional duty-cycle airtime (`KST-15`).
    pub fn set_lora_airtime_params(&mut self, params: LoRaAirtimeParams) {
        self.airtime_params = params;
    }

    /// Update the regional hourly TX duty-cycle limit in permille without resetting the
    /// accumulated rolling 60-minute airtime (`KA-40`, `KC-12`).
    pub fn set_duty_cycle_limit(&mut self, max_hourly_duty_permille: u32) {
        self.duty_cycle.set_limit(max_hourly_duty_permille, 70);
    }

    /// Enable or disable LoRa RF frame origination, relaying, and LoRa ACKs inside `KestrelNode`
    /// (`RFC-0004 §4.0` Receive-Only gate). When `false`, every LoRa (`via_ble == false`) builder
    /// refuses with `DutyCycleExceeded` and LoRa relays/ACKs are suppressed, while BLE
    /// (`via_ble == true` / `consumes_rf_duty_cycle == false`) continues operating normally.
    pub fn set_lora_tx_enabled(&mut self, enabled: bool) {
        self.lora_tx_enabled = enabled;
    }

    /// Returns `true` when LoRa RF TX origination and relaying are enabled on this node.
    #[must_use]
    pub const fn lora_tx_enabled(&self) -> bool {
        self.lora_tx_enabled
    }

    /// Authorize (or re-authorize) `peer_id` as a member of `group_idx` (`KA-33`, `KC-100`).
    ///
    /// Clears any prior revocation tombstone for `(group_idx, peer_id)` and clears stale
    /// SKD watermarks when no sender chain is installed so a removed-then-re-added member can
    /// immediately redistribute its current sender key and be read again.
    pub fn allow_group_member(
        &mut self,
        group_idx: usize,
        peer_id: [u8; 8],
    ) -> Result<(), NodeError> {
        const {
            assert!(MAX_GROUPS <= (u8::MAX as usize) + 1);
        }
        let has_chain = {
            let grp = self
                .groups
                .get_mut(group_idx)
                .and_then(Option::as_mut)
                .ok_or(NodeError::NotFound)?;
            grp.allow_member(peer_id).map_err(NodeError::Crypto)?;
            grp.has_sender_chain(peer_id)
        };
        let g_u8 = group_idx.min(usize::from(u8::MAX)) as u8;
        for slot in &mut self.revoked_group_members {
            if *slot == Some((g_u8, peer_id)) {
                *slot = None;
            }
        }
        if !has_chain {
            for w in &mut self.skd_watermarks {
                if w.used && w.group_idx == g_u8 && w.peer_id == peer_id {
                    w.used = false;
                }
            }
        }
        self.groups_dirty = true;
        Ok(())
    }

    /// Explicitly revoke a member from `group_idx` so its allowlist entry and sender chain are
    /// immediately removed and future `SenderKeyDist` DMs cannot re-inject sender chains (`KST-14`, `KA-33`).
    pub fn revoke_group_member(
        &mut self,
        group_idx: usize,
        peer_id: [u8; 8],
    ) -> Result<(), NodeError> {
        const {
            assert!(MAX_GROUPS <= (u8::MAX as usize) + 1);
        }
        if let Some(Some(grp)) = self.groups.get_mut(group_idx) {
            grp.revoke_member(peer_id);
            self.groups_dirty = true;
        }
        let Ok(g_u8) = u8::try_from(group_idx) else {
            return Err(NodeError::TableFull);
        };
        for w in &mut self.skd_watermarks {
            if w.used && w.group_idx == g_u8 && w.peer_id == peer_id {
                w.used = false;
            }
        }
        if self.revoked_group_members.contains(&Some((g_u8, peer_id))) {
            return Ok(());
        }
        for slot in &mut self.revoked_group_members {
            if slot.is_none() {
                *slot = Some((g_u8, peer_id));
                self.groups_dirty = true;
                return Ok(());
            }
        }
        self.security_counters.table_full_drops =
            self.security_counters.table_full_drops.saturating_add(1);
        Err(NodeError::TableFull)
    }

    fn is_protected_peer_parts(
        keystore: &KeyStore<MAX_PEERS, MAX_OBSERVED>,
        sessions: &[Option<SessionSlot>; MAX_SESSIONS],
        groups: &[Option<GroupChannel<MAX_PEERS>>; MAX_GROUPS],
        sos_protected: &[Option<[u8; 8]>; 2],
        peer_id: [u8; 8],
    ) -> bool {
        if sos_protected.contains(&Some(peer_id)) {
            return true;
        }
        let pinned = keystore.get(&peer_id).is_some_and(|r| r.pinned);
        let has_dm = sessions.iter().flatten().any(|st| st.peer_id == peer_id);
        // KA-22 & KA-25: protect Mode A group allowlisted/chain members too so their
        // replay watermarks persist across reboots and Sybil beacons cannot evict them.
        let in_group = groups.iter().flatten().any(|g| {
            g.mode() == GroupMode::SignedSenderKeys
                && (g.is_member_allowed(peer_id) || g.has_sender_chain(peer_id))
        });
        pinned || has_dm || in_group
    }

    fn is_protected_replay_peer(&self, peer_id: [u8; 8]) -> bool {
        Self::is_protected_peer_parts(
            &self.keystore,
            &self.sessions,
            &self.groups,
            &self.sos_protected_peers,
            peer_id,
        )
    }

    fn check_fresh_relay_handle(&mut self, handle: u16, now_ms: u64) -> bool {
        let keystore = &self.keystore;
        let sessions = &self.sessions;
        let groups = &self.groups;
        let sos_protected = &self.sos_protected_peers;
        let (matched, collided) =
            self.neighbors
                .check_fresh_relay_handle_with(handle, now_ms, |pid| {
                    Self::is_protected_peer_parts(keystore, sessions, groups, sos_protected, *pid)
                });
        if collided {
            self.security_counters.neighbor_handle_collisions = self
                .security_counters
                .neighbor_handle_collisions
                .saturating_add(1);
        }
        matched
    }

    /// Read, increment, and persist the monotonic boot `epoch` in `SecureStorage` (`RFC-0004 §1.1`).
    pub fn advance_boot_epoch<S: SecureStorage>(storage: &mut S) -> Result<u16, NodeError> {
        Self::advance_boot_epoch_strict(storage, false)
    }

    /// Read, increment, and persist the monotonic boot `epoch` (`KA-15`).
    ///
    /// When `require_existing` is `true` (an identity record already existed on flash), a missing
    /// `node_epoch.bin` record is treated as `StorageError::Corrupt` rather than resetting to epoch 1.
    pub fn advance_boot_epoch_strict<S: SecureStorage>(
        storage: &mut S,
        require_existing: bool,
    ) -> Result<u16, NodeError> {
        let mut buf = [0u8; 8];
        let prev_epoch = match storage.read(EPOCH_STORAGE_KEY, &mut buf) {
            Ok(2) => {
                let ep = u16::from_le_bytes([buf[0], buf[1]]);
                if ep == 0 {
                    return Err(NodeError::Storage(StorageError::Corrupt));
                }
                ep
            }
            Ok(_) => return Err(NodeError::Storage(StorageError::Corrupt)),
            Err(StorageError::NotFound) if !require_existing => 0,
            Err(StorageError::NotFound) => {
                return Err(NodeError::Storage(StorageError::Corrupt));
            }
            Err(e) => return Err(NodeError::Storage(e)),
        };
        let next_epoch = prev_epoch
            .checked_add(1)
            .ok_or(NodeError::CounterExhausted)?;
        storage
            .write(EPOCH_STORAGE_KEY, &next_epoch.to_le_bytes())
            .map_err(NodeError::Storage)?;
        Ok(next_epoch)
    }

    /// Restore persisted replay windows, pinned/observed keystore, and Mode A groups in place.
    #[inline(never)]
    pub fn restore_persisted_state<S: SecureStorage>(
        &mut self,
        storage: &mut S,
    ) -> Result<(), NodeError> {
        match self.load_replay_table(storage) {
            Ok(_) | Err(NodeError::Storage(StorageError::NotFound)) => {}
            Err(e) => return Err(e),
        }
        match self.load_keystore(storage) {
            Ok(_) | Err(NodeError::Storage(StorageError::NotFound)) => {}
            Err(e) => return Err(e),
        }
        match self.load_groups(storage) {
            Ok(_) | Err(NodeError::Storage(StorageError::NotFound)) => {}
            Err(e) => return Err(e),
        }
        Ok(())
    }

    /// Boot a node using `SecureStorage`, incrementing and persisting `epoch` atomically
    /// so `(epoch, seq)` nonces can never repeat across reboots (`RFC-0001 SG-6`).
    pub fn boot_with_storage<S: SecureStorage>(
        identity: NodeIdentity,
        role: NodeRole,
        max_hourly_duty_permille: u32,
        storage: &mut S,
    ) -> Result<Self, NodeError> {
        let next_epoch = Self::advance_boot_epoch(storage)?;
        let mut node = Self::new(identity, role, next_epoch, max_hourly_duty_permille)?;
        node.restore_persisted_state(storage)?;
        Ok(node)
    }

    /// Persist installed group channels, allowlists, epoch-ratcheted sender chains, Mode B
    /// reserved-ahead TX watermarks & per-group replay windows, and revocations into `KENC` v1
    /// storage (`groups.bin`, `KGR3`). Never truncates silently (`KA-27`, `KC-15`, `KA-22`, `KA-26`).
    #[allow(clippy::too_many_lines)]
    pub fn save_groups<S: SecureStorage>(&self, storage: &mut S) -> Result<(), NodeError> {
        let mut buf = [0u8; MAX_GROUPS_BLOB_BYTES];
        if let Some(hdr) = buf.get_mut(0..4) {
            hdr.copy_from_slice(&GROUPS_BLOB_MAGIC_V3);
        }
        let mut g_count: u16 = 0;
        let mut offset = 7usize; // magic(4) + g_count(2) + rev_count(1)
        let mut rev_count: u8 = 0;
        for &(g_idx, pid) in self.revoked_group_members.iter().flatten() {
            if offset + 9 > buf.len() || rev_count == u8::MAX {
                buf.zeroize();
                return Err(NodeError::Storage(StorageError::Io));
            }
            if let Some(b) = buf.get_mut(offset) {
                *b = g_idx;
            }
            if let Some(dst) = buf.get_mut(offset + 1..offset + 9) {
                dst.copy_from_slice(&pid);
            }
            offset += 9;
            rev_count = rev_count.saturating_add(1);
        }
        if let Some(rc) = buf.get_mut(6) {
            *rc = rev_count;
        }
        for grp in self.groups.iter().flatten() {
            if usize::from(g_count) >= MAX_PERSISTED_GROUPS {
                buf.zeroize();
                return Err(NodeError::Storage(StorageError::Io));
            }
            let mode_byte = match grp.mode() {
                GroupMode::SignedSenderKeys => 0u8,
                GroupMode::SymmetricGroup => 1u8,
            };
            let secret = grp.group_secret();
            // KA-26: For Mode B, persist a reserved-ahead `(epoch, seq)` ceiling so even if
            // `save_groups` was only called before sends, an epoch reset cannot reuse keystream.
            let (lt_ep, lt_seq) = match grp.mode() {
                GroupMode::SignedSenderKeys => grp.last_tx().unwrap_or((0, 0)),
                GroupMode::SymmetricGroup => {
                    let (cur_ep, cur_seq) = grp.last_tx().unwrap_or((self.epoch, 0));
                    let res_ep = cur_ep.max(self.epoch);
                    let base_seq = match cur_ep.cmp(&self.epoch) {
                        core::cmp::Ordering::Greater => cur_seq,
                        core::cmp::Ordering::Equal => cur_seq.max(self.next_seq),
                        core::cmp::Ordering::Less => self.next_seq,
                    };
                    (res_ep, base_seq.saturating_add(MODE_B_TX_RESERVE_STRIDE))
                }
            };
            let hdr_len = if secret.is_some() { 43 + 32 } else { 43 };
            if offset + hdr_len > buf.len() {
                buf.zeroize();
                return Err(NodeError::Storage(StorageError::Io));
            }
            if let Some(dst) = buf.get_mut(offset..offset + 32) {
                dst.copy_from_slice(grp.group_id());
            }
            if let Some(dst) = buf.get_mut(offset + 32) {
                *dst = mode_byte;
            }
            if let Some(dst) = buf.get_mut(offset + 33) {
                *dst = u8::from(secret.is_some());
            }
            let chain_count_pos = offset + 34;
            let allow_count_pos = offset + 35;
            let sym_replay_count_pos = offset + 36;
            if let Some(dst) = buf.get_mut(offset + 37..offset + 39) {
                dst.copy_from_slice(&lt_ep.to_le_bytes());
            }
            if let Some(dst) = buf.get_mut(offset + 39..offset + 43) {
                dst.copy_from_slice(&lt_seq.to_le_bytes());
            }
            offset += 43;
            if let Some(sec) = secret {
                if let Some(dst) = buf.get_mut(offset..offset + 32) {
                    dst.copy_from_slice(sec);
                }
                offset += 32;
            }
            let mut a_count: u8 = 0;
            for mid in grp.allowed_members_iter() {
                if usize::from(a_count) >= MAX_PERSISTED_CHAINS_PER_GROUP || offset + 8 > buf.len()
                {
                    buf.zeroize();
                    return Err(NodeError::Storage(StorageError::Io));
                }
                if let Some(dst) = buf.get_mut(offset..offset + 8) {
                    dst.copy_from_slice(&mid);
                }
                offset += 8;
                a_count = a_count.saturating_add(1);
            }
            if let Some(dst) = buf.get_mut(allow_count_pos) {
                *dst = a_count;
            }
            let mut c_count: u8 = 0;
            for (sid, s_ep, key, root) in grp.sender_chains_full_iter() {
                if usize::from(c_count) >= MAX_PERSISTED_CHAINS_PER_GROUP
                    || offset + GROUP_CHAIN_BYTES_V2 > buf.len()
                {
                    buf.zeroize();
                    return Err(NodeError::Storage(StorageError::Io));
                }
                if let Some(dst) = buf.get_mut(offset..offset + 8) {
                    dst.copy_from_slice(&sid);
                }
                if let Some(dst) = buf.get_mut(offset + 8..offset + 10) {
                    dst.copy_from_slice(&s_ep.to_le_bytes());
                }
                if let Some(dst) = buf.get_mut(offset + 10..offset + 42) {
                    dst.copy_from_slice(&key);
                }
                if let Some(dst) = buf.get_mut(offset + 42..offset + 74) {
                    dst.copy_from_slice(&root);
                }
                offset += GROUP_CHAIN_BYTES_V2;
                c_count = c_count.saturating_add(1);
            }
            if let Some(dst) = buf.get_mut(chain_count_pos) {
                *dst = c_count;
            }
            let mut sr_count: u8 = 0;
            if grp.mode() == GroupMode::SymmetricGroup {
                for (sid, ep, max_seq, bm) in grp.sym_replay_iter() {
                    if usize::from(sr_count) >= MAX_PERSISTED_CHAINS_PER_GROUP
                        || offset + REPLAY_ENTRY_BYTES > buf.len()
                    {
                        buf.zeroize();
                        return Err(NodeError::Storage(StorageError::Io));
                    }
                    if let Some(dst) = buf.get_mut(offset..offset + 8) {
                        dst.copy_from_slice(&sid);
                    }
                    if let Some(dst) = buf.get_mut(offset + 8..offset + 10) {
                        dst.copy_from_slice(&ep.to_le_bytes());
                    }
                    if let Some(dst) = buf.get_mut(offset + 10..offset + 14) {
                        dst.copy_from_slice(&max_seq.to_le_bytes());
                    }
                    if let Some(dst) = buf.get_mut(offset + 14..offset + 22) {
                        dst.copy_from_slice(&bm.to_le_bytes());
                    }
                    offset += REPLAY_ENTRY_BYTES;
                    sr_count = sr_count.saturating_add(1);
                }
            }
            if let Some(dst) = buf.get_mut(sym_replay_count_pos) {
                *dst = sr_count;
            }
            g_count = g_count.saturating_add(1);
        }
        if let Some(cnt) = buf.get_mut(4..6) {
            cnt.copy_from_slice(&g_count.to_le_bytes());
        }
        let res = storage
            .write(GROUPS_STORAGE_KEY, buf.get(..offset).unwrap_or(&[]))
            .map_err(NodeError::Storage);
        buf.zeroize();
        res
    }

    /// Restore persisted group channels and Mode A sender chains from `KENC` v1 storage.
    pub fn load_groups<S: SecureStorage>(&mut self, storage: &S) -> Result<usize, NodeError> {
        let mut buf = [0u8; MAX_GROUPS_BLOB_BYTES];
        let n = storage
            .read(GROUPS_STORAGE_KEY, &mut buf)
            .map_err(NodeError::Storage)?;
        let res = self.decode_groups_blob(buf.get(..n).unwrap_or(&[]));
        buf.zeroize();
        res
    }

    #[allow(clippy::too_many_lines)]
    fn decode_groups_blob(&mut self, data: &[u8]) -> Result<usize, NodeError> {
        if data.len() < 6 {
            return Err(NodeError::Storage(StorageError::Corrupt));
        }
        let is_v3 = data.get(0..4) == Some(&GROUPS_BLOB_MAGIC_V3[..]);
        let is_v2 = data.get(0..4) == Some(&GROUPS_BLOB_MAGIC_V2[..]);
        if !is_v3 && !is_v2 && data.get(0..4) != Some(&GROUPS_BLOB_MAGIC[..]) {
            return Err(NodeError::Storage(StorageError::Corrupt));
        }
        let cnt_b: [u8; 2] = data
            .get(4..6)
            .and_then(|s| s.try_into().ok())
            .ok_or(NodeError::Storage(StorageError::Corrupt))?;
        let g_count = usize::from(u16::from_le_bytes(cnt_b));
        if g_count > MAX_PERSISTED_GROUPS {
            return Err(NodeError::Storage(StorageError::Corrupt));
        }
        let mut cursor = 6usize;
        if is_v2 || is_v3 {
            let rev_count = usize::from(
                *data
                    .get(cursor)
                    .ok_or(NodeError::Storage(StorageError::Corrupt))?,
            );
            cursor += 1;
            self.revoked_group_members = [None; MAX_PEERS];
            for _ in 0..rev_count {
                let g_idx = usize::from(
                    *data
                        .get(cursor)
                        .ok_or(NodeError::Storage(StorageError::Corrupt))?,
                );
                let pid: [u8; 8] = data
                    .get(cursor + 1..cursor + 9)
                    .and_then(|b| b.try_into().ok())
                    .ok_or(NodeError::Storage(StorageError::Corrupt))?;
                cursor += 9;
                let _ = self.revoke_group_member(g_idx, pid);
            }
        }
        let mut restored = 0usize;
        for _ in 0..g_count {
            let group_id: [u8; 32] = data
                .get(cursor..cursor + 32)
                .and_then(|s| s.try_into().ok())
                .ok_or(NodeError::Storage(StorageError::Corrupt))?;
            let mode_byte = *data
                .get(cursor + 32)
                .ok_or(NodeError::Storage(StorageError::Corrupt))?;
            let has_secret = *data
                .get(cursor + 33)
                .ok_or(NodeError::Storage(StorageError::Corrupt))?;
            let c_count = usize::from(
                *data
                    .get(cursor + 34)
                    .ok_or(NodeError::Storage(StorageError::Corrupt))?,
            );
            let (a_count, sr_count, lt_ep, lt_seq) = if is_v3 {
                let ac = usize::from(
                    *data
                        .get(cursor + 35)
                        .ok_or(NodeError::Storage(StorageError::Corrupt))?,
                );
                let src = usize::from(
                    *data
                        .get(cursor + 36)
                        .ok_or(NodeError::Storage(StorageError::Corrupt))?,
                );
                let ep_b: [u8; 2] = data
                    .get(cursor + 37..cursor + 39)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(NodeError::Storage(StorageError::Corrupt))?;
                let sq_b: [u8; 4] = data
                    .get(cursor + 39..cursor + 43)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(NodeError::Storage(StorageError::Corrupt))?;
                cursor += 43;
                (ac, src, u16::from_le_bytes(ep_b), u32::from_le_bytes(sq_b))
            } else if is_v2 {
                let ac = usize::from(
                    *data
                        .get(cursor + 35)
                        .ok_or(NodeError::Storage(StorageError::Corrupt))?,
                );
                let ep_b: [u8; 2] = data
                    .get(cursor + 36..cursor + 38)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(NodeError::Storage(StorageError::Corrupt))?;
                let sq_b: [u8; 4] = data
                    .get(cursor + 38..cursor + 42)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(NodeError::Storage(StorageError::Corrupt))?;
                cursor += 42;
                (
                    ac,
                    0usize,
                    u16::from_le_bytes(ep_b),
                    u32::from_le_bytes(sq_b),
                )
            } else {
                cursor += 35;
                (0usize, 0usize, 0u16, 0u32)
            };
            if c_count > MAX_PERSISTED_CHAINS_PER_GROUP
                || a_count > MAX_PERSISTED_CHAINS_PER_GROUP
                || sr_count > MAX_PERSISTED_CHAINS_PER_GROUP
                || has_secret > 1
            {
                return Err(NodeError::Storage(StorageError::Corrupt));
            }
            let mode = match mode_byte {
                0 => GroupMode::SignedSenderKeys,
                1 => GroupMode::SymmetricGroup,
                _ => return Err(NodeError::Storage(StorageError::Corrupt)),
            };
            let secret = if has_secret == 1 {
                let s: [u8; 32] = data
                    .get(cursor..cursor + 32)
                    .and_then(|b| b.try_into().ok())
                    .ok_or(NodeError::Storage(StorageError::Corrupt))?;
                cursor += 32;
                Some(s)
            } else {
                None
            };
            let mut grp = GroupChannel::<MAX_PEERS>::new(group_id, mode, secret)
                .map_err(|_| NodeError::Storage(StorageError::Corrupt))?;
            if lt_ep > 0 && lt_seq > 0 {
                grp.restore_last_tx(lt_ep, lt_seq);
            }
            for _ in 0..a_count {
                let mid: [u8; 8] = data
                    .get(cursor..cursor + 8)
                    .and_then(|b| b.try_into().ok())
                    .ok_or(NodeError::Storage(StorageError::Corrupt))?;
                cursor += 8;
                let _ = grp.allow_member(mid);
            }
            for _ in 0..c_count {
                if is_v2 || is_v3 {
                    let sid: [u8; 8] = data
                        .get(cursor..cursor + 8)
                        .and_then(|b| b.try_into().ok())
                        .ok_or(NodeError::Storage(StorageError::Corrupt))?;
                    let ep_b: [u8; 2] = data
                        .get(cursor + 8..cursor + 10)
                        .and_then(|b| b.try_into().ok())
                        .ok_or(NodeError::Storage(StorageError::Corrupt))?;
                    let s_ep = u16::from_le_bytes(ep_b);
                    let mut key: [u8; 32] = data
                        .get(cursor + 10..cursor + 42)
                        .and_then(|b| b.try_into().ok())
                        .ok_or(NodeError::Storage(StorageError::Corrupt))?;
                    let mut root: [u8; 32] = data
                        .get(cursor + 42..cursor + 74)
                        .and_then(|b| b.try_into().ok())
                        .ok_or(NodeError::Storage(StorageError::Corrupt))?;
                    cursor += GROUP_CHAIN_BYTES_V2;
                    if key.iter().all(|&b| b == 0) {
                        return Err(NodeError::Storage(StorageError::Corrupt));
                    }
                    let _ = grp.allow_member(sid);
                    let set_res = grp.set_sender_chain_with_epoch(sid, s_ep, key, root);
                    key.zeroize();
                    root.zeroize();
                    set_res.map_err(NodeError::Crypto)?;
                } else {
                    let sid: [u8; 8] = data
                        .get(cursor..cursor + 8)
                        .and_then(|b| b.try_into().ok())
                        .ok_or(NodeError::Storage(StorageError::Corrupt))?;
                    let mut key: [u8; 32] = data
                        .get(cursor + 8..cursor + 40)
                        .and_then(|b| b.try_into().ok())
                        .ok_or(NodeError::Storage(StorageError::Corrupt))?;
                    cursor += GROUP_CHAIN_BYTES;
                    if key.iter().all(|&b| b == 0) {
                        return Err(NodeError::Storage(StorageError::Corrupt));
                    }
                    let _ = grp.allow_member(sid);
                    let set_res = grp.set_sender_chain(sid, key);
                    key.zeroize();
                    set_res.map_err(NodeError::Crypto)?;
                }
            }
            for _ in 0..sr_count {
                let sid: [u8; 8] = data
                    .get(cursor..cursor + 8)
                    .and_then(|b| b.try_into().ok())
                    .ok_or(NodeError::Storage(StorageError::Corrupt))?;
                let ep_b: [u8; 2] = data
                    .get(cursor + 8..cursor + 10)
                    .and_then(|b| b.try_into().ok())
                    .ok_or(NodeError::Storage(StorageError::Corrupt))?;
                let sq_b: [u8; 4] = data
                    .get(cursor + 10..cursor + 14)
                    .and_then(|b| b.try_into().ok())
                    .ok_or(NodeError::Storage(StorageError::Corrupt))?;
                let bm_b: [u8; 8] = data
                    .get(cursor + 14..cursor + 22)
                    .and_then(|b| b.try_into().ok())
                    .ok_or(NodeError::Storage(StorageError::Corrupt))?;
                cursor += REPLAY_ENTRY_BYTES;
                grp.restore_sym_replay(
                    sid,
                    u16::from_le_bytes(ep_b),
                    u32::from_le_bytes(sq_b),
                    u64::from_le_bytes(bm_b),
                );
            }
            self.install_group(grp)?;
            restored += 1;
        }
        if cursor != data.len() {
            return Err(NodeError::Storage(StorageError::Corrupt));
        }
        Ok(restored)
    }

    /// Persist verified `KeyStore` entries (`Pinned` and `Observed`) into `KENC` v1 storage
    /// so rebooted nodes recognize verified peers immediately at `t = 0 ms` (`RFC-0003 §2.3`).
    ///
    /// Selection priority within the 16-entry `KPRS` v1 flash cap (`N2-6 Option B`):
    /// 1. **Tier 1:** all `Pinned` peers (non-evictable).
    /// 2. **Tier 2:** `Observed` peers with an active `DmSession`, group membership/sender chain,
    ///    or established `NeighborTable` entry, selected MRU-first.
    /// 3. **Tier 3:** remaining `Observed` peers, selected MRU-first.
    ///
    /// Selected `Observed` entries are serialized in LRU -> MRU order (reverse of selection
    /// order) so [`Self::load_keystore`]'s `restore_observed` appends preserve exact recency
    /// across reboot with zero flash-format change.
    pub fn save_keystore<S: SecureStorage>(&self, storage: &mut S) -> Result<(), NodeError> {
        const MAX_PERSISTED_PEERS: usize = 16;
        // Cap serialized peers to 16 (1,270 bytes, safely inside a 4 KiB flash slot).
        let mut buf = [0u8; 6 + MAX_PERSISTED_PEERS * PEER_ENTRY_BYTES];
        if let Some(hdr) = buf.get_mut(0..4) {
            hdr.copy_from_slice(&PEERS_BLOB_MAGIC);
        }
        let mut selected: [Option<&PeerRecord>; MAX_PERSISTED_PEERS] = [None; MAX_PERSISTED_PEERS];
        let mut sel_len = 0usize;

        // Tier 1: all pinned peers.
        for rec in self.keystore.pinned_iter() {
            if sel_len >= MAX_PERSISTED_PEERS {
                break;
            }
            if let Some(slot) = selected.get_mut(sel_len) {
                *slot = Some(rec);
                sel_len += 1;
            }
        }
        let obs_start = sel_len;

        let is_active_observed = |pid: [u8; 8]| -> bool {
            self.sessions.iter().flatten().any(|st| st.peer_id == pid)
                || self
                    .groups
                    .iter()
                    .flatten()
                    .any(|g| g.is_member_allowed(pid) || g.has_sender_chain(pid))
                || self.neighbors.is_established(&pid)
        };

        // Tier 2: active observed peers (DM session, group membership/chain, or established
        // neighbor), selected MRU-first.
        for rec in self.keystore.observed_iter_mru() {
            if sel_len >= MAX_PERSISTED_PEERS {
                break;
            }
            if is_active_observed(rec.node_id) {
                if let Some(slot) = selected.get_mut(sel_len) {
                    *slot = Some(rec);
                    sel_len += 1;
                }
            }
        }

        // Tier 3: remaining observed peers, selected MRU-first.
        for rec in self.keystore.observed_iter_mru() {
            if sel_len >= MAX_PERSISTED_PEERS {
                break;
            }
            if !is_active_observed(rec.node_id) {
                if let Some(slot) = selected.get_mut(sel_len) {
                    *slot = Some(rec);
                    sel_len += 1;
                }
            }
        }

        // Emit selected observed records LRU -> MRU so `restore_observed` on boot restores
        // highest-priority / most-recently-seen peers at the MRU tail.
        if let Some(obs_slice) = selected.get_mut(obs_start..sel_len) {
            obs_slice.reverse();
        }

        let mut count: u16 = 0;
        let mut offset = 6usize;
        for rec in selected.get(..sel_len).unwrap_or(&[]).iter().flatten() {
            if offset + PEER_ENTRY_BYTES > buf.len() {
                break;
            }
            if let Some(entry) = buf.get_mut(offset..offset + PEER_ENTRY_BYTES) {
                if let Some(f) = entry.first_mut() {
                    *f = u8::from(rec.pinned);
                }
                if let Some(s) = entry.get_mut(1..9) {
                    s.copy_from_slice(&rec.node_id);
                }
                if let Some(s) = entry.get_mut(9..41) {
                    s.copy_from_slice(&rec.ed_pub);
                }
                if let Some(s) = entry.get_mut(41..73) {
                    s.copy_from_slice(&rec.x_pub);
                }
                if let Some(s) = entry.get_mut(73..75) {
                    s.copy_from_slice(&rec.last_beacon_epoch.to_le_bytes());
                }
                if let Some(s) = entry.get_mut(75..79) {
                    s.copy_from_slice(&rec.last_beacon_seq.to_le_bytes());
                }
            }
            offset += PEER_ENTRY_BYTES;
            count = count.saturating_add(1);
        }
        if let Some(cnt) = buf.get_mut(4..6) {
            cnt.copy_from_slice(&count.to_le_bytes());
        }
        storage
            .write(PEERS_STORAGE_KEY, buf.get(..offset).unwrap_or(&[]))
            .map_err(NodeError::Storage)
    }

    /// Restore verified `KeyStore` entries from `KENC` v1 storage, re-checking cryptographic bindings.
    pub fn load_keystore<S: SecureStorage>(&mut self, storage: &mut S) -> Result<usize, NodeError> {
        let mut buf = [0u8; 6 + 16 * PEER_ENTRY_BYTES];
        let n = storage
            .read(PEERS_STORAGE_KEY, &mut buf)
            .map_err(NodeError::Storage)?;
        if n < 6 || buf.get(0..4) != Some(&PEERS_BLOB_MAGIC[..]) {
            return Err(NodeError::Storage(StorageError::Corrupt));
        }
        let cnt_b: [u8; 2] = buf
            .get(4..6)
            .and_then(|s| s.try_into().ok())
            .ok_or(NodeError::Storage(StorageError::Corrupt))?;
        let count = usize::from(u16::from_le_bytes(cnt_b));
        if count > 16 || n != 6 + count * PEER_ENTRY_BYTES {
            return Err(NodeError::Storage(StorageError::Corrupt));
        }
        let mut restored = 0usize;
        for i in 0..count {
            let base = 6 + i * PEER_ENTRY_BYTES;
            let entry = buf
                .get(base..base + PEER_ENTRY_BYTES)
                .ok_or(NodeError::Storage(StorageError::Corrupt))?;
            let flags = *entry
                .first()
                .ok_or(NodeError::Storage(StorageError::Corrupt))?;
            let node_id: [u8; 8] = entry
                .get(1..9)
                .and_then(|s| s.try_into().ok())
                .ok_or(NodeError::Storage(StorageError::Corrupt))?;
            let ed_pub: [u8; 32] = entry
                .get(9..41)
                .and_then(|s| s.try_into().ok())
                .ok_or(NodeError::Storage(StorageError::Corrupt))?;
            let x_pub: [u8; 32] = entry
                .get(41..73)
                .and_then(|s| s.try_into().ok())
                .ok_or(NodeError::Storage(StorageError::Corrupt))?;
            let ep_b: [u8; 2] = entry
                .get(73..75)
                .and_then(|s| s.try_into().ok())
                .ok_or(NodeError::Storage(StorageError::Corrupt))?;
            let seq_b: [u8; 4] = entry
                .get(75..79)
                .and_then(|s| s.try_into().ok())
                .ok_or(NodeError::Storage(StorageError::Corrupt))?;
            let ep = u16::from_le_bytes(ep_b);
            let seq = u32::from_le_bytes(seq_b);
            let res = if (flags & 1) != 0 {
                self.keystore
                    .restore_pinned(node_id, ed_pub, x_pub, ep, seq)
            } else {
                self.keystore
                    .restore_observed(node_id, ed_pub, x_pub, ep, seq)
            };
            if res.is_ok() {
                restored += 1;
            }
        }
        Ok(restored)
    }

    /// Persist `AuthReplayTable` peer `(max_epoch, max_seq, bitmap)` entries into `KENC` v1 storage
    /// so pre-reboot replay protection survives power cycles (`RFC-0004 §1`).
    pub fn save_replay_table<S: SecureStorage>(&self, storage: &mut S) -> Result<(), NodeError> {
        // Cap serialized peers to 64 (1,414 bytes, safely within a 4 KiB flash slot).
        let mut buf = [0u8; 6 + 64 * REPLAY_ENTRY_BYTES];
        if let Some(hdr) = buf.get_mut(0..4) {
            hdr.copy_from_slice(&REPLAY_BLOB_MAGIC);
        }
        let mut count: u16 = 0;
        let mut offset = 6usize;
        for slot in &self.replay {
            if !slot.used || !self.is_protected_replay_peer(slot.peer_id) {
                // Security (KST-06): persist ONLY pinned or DM-bonded peers' replay windows so
                // Sybil beacon floods cannot permanently exhaust `replay_tbl.bin` across reboots.
                continue;
            }
            if usize::from(count) >= 64 || offset + REPLAY_ENTRY_BYTES > buf.len() {
                break;
            }
            let (ep, seq, bm) = slot.window.raw_parts();
            if ep == 0 {
                continue;
            }
            if let Some(entry) = buf.get_mut(offset..offset + REPLAY_ENTRY_BYTES) {
                if let Some(s) = entry.get_mut(0..8) {
                    s.copy_from_slice(&slot.peer_id);
                }
                if let Some(s) = entry.get_mut(8..10) {
                    s.copy_from_slice(&ep.to_le_bytes());
                }
                if let Some(s) = entry.get_mut(10..14) {
                    s.copy_from_slice(&seq.to_le_bytes());
                }
                if let Some(s) = entry.get_mut(14..22) {
                    s.copy_from_slice(&bm.to_le_bytes());
                }
            }
            offset += REPLAY_ENTRY_BYTES;
            count = count.saturating_add(1);
        }
        if let Some(cnt) = buf.get_mut(4..6) {
            cnt.copy_from_slice(&count.to_le_bytes());
        }
        storage
            .write(REPLAY_STORAGE_KEY, buf.get(..offset).unwrap_or(&[]))
            .map_err(NodeError::Storage)
    }

    /// Restore persisted `AuthReplayTable` peer entries from `KENC` v1 storage (`RFC-0004 §1`).
    pub fn load_replay_table<S: SecureStorage>(
        &mut self,
        storage: &mut S,
    ) -> Result<usize, NodeError> {
        let mut buf = [0u8; 6 + 64 * REPLAY_ENTRY_BYTES];
        let n = storage
            .read(REPLAY_STORAGE_KEY, &mut buf)
            .map_err(NodeError::Storage)?;
        if n < 6 || buf.get(0..4) != Some(&REPLAY_BLOB_MAGIC[..]) {
            return Err(NodeError::Storage(StorageError::Corrupt));
        }
        let count_bytes: [u8; 2] = buf
            .get(4..6)
            .and_then(|s| s.try_into().ok())
            .ok_or(NodeError::Storage(StorageError::Corrupt))?;
        let count = usize::from(u16::from_le_bytes(count_bytes));
        let expected_len = 6 + count * REPLAY_ENTRY_BYTES;
        if n != expected_len || count > 64 {
            return Err(NodeError::Storage(StorageError::Corrupt));
        }
        let mut restored = 0usize;
        for i in 0..count {
            let base = 6 + i * REPLAY_ENTRY_BYTES;
            let entry = buf
                .get(base..base + REPLAY_ENTRY_BYTES)
                .ok_or(NodeError::Storage(StorageError::Corrupt))?;
            let peer_id: [u8; 8] = entry
                .get(0..8)
                .and_then(|s| s.try_into().ok())
                .ok_or(NodeError::Storage(StorageError::Corrupt))?;
            let ep_b: [u8; 2] = entry
                .get(8..10)
                .and_then(|s| s.try_into().ok())
                .ok_or(NodeError::Storage(StorageError::Corrupt))?;
            let seq_b: [u8; 4] = entry
                .get(10..14)
                .and_then(|s| s.try_into().ok())
                .ok_or(NodeError::Storage(StorageError::Corrupt))?;
            let bm_b: [u8; 8] = entry
                .get(14..22)
                .and_then(|s| s.try_into().ok())
                .ok_or(NodeError::Storage(StorageError::Corrupt))?;
            let ep = u16::from_le_bytes(ep_b);
            let seq = u32::from_le_bytes(seq_b);
            let bm = u64::from_le_bytes(bm_b);
            if ep == 0 {
                continue;
            }
            for slot in &mut self.replay {
                if !slot.used || slot.peer_id == peer_id {
                    *slot = ReplaySlot {
                        used: true,
                        ble_first_mask: 0,
                        ble_first_sec: 0,
                        peer_id,
                        window: ReplayWindow::from_raw(ep, seq, bm),
                        last_touch: 0,
                    };
                    restored += 1;
                    break;
                }
            }
        }
        Ok(restored)
    }

    /// Current node forwarding role.
    #[must_use]
    pub const fn role(&self) -> NodeRole {
        self.role
    }

    /// Update node forwarding role (e.g., `Client` <-> `RouterBackbone`).
    pub fn set_role(&mut self, role: NodeRole) {
        self.role = role;
    }

    /// Current persisted boot epoch.
    #[must_use]
    pub const fn epoch(&self) -> u16 {
        self.epoch
    }

    /// Borrow this node's cryptographic identity.
    #[must_use]
    pub const fn identity(&self) -> &NodeIdentity {
        &self.identity
    }

    /// Borrow this node's partitioned key store.
    #[must_use]
    pub const fn keystore(&self) -> &KeyStore<MAX_PEERS, MAX_OBSERVED> {
        &self.keystore
    }

    /// Mutable access to this node's partitioned key store (e.g., for explicit `pin_peer`).
    pub fn keystore_mut(&mut self) -> &mut KeyStore<MAX_PEERS, MAX_OBSERVED> {
        &mut self.keystore
    }

    /// Enable or disable bridge uplink evaluation (still gated on immutable `ok_to_bridge`).
    pub fn set_bridge_uplink_enabled(&mut self, enabled: bool) {
        self.bridge_uplink_enabled = enabled;
    }

    /// Return whether opaque bridge uplink evaluation is currently enabled.
    #[must_use]
    pub const fn bridge_uplink_enabled(&self) -> bool {
        self.bridge_uplink_enabled
    }

    /// Borrow the 70/30 hourly duty-cycle tracker.
    #[must_use]
    pub const fn duty_cycle(&self) -> &DutyCycleTracker {
        &self.duty_cycle
    }

    /// Borrow the rolling 60 s LoRa RX channel occupancy meter (`RFC-0004 §3.2`).
    #[must_use]
    pub const fn channel_occupancy(&self) -> &ChannelOccupancyMeter {
        &self.channel_occupancy
    }

    /// Record incoming LoRa PHY RX airtime (ms) into the rolling 60 s occupancy meter (`RFC-0004 §3.2`).
    ///
    /// Own TX and non-LoRa transports (e.g. BLE) MUST NOT call this method.
    pub fn record_channel_rx_airtime_ms(&mut self, airtime_ms: u32, now_ms: u64) {
        self.channel_occupancy.record_rx_airtime(airtime_ms, now_ms);
    }

    /// Record incoming LoRa RX frame bytes using the node's active `LoRaAirtimeParams`.
    pub fn record_lora_rx_bytes(&mut self, frame_len: usize, now_ms: u64) {
        let airtime_ms = self.lora_airtime_ms(frame_len);
        self.channel_occupancy.record_rx_airtime(airtime_ms, now_ms);
    }

    /// Clear accumulated LoRa RX channel occupancy (called when switching RF channel/modem).
    pub fn reset_channel_occupancy(&mut self) {
        self.channel_occupancy.reset();
    }

    /// Rolling 60 s LoRa RX channel utilization in tenths of a percent (`0..=1000`, `RFC-0004 §3.2`).
    #[must_use]
    pub fn channel_util_tenths_pct(&self, now_ms: u64) -> u16 {
        self.channel_occupancy.util_tenths_pct(now_ms)
    }

    /// Rolling 60 s LoRa RX channel utilization percentage (`0.0..=100.0`, `RFC-0004 §3.2`).
    #[must_use]
    pub fn channel_util_pct(&self, now_ms: u64) -> f32 {
        self.channel_occupancy.util_pct(now_ms)
    }

    /// Look up an authenticated ACK-learned 16-bit next-hop handle for `dest_id`.
    #[must_use]
    pub fn next_hop_for(&self, dest_id: [u8; 8], now_ms: u64) -> Option<u16> {
        self.next_hops.lookup(dest_id, now_ms)
    }

    /// Record a directed delivery failure for `dest_id`. Returns `true` when the route
    /// hits `ROUTE_MAX_FAILURES` and is cleared so the caller should send a `FALLBACK_FLOOD`.
    pub fn record_directed_failure(&mut self, dest_id: [u8; 8]) -> bool {
        self.next_hops.record_failure(dest_id)
    }

    /// Count active, unexpired learned routes in `NextHopTable`.
    #[must_use]
    pub fn active_route_count(&self, now_ms: u64) -> usize {
        self.next_hops.active_count(now_ms)
    }

    /// Toggle low-battery handshake check throttling (`< 20%` or `battery_critical`).
    pub fn set_handshake_low_battery(&mut self, low: bool) {
        self.hs_limiter.set_low_battery(low);
    }

    /// Pre-AEAD single-DH admission check for a known-peer regular `DM_HANDSHAKE` Msg1.
    pub fn allow_dm_handshake_check(
        &mut self,
        pinned_slot: Option<usize>,
        ble_slot: Option<usize>,
        now_ms: u64,
    ) -> bool {
        self.hs_limiter
            .allow_dm_check(pinned_slot, ble_slot, now_ms)
    }

    /// Post-AEAD accepted regular `DM_HANDSHAKE` Msg2 TX cap (`4/s` global, `RFC-0003 §3.1`).
    pub fn allow_dm_handshake_accept(&mut self, now_ms: u64) -> bool {
        self.hs_limiter.allow_dm_accept(now_ms)
    }

    /// Dedicated pre-AEAD single-DH admission check for RFC-0003 §6.4 (`R-01`) `open_x25519`
    /// post-SOS rescue Msg1 (isolated from regular DM lanes and never low-battery throttled).
    pub fn allow_open_rescue_handshake_check(
        &mut self,
        ble_slot: Option<usize>,
        now_ms: u64,
    ) -> bool {
        self.hs_limiter.allow_rescue_check(ble_slot, now_ms)
    }

    /// Configure the active unlinkable `(open_src_id, open_epoch)` for RFC-0003 §6.4 (`R-01`)
    /// rescue DM dispatch (`dst_tag == open_src_id[0..4]`). Resets the isolated `open_rescue_seq`
    /// counter whenever the open identity or open epoch changes so private `node.epoch` and
    /// `node.next_seq` are never exposed on rescue wire headers.
    pub fn set_open_identity(&mut self, open_src_id: Option<[u8; 8]>, open_epoch: u16) {
        let ep = open_epoch.max(1);
        if self.open_src_id != open_src_id || self.open_epoch != ep {
            self.open_src_id = open_src_id;
            self.open_epoch = ep;
            self.open_rescue_seq = 0;
        }
    }

    /// Active unlinkable `open_epoch` used on rescue unicast frames (`Msg2`, `DM_DATA`, `ACK`).
    #[must_use]
    pub const fn open_epoch(&self) -> u16 {
        self.open_epoch
    }

    /// Allocate the next strictly monotonic sequence number for an unlinkable `open_src_id`
    /// rescue unicast frame (`Msg2`, `DM_DATA`, `ACK_RECEIPT`) without touching private `next_seq`.
    pub fn alloc_open_rescue_seq(&mut self) -> Result<u32, NodeError> {
        let next = self
            .open_rescue_seq
            .checked_add(1)
            .ok_or(NodeError::CounterExhausted)?;
        self.open_rescue_seq = next;
        Ok(next)
    }

    /// Observe an authenticated RFC-0003 §6.4 (`R-01`) rescue responder into `KeyStore`
    /// (`Observed`, `pinned = false`) while shielding pinned, active-DM, group, and SOS-protected
    /// peers from LRU eviction.
    pub fn observe_open_rescue_peer(
        &mut self,
        node_id: [u8; 8],
        ed_pub: [u8; 32],
        x_pub: [u8; 32],
    ) -> Result<(), kestrel_core::crypto::KeyStoreError> {
        let sessions = &self.sessions;
        let groups = &self.groups;
        let sos_protected = &self.sos_protected_peers;
        self.keystore
            .observe_open_rescue_peer_with_protected(node_id, ed_pub, x_pub, |pid| {
                sessions.iter().flatten().any(|st| st.peer_id == *pid)
                    || groups.iter().flatten().any(|g| g.is_member_allowed(*pid))
                    || sos_protected.contains(&Some(*pid))
            })
    }

    /// Count currently unacknowledged reliable DMs waiting for an authenticated `ACK_RECEIPT`.
    #[must_use]
    pub fn pending_reliable_dm_count(&self) -> usize {
        self.reliable_dm.pending_count()
    }

    /// Returns `true` when at least one unacknowledged reliable DM for `peer_id` is in flight.
    #[must_use]
    pub fn has_pending_reliable_dm_for(&self, peer_id: &[u8; 8]) -> bool {
        self.reliable_dm.has_pending_for(peer_id)
    }

    /// Returns `true` when at least one unacknowledged reliable DM of exact `kind` is in flight for
    /// `peer_id`.
    #[must_use]
    pub fn has_pending_reliable_dm_for_kind(&self, peer_id: &[u8; 8], kind: DmSessionKind) -> bool {
        self.reliable_dm.has_pending_for_session_kind(peer_id, kind)
    }

    /// Poll for a due reliable DM retry (`RFC-0004 §2.3`), automatically clearing `NextHopTable`
    /// and setting `TRANSIT_FALLBACK_FLOOD` after 2 directed failures.
    ///
    /// Also drains any due heartbeat-released deferred plaintext DMs (`R-07 Part 1 v3`),
    /// allocating a fresh `(epoch, seq)` and encrypting under the peer's current `Private`
    /// session at transmit time so intervening traffic never causes `RejectReplay`.
    pub fn poll_reliable_dm_retry(
        &mut self,
        now_ms: u64,
        out: &mut [u8],
    ) -> Option<ReliableRetryTx> {
        let mut pt_buf = [0u8; LORA_MAX_FRAME_LEN];
        while let Some((slot_idx, peer_id, hop_start, fifo_seq, retry_ms, plen)) = self
            .reliable_dm
            .take_due_held_plaintext(now_ms, &mut pt_buf)
        {
            let res = if let Some(pt_slice) = pt_buf.get(..plen) {
                self.send_dm_directed(
                    peer_id, pt_slice, hop_start, true, false, None, now_ms, false, out,
                )
            } else {
                Err(NodeError::InvalidInput)
            };
            match res {
                Ok(n) => {
                    pt_buf.zeroize();
                    return Some(ReliableRetryTx {
                        peer_id,
                        frame_len: n,
                        attempt: 1,
                        is_fallback_flood: false,
                        via_ble: false,
                        is_recovery_reply: false,
                        is_open_rescue: false,
                        session_kind: DmSessionKind::Private,
                    });
                }
                Err(NodeError::DutyCycleExceeded | NodeError::TableFull) => {
                    // R-07 Part 1 v4 B1: transient duty-budget or LoRa-TX-off failure must NOT
                    // discard the released DM; restore it with retry backoff and wipe `pt_buf`.
                    if let Some(pt_slice) = pt_buf.get(..plen) {
                        let _ = self.reliable_dm.restore_released_held_plaintext(
                            slot_idx,
                            peer_id,
                            hop_start,
                            fifo_seq,
                            pt_slice,
                            retry_ms,
                            now_ms.saturating_add(retry_ms),
                        );
                    }
                    pt_buf.zeroize();
                    break;
                }
                Err(_) => {
                    // Permanent error (session gone / invalid input): slot stays cleared & wiped.
                    pt_buf.zeroize();
                }
            }
        }
        self.reliable_dm
            .poll_due_retry(now_ms, &mut self.next_hops, out)
    }

    fn push_reclaimed_held_dm_peer(&mut self, peer: [u8; 8], session_evict: bool) {
        if self.reclaimed_held_dm_peers[0].is_none() {
            self.reclaimed_held_dm_peers[0] = Some((peer, session_evict));
        } else if self.reclaimed_held_dm_peers[1].is_none() {
            self.reclaimed_held_dm_peers[1] = Some((peer, session_evict));
        } else {
            self.reclaimed_held_dm_drops = self.reclaimed_held_dm_drops.saturating_add(1);
            self.reclaimed_held_dm_peers[0] = self.reclaimed_held_dm_peers[1];
            self.reclaimed_held_dm_peers[1] = Some((peer, session_evict));
        }
    }

    /// Number of older held-DM eviction notices overwritten before the caller drained the 2-slot FIFO.
    #[must_use]
    pub const fn reclaimed_held_dm_drops(&self) -> u32 {
        self.reclaimed_held_dm_drops
    }

    /// Pop the next evicted/reclaimed heartbeat-held `Private` DM peer along with its reason
    /// (`true` = Tier-4 full-table session eviction, `false` = rescue DM queue reclaim).
    pub fn take_next_held_dm_eviction(&mut self) -> Option<([u8; 8], bool)> {
        let out = self.reclaimed_held_dm_peers[0].take();
        self.reclaimed_held_dm_peers[0] = self.reclaimed_held_dm_peers[1].take();
        out
    }

    /// Take and clear the next peer ID of any heartbeat-held `Private` DM slot reclaimed by a
    /// rescue DM transmission or evicted under Tier-4 full-table fallback (`R-07 Part 1 v4b Q1`).
    pub fn take_last_reclaimed_held_dm_peer(&mut self) -> Option<[u8; 8]> {
        self.take_next_held_dm_eviction().map(|(p, _)| p)
    }

    /// Poll for a reliable DM whose final attempt (#3) has genuinely timed out without an ACK (`KC-04`).
    pub fn poll_reliable_dm_exhausted(&mut self, now_ms: u64) -> Option<[u8; 8]> {
        self.reliable_dm.poll_exhausted(now_ms)
    }

    /// Poll for an exhausted reliable DM along with its originating transport (`via_ble`).
    pub fn poll_reliable_dm_exhausted_with_transport(
        &mut self,
        now_ms: u64,
    ) -> Option<([u8; 8], bool)> {
        self.reliable_dm.poll_exhausted_with_transport(now_ms)
    }

    /// Poll for any exhausted reliable DM slot, returning `(peer_id, via_ble, is_recovery_reply)`.
    pub fn poll_reliable_dm_exhausted_detailed(
        &mut self,
        now_ms: u64,
    ) -> Option<([u8; 8], bool, bool)> {
        self.reliable_dm.poll_exhausted_detailed(now_ms)
    }

    /// Poll for an exhausted reliable DM returning `(peer_id, via_ble, is_recovery_reply, is_open_rescue)`.
    pub fn poll_reliable_dm_exhausted_with_rescue(
        &mut self,
        now_ms: u64,
    ) -> Option<([u8; 8], bool, bool, bool)> {
        self.reliable_dm.poll_exhausted_with_rescue(now_ms)
    }

    /// Poll for an exhausted reliable DM returning `(peer_id, via_ble, is_recovery_reply, session_kind)`.
    pub fn poll_reliable_dm_exhausted_with_session_kind(
        &mut self,
        now_ms: u64,
    ) -> Option<([u8; 8], bool, bool, DmSessionKind)> {
        self.reliable_dm.poll_exhausted_with_session_kind(now_ms)
    }

    /// Count currently heartbeat-held private DMs queued for `peer_id` (`R-07 v2.3 §2`).
    #[must_use]
    pub fn held_dm_count_for(&self, peer_id: &[u8; 8]) -> usize {
        self.reliable_dm.held_count_for(peer_id)
    }

    /// Release at most ONE heartbeat-held DM for `peer_id` to transmit at `send_at_ms`
    /// (`R-07 v2.2 §5.5` rule 3: one held DM per sender per heartbeat window).
    pub fn release_one_held_dm_for_heartbeat(
        &mut self,
        peer_id: &[u8; 8],
        send_at_ms: u64,
    ) -> bool {
        self.reliable_dm
            .release_one_held_for_heartbeat(peer_id, send_at_ms)
    }

    /// Release ALL heartbeat-held DMs for `peer_id` (on stand-down, `DISTRESS_CANCEL`, or hold
    /// expiry) so ordinary reliable DM delivery resumes immediately (`R-07 v2.2 §5.5` rule 4).
    pub fn release_all_held_dms_for_peer(&mut self, peer_id: &[u8; 8], now_ms: u64) -> usize {
        self.reliable_dm.release_all_held_for_peer(peer_id, now_ms)
    }

    /// Release ALL heartbeat-held DMs across all peers (own SOS activation, `R-07 Part 1 v4 B2`).
    pub fn release_all_held_dms(&mut self, now_ms: u64) -> usize {
        self.reliable_dm.release_all_held(now_ms)
    }

    /// Total number of heartbeat-held / deferred private DMs queued across all peers (`R-07 Part 1 v4 B2`).
    #[must_use]
    pub fn held_dm_count_total(&self) -> usize {
        self.reliable_dm.held_count_total()
    }

    /// Returns `true` when at least one heartbeat-held DM has been released and is awaiting its
    /// initial transmit window on home.
    #[must_use]
    pub fn has_pending_released_held_dm(&self) -> bool {
        self.reliable_dm.has_pending_released_held_dm()
    }

    /// Quietly cancel any pending reliable `SenderKeyReq` reply slot for `peer_id` when local
    /// reply airtime limits refuse its retry (prevents false `unacked_reply` marking).
    pub fn cancel_reliable_recovery_reply(&mut self, peer_id: &[u8; 8]) {
        self.reliable_dm.cancel_recovery_reply_for(peer_id);
    }

    /// Check the persisted per-peer replay table for an authenticated handshake `(epoch, seq)` (`KA-11`).
    #[must_use]
    pub fn check_peer_replay(&self, peer_id: [u8; 8], epoch: u16, seq: u32) -> ReplayVerdict {
        self.check_replay(peer_id, epoch, seq)
    }

    /// Commit an authenticated handshake `(epoch, seq)` into the persisted per-peer replay table (`KA-11`).
    pub fn commit_peer_replay(&mut self, peer_id: [u8; 8], epoch: u16, seq: u32) -> bool {
        self.commit_replay(peer_id, epoch, seq)
    }

    /// Returns `true` when `peer_id` has an unpromoted pending responder DM session (`KC-06`).
    #[must_use]
    pub fn has_pending_dm_session(&self, peer_id: &[u8; 8]) -> bool {
        self.sessions
            .iter()
            .flatten()
            .any(|st| &st.peer_id == peer_id && st.pending.is_some())
    }

    /// Record the peer's authenticated handshake epoch on its private session slot (`KC-06`).
    pub fn set_peer_hs_epoch(&mut self, peer_id: &[u8; 8], peer_epoch: u16) {
        for st in self.sessions.iter_mut().flatten() {
            if &st.peer_id == peer_id && st.session_kind == DmSessionKind::Private {
                st.peer_hs_epoch = peer_epoch;
                return;
            }
        }
    }

    /// Record the peer's observed hop count (`0` = direct link, `1..=3` = relayed) on its private
    /// session slot so reliable DM retry timers match path length (`KC-03`, `KC-51`).
    pub fn set_peer_rx_hops(&mut self, peer_id: &[u8; 8], hops: u8) {
        for st in self.sessions.iter_mut().flatten() {
            if &st.peer_id == peer_id && st.session_kind == DmSessionKind::Private {
                st.last_rx_hops = Some(hops);
                return;
            }
        }
    }

    /// Record the victim's authenticated handshake epoch on its isolated `OpenRescueInitiator`
    /// session slot (`DE-01 §2.5`).
    pub fn set_open_rescue_initiator_hs_epoch(&mut self, peer_id: &[u8; 8], peer_epoch: u16) {
        for st in self.sessions.iter_mut().flatten() {
            if &st.peer_id == peer_id && st.session_kind == DmSessionKind::OpenRescueInitiator {
                st.peer_hs_epoch = peer_epoch;
                return;
            }
        }
    }

    /// Seed the observed hop count (`0` = direct link, `1..=3` = relayed) from `Msg2` on an
    /// isolated `OpenRescueInitiator` session slot so the rescuer's first reliable `DM_DATA` retry
    /// interval matches the real path length instead of falling back to `hop_start` (`DE-01 v1.6 §1`).
    pub fn set_open_rescue_initiator_rx_hops(&mut self, peer_id: &[u8; 8], hops: u8) {
        for st in self.sessions.iter_mut().flatten() {
            if &st.peer_id == peer_id && st.session_kind == DmSessionKind::OpenRescueInitiator {
                st.last_rx_hops = Some(hops);
                return;
            }
        }
    }

    /// Take the peer ID whose pending responder DM session was just promoted to active (`KC-06`).
    pub fn take_promoted_dm_peer(&mut self) -> Option<[u8; 8]> {
        self.last_promoted_peer.take()
    }

    /// Build a 1-hop Ed25519-authenticated `LINK_CONTROL` neighbor probe (`RFC-0004 §2.3 #2`).
    pub fn send_link_probe(&mut self, out: &mut [u8]) -> Result<usize, NodeError> {
        self.check_local_tx_budget(64)?;
        let seq = self.alloc_seq()?;
        let role_byte = match self.role {
            NodeRole::Leaf => 0,
            NodeRole::Client => 1,
            NodeRole::RouterBackbone => 2,
            NodeRole::RouterFill => 3,
        };
        let n = self
            .identity
            .build_link_probe(self.epoch, seq, role_byte, out)
            .map_err(NodeError::Crypto)?;
        self.check_and_record_local_tx(n)?;
        if let Some(frame) = out.get(..n) {
            self.record_outbound(self.epoch, seq, frame);
        }
        Ok(n)
    }

    /// Install an established `DmSession` for `peer_id` with LRU eviction and pinned-peer
    /// protection (`KA-12`).
    pub fn install_dm_session(
        &mut self,
        peer_id: [u8; 8],
        session: DmSession,
    ) -> Result<(), NodeError> {
        self.install_dm_session_at(peer_id, session, 0)
    }

    /// Install an established `DmSession` at timestamp `now_ms`, protecting pinned peers and
    /// locally-engaged sessions while preventing unsolicited stranger lockouts (`KA-12`, `KC-01`,
    /// `KC-44`, `KC-49`, `KC-97`).
    pub fn install_dm_session_at(
        &mut self,
        peer_id: [u8; 8],
        session: DmSession,
        now_ms: u64,
    ) -> Result<(), NodeError> {
        self.install_dm_session_inner(peer_id, session, now_ms, true, DmSessionKind::Private)
    }

    /// Install an established `DmSession` resulting from an automated background sender-key
    /// recovery handshake (`KC-98`). Unlike a manual owner-initiated DM (`KC-80`), a recovery
    /// handshake may only recycle idle owner-added group slots without active user DMs and MUST
    /// NEVER evict recently-active non-group owner private chats (`KC-01`).
    pub fn install_recovery_dm_session_at(
        &mut self,
        peer_id: [u8; 8],
        session: DmSession,
        now_ms: u64,
    ) -> Result<(), NodeError> {
        self.install_dm_session_inner(peer_id, session, now_ms, false, DmSessionKind::Private)
    }

    /// Check whether an `OpenRescueInitiator` session for `victim_open_src_id` can be installed
    /// without evicting any pinned or recently-active owner session (`DE-01 §2.5` pre-flight check).
    #[must_use]
    pub fn can_install_open_rescue_initiator_session(
        &self,
        victim_open_src_id: &[u8; 8],
        now_ms: u64,
    ) -> bool {
        if self
            .keystore
            .get(victim_open_src_id)
            .is_some_and(|r| r.pinned)
        {
            return false;
        }
        if self.sessions.iter().flatten().any(|st| {
            &st.peer_id == victim_open_src_id
                && st.session_kind == DmSessionKind::OpenRescueInitiator
        }) {
            return true;
        }
        let unpinned_cap = MAX_SESSIONS.saturating_sub(PINNED_SESSION_RESERVE).max(1);
        let unpinned_used = self
            .sessions
            .iter()
            .flatten()
            .filter(|st| !self.keystore.get(&st.peer_id).is_some_and(|r| r.pinned))
            .count();
        if unpinned_used < unpinned_cap && self.sessions.iter().any(Option::is_none) {
            return true;
        }
        self.sessions.iter().flatten().any(|st| {
            let st_pinned = self.keystore.get(&st.peer_id).is_some_and(|r| r.pinned);
            let st_sos_protected = self.sos_protected_peers.contains(&Some(st.peer_id));
            if st_pinned || st_sos_protected {
                return false;
            }
            if !st.local_engaged {
                return true;
            }
            !(st.last_activity_ms > 0
                && now_ms.saturating_sub(st.last_activity_ms) < RECENT_UNPINNED_SESSION_PROTECT_MS)
        })
    }

    /// Install a verified RFC-0003 §6.4 / DE-01 §2.5 `open_x25519` post-SOS rescue **initiator**
    /// session for `victim_open_src_id` and atomically re-anchor that peer's `AuthReplayTable`
    /// slot to `(msg2_epoch, msg2_seq)`.
    ///
    /// Fails closed (`NodeError::InvalidInput`) unless:
    /// - `session.is_initiator() && session.is_open_rescue_handshake()` (cryptographically
    ///   derived from `NoiseHandshake::new_open_rescue_initiator` under the `kestrel-v1-sos-h`
    ///   prologue),
    /// - `msg2_epoch != 0 && msg2_seq != 0` (authenticated inside the 20-byte immutable header
    ///   mixed into `try_read_msg2_bound` before AEAD decrypt), and
    /// - `victim_open_src_id` is NOT a pinned private peer in `keystore`.
    ///
    /// Installs strictly as `DmSessionKind::OpenRescueInitiator` with `allow_owner_evict = false`
    /// (`DE-01 §2.5`), so it counts against the unpinned cap, NEVER evicts a recently-active owner
    /// chat (returning `Err(NodeError::TableFull)` when full), and replaces only an existing
    /// `OpenRescueInitiator` slot for `victim_open_src_id` (purging only `OpenRescueInitiator`
    /// pending reliable DMs). Captured boot-1 `DM_DATA` / `ACK_RECEIPT` frames at `epoch_1 > epoch_2`
    /// fail AEAD/HMAC under the new session and never pollute the re-anchored `ReplaySlot`.
    pub fn install_open_rescue_initiator_session_at(
        &mut self,
        victim_open_src_id: [u8; 8],
        session: DmSession,
        msg2_epoch: u16,
        msg2_seq: u32,
        now_ms: u64,
    ) -> Result<(), NodeError> {
        if !session.is_initiator()
            || !session.is_open_rescue_handshake()
            || msg2_epoch == 0
            || msg2_seq == 0
            || self
                .keystore
                .get(&victim_open_src_id)
                .is_some_and(|r| r.pinned)
        {
            return Err(NodeError::InvalidInput);
        }
        self.install_dm_session_inner(
            victim_open_src_id,
            session,
            now_ms,
            false,
            DmSessionKind::OpenRescueInitiator,
        )?;
        self.reanchor_open_rescue_replay_slot(victim_open_src_id, msg2_epoch, msg2_seq);
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn install_dm_session_inner(
        &mut self,
        peer_id: [u8; 8],
        session: DmSession,
        now_ms: u64,
        allow_owner_evict: bool,
        session_kind: DmSessionKind,
    ) -> Result<(), NodeError> {
        let in_owner_group = session_kind == DmSessionKind::Private
            && self
                .groups
                .iter()
                .flatten()
                .any(|g| g.is_member_owner_added(peer_id));
        let is_owner_initiated = session.is_initiator() && allow_owner_evict;
        let engaged = is_owner_initiated || in_owner_group;

        for slot in &mut self.sessions {
            if let Some(st) = slot.as_mut() {
                if st.peer_id == peer_id && st.session_kind == session_kind {
                    st.active = session;
                    st.pending = None;
                    st.created_ms = now_ms;
                    st.last_activity_ms = now_ms;
                    st.local_engaged = engaged || st.local_engaged;
                    st.exchanged_dm = false;
                    st.unacked_failures = 0;
                    st.decrypt_failures = 0;
                    // KC-46: Purge stale already-encrypted DMs from the replaced session
                    // (kind-scoped) while preserving unencrypted heartbeat-held plaintext so it
                    // encrypts under the fresh session keys on release.
                    self.reliable_dm
                        .purge_peer_encrypted_session_kind(&peer_id, session_kind);
                    return Ok(());
                }
            }
        }
        let is_pinned = self.keystore.get(&peer_id).is_some_and(|r| r.pinned);
        let unpinned_cap = MAX_SESSIONS.saturating_sub(PINNED_SESSION_RESERVE).max(1);
        let unpinned_used = self
            .sessions
            .iter()
            .flatten()
            .filter(|st| !self.keystore.get(&st.peer_id).is_some_and(|r| r.pinned))
            .count();

        if is_pinned || unpinned_used < unpinned_cap {
            for slot in &mut self.sessions {
                if slot.is_none() {
                    *slot = Some(SessionSlot {
                        peer_id,
                        active: session,
                        pending: None,
                        created_ms: now_ms,
                        last_activity_ms: now_ms,
                        user_dm_activity_ms: 0,
                        local_engaged: engaged,
                        exchanged_dm: false,
                        session_kind,
                        peer_hs_epoch: 0,
                        last_rx_hops: None,
                        unacked_failures: 0,
                        decrypt_failures: 0,
                    });
                    self.reliable_dm
                        .purge_peer_encrypted_session_kind(&peer_id, session_kind);
                    return Ok(());
                }
            }
        }

        // KC-01 / KA-12 / KC-44 / KC-49 / KC-80 / KC-97: Three-tier unpinned eviction policy:
        // - Tier 1: Unsolicited handshake-only strangers (`!local_engaged && !exchanged_dm`).
        //   When the oldest Tier 1 slot is still within `NEW_SESSION_GRACE_MS` (2 min), evict the
        //   newest Tier 1 slot so a sudden flood of stranger handshakes churns in the tail slot
        //   without displacing a calmly-paired friend awaiting its first DM (`KC-49`).
        // - Tier 2: Unsolicited inbound-only sessions (`!local_engaged && exchanged_dm`) — ALWAYS
        //   evictable (oldest `last_activity_ms`), preventing 6 chatty strangers from ever locking
        //   out honest unpinned newcomers (`KC-44`).
        // - Tier 3: Locally-engaged sessions (`local_engaged`), protected for 10 min against
        //   unsolicited strangers and auto-enrolled `bench-dev` peers (`!in_owner_group`).
        //   * Pinned peers and manual owner-initiated DMs (`KC-80`) may evict any idle slot
        //     (preferring idle group-only slots first).
        //   * Owner-added group members (`KC-97`) and background recovery handshakes (`KC-98`)
        //     may ONLY evict `tier3_recent_grp_idle` — idle slots belonging to another owner-added
        //     group member with no recent user text DM — NEVER recently-active non-group owner
        //     private chats or active user-DM conversations!
        let allow_recent_tier3_evict = is_pinned || is_owner_initiated || in_owner_group;
        let mut tier1_oldest: Option<(usize, u64)> = None;
        let mut tier1_newest: Option<(usize, u64)> = None;
        let mut tier2_oldest: Option<(usize, u64)> = None;
        let mut tier3_expired_oldest: Option<(usize, u64)> = None;
        let mut tier3_recent_grp_idle: Option<(usize, u64)> = None;
        let mut tier3_recent_idle: Option<(usize, u64)> = None;
        let mut tier3_recent_any: Option<(usize, u64)> = None;
        let mut tier4_held_dm_oldest: Option<(usize, u64)> = None;
        for (i, slot) in self.sessions.iter().enumerate() {
            if let Some(st) = slot {
                let st_pinned = self.keystore.get(&st.peer_id).is_some_and(|r| r.pinned);
                let st_sos_protected = self.sos_protected_peers.contains(&Some(st.peer_id));
                if st_pinned || st_sos_protected {
                    continue;
                }
                let st_has_held_dm = st.session_kind == DmSessionKind::Private
                    && self.reliable_dm.has_held_or_deferred_for(&st.peer_id);
                if st_has_held_dm {
                    if tier4_held_dm_oldest.is_none_or(|(_, ts)| st.last_activity_ms <= ts) {
                        tier4_held_dm_oldest = Some((i, st.last_activity_ms));
                    }
                    continue;
                }
                if !st.local_engaged && !st.exchanged_dm {
                    if tier1_oldest.is_none_or(|(_, ts)| st.created_ms <= ts) {
                        tier1_oldest = Some((i, st.created_ms));
                    }
                    if tier1_newest.is_none_or(|(_, ts)| st.created_ms >= ts) {
                        tier1_newest = Some((i, st.created_ms));
                    }
                } else if !st.local_engaged {
                    if tier2_oldest.is_none_or(|(_, ts)| st.last_activity_ms <= ts) {
                        tier2_oldest = Some((i, st.last_activity_ms));
                    }
                } else {
                    let recently_active = st.last_activity_ms > 0
                        && now_ms.saturating_sub(st.last_activity_ms)
                            < RECENT_UNPINNED_SESSION_PROTECT_MS;
                    if !recently_active {
                        if tier3_expired_oldest.is_none_or(|(_, ts)| st.last_activity_ms <= ts) {
                            tier3_expired_oldest = Some((i, st.last_activity_ms));
                        }
                    } else if allow_recent_tier3_evict {
                        let idle = !self.reliable_dm.has_pending_for(&st.peer_id);
                        if idle {
                            let st_in_owner_group = self
                                .groups
                                .iter()
                                .flatten()
                                .any(|g| g.is_member_owner_added(st.peer_id));
                            let user_dm_protected = st.user_dm_activity_ms > 0
                                && now_ms.saturating_sub(st.user_dm_activity_ms)
                                    < RECENT_UNPINNED_SESSION_PROTECT_MS;
                            if st_in_owner_group
                                && !user_dm_protected
                                && tier3_recent_grp_idle
                                    .is_none_or(|(_, ts)| st.last_activity_ms <= ts)
                            {
                                tier3_recent_grp_idle = Some((i, st.last_activity_ms));
                            }
                            if tier3_recent_idle.is_none_or(|(_, ts)| st.last_activity_ms <= ts) {
                                tier3_recent_idle = Some((i, st.last_activity_ms));
                            }
                        }
                        if tier3_recent_any.is_none_or(|(_, ts)| st.last_activity_ms <= ts) {
                            tier3_recent_any = Some((i, st.last_activity_ms));
                        }
                    }
                }
            }
        }
        let tier1_victim = match (tier1_oldest, tier1_newest) {
            (Some((oi, ots)), Some((ni, _))) => {
                let in_grace =
                    now_ms > 0 && ots > 0 && now_ms.saturating_sub(ots) < NEW_SESSION_GRACE_MS;
                Some(if in_grace { ni } else { oi })
            }
            _ => None,
        };
        // Recovery handshakes (`allow_owner_evict == false`) — even to a pinned group member —
        // may ONLY recycle idle group-only slots (`tier3_recent_grp_idle`) and MUST NEVER evict
        // an active owner chat or heartbeat-held DM (`KC-01`, `KC-98`).
        let allow_active_chat_evict = (is_pinned && allow_owner_evict) || is_owner_initiated;
        let tier3_recent_victim = if allow_active_chat_evict {
            tier3_recent_grp_idle
                .or(tier3_recent_idle)
                .or(tier3_recent_any)
        } else if in_owner_group || is_pinned {
            tier3_recent_grp_idle
        } else {
            None
        };
        let victim_idx = tier1_victim
            .or_else(|| tier2_oldest.map(|(i, _)| i))
            .or_else(|| tier3_expired_oldest.map(|(i, _)| i))
            .or_else(|| tier3_recent_victim.map(|(i, _)| i))
            .or_else(|| {
                if allow_active_chat_evict {
                    tier4_held_dm_oldest.map(|(i, _)| i)
                } else {
                    None
                }
            });
        if let Some(vi) = victim_idx {
            let mut evicted_peer: Option<([u8; 8], DmSessionKind)> = None;
            if let Some(slot) = self.sessions.get_mut(vi) {
                if let Some(old) = slot.as_ref() {
                    evicted_peer = Some((old.peer_id, old.session_kind));
                }
                *slot = Some(SessionSlot {
                    peer_id,
                    active: session,
                    pending: None,
                    created_ms: now_ms,
                    last_activity_ms: now_ms,
                    user_dm_activity_ms: 0,
                    local_engaged: engaged,
                    exchanged_dm: false,
                    session_kind,
                    peer_hs_epoch: 0,
                    last_rx_hops: None,
                    unacked_failures: 0,
                    decrypt_failures: 0,
                });
            }
            if let Some((ep, ep_kind)) = evicted_peer {
                let had_held = ep_kind == DmSessionKind::Private
                    && self.reliable_dm.has_held_or_deferred_for(&ep);
                self.reliable_dm.purge_peer_session_kind(&ep, ep_kind);
                if had_held {
                    self.push_reclaimed_held_dm_peer(ep, true);
                }
            }
            self.reliable_dm
                .purge_peer_encrypted_session_kind(&peer_id, session_kind);
            return Ok(());
        }
        self.security_counters.table_full_drops =
            self.security_counters.table_full_drops.saturating_add(1);
        Err(NodeError::TableFull)
    }

    /// Install a responder `DmSession` safely (`KA-11`, `KC-06`, `KC-43`):
    /// - When no session exists for `peer_id`, installs directly as active (`Ok(true)`).
    /// - When an active session already exists AND `peer_epoch > st.peer_hs_epoch` (authenticated
    ///   strictly higher epoch proving the peer rebooted and wiped its RAM session), promotes
    ///   immediately (`Ok(true)`) so responder DMs/SKDs use the new session without delay (`KC-06`).
    /// - Otherwise (same epoch), stores in `st.pending` (`PendingDmSession`, per-slot, zero
    ///   cross-peer eviction, `KC-43`) until the peer's first valid DM promotes it (`Ok(false)`).
    pub fn install_responder_dm_session(
        &mut self,
        peer_id: [u8; 8],
        peer_epoch: u16,
        session: DmSession,
        now_ms: u64,
    ) -> Result<bool, NodeError> {
        self.install_responder_dm_session_inner(
            peer_id,
            peer_epoch,
            session,
            now_ms,
            DmSessionKind::Private,
        )
    }

    /// Install an RFC-0003 §6.4 (`R-01`) `open_x25519` post-SOS rescue responder session
    /// (`DmSessionKind::OpenRescueResponder`), strictly isolated from any private node-identity
    /// session for the same `peer_id`.
    pub fn install_open_rescue_dm_session(
        &mut self,
        peer_id: [u8; 8],
        peer_epoch: u16,
        session: DmSession,
        now_ms: u64,
    ) -> Result<bool, NodeError> {
        self.install_responder_dm_session_inner(
            peer_id,
            peer_epoch,
            session,
            now_ms,
            DmSessionKind::OpenRescueResponder,
        )
    }

    fn install_responder_dm_session_inner(
        &mut self,
        peer_id: [u8; 8],
        peer_epoch: u16,
        session: DmSession,
        now_ms: u64,
        session_kind: DmSessionKind,
    ) -> Result<bool, NodeError> {
        let existing_idx = self.sessions.iter().position(|slot| {
            matches!(slot, Some(st) if st.peer_id == peer_id && st.session_kind == session_kind)
        });
        if let Some(idx) = existing_idx {
            let mut promoted_existing = false;
            if let Some(st) = self.sessions.get_mut(idx).and_then(Option::as_mut) {
                if peer_epoch > 0 && st.peer_hs_epoch > 0 && peer_epoch > st.peer_hs_epoch {
                    st.active = session;
                    st.pending = None;
                    st.created_ms = now_ms;
                    st.last_activity_ms = now_ms;
                    st.exchanged_dm = false;
                    st.peer_hs_epoch = peer_epoch;
                    st.unacked_failures = 0;
                    st.decrypt_failures = 0;
                    promoted_existing = true;
                } else {
                    st.pending = Some((PendingDmSession::from_dm_session(&session), now_ms));
                }
            }
            if promoted_existing {
                self.reliable_dm
                    .purge_peer_encrypted_session_kind(&peer_id, session_kind);
                return Ok(true);
            }
            return Ok(false);
        }
        self.install_dm_session_inner(
            peer_id,
            session,
            now_ms,
            session_kind == DmSessionKind::Private,
            session_kind,
        )?;
        if peer_epoch > 0 {
            for st in self.sessions.iter_mut().flatten() {
                if st.peer_id == peer_id && st.session_kind == session_kind {
                    st.peer_hs_epoch = peer_epoch;
                    break;
                }
            }
        }
        Ok(true)
    }

    /// Returns `true` iff an isolated RFC-0003 §6.4 (`R-01`) `open_x25519` rescue responder DM
    /// session is currently installed for `peer_id`.
    #[must_use]
    pub fn has_open_rescue_dm_session(&self, peer_id: &[u8; 8]) -> bool {
        self.sessions.iter().flatten().any(|st| {
            &st.peer_id == peer_id && st.session_kind == DmSessionKind::OpenRescueResponder
        })
    }

    /// Returns `true` iff an isolated DE-01 §2.5 `open_x25519` rescue **initiator** DM session is
    /// currently installed for `victim_open_src_id`.
    #[must_use]
    pub fn has_open_rescue_initiator_session(&self, victim_open_src_id: &[u8; 8]) -> bool {
        self.sessions.iter().flatten().any(|st| {
            &st.peer_id == victim_open_src_id
                && st.session_kind == DmSessionKind::OpenRescueInitiator
        })
    }

    /// Return the 6-digit SAS code for an established `OpenRescueInitiator` session with
    /// `victim_open_src_id`, if any.
    #[must_use]
    pub fn open_rescue_initiator_session_sas(&self, victim_open_src_id: &[u8; 8]) -> Option<u32> {
        self.sessions
            .iter()
            .flatten()
            .find(|st| {
                &st.peer_id == victim_open_src_id
                    && st.session_kind == DmSessionKind::OpenRescueInitiator
            })
            .map(|st| st.active.sas_code())
    }

    /// Remove ONLY the isolated `open_x25519` rescue responder DM session for `peer_id` (leaving
    /// any private node-identity or `OpenRescueInitiator` session untouched).
    pub fn remove_open_rescue_dm_session(&mut self, peer_id: &[u8; 8]) -> bool {
        for slot in &mut self.sessions {
            if let Some(st) = slot {
                if &st.peer_id == peer_id && st.session_kind == DmSessionKind::OpenRescueResponder {
                    *slot = None;
                    self.reliable_dm
                        .purge_peer_session_kind(peer_id, DmSessionKind::OpenRescueResponder);
                    return true;
                }
            }
        }
        false
    }

    /// Remove ONLY the isolated DE-01 §2.5 `OpenRescueInitiator` session for `victim_open_src_id`
    /// and purge ONLY its pending `OpenRescueInitiator` reliable DMs (leaving any private or
    /// victim-responder session untouched).
    pub fn remove_open_rescue_initiator_session(&mut self, victim_open_src_id: &[u8; 8]) -> bool {
        let mut removed = false;
        for slot in &mut self.sessions {
            if let Some(st) = slot {
                if &st.peer_id == victim_open_src_id
                    && st.session_kind == DmSessionKind::OpenRescueInitiator
                {
                    *slot = None;
                    removed = true;
                    break;
                }
            }
        }
        self.reliable_dm
            .purge_peer_session_kind(victim_open_src_id, DmSessionKind::OpenRescueInitiator);
        removed
    }

    /// Install a responder `DmSession` safely (`KA-11`): if an active session ALREADY exists for
    /// `peer_id`, store the new session as **pending** in that peer's dedicated slot and promote
    /// it ONLY when the first valid `DM_DATA` decrypts under it (`KC-43`).
    pub fn install_pending_dm_session(
        &mut self,
        peer_id: [u8; 8],
        session: DmSession,
        now_ms: u64,
    ) -> Result<(), NodeError> {
        self.install_responder_dm_session(peer_id, 0, session, now_ms)
            .map(|_| ())
    }

    /// Update caller-supplied protected peer IDs (e.g. `PostSosDmWindow::protected_responder_ids`)
    /// shielded from `KeyStore` `Observed` LRU eviction, `NeighborTable` eviction, and DM session
    /// eviction/reaping (`F-05`).
    pub fn set_sos_protected_peers(&mut self, peers: [Option<[u8; 8]>; 2]) {
        self.sos_protected_peers = peers;
    }

    /// Promote an existing private node-identity DM session for `peer_id` to locally engaged (`Tier 3`).
    pub fn mark_dm_session_local_engaged(&mut self, peer_id: &[u8; 8], now_ms: u64) -> bool {
        for st in self.sessions.iter_mut().flatten() {
            if &st.peer_id == peer_id && st.session_kind == DmSessionKind::Private {
                st.local_engaged = true;
                st.last_activity_ms = st.last_activity_ms.max(now_ms);
                return true;
            }
        }
        false
    }

    /// Promote an isolated RFC-0003 §6.4 `open_x25519` rescue responder DM session to locally
    /// engaged (`Tier 3`), never touching any coexisting private session for `peer_id`.
    pub fn mark_open_rescue_session_local_engaged(
        &mut self,
        peer_id: &[u8; 8],
        now_ms: u64,
    ) -> bool {
        for st in self.sessions.iter_mut().flatten() {
            if &st.peer_id == peer_id && st.session_kind == DmSessionKind::OpenRescueResponder {
                st.local_engaged = true;
                st.last_activity_ms = st.last_activity_ms.max(now_ms);
                return true;
            }
        }
        false
    }

    /// Demote `local_engaged` on an existing private DM session.
    pub fn clear_dm_session_local_engaged(&mut self, peer_id: &[u8; 8]) -> bool {
        for st in self.sessions.iter_mut().flatten() {
            if &st.peer_id == peer_id && st.session_kind == DmSessionKind::Private {
                st.local_engaged = false;
                return true;
            }
        }
        false
    }

    /// Demote `local_engaged` on an isolated `open_x25519` rescue responder session (`F-07`), never
    /// disturbing a coexisting private DM session for `peer_id`.
    pub fn clear_open_rescue_session_local_engaged(&mut self, peer_id: &[u8; 8]) -> bool {
        for st in self.sessions.iter_mut().flatten() {
            if &st.peer_id == peer_id && st.session_kind == DmSessionKind::OpenRescueResponder {
                st.local_engaged = false;
                return true;
            }
        }
        false
    }

    /// Remove an active/stale private DM session for `peer_id` and purge queued private reliable
    /// DMs for it (`KA-09`, `KC-46`), leaving any isolated rescue session untouched.
    pub fn remove_dm_session(&mut self, peer_id: &[u8; 8]) -> bool {
        self.reliable_dm
            .purge_peer_session_kind(peer_id, DmSessionKind::Private);
        for slot in &mut self.sessions {
            if let Some(st) = slot {
                if &st.peer_id == peer_id && st.session_kind == DmSessionKind::Private {
                    *slot = None;
                    return true;
                }
            }
        }
        false
    }

    /// Tear down a stale `Private` DM session before automatic `KC-04` re-handshake: purges
    /// stale already-encrypted ciphertexts while preserving unencrypted heartbeat-held plaintext
    /// so it encrypts cleanly once the fresh session installs (`forget_peer`/`re_pair` still use
    /// [`Self::remove_dm_session`] to wipe explicitly).
    pub fn remove_dm_session_keep_held(&mut self, peer_id: &[u8; 8]) -> bool {
        self.reliable_dm
            .purge_peer_encrypted_session_kind(peer_id, DmSessionKind::Private);
        for slot in &mut self.sessions {
            if let Some(st) = slot {
                if &st.peer_id == peer_id && st.session_kind == DmSessionKind::Private {
                    *slot = None;
                    return true;
                }
            }
        }
        false
    }

    /// Wipe all active/pending DM sessions, reliable DM retries, and installed groups from RAM
    /// (used after `FactoryReset`, `KC-24`).
    pub fn clear_all_sessions(&mut self) {
        for slot in &mut self.sessions {
            if let Some(st) = slot {
                let pid = st.peer_id;
                self.reliable_dm.purge_peer(&pid);
            }
            *slot = None;
        }
        for grp in &mut self.groups {
            *grp = None;
        }
        self.last_hop_evidence.clear();
    }

    /// Returns `true` when the active private DM session with `peer_id` should trigger a fresh
    /// X25519 DH ratchet step (`KA-13`), deferred while any `want_ack` DM to `peer_id` is in flight.
    #[must_use]
    pub fn dm_needs_dh_ratchet(&self, peer_id: &[u8; 8], now_ms: u64) -> bool {
        if self.reliable_dm.has_pending_for(peer_id) {
            return false;
        }
        self.sessions
            .iter()
            .flatten()
            .find(|st| &st.peer_id == peer_id && st.session_kind == DmSessionKind::Private)
            .is_some_and(|st| st.active.needs_dh_ratchet(now_ms))
    }

    /// Returns `true` when the isolated `open_x25519` rescue responder session with `peer_id`
    /// needs a fresh X25519 DH ratchet step (`KA-13`).
    #[must_use]
    pub fn open_rescue_dm_needs_dh_ratchet(&self, peer_id: &[u8; 8], now_ms: u64) -> bool {
        if self.reliable_dm.has_pending_for(peer_id) {
            return false;
        }
        self.sessions
            .iter()
            .flatten()
            .find(|st| {
                &st.peer_id == peer_id && st.session_kind == DmSessionKind::OpenRescueResponder
            })
            .is_some_and(|st| st.active.needs_dh_ratchet(now_ms))
    }

    /// Returns `true` when the isolated DE-01 `OpenRescueInitiator` session with `peer_id` needs a
    /// fresh X25519 DH ratchet step (`KA-13`).
    #[must_use]
    pub fn open_rescue_initiator_dm_needs_dh_ratchet(
        &self,
        peer_id: &[u8; 8],
        now_ms: u64,
    ) -> bool {
        if self.reliable_dm.has_pending_for(peer_id) {
            return false;
        }
        self.sessions
            .iter()
            .flatten()
            .find(|st| {
                &st.peer_id == peer_id && st.session_kind == DmSessionKind::OpenRescueInitiator
            })
            .is_some_and(|st| st.active.needs_dh_ratchet(now_ms))
    }

    /// Record a completed reliable-DM exhaustion for a private session with `peer_id`; returns
    /// `true` when consecutive unacked failures reach the `KA-09` threshold.
    pub fn note_dm_delivery_failure(&mut self, peer_id: &[u8; 8]) -> bool {
        for st in self.sessions.iter_mut().flatten() {
            if &st.peer_id == peer_id && st.session_kind == DmSessionKind::Private {
                st.unacked_failures = st.unacked_failures.saturating_add(1);
                return st.unacked_failures >= 2;
            }
        }
        false
    }

    /// Install a `GroupChannel`, returning its slot index.
    pub fn install_group(
        &mut self,
        mut group: GroupChannel<MAX_PEERS>,
    ) -> Result<usize, NodeError> {
        // KA-10 / KC-05: eagerly synchronize our own Mode A sender chain to `self.epoch`
        // (binding epoch 0 or advancing one-way across reboots) before any SKD can be issued,
        // and mark `groups_dirty` whenever the chain epoch actually advanced so idle boots persist.
        let own_id = *self.identity.node_id();
        if group.mode() == GroupMode::SignedSenderKeys && group.has_sender_chain(own_id) {
            let prev_ep = group.sender_chain_full(&own_id).map_or(0, |(ep, _, _)| ep);
            if group
                .advance_sender_chain_to_epoch(own_id, self.epoch)
                .is_ok()
                && prev_ep != self.epoch
            {
                self.groups_dirty = true;
            }
        } else {
            group.bind_sender_epoch(own_id, self.epoch);
        }
        self.keystore_dirty = true;
        for (idx, slot) in self.groups.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(group);
                return Ok(idx);
            }
        }
        self.security_counters.table_full_drops =
            self.security_counters.table_full_drops.saturating_add(1);
        Err(NodeError::TableFull)
    }

    /// Check whether an active private node-identity `Noise_IK` `DmSession` is established with
    /// `peer_id` (excludes isolated RFC-0003 §6.4 / DE-01 open-rescue sessions).
    #[must_use]
    pub fn has_dm_session(&self, peer_id: &[u8; 8]) -> bool {
        self.sessions
            .iter()
            .flatten()
            .any(|st| &st.peer_id == peer_id && st.session_kind == DmSessionKind::Private)
    }

    /// SAS of the installed `OpenRescueResponder` session for `peer_id` (deep review a3-4: the
    /// person's device shows it only once that responder is established).
    #[must_use]
    pub fn open_rescue_responder_session_sas(&self, peer_id: &[u8; 8]) -> Option<u32> {
        self.sessions
            .iter()
            .flatten()
            .find(|st| {
                &st.peer_id == peer_id && st.session_kind == DmSessionKind::OpenRescueResponder
            })
            .map(|st| st.active.sas_code())
    }

    /// Return the 6-digit SAS code for an established private `DmSession` with `peer_id`, if any.
    #[must_use]
    pub fn dm_session_sas(&self, peer_id: &[u8; 8]) -> Option<u32> {
        self.sessions
            .iter()
            .flatten()
            .find(|st| &st.peer_id == peer_id && st.session_kind == DmSessionKind::Private)
            .map(|st| st.active.sas_code())
    }

    /// Borrow an installed `GroupChannel` by slot index.
    #[must_use]
    pub fn group(&self, idx: usize) -> Option<&GroupChannel<MAX_PEERS>> {
        self.groups.get(idx).and_then(Option::as_ref)
    }

    /// Mutably borrow an installed `GroupChannel` by slot index (e.g., to install a sender chain).
    pub fn group_mut(&mut self, idx: usize) -> Option<&mut GroupChannel<MAX_PEERS>> {
        self.groups.get_mut(idx).and_then(Option::as_mut)
    }

    /// Allocate the next monotonic wire sequence number for externally framed control/handshake TX.
    pub fn alloc_wire_seq(&mut self) -> Result<u32, NodeError> {
        self.alloc_seq()
    }

    /// Record an externally constructed outbound frame for own-echo suppression.
    pub fn record_outbound_frame(&mut self, epoch: u16, seq: u32, frame: &[u8]) {
        self.record_outbound(epoch, seq, frame);
    }

    fn alloc_seq(&mut self) -> Result<u32, NodeError> {
        let seq = self.next_seq;
        if seq == 0 {
            return Err(NodeError::CounterExhausted);
        }
        self.next_seq = seq.checked_add(1).ok_or(NodeError::CounterExhausted)?;
        Ok(seq)
    }

    fn record_outbound(&mut self, epoch: u16, seq: u32, frame: &[u8]) {
        let Some(d12) = RelaySeenRing::<1>::frame_digest(frame) else {
            return;
        };
        let d8 = [
            d12[0], d12[1], d12[2], d12[3], d12[4], d12[5], d12[6], d12[7],
        ];
        if let Some(slot) = self.outbound.get_mut(self.outbound_cursor) {
            *slot = OutboundEcho {
                used: true,
                epoch,
                seq,
                digest8: d8,
            };
        }
        self.outbound_cursor = (self.outbound_cursor + 1) % self.outbound.len();
    }

    fn is_own_echo(&self, hdr: &FrameHeader, frame: &[u8]) -> bool {
        if hdr.src_id != *self.identity.node_id() {
            return false;
        }
        let Some(d12) = RelaySeenRing::<1>::frame_digest(frame) else {
            return false;
        };
        let d8 = [
            d12[0], d12[1], d12[2], d12[3], d12[4], d12[5], d12[6], d12[7],
        ];
        self.outbound
            .iter()
            .any(|e| e.used && e.epoch == hdr.epoch && e.seq == hdr.seq && e.digest8 == d8)
    }

    fn check_replay(&self, peer_id: [u8; 8], epoch: u16, seq: u32) -> ReplayVerdict {
        for slot in &self.replay {
            if slot.used && slot.peer_id == peer_id {
                return slot.window.check(epoch, seq);
            }
        }
        if epoch == 0 || seq == 0 {
            ReplayVerdict::RejectReplay
        } else {
            ReplayVerdict::AcceptCandidate
        }
    }

    /// Returns `true` iff `(epoch, seq)` is valid (non-zero) and strictly above the highest
    /// committed `(max_epoch, max_seq)` in `peer_id`'s replay window (`KC-98`).
    fn is_replay_strictly_above_max(&self, peer_id: [u8; 8], epoch: u16, seq: u32) -> bool {
        if epoch == 0 || seq == 0 {
            return false;
        }
        for slot in &self.replay {
            if slot.used && slot.peer_id == peer_id {
                return slot.window.is_strictly_above_max(epoch, seq);
            }
        }
        true
    }

    /// Returns the 16-bit same-epoch selective acknowledgment (`SACK`) bitmap anchored
    /// immediately below `(acked_epoch, acked_seq)` for `peer_id` (`RFC-0003 §4`).
    fn replay_sack_bitmap(&self, peer_id: [u8; 8], acked_epoch: u16, acked_seq: u32) -> u16 {
        for slot in &self.replay {
            if slot.used && slot.peer_id == peer_id {
                return slot.window.sack_bitmap_16(acked_epoch, acked_seq);
            }
        }
        0
    }

    fn commit_replay(&mut self, peer_id: [u8; 8], epoch: u16, seq: u32) -> bool {
        self.replay_clock = self.replay_clock.saturating_add(1);
        let touch = self.replay_clock;
        let mark_protected = self.is_protected_replay_peer(peer_id);
        for slot in &mut self.replay {
            if slot.used && slot.peer_id == peer_id {
                let (old_ep, old_seq, _) = slot.window.raw_parts();
                let ok = slot.window.commit(epoch, seq);
                if ok {
                    if old_ep == 0 || epoch > old_ep {
                        slot.ble_first_mask = 0;
                        slot.ble_first_sec = 0;
                    } else if seq > old_seq {
                        let shift = seq - old_seq;
                        slot.ble_first_mask = if shift >= 32 {
                            slot.ble_first_sec = 0;
                            0
                        } else {
                            slot.ble_first_mask << shift
                        };
                    }
                    slot.last_touch = touch;
                    if mark_protected {
                        self.replay_dirty = true;
                        self.replay_commits_since_save =
                            self.replay_commits_since_save.saturating_add(1);
                    }
                }
                return ok;
            }
        }
        for slot in &mut self.replay {
            if !slot.used {
                let mut w = ReplayWindow::new();
                let ok = w.commit(epoch, seq);
                if ok {
                    *slot = ReplaySlot {
                        used: true,
                        ble_first_mask: 0,
                        ble_first_sec: 0,
                        peer_id,
                        window: w,
                        last_touch: touch,
                    };
                    if mark_protected {
                        self.replay_dirty = true;
                        self.replay_commits_since_save =
                            self.replay_commits_since_save.saturating_add(1);
                    }
                }
                return ok;
            }
        }
        // Security (KST-06): evict oldest UNPROTECTED slot; never evict pinned/DM/group peers.
        let mut evict_idx: Option<usize> = None;
        let mut oldest_touch = u32::MAX;
        for (i, slot) in self.replay.iter().enumerate() {
            if !self.is_protected_replay_peer(slot.peer_id) && slot.last_touch < oldest_touch {
                oldest_touch = slot.last_touch;
                evict_idx = Some(i);
            }
        }
        if let Some(idx) = evict_idx {
            let mut w = ReplayWindow::new();
            let ok = w.commit(epoch, seq);
            if ok {
                if let Some(slot) = self.replay.get_mut(idx) {
                    *slot = ReplaySlot {
                        used: true,
                        ble_first_mask: 0,
                        ble_first_sec: 0,
                        peer_id,
                        window: w,
                        last_touch: touch,
                    };
                }
                if mark_protected {
                    self.replay_dirty = true;
                    self.replay_commits_since_save =
                        self.replay_commits_since_save.saturating_add(1);
                }
            }
            return ok;
        }
        self.security_counters.table_full_drops =
            self.security_counters.table_full_drops.saturating_add(1);
        false
    }

    /// Replace the entire `ReplaySlot` for `peer_id` with a fresh `ReplayWindow` anchored at
    /// `(epoch, seq)` and zeroed `ble_first_mask`/`ble_first_sec`, marking `replay_dirty = true`.
    /// Called strictly from [`Self::install_open_rescue_initiator_session_at`] after verified
    /// `open_x25519` `Msg2` session replacement.
    fn reanchor_open_rescue_replay_slot(&mut self, peer_id: [u8; 8], epoch: u16, seq: u32) {
        self.replay_clock = self.replay_clock.saturating_add(1);
        let touch = self.replay_clock;
        let mut w = ReplayWindow::new();
        if !w.commit(epoch, seq) {
            return;
        }
        let fresh_slot = ReplaySlot {
            used: true,
            ble_first_mask: 0,
            ble_first_sec: 0,
            peer_id,
            window: w,
            last_touch: touch,
        };
        for slot in &mut self.replay {
            if slot.used && slot.peer_id == peer_id {
                *slot = fresh_slot;
                self.replay_dirty = true;
                self.replay_commits_since_save = self.replay_commits_since_save.saturating_add(1);
                return;
            }
        }
        for slot in &mut self.replay {
            if !slot.used {
                *slot = fresh_slot;
                self.replay_dirty = true;
                self.replay_commits_since_save = self.replay_commits_since_save.saturating_add(1);
                return;
            }
        }
        let mut evict_idx: Option<usize> = None;
        let mut oldest_touch = u32::MAX;
        for (i, slot) in self.replay.iter().enumerate() {
            if !self.is_protected_replay_peer(slot.peer_id) && slot.last_touch < oldest_touch {
                oldest_touch = slot.last_touch;
                evict_idx = Some(i);
            }
        }
        if let Some(idx) = evict_idx {
            if let Some(slot) = self.replay.get_mut(idx) {
                *slot = fresh_slot;
                self.replay_dirty = true;
                self.replay_commits_since_save = self.replay_commits_since_save.saturating_add(1);
                return;
            }
        }
        self.security_counters.table_full_drops =
            self.security_counters.table_full_drops.saturating_add(1);
    }

    fn estimate_airtime_ms(&self, frame_len: usize) -> u32 {
        lora_airtime_ms(
            frame_len,
            self.airtime_params.sf,
            self.airtime_params.bw_khz,
            self.airtime_params.cr_denom,
            self.airtime_params.preamble_syms,
        )
        .unwrap_or(500)
    }

    fn check_local_tx_budget_via(
        &mut self,
        est_frame_len: usize,
        via_ble: bool,
    ) -> Result<u32, NodeError> {
        if via_ble {
            return Ok(0);
        }
        if !self.lora_tx_enabled {
            self.security_counters.duty_cycle_refusals =
                self.security_counters.duty_cycle_refusals.saturating_add(1);
            return Err(NodeError::DutyCycleExceeded);
        }
        let airtime = self.estimate_airtime_ms(est_frame_len);
        if !self.duty_cycle.can_transmit(airtime, true) {
            self.security_counters.duty_cycle_refusals =
                self.security_counters.duty_cycle_refusals.saturating_add(1);
            return Err(NodeError::DutyCycleExceeded);
        }
        Ok(airtime)
    }

    fn check_local_tx_budget(&mut self, est_frame_len: usize) -> Result<u32, NodeError> {
        self.check_local_tx_budget_via(est_frame_len, false)
    }

    fn check_and_record_local_tx_via(
        &mut self,
        frame_len: usize,
        via_ble: bool,
    ) -> Result<(), NodeError> {
        if via_ble {
            return Ok(());
        }
        let airtime = self.check_local_tx_budget_via(frame_len, false)?;
        if !self.defer_tx_accounting {
            self.duty_cycle.record_tx(airtime);
        }
        Ok(())
    }

    fn check_and_record_local_tx(&mut self, frame_len: usize) -> Result<(), NodeError> {
        self.check_and_record_local_tx_via(frame_len, false)
    }

    /// Build and record a self-certifying `BEACON_IDENTITY` frame for LoRa RF.
    pub fn send_beacon(
        &mut self,
        meta_cbor: &[u8],
        hop_start: u8,
        ok_to_bridge: bool,
        out: &mut [u8],
    ) -> Result<usize, NodeError> {
        self.send_beacon_via(meta_cbor, hop_start, ok_to_bridge, false, out)
    }

    /// Build and record a self-certifying `BEACON_IDENTITY` frame for LoRa (`via_ble = false`)
    /// or BLE (`via_ble = true`, exempt from LoRa Receive-Only and LoRa duty-cycle accounting).
    pub fn send_beacon_via(
        &mut self,
        meta_cbor: &[u8],
        hop_start: u8,
        ok_to_bridge: bool,
        via_ble: bool,
        out: &mut [u8],
    ) -> Result<usize, NodeError> {
        // Security (KA-01): check duty-cycle & LoRa TX gate BEFORE allocating sequence number!
        let est_len = (HEADER_LEN + 64 + 64 + meta_cbor.len()).min(LORA_MAX_FRAME_LEN);
        let _ = self.check_local_tx_budget_via(est_len, via_ble)?;
        let seq = self.alloc_seq()?;
        let n = self
            .identity
            .build_beacon(self.epoch, seq, meta_cbor, hop_start, ok_to_bridge, out)
            .map_err(NodeError::Crypto)?;
        self.check_and_record_local_tx_via(n, via_ble)?;
        if let Some(frame) = out.get(..n) {
            self.record_outbound(self.epoch, seq, frame);
        }
        Ok(n)
    }

    /// Encrypt and record a forward-secret best-effort `DM_DATA` frame (`now_ms = 0`).
    ///
    /// Reliable DMs (`want_ack = true`) require a non-zero timestamp for `ReliableDmQueue` retry
    /// tracking and MUST use [`Self::send_dm_directed`] (or [`Self::send_dm_directed_via`]); passing
    /// `want_ack = true` here fails closed with [`NodeError::InvalidInput`].
    #[allow(clippy::too_many_arguments)]
    pub fn send_dm(
        &mut self,
        peer_id: [u8; 8],
        payload_cbor: &[u8],
        hop_start: u8,
        want_ack: bool,
        ok_to_bridge: bool,
        new_dh_priv: Option<[u8; 32]>,
        out: &mut [u8],
    ) -> Result<usize, NodeError> {
        self.send_dm_directed(
            peer_id,
            payload_cbor,
            hop_start,
            want_ack,
            ok_to_bridge,
            new_dh_priv,
            0,
            false,
            out,
        )
    }

    /// Encrypt and record a forward-secret `DM_DATA` frame, populating the mutable `next_hop`
    /// field from `NextHopTable` when a fresh ACK-learned route exists (`RFC-0004 §2.3`),
    /// or marking `TRANSIT_FALLBACK_FLOOD` when `force_fallback_flood == true`.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn send_dm_directed(
        &mut self,
        peer_id: [u8; 8],
        payload_cbor: &[u8],
        hop_start: u8,
        want_ack: bool,
        ok_to_bridge: bool,
        new_dh_priv: Option<[u8; 32]>,
        now_ms: u64,
        force_fallback_flood: bool,
        out: &mut [u8],
    ) -> Result<usize, NodeError> {
        self.send_dm_directed_inner(
            peer_id,
            payload_cbor,
            hop_start,
            want_ack,
            ok_to_bridge,
            new_dh_priv,
            now_ms,
            force_fallback_flood,
            false,
            DmTrafficKind::User,
            out,
        )
    }

    /// Transport-aware [`Self::send_dm_directed`]. When `via_ble == true`, bypasses LoRa
    /// Receive-Only / duty-cycle gating and records `via_ble = true` in `ReliableDmQueue` so
    /// retries stay strictly on BLE and never leak onto LoRa RF.
    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::fn_params_excessive_bools
    )]
    pub fn send_dm_directed_via(
        &mut self,
        peer_id: [u8; 8],
        payload_cbor: &[u8],
        hop_start: u8,
        want_ack: bool,
        ok_to_bridge: bool,
        new_dh_priv: Option<[u8; 32]>,
        now_ms: u64,
        force_fallback_flood: bool,
        via_ble: bool,
        out: &mut [u8],
    ) -> Result<usize, NodeError> {
        self.send_dm_directed_inner(
            peer_id,
            payload_cbor,
            hop_start,
            want_ack,
            ok_to_bridge,
            new_dh_priv,
            now_ms,
            force_fallback_flood,
            via_ble,
            DmTrafficKind::User,
            out,
        )
    }

    /// Encrypt a forward-secret RFC-0004 §4.0a / RFC-0003 §6.4 rescue `DM_DATA` frame strictly on
    /// an isolated `DmSessionKind::OpenRescueResponder` session for an actively SOS-protected
    /// responder (`self.sos_protected_peers`). Refuses non-protected peers at the node layer
    /// (`NodeError::NotFound`) and forces `ok_to_bridge = false` while leaving `lora_tx_enabled`
    /// untouched so ordinary traffic remains strictly locked pre-region.
    #[allow(clippy::too_many_arguments)]
    pub fn send_sos_rescue_dm(
        &mut self,
        peer_id: [u8; 8],
        payload_cbor: &[u8],
        hop_start: u8,
        want_ack: bool,
        new_dh_priv: Option<[u8; 32]>,
        now_ms: u64,
        out: &mut [u8],
    ) -> Result<usize, NodeError> {
        if !self.sos_protected_peers.contains(&Some(peer_id)) {
            return Err(NodeError::NotFound);
        }
        self.send_dm_directed_inner(
            peer_id,
            payload_cbor,
            hop_start,
            want_ack,
            false,
            new_dh_priv,
            now_ms,
            false,
            false,
            DmTrafficKind::SosRescue,
            out,
        )
    }

    /// Encrypt a forward-secret DE-01 §2.5 rescuer-side `DM_DATA` frame strictly on an isolated
    /// `DmSessionKind::OpenRescueInitiator` session (`ok_to_bridge = false`, rendezvous duty
    /// metered by `BenchApp`, using the rescuer's own `(self.epoch, self.alloc_seq())` and the
    /// Msg2-seeded `last_rx_hops`).
    #[allow(clippy::too_many_arguments)]
    pub fn send_open_rescue_initiator_dm(
        &mut self,
        victim_open_src_id: [u8; 8],
        payload_cbor: &[u8],
        hop_start: u8,
        want_ack: bool,
        new_dh_priv: Option<[u8; 32]>,
        now_ms: u64,
        out: &mut [u8],
    ) -> Result<usize, NodeError> {
        self.send_dm_directed_inner(
            victim_open_src_id,
            payload_cbor,
            hop_start,
            want_ack,
            false,
            new_dh_priv,
            now_ms,
            false,
            false,
            DmTrafficKind::SosRescueInitiator,
            out,
        )
    }

    /// Encrypt and hold an ordinary `Private` LoRa DM (`want_ack = true`) for an off-home SOS
    /// Hold an ordinary private `want_ack` DM in plaintext until the recipient's next off-home
    /// SOS heartbeat check-in (`R-07 v2.2 §5.5`, `v2.3 §1–2`, `Part 1 v3`).
    ///
    /// Defers wire sequence allocation and Noise encryption until release time (`poll_reliable_dm_retry`)
    /// so hours of intervening traffic never advance the recipient's 64-frame replay window past
    /// the held DM. Fails closed with `NodeError::TableFull` once `MAX_HELD_DMS_PER_PEER` (`2`)
    /// slots are already held for `peer_id`.
    pub fn send_dm_held_for_heartbeat(
        &mut self,
        peer_id: [u8; 8],
        payload_cbor: &[u8],
        hop_start: u8,
        now_ms: u64,
        _out: &mut [u8],
    ) -> Result<usize, NodeError> {
        // Reserve worst-case DM overhead (HEADER_LEN + 36-byte DH ratchet header + 16-byte AEAD tag)
        // so deferred encryption at release time is guaranteed to fit within `LORA_MAX_FRAME_LEN`.
        const MAX_HELD_DM_PLAINTEXT: usize = LORA_MAX_FRAME_LEN - HEADER_LEN - 36 - 16;
        const {
            assert!(
                MAX_SESSIONS > PINNED_SESSION_RESERVE + SOS_PROTECTED_PEER_CAP,
                "heartbeat DM holds require MAX_SESSIONS > PINNED_SESSION_RESERVE + SOS_PROTECTED_PEER_CAP so >= 1 unpinned slot stays evictable"
            );
        }
        if now_ms == 0 || payload_cbor.is_empty() || payload_cbor.len() > MAX_HELD_DM_PLAINTEXT {
            return Err(NodeError::InvalidInput);
        }
        if !self.lora_tx_enabled {
            return Err(NodeError::DutyCycleExceeded);
        }
        if self.reliable_dm.is_full()
            || self.reliable_dm.held_count_for(&peer_id)
                >= kestrel_core::routing::MAX_HELD_DMS_PER_PEER
            || self.reliable_dm.held_count_total() >= kestrel_core::routing::MAX_HELD_DMS_TOTAL
        {
            self.security_counters.table_full_drops =
                self.security_counters.table_full_drops.saturating_add(1);
            return Err(NodeError::TableFull);
        }
        // Verify an established Private session exists BEFORE enqueuing.
        if !self
            .sessions
            .iter()
            .flatten()
            .any(|st| st.peer_id == peer_id && st.session_kind == DmSessionKind::Private)
        {
            return Err(NodeError::NotFound);
        }
        let est_wire = (HEADER_LEN + 4 + payload_cbor.len() + 16).min(LORA_MAX_FRAME_LEN);
        let airtime_ms = u64::from(self.estimate_airtime_ms(est_wire));
        let retry_ms = 2_200u64.saturating_add(airtime_ms.saturating_mul(2));
        if !self.reliable_dm.track_held_plaintext_for_heartbeat(
            peer_id,
            hop_start,
            payload_cbor,
            retry_ms,
        ) {
            self.security_counters.table_full_drops =
                self.security_counters.table_full_drops.saturating_add(1);
            return Err(NodeError::TableFull);
        }
        Ok(payload_cbor.len())
    }

    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::fn_params_excessive_bools
    )]
    fn send_dm_directed_inner(
        &mut self,
        peer_id: [u8; 8],
        payload_cbor: &[u8],
        hop_start: u8,
        want_ack: bool,
        ok_to_bridge: bool,
        new_dh_priv: Option<[u8; 32]>,
        now_ms: u64,
        force_fallback_flood: bool,
        via_ble: bool,
        kind: DmTrafficKind,
        out: &mut [u8],
    ) -> Result<usize, NodeError> {
        // Fail closed rather than transmitting an untracked `want_ack = true` DM when the caller
        // provides `now_ms == 0` (e.g., via `send_dm()`), since `ReliableDmQueue` requires a real
        // monotonic clock for retry/exhaustion timers.
        if want_ack && now_ms == 0 {
            return Err(NodeError::InvalidInput);
        }
        let session_kind = match kind {
            DmTrafficKind::SosRescue => DmSessionKind::OpenRescueResponder,
            DmTrafficKind::SosRescueInitiator => DmSessionKind::OpenRescueInitiator,
            DmTrafficKind::User | DmTrafficKind::ControlSkd | DmTrafficKind::RecoverySkdReply => {
                DmSessionKind::Private
            }
        };
        // Security (KST-15) & R-07 Part 1 v4 B2: check duty-cycle budget & reliable queue capacity
        // (`KC-45`) BEFORE advancing DM ratchet or seq; rescue-class DMs can reclaim an ordinary
        // `Private` slot if the queue is full so held/private DMs never block rescue DMs.
        if want_ack && !self.reliable_dm.has_capacity_for(session_kind) {
            self.security_counters.table_full_drops =
                self.security_counters.table_full_drops.saturating_add(1);
            return Err(NodeError::TableFull);
        }
        let is_any_rescue = session_kind.is_any_open_rescue();
        let is_victim_rescue = session_kind == DmSessionKind::OpenRescueResponder;
        let est_len = (26 + 36 + payload_cbor.len() + 16).min(LORA_MAX_FRAME_LEN);
        if !is_any_rescue {
            let _ = self.check_local_tx_budget_via(est_len, via_ble)?;
        }
        let (epoch, seq) = if is_victim_rescue {
            (self.open_epoch, self.alloc_open_rescue_seq()?)
        } else {
            (self.epoch, self.alloc_seq()?)
        };
        // Best-effort (`want_ack = false`) DMs only use confirmed (`ACK_RECEIPT`/`LINK_CONTROL`)
        // routes so DM-learned reverse routes can never blackhole fire-and-forget traffic;
        // reliable (`want_ack = true`) DMs also use `dm_only` reverse routes and self-evict after
        // 2 failures.
        let learned_nh = if !via_ble && !is_any_rescue && !force_fallback_flood && now_ms > 0 {
            if want_ack {
                self.next_hops.lookup(peer_id, now_ms)
            } else {
                self.next_hops.lookup_confirmed(peer_id, now_ms)
            }
        } else {
            None
        };
        let st = self
            .sessions
            .iter_mut()
            .flatten()
            .find(|st| st.peer_id == peer_id && st.session_kind == session_kind)
            .ok_or(NodeError::NotFound)?;
        let did_dh_step = new_dh_priv.is_some();
        let n = st
            .active
            .encrypt_dm(
                epoch,
                seq,
                payload_cbor,
                hop_start,
                want_ack,
                ok_to_bridge,
                new_dh_priv,
                out,
            )
            .map_err(NodeError::Crypto)?;
        st.exchanged_dm = true;
        st.local_engaged = true;
        if now_ms > 0 {
            st.last_activity_ms = now_ms;
            if matches!(
                kind,
                DmTrafficKind::User | DmTrafficKind::SosRescue | DmTrafficKind::SosRescueInitiator
            ) {
                st.user_dm_activity_ms = now_ms;
            }
            if did_dh_step {
                st.active.note_dh_step_time(now_ms);
            }
        }
        // Mutate ONLY the mutable routing prefix (bytes 1..4, outside AEAD AAD).
        if force_fallback_flood {
            if let Some(tf) = out.get_mut(1) {
                *tf |= TRANSIT_FALLBACK_FLOOD;
            }
            if let Some(nh_slice) = out.get_mut(2..4) {
                nh_slice.copy_from_slice(&0u16.to_le_bytes());
            }
        } else if let Some(nh) = learned_nh {
            if let Some(nh_slice) = out.get_mut(2..4) {
                nh_slice.copy_from_slice(&nh.to_le_bytes());
            }
        }
        if !is_any_rescue {
            self.check_and_record_local_tx_via(n, via_ble)?;
        }
        if let Some(frame) = out.get(..n) {
            self.record_outbound(epoch, seq, frame);
            if want_ack && now_ms > 0 {
                // KA-06 / KC-03 / KC-51: Derive reliable DM retry timer dynamically from the
                // active regional LoRa airtime, role-tiered CSMA relay slot unit, and observed
                // path length (`last_rx_hops`), so direct links repair quickly (~2.8–3.3 s) while
                // 3-hop Client and RouterFill paths across Bench/US915/EU868 avoid spurious retries.
                let jitter = (u64::from(seq).wrapping_mul(197)
                    ^ u64::from(peer_id[7]).wrapping_mul(31))
                    % 600;
                let airtime_ms = u64::from(self.estimate_airtime_ms(n));
                let unit_ms = (airtime_ms / 24).clamp(24, 48);
                let max_fill_delay_ms = 480u64.saturating_add(unit_ms.saturating_mul(57));
                let observed_hops = self
                    .sessions
                    .iter()
                    .flatten()
                    .find(|st| st.peer_id == peer_id && st.session_kind == session_kind)
                    .and_then(|st| st.last_rx_hops);
                let effective_relays = if via_ble
                    || hop_start == 0
                    || (learned_nh.is_none() && observed_hops == Some(0))
                {
                    0u64
                } else if let Some(obs) = observed_hops {
                    u64::from(obs.min(hop_start))
                } else {
                    u64::from(hop_start)
                };
                let retry_ms = if via_ble {
                    2_500u64.saturating_add(jitter)
                } else if effective_relays == 0 {
                    2_200u64
                        .saturating_add(airtime_ms.saturating_mul(2))
                        .saturating_add(jitter)
                } else {
                    let per_hop_rtt = max_fill_delay_ms
                        .saturating_add(airtime_ms)
                        .saturating_mul(2);
                    airtime_ms
                        .saturating_mul(2)
                        .saturating_add(effective_relays.saturating_mul(per_hop_rtt))
                        .saturating_add(jitter)
                };
                let (tracked, evicted_peer) = self.reliable_dm.track_with_session_kind_evict(
                    peer_id,
                    epoch,
                    seq,
                    frame,
                    retry_ms,
                    now_ms,
                    via_ble,
                    kind == DmTrafficKind::RecoverySkdReply,
                    session_kind,
                );
                if !tracked {
                    self.security_counters.table_full_drops =
                        self.security_counters.table_full_drops.saturating_add(1);
                } else if let Some(ep) = evicted_peer {
                    self.push_reclaimed_held_dm_peer(ep, false);
                }
            }
        }
        Ok(n)
    }

    /// Rotate this node's Mode A sender chain key for `group_idx` (member revocation / PCS).
    /// Callers should follow by sending [`Self::build_sender_key_dist_dm`] to each authorized peer.
    pub fn rotate_own_sender_key(
        &mut self,
        group_idx: usize,
        new_chain_key: [u8; 32],
    ) -> Result<(), NodeError> {
        let own_id = *self.identity.node_id();
        let grp = self
            .groups
            .get_mut(group_idx)
            .and_then(Option::as_mut)
            .ok_or(NodeError::NotFound)?;
        if grp.mode() != GroupMode::SignedSenderKeys {
            return Err(NodeError::Crypto(CryptoError::GroupMismatch));
        }
        grp.rotate_sender_chain(own_id, new_chain_key)
            .map_err(NodeError::Crypto)?;
        grp.bind_sender_epoch(own_id, self.epoch);
        self.groups_dirty = true;
        Ok(())
    }

    /// Distribute this node's current Mode A Sender Chain key for `group_idx` to `peer_id`
    /// strictly inside an authenticated, forward-secret `DM_DATA` frame (`RFC-0003 §5.1`).
    #[allow(clippy::too_many_arguments)]
    pub fn build_sender_key_dist_dm(
        &mut self,
        group_idx: usize,
        peer_id: [u8; 8],
        hop_start: u8,
        want_ack: bool,
        ok_to_bridge: bool,
        now_ms: u64,
        out: &mut [u8],
    ) -> Result<usize, NodeError> {
        self.build_sender_key_dist_dm_opts(
            group_idx,
            peer_id,
            hop_start,
            want_ack,
            ok_to_bridge,
            now_ms,
            false,
            false,
            out,
        )
    }

    /// Transport-aware [`Self::build_sender_key_dist_dm`] (`via_ble = true` stays strictly on BLE).
    #[allow(clippy::too_many_arguments)]
    pub fn build_sender_key_dist_dm_via(
        &mut self,
        group_idx: usize,
        peer_id: [u8; 8],
        hop_start: u8,
        want_ack: bool,
        ok_to_bridge: bool,
        now_ms: u64,
        via_ble: bool,
        out: &mut [u8],
    ) -> Result<usize, NodeError> {
        self.build_sender_key_dist_dm_opts(
            group_idx,
            peer_id,
            hop_start,
            want_ack,
            ok_to_bridge,
            now_ms,
            via_ble,
            false,
            out,
        )
    }

    /// Distribute this node's current Mode A Sender Chain key for `group_idx` to `peer_id`
    /// with explicit `via_ble` transport and `is_recovery_reply` classification so reliable
    /// retries of `SenderKeyReq` replies are metered under the responder reply duty sub-budget
    /// and never trigger KC-04 responder teardown.
    #[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
    pub fn build_sender_key_dist_dm_opts(
        &mut self,
        group_idx: usize,
        peer_id: [u8; 8],
        hop_start: u8,
        want_ack: bool,
        ok_to_bridge: bool,
        now_ms: u64,
        via_ble: bool,
        is_recovery_reply: bool,
        out: &mut [u8],
    ) -> Result<usize, NodeError> {
        let own_id = *self.identity.node_id();
        let (group_id, chain_key, epoch_root) = {
            let grp = self
                .groups
                .get_mut(group_idx)
                .and_then(Option::as_mut)
                .ok_or(NodeError::NotFound)?;
            if grp.mode() != GroupMode::SignedSenderKeys {
                return Err(NodeError::Crypto(CryptoError::GroupMismatch));
            }
            // KC-05: Synchronize our own sender chain to `self.epoch` BEFORE snapshotting
            // `(chain_key, epoch_root)` so a post-reboot SKD before the first group frame
            // always carries the new epoch's derived chain key AND consistent `epoch_root`!
            let (ck, root) = grp
                .advance_sender_chain_to_epoch(own_id, self.epoch)
                .map_err(NodeError::Crypto)?;
            (*grp.group_id(), ck, root)
        };
        let dist = SenderKeyDist {
            group_id,
            sender_epoch: self.epoch,
            chain_key,
            chain_seq: self.next_seq,
            epoch_root: Some(epoch_root),
        };
        let mut cbor = [0u8; MAX_SENDER_KEY_DIST_CBOR_LEN];
        let cbor_len = dist.encode_cbor(&mut cbor).map_err(NodeError::Crypto)?;
        let res = self.send_dm_directed_inner(
            peer_id,
            cbor.get(..cbor_len).unwrap_or(&[]),
            hop_start,
            want_ack,
            ok_to_bridge,
            None,
            now_ms,
            false,
            via_ble,
            if is_recovery_reply {
                DmTrafficKind::RecoverySkdReply
            } else {
                DmTrafficKind::ControlSkd
            },
            out,
        );
        cbor.fill(0);
        res
    }

    /// Request `peer_id`'s current Mode A sender chain key for `group_idx` inside an
    /// authenticated, forward-secret `DM_DATA` frame (`KC-98`, `KA-10`).
    ///
    /// Sent with `want_ack = false` so key recovery requests never occupy reliable-DM slots.
    #[allow(clippy::too_many_arguments)]
    pub fn build_sender_key_req_dm(
        &mut self,
        group_idx: usize,
        peer_id: [u8; 8],
        hop_start: u8,
        ok_to_bridge: bool,
        now_ms: u64,
        out: &mut [u8],
    ) -> Result<usize, NodeError> {
        self.build_sender_key_req_dm_via(
            group_idx,
            peer_id,
            hop_start,
            ok_to_bridge,
            now_ms,
            false,
            out,
        )
    }

    /// Transport-aware [`Self::build_sender_key_req_dm`] (`via_ble = true` stays strictly on BLE).
    #[allow(clippy::too_many_arguments)]
    pub fn build_sender_key_req_dm_via(
        &mut self,
        group_idx: usize,
        peer_id: [u8; 8],
        hop_start: u8,
        ok_to_bridge: bool,
        now_ms: u64,
        via_ble: bool,
        out: &mut [u8],
    ) -> Result<usize, NodeError> {
        let group_id = {
            let grp = self
                .groups
                .get(group_idx)
                .and_then(Option::as_ref)
                .ok_or(NodeError::NotFound)?;
            if grp.mode() != GroupMode::SignedSenderKeys {
                return Err(NodeError::Crypto(CryptoError::GroupMismatch));
            }
            if !grp.is_member_allowed(peer_id) {
                return Err(NodeError::Crypto(CryptoError::UnauthorizedMember));
            }
            *grp.group_id()
        };
        let req = SenderKeyReq { group_id };
        let mut cbor = [0u8; MAX_SENDER_KEY_REQ_CBOR_LEN];
        let cbor_len = req.encode_cbor(&mut cbor).map_err(NodeError::Crypto)?;
        let res = self.send_dm_directed_inner(
            peer_id,
            cbor.get(..cbor_len).unwrap_or(&[]),
            hop_start,
            false,
            ok_to_bridge,
            None,
            now_ms,
            false,
            via_ble,
            DmTrafficKind::ControlSkd,
            out,
        );
        cbor.fill(0);
        res
    }

    /// Encrypt and record an authenticated `GROUP_DATA` frame for LoRa RF.
    pub fn send_group(
        &mut self,
        group_idx: usize,
        payload_cbor: &[u8],
        hop_start: u8,
        ok_to_bridge: bool,
        out: &mut [u8],
    ) -> Result<usize, NodeError> {
        self.send_group_via(group_idx, payload_cbor, hop_start, ok_to_bridge, false, out)
    }

    /// Transport-aware [`Self::send_group`] (`via_ble = true` exempts BLE group sends from LoRa
    /// Receive-Only and LoRa duty-cycle accounting).
    pub fn send_group_via(
        &mut self,
        group_idx: usize,
        payload_cbor: &[u8],
        hop_start: u8,
        ok_to_bridge: bool,
        via_ble: bool,
        out: &mut [u8],
    ) -> Result<usize, NodeError> {
        // Security (KST-15): check duty-cycle & LoRa TX gate BEFORE advancing group sender chain or seq!
        let est_len = (26 + 80 + payload_cbor.len() + 16).min(LORA_MAX_FRAME_LEN);
        let _ = self.check_local_tx_budget_via(est_len, via_ble)?;
        let seq = self.alloc_seq()?;
        let epoch = self.epoch;
        let grp = self
            .groups
            .get_mut(group_idx)
            .and_then(Option::as_mut)
            .ok_or(NodeError::NotFound)?;
        let n = grp
            .encrypt_group(
                &self.identity,
                epoch,
                seq,
                payload_cbor,
                hop_start,
                ok_to_bridge,
                out,
            )
            .map_err(NodeError::Crypto)?;
        self.check_and_record_local_tx_via(n, via_ble)?;
        // KA-10 & KA-26: Both Mode A chain advances and Mode B TX watermark advances mark
        // `groups_dirty` so periodic/stride persistence keeps Mode B's +64 reserve advancing.
        self.groups_dirty = true;
        self.groups_advances_since_save = self.groups_advances_since_save.saturating_add(1);
        if let Some(frame) = out.get(..n) {
            self.record_outbound(epoch, seq, frame);
        }
        Ok(n)
    }

    /// Roll back a queued `RelaySeenRing` grant (`Fallback`, `Retry`, or `HopUpgrade`) when the
    /// caller cancels or drops a queued relay before transmitting it on air (`N2-1`).
    pub fn rollback_relay_grant(&mut self, frame: &[u8], grant: RelayGrant) -> bool {
        self.relay_ring.rollback_grant(frame, grant)
    }

    /// Evaluate the D1(a) guarded duplicate-relay cancellation check (`existing_rule && guard`)
    /// using this node's role, live 1-hop `NeighborTable<128>`, and volatile `LastHopEvidence<64>`.
    #[must_use]
    pub fn should_cancel_queued_relay(
        &self,
        queued_frame: &[u8],
        overheard_frame: &[u8],
        now_ms: u64,
    ) -> bool {
        RelaySeenRing::<1>::should_cancel_queued_relay_guarded(
            queued_frame,
            overheard_frame,
            self.role,
            &self.neighbors,
            &self.last_hop_evidence,
            now_ms,
        )
    }

    /// Returns `true` iff this node directly hears `dst_tag` over 1-hop LoRa RF within `1,800 s`.
    #[must_use]
    pub fn hears_dst_tag(&self, dst_tag: [u8; 4], now_ms: u64) -> bool {
        self.neighbors.hears_dst_tag(dst_tag, now_ms)
    }

    /// Returns `true` iff volatile D1(a) last-hop evidence has a fresh (`<= 600 s`) first-relay
    /// sighting for `(dst_tag, relay_id)`.
    #[must_use]
    pub fn has_fresh_last_hop_evidence(
        &self,
        dst_tag: [u8; 4],
        relay_id: u16,
        now_ms: u64,
    ) -> bool {
        self.last_hop_evidence.has_fresh(dst_tag, relay_id, now_ms)
    }

    fn maybe_build_relay(
        &mut self,
        hdr: &FrameHeader,
        raw: &[u8],
        snr_db: f32,
        now_ms: u64,
        auth_class: RelayAuthClass,
        relay_out: &mut [u8],
    ) -> (usize, Option<SlotWindow>, RelayGrant, bool) {
        if !self.lora_tx_enabled
            || self.role == NodeRole::Leaf
            || hdr.hop_limit == 0
            || hdr.src_id == *self.identity.node_id()
            || hdr.frame_type == FrameType::LinkControl
            || hdr.frame_type == FrameType::Open
        {
            return (0, None, RelayGrant::None, false);
        }
        // Directed next-hop filter (RFC-0004 §2.2 #3): if directed to another 16-bit handle
        // without TRANSIT_FALLBACK_FLOOD, do not immediately flood.
        let our_handle = node_handle(self.identity.node_id());
        let is_fallback = (hdr.transit_flags & TRANSIT_FALLBACK_FLOOD) != 0;
        if hdr.next_hop != 0 && hdr.next_hop != our_handle && !is_fallback {
            return (0, None, RelayGrant::None, false);
        }
        let directed_to_us = hdr.next_hop == our_handle && !is_fallback;
        // Security (KST-17, KA-37): check read-only dedup suppression first (so duplicate copies
        // cannot drain a legitimate peer's limiter tokens), then enforce class-isolated relay rate
        // limits BEFORE inserting any new digest into `relay_ring`.
        if self.relay_ring.would_suppress(raw, now_ms) {
            return (0, None, RelayGrant::None, false);
        }
        // RFC-0004 §2.2 #4 + N2-3:
        // - N2-3a (closed): route locally authenticated `GroupDelivered` and `BeaconAccepted`
        //   relays through dedicated, mutually isolated limiters (`group_relay_limiter` at
        //   4/src & 20/global per 10 s; `beacon_relay_limiter` at 1/src & 20/global per 60 s) so
        //   neither opaque garbage nor self-certifying beacon minters can starve insider groups
        //   or amplify beacons without bound.
        // - N2-3b (narrowed, not closed): partition `opaque_limiter`'s global budget into known
        //   (any keystore-known peer including multi-hop beacon-observed peers, active DM session,
        //   authorized group member, or live established neighbor) vs unknown sources so random-ID
        //   opaque floods cannot starve honest direct or multi-hop transit at a bridge. Spoofing
        //   public `src_id`s of known peers (or minting fresh keys through KA-25) can still
        //   consume the known reserve for opaque transit without hop-layer auth.
        let allowed = match auth_class {
            RelayAuthClass::Group => self.group_relay_limiter.allow(hdr.src_id, now_ms),
            RelayAuthClass::Beacon => self.beacon_relay_limiter.allow(hdr.src_id, now_ms),
            RelayAuthClass::Opaque => {
                let is_known_source = self.keystore.get(&hdr.src_id).is_some()
                    || self
                        .sessions
                        .iter()
                        .flatten()
                        .any(|s| s.peer_id == hdr.src_id)
                    || self
                        .groups
                        .iter()
                        .flatten()
                        .any(|g| g.is_member_allowed(hdr.src_id))
                    || self.neighbors.is_live_established(&hdr.src_id, now_ms);
                self.opaque_limiter
                    .allow_classified(hdr.src_id, is_known_source, now_ms)
            }
        };
        if !allowed {
            self.security_counters.rate_limit_drops =
                self.security_counters.rate_limit_drops.saturating_add(1);
            return (0, None, RelayGrant::None, false);
        }
        let grant = self.relay_ring.evaluate_relay_with_grant(raw, now_ms);
        if grant == RelayGrant::None {
            return (0, None, RelayGrant::None, false);
        }
        let airtime = self.estimate_airtime_ms(raw.len());
        if !self.duty_cycle.can_transmit(airtime, false) {
            let _ = self.relay_ring.rollback_grant(raw, grant);
            self.security_counters.duty_cycle_refusals =
                self.security_counters.duty_cycle_refusals.saturating_add(1);
            return (0, None, RelayGrant::None, false);
        }
        let Some(dst) = relay_out.get_mut(..raw.len()) else {
            let _ = self.relay_ring.rollback_grant(raw, grant);
            return (0, None, RelayGrant::None, false);
        };
        dst.copy_from_slice(raw);
        // Mutate ONLY the mutable prefix: hop_limit - 1, multi-hop next_hop rewrite (KA-05),
        // and relay_id = our_handle.
        if let Some(h) = dst.first_mut() {
            *h = hdr.hop_limit.saturating_sub(1);
        }
        if is_fallback {
            if let Some(nh) = dst.get_mut(2..4) {
                nh.copy_from_slice(&0u16.to_le_bytes());
            }
        } else if hdr.next_hop == our_handle {
            // KA-05: We are the designated relay. Echoed `ACK_RECEIPT`s always clear
            // `next_hop = 0` to flood from this relay onward (so a stale confirmed route at
            // the first-hop relay can never drop an echoed ACK on hop 2 under its exact hop
            // budget); non-ACK frames consult our own fresh confirmed `NextHopTable` entry for
            // `dst_tag` (avoiding loops and 1-hop bounce back to `hdr.src_id`).
            let forward_nh = if hdr.frame_type == FrameType::AckReceipt {
                0
            } else {
                let src_handle = node_handle(&hdr.src_id);
                self.next_hops
                    .lookup_by_tag(hdr.dst_tag, now_ms)
                    .filter(|&nh| {
                        nh != 0 && nh != our_handle && nh != hdr.relay_id && nh != src_handle
                    })
                    .unwrap_or(0)
            };
            if let Some(nh) = dst.get_mut(2..4) {
                nh.copy_from_slice(&forward_nh.to_le_bytes());
            }
        }
        let handle_le = our_handle.to_le_bytes();
        if let Some(r) = dst.get_mut(4..6) {
            r.copy_from_slice(&handle_le);
        }
        if !self.defer_tx_accounting {
            self.duty_cycle.record_tx(airtime);
        }
        (
            raw.len(),
            csma_rebroadcast_window(self.role, snr_db),
            grant,
            directed_to_us,
        )
    }

    /// Process one inbound RF/bridge frame deterministically (zero heap, zero hidden I/O).
    pub fn on_rx_frame(
        &mut self,
        raw: &[u8],
        snr_db: f32,
        now_ms: u64,
        pt_out: &mut [u8],
        ack_out: &mut [u8],
        relay_out: &mut [u8],
    ) -> RxReport {
        self.on_rx_frame_with_transport(
            raw,
            snr_db,
            now_ms,
            LORA_MAX_FRAME_LEN,
            true,
            pt_out,
            ack_out,
            relay_out,
        )
    }

    /// Process one inbound frame with explicit transport MTU (e.g. `512` B on BLE, `255` B on LoRa)
    /// and RF duty-cycle accounting flag (`KA-32`).
    ///
    /// Frames arriving on non-RF transports (`consumes_rf_duty_cycle == false`, such as KS-BLE-1)
    /// decode up to `max_frame_len` bytes and never drain the LoRa regional duty-cycle budget.
    /// Oversized frames (`raw.len() > LORA_MAX_FRAME_LEN`) are never relayed onto LoRa.
    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    pub fn on_rx_frame_with_transport(
        &mut self,
        raw: &[u8],
        snr_db: f32,
        now_ms: u64,
        max_frame_len: usize,
        consumes_rf_duty_cycle: bool,
        pt_out: &mut [u8],
        ack_out: &mut [u8],
        relay_out: &mut [u8],
    ) -> RxReport {
        let Ok(hdr) = FrameHeader::decode(raw, max_frame_len) else {
            self.security_counters.auth_failures =
                self.security_counters.auth_failures.saturating_add(1);
            return RxReport {
                event: RxEvent::Dropped(DropReason::InvalidHeader),
                ack_len: 0,
                relay_len: 0,
                relay_window: None,
                bridge_uplink_allowed: false,
                group_key_sync_needed: None,
                ack_cleared_count: 0,
                neighbor_outcome: NeighborOutcome::None,
                relay_grant: RelayGrant::None,
                relay_directed_to_us: false,
            };
        };

        if self.is_own_echo(&hdr, raw) {
            return RxReport {
                event: RxEvent::OwnEcho,
                ack_len: 0,
                relay_len: 0,
                relay_window: None,
                bridge_uplink_allowed: false,
                group_key_sync_needed: None,
                ack_cleared_count: 0,
                neighbor_outcome: NeighborOutcome::None,
                relay_grant: RelayGrant::None,
                relay_directed_to_us: false,
            };
        }

        let our_tag = [
            self.identity.node_id()[0],
            self.identity.node_id()[1],
            self.identity.node_id()[2],
            self.identity.node_id()[3],
        ];
        let our_open_tag = self.open_src_id.map(|id| [id[0], id[1], id[2], id[3]]);
        let addressed_to_open = !hdr.is_broadcast && our_open_tag.is_some_and(|t| hdr.dst_tag == t);
        let addressed_to_us = (!hdr.is_broadcast && hdr.dst_tag == our_tag) || addressed_to_open;
        let local_ack_id: [u8; 8] = if addressed_to_open {
            self.open_src_id.unwrap_or(*self.identity.node_id())
        } else {
            *self.identity.node_id()
        };

        let mut ack_len = 0usize;
        let mut ack_cleared_count = 0u8;
        let mut neighbor_outcome = NeighborOutcome::None;
        let mut suppress_new_beacon_relay = false;
        let mut group_key_sync_needed: Option<(usize, [u8; 8])> = None;
        let event = match hdr.frame_type {
            FrameType::BeaconIdentity => {
                let is_hop0 = hdr.hop_start == 0 && hdr.hop_limit == 0;
                if self.check_replay(hdr.src_id, hdr.epoch, hdr.seq) == ReplayVerdict::RejectReplay
                {
                    // Draft 3.2 A2 / ADM-3: BLE-first sibling LoRa confirmation path. Consume the
                    // one-shot `awaiting_lora_confirm` flag BEFORE `verify_beacon` so forged copies
                    // with matching headers cannot buy unlimited Ed25519 verifications.
                    if consumes_rf_duty_cycle && is_hop0 {
                        if let Some(confirm_tok) = self.neighbors.take_awaiting_lora_confirm(
                            &hdr.src_id,
                            hdr.epoch,
                            hdr.seq,
                        ) {
                            #[cfg(test)]
                            {
                                self.beacon_verify_calls =
                                    self.beacon_verify_calls.saturating_add(1);
                            }
                            if let Ok(beacon) = verify_beacon(raw) {
                                let id_conflict = matches!(
                                    self.keystore.check_beacon_identity(&beacon),
                                    Err(KeyStoreError::KeyConflict
                                        | KeyStoreError::DuplicatePublicKey
                                        | KeyStoreError::NodeIdMismatch
                                        | KeyStoreError::WeakX25519Key)
                                );
                                if !id_conflict
                                    && self.neighbors.apply_lora_confirm(confirm_tok, now_ms)
                                {
                                    neighbor_outcome = NeighborOutcome::ConfirmedLora;
                                }
                                RxEvent::Dropped(DropReason::Replay)
                            } else {
                                self.security_counters.auth_failures =
                                    self.security_counters.auth_failures.saturating_add(1);
                                RxEvent::Dropped(DropReason::AuthFailed)
                            }
                        } else {
                            self.security_counters.replay_drops =
                                self.security_counters.replay_drops.saturating_add(1);
                            RxEvent::Dropped(DropReason::Replay)
                        }
                    } else {
                        self.security_counters.replay_drops =
                            self.security_counters.replay_drops.saturating_add(1);
                        RxEvent::Dropped(DropReason::Replay)
                    }
                } else if is_hop0
                    && !self.neighbors.contains(&hdr.src_id)
                    && self
                        .neighbor_tombstones
                        .is_stale(&hdr.src_id, hdr.epoch, hdr.seq)
                {
                    // Draft 3.2 A3 (NIT store check order): refuse replayed departed established
                    // neighbors BEFORE Ed25519 verification, saving a verify per replay.
                    neighbor_outcome = NeighborOutcome::RejectedTombstone;
                    self.security_counters.neighbor_refusals =
                        self.security_counters.neighbor_refusals.saturating_add(1);
                    self.security_counters.replay_drops =
                        self.security_counters.replay_drops.saturating_add(1);
                    RxEvent::Dropped(DropReason::Replay)
                } else {
                    #[cfg(test)]
                    {
                        self.beacon_verify_calls = self.beacon_verify_calls.saturating_add(1);
                    }
                    if let Ok(beacon) = verify_beacon(raw) {
                        // Draft 3.1 A4: identity verdicts (`KeyConflict`, `DuplicatePublicKey`,
                        // `StaleBeacon`) are NEVER bypassed by neighbor refresh.
                        match self.keystore.check_beacon_identity(&beacon) {
                            Err(KeyStoreError::KeyConflict) => {
                                self.security_counters.key_conflicts =
                                    self.security_counters.key_conflicts.saturating_add(1);
                                RxEvent::Dropped(DropReason::KeyConflict)
                            }
                            Err(KeyStoreError::DuplicatePublicKey) => {
                                self.security_counters.key_conflicts =
                                    self.security_counters.key_conflicts.saturating_add(1);
                                RxEvent::Dropped(DropReason::DuplicateKey)
                            }
                            Err(KeyStoreError::StaleBeacon) => {
                                RxEvent::Dropped(DropReason::StaleBeacon)
                            }
                            Err(_) => RxEvent::Dropped(DropReason::KeyStoreRejected),
                            Ok(()) => {
                                let is_in_table = self.neighbors.contains(&hdr.src_id);
                                // ADM-2: "live" means established AND within the 45 min retention
                                // window. Probationary and long-lapsed entries do NOT bypass KA-25
                                // or the new-beacon relay cap.
                                let is_live_neighbor =
                                    self.neighbors.is_live_established(&hdr.src_id, now_ms);
                                let is_protected = self.is_protected_replay_peer(hdr.src_id);
                                if is_hop0
                                    && consumes_rf_duty_cycle
                                    && is_in_table
                                    && self.neighbors.is_stale_watermark(
                                        &hdr.src_id,
                                        hdr.epoch,
                                        hdr.seq,
                                    )
                                {
                                    // Draft 3.2 A2: refuse stale per-entry watermarks for any
                                    // resident neighbor (established, probationary, or lapsed).
                                    neighbor_outcome = NeighborOutcome::StaleWatermark;
                                    self.security_counters.neighbor_refusals =
                                        self.security_counters.neighbor_refusals.saturating_add(1);
                                    self.security_counters.replay_drops =
                                        self.security_counters.replay_drops.saturating_add(1);
                                    RxEvent::Dropped(DropReason::Replay)
                                } else {
                                    // Draft 3.3 A4 (`R1`): ANY resident hop-0 LoRa neighbor entry
                                    // (probationary, established, or lapsed) with a strictly newer
                                    // per-entry watermark refreshes the NeighborTable BEFORE and
                                    // INDEPENDENT OF KA-25, KeyStore capacity, and replay-table
                                    // capacity, with zero KA-25 charge.
                                    // Note: `is_live_neighbor` was computed BEFORE this refresh so
                                    // KA-25 exemption for KeyStore re-entry and the new-beacon
                                    // relay cap remains strictly limited to live established
                                    // (`< 45 min`) entries (`ADM-2`).
                                    if is_hop0 && consumes_rf_duty_cycle && is_in_table {
                                        if let Some(outcome) = self.neighbors.refresh_existing(
                                            hdr.src_id, hdr.epoch, hdr.seq, None, true, now_ms,
                                        ) {
                                            neighbor_outcome = outcome;
                                            // Draft 3.4 M1: advance any existing tombstone
                                            // watermark on every verified hop-0 LoRa refresh so
                                            // a later recorded beacon from a re-entered
                                            // probationary peer cannot replay as a KA-25-free
                                            // re-entry after probationary eviction and churn.
                                            self.neighbor_tombstones.advance_watermark(
                                                &hdr.src_id,
                                                hdr.epoch,
                                                hdr.seq,
                                            );
                                        }
                                    } else if is_hop0 && !consumes_rf_duty_cycle {
                                        neighbor_outcome = NeighborOutcome::IgnoredNonLora;
                                    }

                                    // Draft 3.4 A4 / ADM-2 / A4 re-entry:
                                    // KA-25 treats an identity as known iff it is:
                                    //   - KeyStore-resident, OR
                                    //   - live-established (`< 45 min`, snapshotted BEFORE the A4 refresh), OR
                                    //   - a departed established 1-hop LoRa neighbor in `neighbor_tombstones`
                                    //     returning on hop-0 LoRa with a strictly newer watermark, OR
                                    //   - protected (pinned, active DM session, or allow-listed group member).
                                    let is_tombstoned_reentry = is_hop0
                                        && consumes_rf_duty_cycle
                                        && !is_in_table
                                        && self.neighbor_tombstones.contains(&hdr.src_id)
                                        && !self.neighbor_tombstones.is_stale(
                                            &hdr.src_id,
                                            hdr.epoch,
                                            hdr.seq,
                                        );
                                    let is_brand_new = self.keystore.get(&hdr.src_id).is_none()
                                        && !is_live_neighbor
                                        && !is_tombstoned_reentry;
                                    // M1 (ADM-1) + Draft 3.4 A7: evaluate keyed-phase sub-windows
                                    // + keyed pacing BEFORE/AT table admission so protected
                                    // KeyStore/replay slots cannot bypass KA-25 and admit unbounded
                                    // strangers into NeighborTable.
                                    let ka25_charged = is_brand_new && !is_protected;
                                    let ka25_decision = if ka25_charged {
                                        let w = now_ms / KA25_WINDOW_MS;
                                        if self.ka25_gate.last_window().is_none_or(|lw| w > lw) {
                                            self.new_peer_relays_in_window = 0;
                                        }
                                        #[cfg(test)]
                                        let dec = if let Some((phi, draw)) = self.ka25_test_override
                                        {
                                            struct FixedKa25Oracle(u16, u32);
                                            impl kestrel_core::routing::Ka25Oracle for FixedKa25Oracle {
                                                fn phase_ms(&self, _w: u64) -> u16 {
                                                    self.0
                                                }
                                                fn pacing_draw_u32(
                                                    &self,
                                                    _id: &[u8; 8],
                                                    _w: u64,
                                                ) -> u32
                                                {
                                                    self.1
                                                }
                                            }
                                            self.ka25_gate.evaluate_with(
                                                now_ms,
                                                &hdr.src_id,
                                                &FixedKa25Oracle(phi, draw),
                                            )
                                        } else {
                                            self.ka25_gate.evaluate(now_ms, &hdr.src_id)
                                        };
                                        #[cfg(not(test))]
                                        let dec = self.ka25_gate.evaluate(now_ms, &hdr.src_id);
                                        dec
                                    } else {
                                        Ka25Decision::Known
                                    };
                                    if ka25_decision.is_refused() {
                                        // KA-25 / Draft 3.4 A7: Bound brand-new unpinned Sybil
                                        // identity admission rate (pacing, empty slot, or cap 8).
                                        self.security_counters.rate_limit_drops = self
                                            .security_counters
                                            .rate_limit_drops
                                            .saturating_add(1);
                                        RxEvent::Dropped(DropReason::KeyStoreRejected)
                                    } else {
                                        // Draft 3.3 A1/A3/E2: admit non-resident hop-0 LoRa peers
                                        // AFTER passing identity verdicts and KA-25.
                                        if is_hop0 && consumes_rf_duty_cycle && !is_in_table {
                                            let ks = &self.keystore;
                                            let sess = &self.sessions;
                                            let grps = &self.groups;
                                            let sos_prot = &self.sos_protected_peers;
                                            let (outcome, ev_stats) =
                                                self.neighbors.admit_new_with_protected(
                                                    hdr.src_id,
                                                    hdr.epoch,
                                                    hdr.seq,
                                                    NeighborRole::Unknown,
                                                    is_protected,
                                                    true,
                                                    now_ms,
                                                    &mut self.neighbor_tombstones,
                                                    |pid| {
                                                        Self::is_protected_peer_parts(
                                                            ks, sess, grps, sos_prot, *pid,
                                                        )
                                                    },
                                                );
                                            if is_tombstoned_reentry {
                                                // Ratchet the tombstone watermark AFTER admission
                                                // so a replay of this exact beacon after
                                                // probationary eviction + KeyStore/replay churn
                                                // still hits `is_stale` and cannot bypass KA-25.
                                                self.neighbor_tombstones.advance_watermark(
                                                    &hdr.src_id,
                                                    hdr.epoch,
                                                    hdr.seq,
                                                );
                                            }
                                            self.security_counters.neighbor_refusals = self
                                                .security_counters
                                                .neighbor_refusals
                                                .saturating_add(ev_stats.refusals);
                                            self.security_counters.neighbor_evictions = self
                                                .security_counters
                                                .neighbor_evictions
                                                .saturating_add(ev_stats.evictions);
                                            self.security_counters.neighbor_probationary_churn =
                                                self.security_counters
                                                    .neighbor_probationary_churn
                                                    .saturating_add(ev_stats.probationary_churn);
                                            neighbor_outcome = outcome;
                                        }

                                        let obs_res = self.keystore.observe_beacon_with_protected(
                                            &beacon,
                                            |pid| {
                                                self.sos_protected_peers.contains(&Some(*pid))
                                                    || self
                                                        .sessions
                                                        .iter()
                                                        .flatten()
                                                        .any(|st| st.peer_id == *pid)
                                                    || self.groups.iter().flatten().any(|g| {
                                                        g.is_member_allowed(*pid)
                                                            || g.has_sender_chain(*pid)
                                                    })
                                            },
                                        );
                                        match obs_res {
                                            Ok(()) => {
                                                if self
                                                    .commit_replay(hdr.src_id, hdr.epoch, hdr.seq)
                                                {
                                                    if ka25_charged {
                                                        if self.new_peer_relays_in_window
                                                            >= MAX_NEW_UNPINNED_BEACON_RELAYS_PER_WINDOW
                                                        {
                                                            suppress_new_beacon_relay = true;
                                                        } else {
                                                            self.new_peer_relays_in_window = self
                                                                .new_peer_relays_in_window
                                                                .saturating_add(1);
                                                        }
                                                    } else if is_brand_new && is_protected {
                                                        // KC-09: Persist newly discovered protected
                                                        // peer key without writing flash on stranger beacons (`KA-23`).
                                                        self.keystore_dirty = true;
                                                    }
                                                    // Draft 3.2 A2: BLE-first copy of an existing
                                                    // neighbor's beacon arms a single LoRa confirm.
                                                    if is_hop0
                                                        && !consumes_rf_duty_cycle
                                                        && is_in_table
                                                    {
                                                        let _ = self
                                                            .neighbors
                                                            .mark_awaiting_lora_confirm(
                                                                hdr.src_id, hdr.epoch, hdr.seq,
                                                            );
                                                    }
                                                    RxEvent::BeaconAccepted { src_id: hdr.src_id }
                                                } else {
                                                    self.security_counters.replay_drops = self
                                                        .security_counters
                                                        .replay_drops
                                                        .saturating_add(1);
                                                    RxEvent::Dropped(DropReason::Replay)
                                                }
                                            }
                                            Err(KeyStoreError::KeyConflict) => {
                                                self.security_counters.key_conflicts = self
                                                    .security_counters
                                                    .key_conflicts
                                                    .saturating_add(1);
                                                RxEvent::Dropped(DropReason::KeyConflict)
                                            }
                                            Err(KeyStoreError::StaleBeacon) => {
                                                RxEvent::Dropped(DropReason::StaleBeacon)
                                            }
                                            Err(KeyStoreError::DuplicatePublicKey) => {
                                                self.security_counters.key_conflicts = self
                                                    .security_counters
                                                    .key_conflicts
                                                    .saturating_add(1);
                                                RxEvent::Dropped(DropReason::DuplicateKey)
                                            }
                                            Err(KeyStoreError::ObservedStoreFull) => {
                                                self.security_counters.table_full_drops = self
                                                    .security_counters
                                                    .table_full_drops
                                                    .saturating_add(1);
                                                RxEvent::Dropped(DropReason::KeyStoreRejected)
                                            }
                                            Err(_) => {
                                                RxEvent::Dropped(DropReason::KeyStoreRejected)
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        self.security_counters.auth_failures =
                            self.security_counters.auth_failures.saturating_add(1);
                        RxEvent::Dropped(DropReason::AuthFailed)
                    }
                }
            }
            FrameType::DmData => {
                if !addressed_to_us {
                    RxEvent::OpaqueTransit
                } else if self.check_replay(hdr.src_id, hdr.epoch, hdr.seq)
                    == ReplayVerdict::RejectReplay
                {
                    self.security_counters.replay_drops =
                        self.security_counters.replay_drops.saturating_add(1);
                    // RFC-0004 §2.4 #3 (`KA-06`): If a duplicate `want_ack` DM matches our
                    // recently-ACKed exact frame digest and cooldown has elapsed, re-emit a
                    // throttled fresh-`seq` ACK_RECEIPT (at most MAX_REACKS) WITHOUT redelivering.
                    if should_emit_error_or_ack(&hdr, &local_ack_id) {
                        if let Some(dup_digest) = RelaySeenRing::<1>::frame_digest(raw) {
                            let reack_idx = self.recently_acked.iter().position(|e| {
                                e.used
                                    && e.peer_id == hdr.src_id
                                    && e.epoch == hdr.epoch
                                    && e.seq == hdr.seq
                                    && e.digest == dup_digest
                                    && e.reack_count < MAX_REACKS
                                    && now_ms.saturating_sub(e.last_ack_ms)
                                        >= reack_cooldown_for_hops(e.hops_obs)
                            });
                            let sess_idx = self.sessions.iter().position(|s| {
                                matches!(
                                    s,
                                    Some(st) if st.peer_id == hdr.src_id
                                        && if addressed_to_open {
                                            st.session_kind == DmSessionKind::OpenRescueResponder
                                        } else {
                                            matches!(
                                                st.session_kind,
                                                DmSessionKind::Private
                                                    | DmSessionKind::OpenRescueInitiator
                                            )
                                        }
                                )
                            });
                            if let (Some(r_idx), Some(s_idx)) = (reack_idx, sess_idx) {
                                let est_ack = 64;
                                // A5 (`R-03`) / DE-01 §2.5: ALL `open_x25519` rescue ACKs/re-ACKs
                                // (victim responder AND rescuer initiator) are gated & charged by
                                // the rendezvous ledger in `BenchApp`, NEVER by the home preset's ledger.
                                let matched_kind = self
                                    .sessions
                                    .get(s_idx)
                                    .and_then(Option::as_ref)
                                    .map_or(DmSessionKind::Private, |st| st.session_kind);
                                let is_open_rescue_ack = matched_kind.is_any_open_rescue();
                                if !consumes_rf_duty_cycle
                                    || is_open_rescue_ack
                                    || self.check_local_tx_budget(est_ack).is_ok()
                                {
                                    let ack_epoch = if addressed_to_open {
                                        self.open_epoch
                                    } else {
                                        self.epoch
                                    };
                                    let ack_seq_res = if addressed_to_open {
                                        self.alloc_open_rescue_seq()
                                    } else {
                                        self.alloc_seq()
                                    };
                                    if let Ok(ack_seq) = ack_seq_res {
                                        // Re-ACK path ONLY: use `min(hdr.hop_start, local_max_hops)`
                                        // (`3` on current firmware) rather than observed hops taken
                                        // on the triggering duplicate copy, so an asymmetric link
                                        // where the duplicate arrives with 0 hops taken still emits
                                        // a full-budget flooded re-ACK back to the sender.
                                        // The first-ACK path below remains unchanged.
                                        let ack_hops = hdr.hop_start.min(self.local_max_hops);
                                        let hops_obs = hdr.hop_start.saturating_sub(hdr.hop_limit);
                                        let sack_bitmap =
                                            self.replay_sack_bitmap(hdr.src_id, hdr.epoch, hdr.seq);
                                        let ack_res = self
                                            .sessions
                                            .get_mut(s_idx)
                                            .and_then(|slot| slot.as_mut())
                                            .and_then(|st| {
                                                st.active
                                                    .build_ack_receipt_with_sack(
                                                        ack_epoch,
                                                        ack_seq,
                                                        hdr.epoch,
                                                        hdr.seq,
                                                        0,
                                                        hops_obs,
                                                        ack_hops,
                                                        sack_bitmap,
                                                        ack_out,
                                                    )
                                                    .ok()
                                            });
                                        if let Some(n) = ack_res {
                                            if !consumes_rf_duty_cycle
                                                || is_open_rescue_ack
                                                || self.check_and_record_local_tx(n).is_ok()
                                            {
                                                ack_len = n;
                                                if let Some(af) = ack_out.get(..n) {
                                                    self.record_outbound(ack_epoch, ack_seq, af);
                                                }
                                                if let Some(ent) =
                                                    self.recently_acked.get_mut(r_idx)
                                                {
                                                    ent.reack_count =
                                                        ent.reack_count.saturating_add(1);
                                                    ent.last_ack_ms = now_ms;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    RxEvent::Dropped(DropReason::Replay)
                } else {
                    let sess_idx = self.sessions.iter().position(|s| {
                        matches!(
                            s,
                            Some(st) if st.peer_id == hdr.src_id
                                && if addressed_to_open {
                                    st.session_kind == DmSessionKind::OpenRescueResponder
                                } else {
                                    matches!(
                                        st.session_kind,
                                        DmSessionKind::Private | DmSessionKind::OpenRescueInitiator
                                    )
                                }
                        )
                    });
                    if let Some(idx) = sess_idx {
                        let matched_kind = self
                            .sessions
                            .get(idx)
                            .and_then(Option::as_ref)
                            .map_or(DmSessionKind::Private, |st| st.session_kind);
                        // KA-11 / KC-02 / KC-43: Try `active` session first; if it fails and this
                        // peer's dedicated per-slot `pending` responder session exists, try
                        // promoting it ONLY on valid AEAD decrypt!
                        let mut promoted = false;
                        let mut prior_last_rx_hops: Option<u8> = None;
                        let dec_res = if let Some(st) =
                            self.sessions.get_mut(idx).and_then(Option::as_mut)
                        {
                            prior_last_rx_hops = st.last_rx_hops;
                            match st.active.decrypt_dm_at_with_mtu(
                                raw,
                                now_ms,
                                max_frame_len,
                                pt_out,
                            ) {
                                Ok(ok) => {
                                    st.last_activity_ms = now_ms;
                                    st.last_rx_hops =
                                        Some(hdr.hop_start.saturating_sub(hdr.hop_limit));
                                    st.exchanged_dm = true;
                                    st.unacked_failures = 0;
                                    st.decrypt_failures = 0;
                                    Some(Ok(ok))
                                }
                                Err(first_err) => {
                                    let pend_ok = st.pending.as_ref().and_then(|(pend, _)| {
                                        pend.try_promote_on_dm(raw, now_ms, max_frame_len, pt_out)
                                            .ok()
                                    });
                                    if let Some((new_active, p_hdr, p_len)) = pend_ok {
                                        st.active = new_active;
                                        st.pending = None;
                                        st.created_ms = now_ms;
                                        st.last_activity_ms = now_ms;
                                        st.last_rx_hops =
                                            Some(hdr.hop_start.saturating_sub(hdr.hop_limit));
                                        st.exchanged_dm = true;
                                        st.unacked_failures = 0;
                                        st.decrypt_failures = 0;
                                        promoted = true;
                                        Some(Ok((p_hdr, p_len)))
                                    } else {
                                        st.decrypt_failures = st.decrypt_failures.saturating_add(1);
                                        Some(Err(first_err))
                                    }
                                }
                            }
                        } else {
                            None
                        };
                        if promoted {
                            self.reliable_dm
                                .purge_peer_encrypted_session_kind(&hdr.src_id, matched_kind);
                            self.last_promoted_peer = Some(hdr.src_id);
                        }
                        #[allow(clippy::single_match_else)]
                        match dec_res {
                            Some(Ok((_, pt_len))) => {
                                let _ = self.commit_replay(hdr.src_id, hdr.epoch, hdr.seq);
                                // Zero-wire reverse-route learning (RFC-0004 §2.3 authenticated
                                // floor): strictly AFTER AEAD decryption + replay commit, ONLY on
                                // multi-hop LoRa RF (`consumes_rf_duty_cycle && hop_limit < hop_start`)
                                // when no live route exists, enforcing identical KA-36 guards as
                                // ACK learning. Direct 0-hop DMs intentionally do NOT learn into
                                // `next_hops` (keeping relay redundancy on asymmetric direct links).
                                // Consumed only by forward `want_ack` DMs (which self-evict after
                                // 2 failures); best-effort DMs and `lookup_by_tag` skip `dm_only`.
                                let src_handle = node_handle(&hdr.src_id);
                                let own_handle = node_handle(self.identity.node_id());
                                let relay_fresh = if consumes_rf_duty_cycle
                                    && hdr.hop_limit < hdr.hop_start
                                    && hdr.relay_id != 0
                                    && hdr.relay_id != src_handle
                                    && hdr.relay_id != own_handle
                                {
                                    self.check_fresh_relay_handle(hdr.relay_id, now_ms)
                                } else {
                                    false
                                };
                                if relay_fresh
                                    && matched_kind == DmSessionKind::Private
                                    && self.next_hops.lookup(hdr.src_id, now_ms).is_none()
                                {
                                    self.next_hops.learn_want_ack_only(
                                        hdr.src_id,
                                        hdr.relay_id,
                                        now_ms,
                                    );
                                }
                                if should_emit_error_or_ack(&hdr, &local_ack_id) {
                                    // Record recently-delivered want_ack DM for throttled re-ACK (KA-06)
                                    // even if the first ACK fails duty budget or is lost in flight.
                                    // N2-4 (narrowed): scale re-ACK cooldown by
                                    // `max(hops_obs, prior_last_rx_hops)` so replays cannot shrink the
                                    // cooldown and a racing `hop_limit = hop_start` attacker must win
                                    // consecutive DM races (first-delivery race residual remains
                                    // without hop-layer authentication).
                                    if let Some(dm_digest) = RelaySeenRing::<1>::frame_digest(raw) {
                                        let hops_obs = hdr
                                            .hop_start
                                            .saturating_sub(hdr.hop_limit)
                                            .max(prior_last_rx_hops.unwrap_or(0));
                                        let slot_idx = self.recent_ack_cursor % MAX_PEERS.max(1);
                                        if let Some(slot) = self.recently_acked.get_mut(slot_idx) {
                                            *slot = RecentAckEntry {
                                                used: true,
                                                peer_id: hdr.src_id,
                                                epoch: hdr.epoch,
                                                seq: hdr.seq,
                                                digest: dm_digest,
                                                last_ack_ms: now_ms,
                                                reack_count: 0,
                                                hops_obs,
                                            };
                                            self.recent_ack_cursor =
                                                self.recent_ack_cursor.wrapping_add(1);
                                        }
                                    }
                                    // A5 (`R-03`) / DE-01 §2.5: ALL `open_x25519` rescue ACKs
                                    // (victim responder AND rescuer initiator) are gated & charged
                                    // strictly by the rendezvous ledger in `BenchApp`, NEVER by the
                                    // home preset's ledger.
                                    let is_open_rescue_ack = matched_kind.is_any_open_rescue();
                                    if !consumes_rf_duty_cycle
                                        || is_open_rescue_ack
                                        || self.check_local_tx_budget(64).is_ok()
                                    {
                                        let ack_epoch = if addressed_to_open {
                                            self.open_epoch
                                        } else {
                                            self.epoch
                                        };
                                        let ack_seq_res = if addressed_to_open {
                                            self.alloc_open_rescue_seq()
                                        } else {
                                            self.alloc_seq()
                                        };
                                        if let Ok(ack_seq) = ack_seq_res {
                                            let ack_hops =
                                                compute_ack_hop_budget(&hdr, self.local_max_hops);
                                            let hops_obs =
                                                hdr.hop_start.saturating_sub(hdr.hop_limit);
                                            // Echo the delivering relay on multi-hop LoRa ACKs
                                            // (never on `TRANSIT_FALLBACK_FLOOD`, never consulting
                                            // cached `next_hops`, so dead cached relays never drop
                                            // ACKs for delivered DMs). Re-ACKs always flood.
                                            let ack_next_hop = if relay_fresh
                                                && ack_hops > 0
                                                && (hdr.transit_flags & TRANSIT_FALLBACK_FLOOD) == 0
                                            {
                                                Some(hdr.relay_id)
                                            } else {
                                                None
                                            };
                                            let sack_bitmap = self
                                                .replay_sack_bitmap(hdr.src_id, hdr.epoch, hdr.seq);
                                            let ack_res = self
                                                .sessions
                                                .get_mut(idx)
                                                .and_then(|slot| slot.as_mut())
                                                .and_then(|st| {
                                                    st.active
                                                        .build_ack_receipt_with_sack(
                                                            ack_epoch,
                                                            ack_seq,
                                                            hdr.epoch,
                                                            hdr.seq,
                                                            0,
                                                            hops_obs,
                                                            ack_hops,
                                                            sack_bitmap,
                                                            ack_out,
                                                        )
                                                        .ok()
                                                });
                                            if let Some(n) = ack_res {
                                                if let Some(nh) = ack_next_hop {
                                                    if let Some(nh_slice) = ack_out.get_mut(2..4) {
                                                        nh_slice.copy_from_slice(&nh.to_le_bytes());
                                                    }
                                                }
                                                if !consumes_rf_duty_cycle
                                                    || is_open_rescue_ack
                                                    || self.check_and_record_local_tx(n).is_ok()
                                                {
                                                    ack_len = n;
                                                    if let Some(af) = ack_out.get(..n) {
                                                        self.record_outbound(
                                                            ack_epoch, ack_seq, af,
                                                        );
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                // Auto-install Mode A SenderKeyDist (app_port = 3) when delivered over DM (RFC-0003 §5.1).
                                // Security (KST-14, KC-60, R-01, DE-01 §2.5): NEVER process private
                                // group SKD/SKR control frames over any `open_x25519` rescue DM
                                // session. On `OpenRescueInitiator`, explicitly drop, zeroize, and
                                // count inbound SKD/SKR frames (`DE-01 §2.5`).
                                let mut skd_event: Option<RxEvent> = None;
                                if matched_kind == DmSessionKind::OpenRescueInitiator {
                                    if let Some(pt_slice) = pt_out.get(..pt_len) {
                                        if SenderKeyDist::decode_cbor(pt_slice).is_ok()
                                            || SenderKeyReq::decode_cbor(pt_slice).is_ok()
                                        {
                                            if let Some(w) = pt_out.get_mut(..pt_len) {
                                                w.fill(0);
                                            }
                                            self.security_counters.unauthorized_members = self
                                                .security_counters
                                                .unauthorized_members
                                                .saturating_add(1);
                                            skd_event = Some(RxEvent::Dropped(
                                                DropReason::UnauthorizedMember,
                                            ));
                                        }
                                    }
                                } else if matched_kind == DmSessionKind::Private {
                                    if let Some(pt_slice) = pt_out.get(..pt_len) {
                                        if let Ok(dist) = SenderKeyDist::decode_cbor(pt_slice) {
                                            let mut outcome: Option<RxEvent> = None;
                                            for (g_idx, g_opt) in self.groups.iter_mut().enumerate()
                                            {
                                                if let Some(grp) = g_opt {
                                                    if grp.mode() == GroupMode::SignedSenderKeys
                                                        && *grp.group_id() == dist.group_id
                                                    {
                                                        let is_revoked = u8::try_from(g_idx)
                                                            .is_ok_and(|g_u8| {
                                                                self.revoked_group_members.contains(
                                                                    &Some((g_u8, hdr.src_id)),
                                                                )
                                                            });
                                                        if is_revoked
                                                            || !grp.is_member_allowed(hdr.src_id)
                                                        {
                                                            self.security_counters
                                                                .unauthorized_members = self
                                                                .security_counters
                                                                .unauthorized_members
                                                                .saturating_add(1);
                                                            outcome = Some(RxEvent::Dropped(
                                                                DropReason::UnauthorizedMember,
                                                            ));
                                                            break;
                                                        }
                                                        let g_u8 =
                                                            g_idx.min(usize::from(u8::MAX)) as u8;
                                                        let is_stale_skd =
                                                            self.skd_watermarks.iter().any(|w| {
                                                                w.used
                                                                    && w.group_idx == g_u8
                                                                    && w.peer_id == hdr.src_id
                                                                    && (
                                                                        dist.sender_epoch,
                                                                        dist.chain_seq,
                                                                    ) <= (
                                                                        w.sender_epoch,
                                                                        w.chain_seq,
                                                                    )
                                                            });
                                                        // KC-59: `epoch_root` carries `next_epoch_root`
                                                        // (`R_{E+1}`). For legacy SKDs without key 5,
                                                        // derive `R_{E+1} = HKDF(HKDF(ck, init), root)`.
                                                        let target_root =
                                                        dist.epoch_root.unwrap_or_else(|| {
                                                            let mut init = kestrel_core::crypto::hkdf_expand_32(
                                                                &dist.chain_key,
                                                                &[b"kestrel-v1-grp-epoch-init"],
                                                            );
                                                            let next = kestrel_core::crypto::hkdf_expand_32(
                                                                &init,
                                                                &[b"kestrel-v1-grp-epoch-root"],
                                                            );
                                                            zeroize::Zeroize::zeroize(&mut init);
                                                            next
                                                        });
                                                        // KC-60 / KC-98: Treat both exact matches AND
                                                        // same-(epoch, epoch_root) chains already
                                                        // reachable within 32 forward steps as
                                                        // unchanged so reciprocated SKDs after a few
                                                        // missed frames do not burn repeat-save caps
                                                        // or discard skipped-key reachability.
                                                        let unchanged = grp
                                                            .is_chain_reachable_within(
                                                                &hdr.src_id,
                                                                dist.sender_epoch,
                                                                &dist.chain_key,
                                                                &target_root,
                                                                32,
                                                            );
                                                        if unchanged || is_stale_skd {
                                                            // KC-16 & KC-60: Identical or stale SKD ->
                                                            // zero flash write, zeroize key buffer,
                                                            // never deliver as a user DM!
                                                            outcome =
                                                                Some(RxEvent::SenderKeyUnchanged {
                                                                    group_idx: g_idx,
                                                                    src_id: hdr.src_id,
                                                                    sender_epoch: dist.sender_epoch,
                                                                });
                                                            break;
                                                        }
                                                        if grp
                                                            .set_sender_chain_with_epoch(
                                                                hdr.src_id,
                                                                dist.sender_epoch,
                                                                dist.chain_key,
                                                                target_root,
                                                            )
                                                            .is_ok()
                                                        {
                                                            self.groups_dirty = true;
                                                            let mut updated_wm = false;
                                                            for w in &mut self.skd_watermarks {
                                                                if w.used
                                                                    && w.group_idx == g_u8
                                                                    && w.peer_id == hdr.src_id
                                                                {
                                                                    w.sender_epoch =
                                                                        dist.sender_epoch;
                                                                    w.chain_seq = dist.chain_seq;
                                                                    updated_wm = true;
                                                                    break;
                                                                }
                                                            }
                                                            if !updated_wm {
                                                                if let Some(w) = self
                                                                    .skd_watermarks
                                                                    .iter_mut()
                                                                    .find(|w| !w.used)
                                                                {
                                                                    *w = SkdWatermark {
                                                                        used: true,
                                                                        group_idx: g_u8,
                                                                        peer_id: hdr.src_id,
                                                                        sender_epoch: dist
                                                                            .sender_epoch,
                                                                        chain_seq: dist.chain_seq,
                                                                    };
                                                                }
                                                            }
                                                            outcome =
                                                                Some(RxEvent::SenderKeyInstalled {
                                                                    group_idx: g_idx,
                                                                    src_id: hdr.src_id,
                                                                    sender_epoch: dist.sender_epoch,
                                                                });
                                                        } else {
                                                            outcome = Some(RxEvent::Dropped(
                                                                DropReason::UnauthorizedMember,
                                                            ));
                                                        }
                                                        break;
                                                    }
                                                }
                                            }
                                            // KC-60: Unconditionally wipe key material from caller buffer.
                                            if let Some(w) = pt_out.get_mut(..pt_len) {
                                                w.fill(0);
                                            }
                                            skd_event = Some(outcome.unwrap_or(RxEvent::Dropped(
                                                DropReason::UnknownContext,
                                            )));
                                        } else if let Ok(req) = SenderKeyReq::decode_cbor(pt_slice)
                                        {
                                            let mut outcome: Option<RxEvent> = None;
                                            for (g_idx, g_opt) in self.groups.iter().enumerate() {
                                                if let Some(grp) = g_opt {
                                                    if grp.mode() == GroupMode::SignedSenderKeys
                                                        && *grp.group_id() == req.group_id
                                                    {
                                                        let is_revoked = self
                                                            .revoked_group_members
                                                            .contains(&Some((
                                                                g_idx.min(usize::from(u8::MAX))
                                                                    as u8,
                                                                hdr.src_id,
                                                            )));
                                                        if is_revoked
                                                            || !grp.is_member_allowed(hdr.src_id)
                                                        {
                                                            self.security_counters
                                                                .unauthorized_members = self
                                                                .security_counters
                                                                .unauthorized_members
                                                                .saturating_add(1);
                                                            outcome = Some(RxEvent::Dropped(
                                                                DropReason::UnauthorizedMember,
                                                            ));
                                                        } else {
                                                            outcome =
                                                                Some(RxEvent::SenderKeyRequested {
                                                                    group_idx: g_idx,
                                                                    src_id: hdr.src_id,
                                                                });
                                                        }
                                                        break;
                                                    }
                                                }
                                            }
                                            if let Some(w) = pt_out.get_mut(..pt_len) {
                                                w.fill(0);
                                            }
                                            skd_event = Some(outcome.unwrap_or(RxEvent::Dropped(
                                                DropReason::UnknownContext,
                                            )));
                                        }
                                    }
                                }
                                if let Some(ev) = skd_event {
                                    ev
                                } else {
                                    if now_ms > 0 {
                                        if let Some(st) =
                                            self.sessions.get_mut(idx).and_then(Option::as_mut)
                                        {
                                            if st.local_engaged {
                                                st.user_dm_activity_ms = now_ms;
                                            }
                                        }
                                    }
                                    RxEvent::DmDelivered {
                                        src_id: hdr.src_id,
                                        plaintext_len: pt_len,
                                    }
                                }
                            }
                            _ => {
                                self.security_counters.auth_failures =
                                    self.security_counters.auth_failures.saturating_add(1);
                                RxEvent::Dropped(DropReason::AuthFailed)
                            }
                        }
                    } else {
                        RxEvent::Dropped(DropReason::UnknownContext)
                    }
                }
            }
            FrameType::AckReceipt => {
                if !addressed_to_us {
                    RxEvent::OpaqueTransit
                } else if self.check_replay(hdr.src_id, hdr.epoch, hdr.seq)
                    == ReplayVerdict::RejectReplay
                {
                    self.security_counters.replay_drops =
                        self.security_counters.replay_drops.saturating_add(1);
                    RxEvent::Dropped(DropReason::Replay)
                } else {
                    let found = self
                        .sessions
                        .iter_mut()
                        .flatten()
                        .find(|st| {
                            st.peer_id == hdr.src_id
                                && if addressed_to_open {
                                    st.session_kind == DmSessionKind::OpenRescueResponder
                                } else {
                                    matches!(
                                        st.session_kind,
                                        DmSessionKind::Private | DmSessionKind::OpenRescueInitiator
                                    )
                                }
                        })
                        .map(|st| {
                            let kind = st.session_kind;
                            let res = st.active.verify_ack_receipt(raw);
                            if res.is_ok() {
                                st.last_activity_ms = now_ms;
                                st.last_rx_hops = Some(hdr.hop_start.saturating_sub(hdr.hop_limit));
                                st.exchanged_dm = true;
                                st.unacked_failures = 0;
                            }
                            (kind, res)
                        });
                    match found {
                        Some((matched_kind, Ok(v_ack))) => {
                            let _ = self.commit_replay(hdr.src_id, hdr.epoch, hdr.seq);
                            // Cancel pending reliable DM(s) ONLY on cryptographically verified ACK
                            // (RFC-0003 §4, RFC-0004 §2.4): primary `(acked_epoch, acked_seq)` plus
                            // same-epoch 16-bit `sack_bitmap`, strictly scoped to `matched_kind`.
                            ack_cleared_count =
                                self.reliable_dm.acknowledge_with_sack_session_kind(
                                    hdr.src_id,
                                    v_ack.acked_epoch,
                                    v_ack.acked_seq,
                                    v_ack.sack_bitmap,
                                    matched_kind,
                                );
                            #[cfg(test)]
                            {
                                self.ack_route_effect_calls =
                                    self.ack_route_effect_calls.saturating_add(1);
                            }
                            if matched_kind == DmSessionKind::Private {
                                self.next_hops.record_success(hdr.src_id, now_ms);
                                // RFC-0004 §2.3 #1 (`KA-36`): Learn `relay_id` ONLY when it is neither
                                // the ACK sender's own handle nor ours, AND uniquely matches a fresh
                                // 1-hop non-leaf neighbor authenticated via a signed 0-hop beacon or
                                // 1-hop LinkControl probe (never from unauthenticated `hop_limit`).
                                let src_handle = node_handle(&hdr.src_id);
                                let own_handle = node_handle(self.identity.node_id());
                                let cur_nh = self.next_hops.lookup(hdr.src_id, now_ms);
                                if consumes_rf_duty_cycle
                                    && hdr.hop_limit < hdr.hop_start
                                    && hdr.relay_id != 0
                                    && hdr.relay_id != src_handle
                                    && hdr.relay_id != own_handle
                                    && self.check_fresh_relay_handle(hdr.relay_id, now_ms)
                                    && (cur_nh.is_none()
                                        || (cur_nh == Some(hdr.relay_id)
                                            && self
                                                .next_hops
                                                .lookup_confirmed(hdr.src_id, now_ms)
                                                .is_none()))
                                {
                                    self.next_hops.learn(hdr.src_id, hdr.relay_id, now_ms);
                                }
                            }
                            RxEvent::AckVerified(v_ack)
                        }
                        Some((_, Err(_))) => {
                            self.security_counters.auth_failures =
                                self.security_counters.auth_failures.saturating_add(1);
                            RxEvent::Dropped(DropReason::AuthFailed)
                        }
                        None => RxEvent::Dropped(DropReason::UnknownContext),
                    }
                }
            }
            FrameType::GroupData => {
                let grp_idx = self
                    .groups
                    .iter()
                    .position(|g| matches!(g, Some(ch) if *ch.group_tag() == hdr.dst_tag));
                if let Some(idx) = grp_idx {
                    if self.check_replay(hdr.src_id, hdr.epoch, hdr.seq)
                        == ReplayVerdict::RejectReplay
                    {
                        self.security_counters.replay_drops =
                            self.security_counters.replay_drops.saturating_add(1);
                        RxEvent::Dropped(DropReason::Replay)
                    } else {
                        let dec = self.groups.get_mut(idx).and_then(Option::as_mut).map(|g| {
                            g.decrypt_group_with_mtu(raw, &self.keystore, max_frame_len, pt_out)
                        });
                        match dec {
                            Some(Ok(res)) => {
                                // Security (KA-26): NEVER commit the global per-sender replay table
                                // from a Mode B (`!individually_signed`) frame — Mode B only
                                // authenticates group membership, not `src_id`!
                                if res.individually_signed {
                                    let _ = self.commit_replay(hdr.src_id, hdr.epoch, hdr.seq);
                                    self.group_replay_dirty = true;
                                    self.groups_dirty = true;
                                    self.groups_advances_since_save =
                                        self.groups_advances_since_save.saturating_add(1);
                                } else {
                                    // Mode B per-group `sym_replay` updated -> count toward stride
                                    // and mark groups dirty (`KA-22`, `KC-18`).
                                    self.groups_dirty = true;
                                    self.group_replay_dirty = true;
                                    self.groups_advances_since_save =
                                        self.groups_advances_since_save.saturating_add(1);
                                }
                                RxEvent::GroupDelivered {
                                    group_idx: idx,
                                    src_id: hdr.src_id,
                                    plaintext_len: res.plaintext_len,
                                    individually_signed: res.individually_signed,
                                }
                            }
                            Some(Err(CryptoError::ReplayOrMissingSkippedKey)) => {
                                self.security_counters.replay_drops =
                                    self.security_counters.replay_drops.saturating_add(1);
                                RxEvent::Dropped(DropReason::Replay)
                            }
                            // KA-03: Distinguish "cannot locally verify" (unknown sender beacon,
                            // missing sender chain, or out-of-window valid-signature ratchet skip)
                            // from "verifiably bad" (bad signature / AEAD fail). Relay the former
                            // as opaque transit under dedup + opaque limiter so group members are
                            // never worse relays than non-members.
                            Some(Err(CryptoError::UnknownSenderIdentity)) => RxEvent::OpaqueTransit,
                            Some(Err(
                                CryptoError::MissingSenderChain | CryptoError::SkipLimitExceeded,
                            )) => {
                                // KC-98 / KA-10: Strict Ed25519 signature of an allow-listed
                                // Mode A member already verified inside `decrypt_group_with_mtu`.
                                // Signal the engine to request a fresh sender key (rate-limited)
                                // unless the member is revoked or the frame is from an older epoch
                                // than our installed chain, while still relaying opaquely (`KA-03`).
                                let is_revoked = self.revoked_group_members.contains(&Some((
                                    idx.min(usize::from(u8::MAX)) as u8,
                                    hdr.src_id,
                                )));
                                // KC-98: Only trigger sender-key recovery when `(hdr.epoch, hdr.seq)`
                                // is strictly above the peer's committed replay-window high-watermark
                                // so replaying older missed signed frames behind the chain can NEVER
                                // drive recovery requests or exhaust EU 1% duty-cycle budget.
                                let strictly_newer = self
                                    .is_replay_strictly_above_max(hdr.src_id, hdr.epoch, hdr.seq);
                                let eligible = !is_revoked
                                    && strictly_newer
                                    && self.groups.get(idx).and_then(Option::as_ref).is_some_and(
                                        |g| {
                                            g.mode() == GroupMode::SignedSenderKeys
                                                && g.is_member_allowed(hdr.src_id)
                                                && g.sender_chain_epoch(&hdr.src_id)
                                                    .is_none_or(|ep| hdr.epoch >= ep)
                                        },
                                    );
                                if eligible {
                                    group_key_sync_needed = Some((idx, hdr.src_id));
                                }
                                RxEvent::OpaqueTransit
                            }
                            Some(Err(CryptoError::UnauthorizedMember)) => {
                                self.security_counters.unauthorized_members = self
                                    .security_counters
                                    .unauthorized_members
                                    .saturating_add(1);
                                RxEvent::OpaqueTransit
                            }
                            _ => {
                                self.security_counters.auth_failures =
                                    self.security_counters.auth_failures.saturating_add(1);
                                RxEvent::Dropped(DropReason::AuthFailed)
                            }
                        }
                    }
                } else {
                    RxEvent::OpaqueTransit
                }
            }
            FrameType::LinkControl => {
                if self.check_replay(hdr.src_id, hdr.epoch, hdr.seq) == ReplayVerdict::RejectReplay
                {
                    self.security_counters.replay_drops =
                        self.security_counters.replay_drops.saturating_add(1);
                    RxEvent::Dropped(DropReason::Replay)
                } else {
                    match verify_link_probe(raw, &self.keystore) {
                        Ok((_, peer_role_byte)) => {
                            // Draft 3.1 A2 / Side finding (7): refuse probe if replay commit fails
                            // (e.g., all 32 replay slots protected) — never accept or learn from it.
                            if self.commit_replay(hdr.src_id, hdr.epoch, hdr.seq) {
                                let peer_handle = node_handle(&hdr.src_id);
                                let is_hop0 = hdr.hop_start == 0 && hdr.hop_limit == 0;
                                // Draft 3.1 A1 / A5 / E4: learn 1-hop neighbor and probe route
                                // ONLY on LoRa (`consumes_rf_duty_cycle == true`) with signed
                                // `hop_start == 0 && hop_limit == 0`, preserving three-valued role.
                                if is_hop0 && consumes_rf_duty_cycle {
                                    let role = if peer_role_byte == 0 {
                                        NeighborRole::Leaf
                                    } else {
                                        NeighborRole::Relay
                                    };
                                    let is_protected = self.is_protected_replay_peer(hdr.src_id);
                                    // T-17 / A5: LINK_CONTROL probes refresh freshness and role
                                    // ONLY — they NEVER increment hop0_count or graduate entries
                                    // toward density N.
                                    let outcome = if let Some(o) = self.neighbors.refresh_existing(
                                        hdr.src_id,
                                        hdr.epoch,
                                        hdr.seq,
                                        Some(role),
                                        false,
                                        now_ms,
                                    ) {
                                        o
                                    } else {
                                        let ks = &self.keystore;
                                        let sess = &self.sessions;
                                        let grps = &self.groups;
                                        let sos_prot = &self.sos_protected_peers;
                                        let (o, ev_stats) =
                                            self.neighbors.admit_new_with_protected(
                                                hdr.src_id,
                                                hdr.epoch,
                                                hdr.seq,
                                                role,
                                                is_protected,
                                                false,
                                                now_ms,
                                                &mut self.neighbor_tombstones,
                                                |pid| {
                                                    Self::is_protected_peer_parts(
                                                        ks, sess, grps, sos_prot, *pid,
                                                    )
                                                },
                                            );
                                        self.security_counters.neighbor_refusals = self
                                            .security_counters
                                            .neighbor_refusals
                                            .saturating_add(ev_stats.refusals);
                                        self.security_counters.neighbor_evictions = self
                                            .security_counters
                                            .neighbor_evictions
                                            .saturating_add(ev_stats.evictions);
                                        self.security_counters.neighbor_probationary_churn = self
                                            .security_counters
                                            .neighbor_probationary_churn
                                            .saturating_add(ev_stats.probationary_churn);
                                        o
                                    };
                                    neighbor_outcome = outcome;
                                    if matches!(
                                        outcome,
                                        NeighborOutcome::StaleWatermark
                                            | NeighborOutcome::RejectedTombstone
                                    ) {
                                        if outcome == NeighborOutcome::StaleWatermark {
                                            self.security_counters.neighbor_refusals = self
                                                .security_counters
                                                .neighbor_refusals
                                                .saturating_add(1);
                                        }
                                        self.security_counters.replay_drops =
                                            self.security_counters.replay_drops.saturating_add(1);
                                        RxEvent::Dropped(DropReason::Replay)
                                    } else {
                                        if role != NeighborRole::Leaf
                                            && outcome != NeighborOutcome::RefusedFull
                                        {
                                            self.next_hops.learn(hdr.src_id, peer_handle, now_ms);
                                        }
                                        RxEvent::LinkProbeAccepted {
                                            src_id: hdr.src_id,
                                            peer_handle,
                                            peer_role_byte,
                                        }
                                    }
                                } else {
                                    if is_hop0 && !consumes_rf_duty_cycle {
                                        neighbor_outcome = NeighborOutcome::IgnoredNonLora;
                                    }
                                    RxEvent::LinkProbeAccepted {
                                        src_id: hdr.src_id,
                                        peer_handle,
                                        peer_role_byte,
                                    }
                                }
                            } else {
                                self.security_counters.replay_drops =
                                    self.security_counters.replay_drops.saturating_add(1);
                                RxEvent::Dropped(DropReason::Replay)
                            }
                        }
                        Err(CryptoError::UnknownSenderIdentity) => {
                            RxEvent::Dropped(DropReason::UnknownContext)
                        }
                        Err(_) => {
                            self.security_counters.auth_failures =
                                self.security_counters.auth_failures.saturating_add(1);
                            RxEvent::Dropped(DropReason::AuthFailed)
                        }
                    }
                }
            }
            FrameType::DmHandshake => {
                if addressed_to_us {
                    RxEvent::Dropped(DropReason::UnknownContext)
                } else {
                    RxEvent::OpaqueTransit
                }
            }
            FrameType::Open => {
                // PR 1 fail-closed backstop: `FrameType::Open` (`0x6`) is wired in `kestrel-core`
                // first and MUST NEVER enter `KeyStore`, `NeighborTable`, `AuthReplayTable`,
                // `last_hop_evidence`, or opaque relay (`RFC-0001 SG-9`). PR 2 connects the
                // dedicated verify-before-record Open/SOS receive & relay pipeline.
                RxEvent::Dropped(DropReason::UnknownContext)
            }
        };

        // D1(a) Arm B (`self-learned` cancel guard): learn `(origin_tag, relay_id)` from any
        // structurally valid, non-auth-failed LoRa RF strictly-first-relay frame (`hops_taken == 1`,
        // `hop_start > 0`). Includes `OpaqueTransit` and `Replay`/`StaleBeacon` (so when we heard D
        // directly at hop 0 and relay R forwards D's beacon/group/DM at hop 1, R still teaches us
        // `(D, R)`), while refusing cryptographically invalid frames and never learning from BLE
        // (`!consumes_rf_duty_cycle`), hop-0, or 2nd+ hop copies.
        if consumes_rf_duty_cycle
            && hdr.frame_type != FrameType::Open
            && hdr.hop_start > 0
            && hdr.hop_limit.saturating_add(1) == hdr.hop_start
            && hdr.src_id != *self.identity.node_id()
            && !matches!(
                event,
                RxEvent::Dropped(
                    DropReason::InvalidHeader
                        | DropReason::AuthFailed
                        | DropReason::KeyStoreRejected
                        | DropReason::KeyConflict
                        | DropReason::DuplicateKey
                        | DropReason::UnauthorizedMember
                )
            )
        {
            let origin_tag = [hdr.src_id[0], hdr.src_id[1], hdr.src_id[2], hdr.src_id[3]];
            let own_handle = node_handle(self.identity.node_id());
            self.last_hop_evidence
                .record(origin_tag, hdr.relay_id, own_handle, now_ms);
        }

        // Security (KST-05): Evaluate relay & bridge uplink ONLY AFTER authentication/replay checks!
        // Dropped frames (AuthFailed / Replay / KeyStoreRejected / UnknownContext) are NEVER relayed
        // or uplinked to bridges, EXCEPT when a LoRa copy hits Replay/StaleBeacon SOLELY because its
        // authenticated BLE copy arrived first (tracked per-source beside each source's replay state
        // so no other BLE peer can evict or flush it — PR #7 Must-Fix #3).
        let allow_forward = !matches!(event, RxEvent::Dropped(_));
        if !consumes_rf_duty_cycle
            && !addressed_to_us
            && allow_forward
            && !suppress_new_beacon_relay
            && raw.len() <= LORA_MAX_FRAME_LEN
        {
            // Security (`M3-ARM`): ONLY arm a per-source BLE-first LoRa relay mark for
            // cryptographically authenticated broadcast/group events that committed replay state.
            // Never arm for `OpaqueTransit` (unauthenticated transit frames do not touch replay).
            match event {
                RxEvent::BeaconAccepted { src_id } if hdr.hop_limit > 0 => {
                    self.keystore
                        .mark_ble_beacon_relay_pending(&src_id, hdr.epoch, hdr.seq, now_ms);
                }
                RxEvent::GroupDelivered {
                    group_idx,
                    src_id,
                    individually_signed,
                    ..
                } => {
                    if individually_signed {
                        self.mark_ble_first_replay_pending(src_id, hdr.epoch, hdr.seq, now_ms);
                    } else if let Some(Some(grp)) = self.groups.get_mut(group_idx) {
                        grp.mark_sym_ble_first_pending(src_id, hdr.epoch, hdr.seq, now_ms);
                    }
                }
                _ => {}
            }
        }
        // Security (`M3-FORGE`, `M3-AGE`, `KST-05`): Peek the unexpired (<= 60 s) BLE-first mark
        // first, cryptographically authenticate the LoRa copy BEFORE consuming the mark, and NEVER
        // consume the mark or relay unauthenticated bytes when authentication fails.
        let mut ble_first_lora_relay = false;
        if consumes_rf_duty_cycle && !addressed_to_us && raw.len() <= LORA_MAX_FRAME_LEN {
            match event {
                RxEvent::Dropped(DropReason::StaleBeacon)
                    if hdr.frame_type == FrameType::BeaconIdentity && hdr.hop_limit > 0 =>
                {
                    if self.keystore.has_ble_beacon_relay_pending(
                        &hdr.src_id,
                        hdr.epoch,
                        hdr.seq,
                        now_ms,
                    ) {
                        #[cfg(test)]
                        {
                            self.beacon_verify_calls = self.beacon_verify_calls.saturating_add(1);
                        }
                        let auth_ok = verify_beacon(raw).is_ok_and(|b| {
                            b.header.src_id == hdr.src_id
                                && self
                                    .keystore
                                    .get(&hdr.src_id)
                                    .is_some_and(|p| p.ed_pub == b.ed_pub)
                        });
                        if auth_ok {
                            ble_first_lora_relay = self.keystore.take_ble_beacon_relay_pending(
                                &hdr.src_id,
                                hdr.epoch,
                                hdr.seq,
                                now_ms,
                            );
                        } else {
                            self.security_counters.auth_failures =
                                self.security_counters.auth_failures.saturating_add(1);
                        }
                    }
                }
                RxEvent::Dropped(DropReason::Replay) => match hdr.frame_type {
                    FrameType::BeaconIdentity if hdr.hop_limit > 0 => {
                        if self.keystore.has_ble_beacon_relay_pending(
                            &hdr.src_id,
                            hdr.epoch,
                            hdr.seq,
                            now_ms,
                        ) {
                            #[cfg(test)]
                            {
                                self.beacon_verify_calls =
                                    self.beacon_verify_calls.saturating_add(1);
                            }
                            let auth_ok = verify_beacon(raw).is_ok_and(|b| {
                                b.header.src_id == hdr.src_id
                                    && self
                                        .keystore
                                        .get(&hdr.src_id)
                                        .is_some_and(|p| p.ed_pub == b.ed_pub)
                            });
                            if auth_ok {
                                ble_first_lora_relay = self.keystore.take_ble_beacon_relay_pending(
                                    &hdr.src_id,
                                    hdr.epoch,
                                    hdr.seq,
                                    now_ms,
                                );
                            } else {
                                self.security_counters.auth_failures =
                                    self.security_counters.auth_failures.saturating_add(1);
                            }
                        }
                    }
                    FrameType::GroupData => {
                        let grp_idx = self
                            .groups
                            .iter()
                            .position(|g| matches!(g, Some(ch) if *ch.group_tag() == hdr.dst_tag));
                        if let Some(idx) = grp_idx {
                            let mode = self
                                .groups
                                .get(idx)
                                .and_then(Option::as_ref)
                                .map(GroupChannel::mode);
                            match mode {
                                Some(GroupMode::SignedSenderKeys) => {
                                    if self.has_ble_first_replay_pending(
                                        hdr.src_id, hdr.epoch, hdr.seq, now_ms,
                                    ) {
                                        let auth_ok = self
                                            .groups
                                            .get(idx)
                                            .and_then(Option::as_ref)
                                            .is_some_and(|ch| {
                                                ch.verify_mode_a_signature_readonly(
                                                    raw,
                                                    &self.keystore,
                                                )
                                            });
                                        if auth_ok {
                                            ble_first_lora_relay = self
                                                .take_ble_first_replay_pending(
                                                    hdr.src_id, hdr.epoch, hdr.seq, now_ms,
                                                );
                                        } else {
                                            self.security_counters.auth_failures = self
                                                .security_counters
                                                .auth_failures
                                                .saturating_add(1);
                                        }
                                    }
                                }
                                Some(GroupMode::SymmetricGroup) => {
                                    let pending =
                                        self.groups.get(idx).and_then(Option::as_ref).is_some_and(
                                            |ch| {
                                                ch.has_sym_ble_first_pending(
                                                    hdr.src_id, hdr.epoch, hdr.seq, now_ms,
                                                )
                                            },
                                        );
                                    if pending {
                                        let auth_ok = self
                                            .groups
                                            .get(idx)
                                            .and_then(Option::as_ref)
                                            .is_some_and(|ch| ch.verify_mode_b_auth_readonly(raw));
                                        if auth_ok {
                                            ble_first_lora_relay = self
                                                .groups
                                                .get_mut(idx)
                                                .and_then(Option::as_mut)
                                                .is_some_and(|ch| {
                                                    ch.take_sym_ble_first_pending(
                                                        hdr.src_id, hdr.epoch, hdr.seq, now_ms,
                                                    )
                                                });
                                        } else {
                                            self.security_counters.auth_failures = self
                                                .security_counters
                                                .auth_failures
                                                .saturating_add(1);
                                        }
                                    }
                                }
                                None => {}
                            }
                        }
                    }
                    _ => {}
                },
                _ => {}
            }
        }
        if ble_first_lora_relay && matches!(event, RxEvent::Dropped(DropReason::Replay)) {
            self.security_counters.replay_drops =
                self.security_counters.replay_drops.saturating_sub(1);
        }
        // KA-32: Oversized BLE frames (> 255 B) and non-RF transports do not trigger LoRa RF relay
        // or charge the LoRa regional duty-cycle budget.
        let auth_class = match event {
            RxEvent::GroupDelivered { .. } => RelayAuthClass::Group,
            RxEvent::BeaconAccepted { .. } => RelayAuthClass::Beacon,
            _ => RelayAuthClass::Opaque,
        };
        let (relay_len, relay_window, relay_grant, relay_directed_to_us) = if addressed_to_us
            || (!allow_forward && !ble_first_lora_relay)
            || suppress_new_beacon_relay
            || !consumes_rf_duty_cycle
            || raw.len() > LORA_MAX_FRAME_LEN
        {
            (0, None, RelayGrant::None, false)
        } else {
            self.maybe_build_relay(&hdr, raw, snr_db, now_ms, auth_class, relay_out)
        };
        let bridge_uplink_allowed = self.bridge_uplink_enabled
            && hdr.ok_to_bridge
            && allow_forward
            && hdr.frame_type != FrameType::Open;

        // Ensure unused bytes in header cannot leak if raw was shorter
        let _ = HEADER_LEN;
        RxReport {
            event,
            ack_len,
            relay_len,
            relay_window,
            bridge_uplink_allowed,
            group_key_sync_needed,
            ack_cleared_count,
            neighbor_outcome,
            relay_grant,
            relay_directed_to_us,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kestrel_core::crypto::blake2s_256;
    use kestrel_core::noise::NoiseHandshake;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn condition_c_sack_clearing_four_dms_runs_route_effects_strictly_once() {
        let alice_ident =
            NodeIdentity::from_seeds(blake2s_256(b"condc-u-a-ed"), blake2s_256(b"condc-u-a-x"))
                .unwrap_or_else(|_| unreachable!());
        let bob_ident =
            NodeIdentity::from_seeds(blake2s_256(b"condc-u-b-ed"), blake2s_256(b"condc-u-b-x"))
                .unwrap_or_else(|_| unreachable!());
        let alice_node_id = *alice_ident.node_id();
        let bob_node_id = *bob_ident.node_id();
        let ea = blake2s_256(b"condc-u-ea");
        let eb = blake2s_256(b"condc-u-eb");
        let mut ha = NoiseHandshake::new(
            &alice_ident,
            bob_node_id,
            *bob_ident.ed_pub(),
            *bob_ident.x_pub(),
            true,
            ea,
            None,
        )
        .unwrap_or_else(|_| unreachable!());
        let mut hb = NoiseHandshake::new(
            &bob_ident,
            alice_node_id,
            *alice_ident.ed_pub(),
            *alice_ident.x_pub(),
            false,
            eb,
            None,
        )
        .unwrap_or_else(|_| unreachable!());
        let mut m1 = [0u8; 255];
        let mut m2 = [0u8; 255];
        let mut pt = [0u8; 64];
        let m1_len = ha
            .write_msg1(b"", &mut m1)
            .unwrap_or_else(|_| unreachable!());
        let _ = hb
            .read_msg1(m1.get(..m1_len).unwrap_or(&[]), &mut pt)
            .unwrap_or_else(|_| unreachable!());
        let (m2_len, sb) = hb
            .write_msg2(b"", &mut m2)
            .unwrap_or_else(|_| unreachable!());
        let (_, sa) = ha
            .read_msg2(m2.get(..m2_len).unwrap_or(&[]), &mut pt)
            .unwrap_or_else(|_| unreachable!());

        let mut a = KestrelNode::<8, 4, 2>::new(alice_ident, NodeRole::Client, 1, 1000)
            .unwrap_or_else(|_| unreachable!());
        let mut b = KestrelNode::<8, 4, 2>::new(bob_ident, NodeRole::Client, 1, 1000)
            .unwrap_or_else(|_| unreachable!());
        let _ = a.install_dm_session_at(bob_node_id, sa, 1_000);
        let _ = b.install_dm_session_at(alice_node_id, sb, 1_000);

        let mut frame = [0u8; LORA_MAX_FRAME_LEN];
        let mut ack_buf = [0u8; LORA_MAX_FRAME_LEN];
        let mut rly_buf = [0u8; LORA_MAX_FRAME_LEN];
        let mut pt_buf = [0u8; LORA_MAX_FRAME_LEN];
        let mut last_ack = [0u8; LORA_MAX_FRAME_LEN];
        let mut last_ack_len = 0usize;
        let payload = [0xA1u8, 0x00, 0x01];

        for i in 1..=4u64 {
            let now = 2_000 + i * 100;
            let n = a
                .send_dm_directed(
                    bob_node_id,
                    &payload,
                    2,
                    true,
                    false,
                    None,
                    now,
                    false,
                    &mut frame,
                )
                .unwrap_or_else(|_| unreachable!());
            let rep = b.on_rx_frame(
                frame.get(..n).unwrap_or(&[]),
                5.0,
                now + 10,
                &mut pt_buf,
                &mut ack_buf,
                &mut rly_buf,
            );
            if i == 4 {
                last_ack_len = rep.ack_len;
                if let (Some(src), Some(dst)) = (
                    ack_buf.get(..last_ack_len),
                    last_ack.get_mut(..last_ack_len),
                ) {
                    dst.copy_from_slice(src);
                }
            }
        }
        assert_eq!(a.pending_reliable_dm_count(), 4);
        assert_eq!(a.ack_route_effect_calls, 0);

        let rep = a.on_rx_frame(
            last_ack.get(..last_ack_len).unwrap_or(&[]),
            5.0,
            3_000,
            &mut pt_buf,
            &mut ack_buf,
            &mut rly_buf,
        );
        assert_eq!(rep.ack_cleared_count, 4);
        assert_eq!(a.pending_reliable_dm_count(), 0);
        assert_eq!(
            a.ack_route_effect_calls, 1,
            "Condition C: 1 ACK clearing 4 DMs must run route effects strictly once (+1, not +4)"
        );
    }

    #[test]
    #[allow(clippy::unwrap_used, clippy::indexing_slicing)]
    fn d31_t06_ble_first_sibling_zero_reverify_on_second_lora_copy() {
        let a_id = NodeIdentity::from_seeds([0x41; 32], [0x42; 32]).unwrap();
        let r_id = NodeIdentity::from_seeds([0x43; 32], [0x44; 32]).unwrap();
        let mut a = KestrelNode::<16, 8, 2>::new(a_id, NodeRole::Client, 1, 1_000).unwrap();
        let mut r = KestrelNode::<16, 8, 2>::new(r_id, NodeRole::RouterBackbone, 1, 1_000).unwrap();

        let mut bbuf = [0u8; 255];
        let mut pt = [0u8; 255];
        let mut ack = [0u8; 255];
        let mut rly = [0u8; 255];

        // Graduate R over LoRa first (two hop-0 beacons >= 570 s apart; last_lora_s = 601).
        let n1 = r.send_beacon(&[], 0, false, &mut bbuf).unwrap();
        let _ = a.on_rx_frame(&bbuf[..n1], 6.0, 1_000, &mut pt, &mut ack, &mut rly);
        let n2 = r.send_beacon(&[], 0, false, &mut bbuf).unwrap();
        let _ = a.on_rx_frame(&bbuf[..n2], 6.0, 601_000, &mut pt, &mut ack, &mut rly);
        assert_eq!(a.established_lora_neighbor_count(700_000), 1);

        // Beacon #3 arrives over BLE FIRST at t = 1_501_000 ms (+15 min after beacon #2; advances
        // replay watermark and arms awaiting_lora_confirm; does NOT refresh last_lora_s yet).
        let n3 = r.send_beacon(&[], 0, false, &mut bbuf).unwrap();
        let calls_before_ble = a.beacon_verify_calls();
        let ble_rep = a.on_rx_frame_with_transport(
            &bbuf[..n3],
            6.0,
            1_501_000,
            255,
            false,
            &mut pt,
            &mut ack,
            &mut rly,
        );
        assert!(matches!(ble_rep.event, RxEvent::BeaconAccepted { .. }));
        assert_eq!(a.beacon_verify_calls(), calls_before_ble + 1);

        // First LoRa sibling copy (equal to replay watermark) verifies ONCE and confirms LoRa
        // (advancing `last_lora_s` from 601 s -> 1_501 s)!
        let lora1 = a.on_rx_frame_with_transport(
            &bbuf[..n3],
            6.0,
            1_501_500,
            255,
            true,
            &mut pt,
            &mut ack,
            &mut rly,
        );
        assert_eq!(lora1.event, RxEvent::Dropped(DropReason::Replay));
        assert_eq!(
            lora1.neighbor_outcome,
            kestrel_core::routing::NeighborOutcome::ConfirmedLora
        );
        assert_eq!(lora1.relay_len, 0);
        let calls_after_confirm = a.beacon_verify_calls();
        assert_eq!(calls_after_confirm, calls_before_ble + 2);

        // M05 mutant killer: verify LoRa freshness ACTUALLY moved forward!
        // At t = 2_701_000 ms (45m+1s post-boot -> warm-up elapsed):
        //   - elapsed since beacon #2 (601 s) is 35 min (> 30 min route_ttl_s -> would be expired!)
        //   - elapsed since LoRa confirm (1_501 s) is 20 min (< 30 min route_ttl_s -> MUST be fresh!)
        let r_handle = kestrel_core::wire::node_handle(r.identity().node_id());
        assert_eq!(
            a.lora_neighbor_count(2_701_000),
            Some(1),
            "M05: LoRa confirm must advance last_lora_s so neighbor stays fresh at +20m (35m past prev LoRa beacon)"
        );
        assert_eq!(
            a.neighbor_table()
                .check_fresh_relay_handle(r_handle, 2_701_000),
            (true, false),
            "M05: LoRa confirm must keep relay KA-36 fresh past 30m from previous LoRa beacon"
        );

        // Second LoRa replay of the exact same frame MUST execute ZERO verify_beacon calls!
        let lora2 = a.on_rx_frame_with_transport(
            &bbuf[..n3],
            6.0,
            1_502_000,
            255,
            true,
            &mut pt,
            &mut ack,
            &mut rly,
        );
        assert_eq!(lora2.event, RxEvent::Dropped(DropReason::Replay));
        assert_eq!(
            lora2.neighbor_outcome,
            kestrel_core::routing::NeighborOutcome::None
        );
        assert_eq!(
            a.beacon_verify_calls(),
            calls_after_confirm,
            "second equal-seq LoRa replay after confirmation must cost ZERO Ed25519 verify calls"
        );
    }

    /// ADM-3 regression test: consuming `awaiting_lora_confirm` BEFORE `verify_beacon` ensures
    /// 50 forged LoRa copies with matching `(src_id, epoch, seq)` execute AT MOST 1 Ed25519
    /// verification (not 50!), and never refresh `last_lora_s`.
    #[test]
    #[allow(clippy::unwrap_used, clippy::indexing_slicing)]
    fn d31_adm3_forged_confirm_lora_consumes_flag_before_verify() {
        let a_id = NodeIdentity::from_seeds([0x51; 32], [0x52; 32]).unwrap();
        let r_id = NodeIdentity::from_seeds([0x53; 32], [0x54; 32]).unwrap();
        let mut a = KestrelNode::<16, 8, 2>::new(a_id, NodeRole::Client, 1, 1_000).unwrap();
        let mut r = KestrelNode::<16, 8, 2>::new(r_id, NodeRole::RouterBackbone, 1, 1_000).unwrap();

        let mut bbuf = [0u8; 255];
        let mut pt = [0u8; 255];
        let mut ack = [0u8; 255];
        let mut rly = [0u8; 255];

        let n1 = r.send_beacon(&[], 0, false, &mut bbuf).unwrap();
        let _ = a.on_rx_frame(&bbuf[..n1], 6.0, 1_000, &mut pt, &mut ack, &mut rly);
        let n2 = r.send_beacon(&[], 0, false, &mut bbuf).unwrap();
        let _ = a.on_rx_frame(&bbuf[..n2], 6.0, 601_000, &mut pt, &mut ack, &mut rly);

        // Beacon #3 arrives over BLE first -> arms one-shot `awaiting_lora_confirm`.
        let n3 = r.send_beacon(&[], 0, false, &mut bbuf).unwrap();
        let ble_rep = a.on_rx_frame_with_transport(
            &bbuf[..n3],
            6.0,
            1_501_000,
            255,
            false,
            &mut pt,
            &mut ack,
            &mut rly,
        );
        assert!(matches!(ble_rep.event, RxEvent::BeaconAccepted { .. }));

        // Forge 50 copies with identical header `(src_id, epoch, seq)` and corrupted signature.
        let mut forged = bbuf[..n3].to_vec();
        let last = forged.len() - 1;
        forged[last] ^= 0xFF;

        let calls_before = a.beacon_verify_calls();
        let auth_fail_before = a.security_counters().auth_failures;
        for i in 0..50u64 {
            let rep = a.on_rx_frame_with_transport(
                &forged,
                6.0,
                1_501_100 + i * 10,
                255,
                true,
                &mut pt,
                &mut ack,
                &mut rly,
            );
            assert_eq!(
                rep.neighbor_outcome,
                kestrel_core::routing::NeighborOutcome::None
            );
        }
        assert_eq!(
            a.beacon_verify_calls(),
            calls_before + 1,
            "ADM-3: 50 forged confirm-LoRa copies must consume the flag on copy #1 and run only 1 verify"
        );
        assert_eq!(
            a.security_counters().auth_failures,
            auth_fail_before + 1,
            "ADM-3: only the first forged copy reaches Ed25519 verify; remaining 49 drop as Replay"
        );
        // Confirm `last_lora_s` did NOT advance to 1_501 s (at t = 2_701_000, 35m past 601 s -> 0).
        assert_eq!(a.lora_neighbor_count(2_701_000), Some(0));
    }

    /// R4 regression test: a duplicate BLE copy (`consumes_rf_duty_cycle == false`) MUST NOT
    /// consume `awaiting_lora_confirm`, MUST NOT run `verify_beacon`, and MUST NOT advance
    /// `last_lora_s`; the genuine LoRa sibling copy arriving afterward STILL confirms LoRa!
    #[test]
    #[allow(clippy::unwrap_used, clippy::indexing_slicing)]
    fn d31_r4_ble_copy_cannot_consume_confirm_lora_flag_or_advance_freshness() {
        let a_id = NodeIdentity::from_seeds([0x61; 32], [0x62; 32]).unwrap();
        let r_id = NodeIdentity::from_seeds([0x63; 32], [0x64; 32]).unwrap();
        let mut a = KestrelNode::<16, 8, 2>::new(a_id, NodeRole::Client, 1, 1_000).unwrap();
        let mut r = KestrelNode::<16, 8, 2>::new(r_id, NodeRole::RouterBackbone, 1, 1_000).unwrap();

        let mut bbuf = [0u8; 255];
        let mut pt = [0u8; 255];
        let mut ack = [0u8; 255];
        let mut rly = [0u8; 255];

        let n1 = r.send_beacon(&[], 0, false, &mut bbuf).unwrap();
        let _ = a.on_rx_frame(&bbuf[..n1], 6.0, 1_000, &mut pt, &mut ack, &mut rly);
        let n2 = r.send_beacon(&[], 0, false, &mut bbuf).unwrap();
        let _ = a.on_rx_frame(&bbuf[..n2], 6.0, 601_000, &mut pt, &mut ack, &mut rly);

        // Beacon #3 arrives over BLE first at t = 1_501_000 ms -> arms `awaiting_lora_confirm`.
        let n3 = r.send_beacon(&[], 0, false, &mut bbuf).unwrap();
        let ble1 = a.on_rx_frame_with_transport(
            &bbuf[..n3],
            6.0,
            1_501_000,
            255,
            false,
            &mut pt,
            &mut ack,
            &mut rly,
        );
        assert!(matches!(ble1.event, RxEvent::BeaconAccepted { .. }));

        // Duplicate BLE copy (`consumes_rf_duty_cycle == false`): MUST NOT consume flag,
        // MUST NOT call `verify_beacon`, and MUST NOT advance `last_lora_s`!
        let calls_before_ble_dup = a.beacon_verify_calls();
        let ble_dup = a.on_rx_frame_with_transport(
            &bbuf[..n3],
            6.0,
            1_501_200,
            255,
            false,
            &mut pt,
            &mut ack,
            &mut rly,
        );
        assert_eq!(ble_dup.event, RxEvent::Dropped(DropReason::Replay));
        assert_eq!(
            ble_dup.neighbor_outcome,
            kestrel_core::routing::NeighborOutcome::None,
            "R4: duplicate BLE copy must NEVER trigger ConfirmedLora"
        );
        assert_eq!(
            a.beacon_verify_calls(),
            calls_before_ble_dup,
            "R4: duplicate BLE copy must not enter confirm-LoRa verify path"
        );
        assert_eq!(
            a.lora_neighbor_count(2_701_000),
            Some(0),
            "R4: duplicate BLE copy must NOT advance last_lora_s"
        );

        // Genuine LoRa sibling copy arriving afterward STILL finds the flag intact and confirms!
        let lora_ok = a.on_rx_frame_with_transport(
            &bbuf[..n3],
            6.0,
            1_501_500,
            255,
            true,
            &mut pt,
            &mut ack,
            &mut rly,
        );
        assert_eq!(
            lora_ok.neighbor_outcome,
            kestrel_core::routing::NeighborOutcome::ConfirmedLora,
            "R4: flag must still be armed for the genuine LoRa sibling copy"
        );
        assert_eq!(a.lora_neighbor_count(2_701_000), Some(1));
    }

    /// Draft 3.4 Test 9b (i): Deterministic US915 8-frame attacker burst at the start of a 10 s
    /// window (`220 ms` apart) followed by a brand-new honest newcomer later in the SAME window:
    /// - Pass case (`draw = 0`): newcomer passes KA-25 and is admitted to BOTH KeyStore and
    ///   NeighborTable (`BeaconAccepted` + `AdmittedProbationary`).
    /// - Companion fail case (`prev_count > 8` and `draw = u32::MAX`): newcomer is refused by
    ///   keyed pacing (`KeyStoreRejected`), increments `rate_limit_drops` by 1, and consumes NO
    ///   sub-window slot (`avail_slots` unchanged).
    #[test]
    #[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::too_many_lines)]
    fn test_9b_i_us915_burst_does_not_starve_later_newcomer_and_pacing_refusal_spares_slot() {
        let mk_peer = |tag: u8| {
            let mut s1 = [0x11u8; 32];
            let mut s2 = [0x22u8; 32];
            s1[0] = tag;
            s2[0] = tag.wrapping_add(1);
            let id = NodeIdentity::from_seeds(s1, s2).unwrap();
            KestrelNode::<16, 8, 2>::new(id, NodeRole::Client, 1, 1_000).unwrap()
        };

        let mut victim = mk_peer(0x01);
        // Pin deterministic phase phi = 500 ms and passing pacing draw = 0 via #[cfg(test)] seam.
        victim.ka25_test_override = Some((500, 0));

        let mut bbuf = [0u8; 255];
        let mut pt = [0u8; 255];
        let mut ack = [0u8; 255];
        let mut rly = [0u8; 255];

        // Window 1 [10_000, 20_000): attacker sends 8 brand-new Sybils 220 ms apart at the start
        // of the window (10_000 .. 11_540 ms). Under A7 (phi = 500 ms), releases occur at
        // 10_500, 11_750, 13_000, ... so the burst exhausts the 2 initial carry slots plus at most
        // the 10_500 release (total 3 admissions), leaving the rest of the window open!
        let mut burst_admitted = 0u8;
        for i in 0..8u8 {
            let mut syb = mk_peer(0x10 + i);
            let n = syb.send_beacon(&[], 0, false, &mut bbuf).unwrap();
            let rep = victim.on_rx_frame(
                &bbuf[..n],
                6.0,
                10_000 + u64::from(i) * 220,
                &mut pt,
                &mut ack,
                &mut rly,
            );
            if matches!(rep.event, RxEvent::BeaconAccepted { .. }) {
                burst_admitted += 1;
            }
        }
        assert!(
            burst_admitted <= 3,
            "US915 8-frame burst in 1.54 s must admit at most 3 slots, got {burst_admitted}"
        );
        assert!(
            victim.ka25_gate().admitted_in_window() <= 3,
            "admitted_in_window must match burst admissions"
        );

        // Honest newcomer arrives later in the SAME window at t = 14_000 ms (after releases at
        // 11_750 and 13_000 replenished avail to 2) -> MUST PASS and enter NeighborTable!
        let mut honest = mk_peer(0x80);
        let hn = honest.send_beacon(&[], 0, false, &mut bbuf).unwrap();
        let hrep = victim.on_rx_frame(&bbuf[..hn], 6.0, 14_000, &mut pt, &mut ack, &mut rly);
        assert!(
            matches!(hrep.event, RxEvent::BeaconAccepted { .. }),
            "Test 9b (i): honest newcomer later in window must pass after US915 burst, got {:?}",
            hrep.event
        );
        assert_eq!(
            hrep.neighbor_outcome,
            kestrel_core::routing::NeighborOutcome::AdmittedProbationary
        );
        assert!(victim
            .neighbor_table()
            .contains(honest.identity().node_id()));

        // Companion deterministic pacing-refusal case:
        // First drive window 2 [20_000, 30_000) to > 8 attempts (16 Sybils -> prev_count = 16).
        for i in 0..16u8 {
            let mut syb = mk_peer(0x30 + i);
            let n = syb.send_beacon(&[], 0, false, &mut bbuf).unwrap();
            let _ = victim.on_rx_frame(
                &bbuf[..n],
                6.0,
                20_000 + u64::from(i) * 500,
                &mut pt,
                &mut ack,
                &mut rly,
            );
        }
        // In window 3 [30_000, 40_000), prev_count == 16 > 8. Force pacing draw = u32::MAX (fails
        // 8/16 = 0.5 check). Verify: refused (KeyStoreRejected), rate_limit_drops += 1, and NO
        // slot is consumed (`avail_slots` stays replenished, so a subsequent draw = 0 newcomer at
        // the exact same ms immediately passes!).
        victim.ka25_test_override = Some((500, u32::MAX));
        let rl_before = victim.security_counters().rate_limit_drops;
        let mut paced_out = mk_peer(0x90);
        let pn = paced_out.send_beacon(&[], 0, false, &mut bbuf).unwrap();
        let prep = victim.on_rx_frame(&bbuf[..pn], 6.0, 33_000, &mut pt, &mut ack, &mut rly);
        assert_eq!(
            prep.event,
            RxEvent::Dropped(DropReason::KeyStoreRejected),
            "Test 9b (i): pacing failure must return KeyStoreRejected"
        );
        assert_eq!(
            victim.security_counters().rate_limit_drops,
            rl_before + 1,
            "Test 9b (i): pacing refusal must increment rate_limit_drops by 1"
        );
        assert_eq!(
            victim.ka25_gate().avail(),
            2,
            "Test 9b (i): pacing refusal must NOT consume a sub-window slot"
        );
        assert!(!victim
            .neighbor_table()
            .contains(paced_out.identity().node_id()));

        // Immediately at the exact same timestamp (33_000 ms), flip draw to 0 -> both carry slots
        // are still intact, so two distinct brand-new peers both pass at 33_000 ms!
        victim.ka25_test_override = Some((500, 0));
        let mut pass1 = mk_peer(0x91);
        let n_p1 = pass1.send_beacon(&[], 0, false, &mut bbuf).unwrap();
        let r_p1 = victim.on_rx_frame(&bbuf[..n_p1], 6.0, 33_000, &mut pt, &mut ack, &mut rly);
        assert!(matches!(r_p1.event, RxEvent::BeaconAccepted { .. }));
        assert_eq!(victim.ka25_gate().avail(), 1);

        let mut pass2 = mk_peer(0x92);
        let n_p2 = pass2.send_beacon(&[], 0, false, &mut bbuf).unwrap();
        let r_p2 = victim.on_rx_frame(&bbuf[..n_p2], 6.0, 33_000, &mut pt, &mut ack, &mut rly);
        assert!(matches!(r_p2.event, RxEvent::BeaconAccepted { .. }));
        assert_eq!(victim.ka25_gate().avail(), 0);
    }

    #[test]
    #[allow(clippy::unwrap_used, clippy::indexing_slicing)]
    fn rfc0004_node_channel_occupancy_excludes_own_tx_and_ble_and_decays_cleanly() {
        let mut node = KestrelNode::<16, 8, 2>::new(
            NodeIdentity::from_seeds([1u8; 32], [11u8; 32]).unwrap(),
            NodeRole::Client,
            1,
            100,
        )
        .unwrap();
        let mut peer = KestrelNode::<16, 8, 2>::new(
            NodeIdentity::from_seeds([2u8; 32], [22u8; 32]).unwrap(),
            NodeRole::Client,
            1,
            100,
        )
        .unwrap();
        let mut bbuf = [0u8; 255];

        // Own TX must never credit channel occupancy.
        let n_own = node.send_beacon(&[], 0, false, &mut bbuf).unwrap();
        assert!(n_own > 0);
        assert_eq!(node.channel_util_tenths_pct(1_000), 0);
        assert_eq!(node.channel_util_pct(1_000), 0.0);

        // BLE RX frame (`consumes_rf_duty_cycle = false`) must never credit LoRa channel occupancy.
        let n_peer = peer.send_beacon(&[], 0, false, &mut bbuf).unwrap();
        let mut pt = [0u8; 255];
        let mut ack = [0u8; 255];
        let mut rly = [0u8; 255];
        let res = node.on_rx_frame_with_transport(
            &bbuf[..n_peer],
            6.0,
            1_000,
            512,
            false,
            &mut pt,
            &mut ack,
            &mut rly,
        );
        assert!(matches!(res.event, RxEvent::BeaconAccepted { .. }));
        assert_eq!(node.channel_util_tenths_pct(1_000), 0);
        assert_eq!(node.channel_util_pct(1_000), 0.0);

        // LoRa RX airtime updates occupancy, decays after 60 s, and clears on reset.
        node.record_channel_rx_airtime_ms(6_000, 1_000);
        assert_eq!(node.channel_util_tenths_pct(1_000), 100); // 10.0%
        assert!((node.channel_util_pct(1_000) - 10.0).abs() < 0.01);
        assert_eq!(node.channel_util_tenths_pct(61_000), 0);

        node.record_lora_rx_bytes(120, 70_000);
        assert!(node.channel_util_pct(70_000) > 0.0);
        node.reset_channel_occupancy();
        assert_eq!(node.channel_util_tenths_pct(70_000), 0);
        assert_eq!(node.channel_util_pct(70_000), 0.0);
    }

    #[test]
    #[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
    fn pr53_reanchor_open_rescue_replaces_whole_replay_slot_including_ble_first_fields() {
        use kestrel_core::open::OpenIdentity;

        let rescuer_id = NodeIdentity::from_seeds([0x31; 32], [0x32; 32]).unwrap();
        let k_rec = OpenIdentity::derive_from_seeds(&[0x33; 32], &[0x34; 32], 0x8000_0042).unwrap();
        let v_open_id = *k_rec.open_src_id();
        let inc = [0x11; 8];

        let mut node: KestrelNode<16, 8, 2> = KestrelNode::new(
            NodeIdentity::from_seeds([0x31; 32], [0x32; 32]).unwrap(),
            NodeRole::Client,
            1,
            1000,
        )
        .unwrap();
        assert!(node.commit_replay(v_open_id, 0xE000, 10));
        // Dirty Boot #1 `ble_first_mask` and `ble_first_sec` on the existing slot.
        let slot = node
            .replay
            .iter_mut()
            .find(|s| s.used && s.peer_id == v_open_id)
            .expect("boot-1 replay slot must exist");
        slot.ble_first_mask = 0xDEAD_BEEF;
        slot.ble_first_sec = 42_000;

        // Establish a real open-rescue initiator session and install with lower epoch 0x9000.
        let mut hi = NoiseHandshake::new_open_rescue_initiator(
            &rescuer_id,
            v_open_id,
            inc,
            *k_rec.open_pub(),
            *k_rec.open_x25519(),
            [0x51; 32],
        )
        .unwrap();
        let mut hr = NoiseHandshake::new_open_rescue_responder(
            &k_rec,
            inc,
            *rescuer_id.node_id(),
            [0x52; 32],
        )
        .unwrap();
        let imm = [0x22u8; 20];
        let mut m1 = [0u8; 255];
        let n1 = hi
            .write_open_rescue_msg1_bound(&rescuer_id, &imm, &mut m1)
            .unwrap();
        let _ = hr.read_open_rescue_msg1_bound(&imm, &m1[..n1]).unwrap();
        let mut m2 = [0u8; 160];
        let (n2, _) = hr.write_msg2_bound(&imm, &[], &mut m2).unwrap();
        let mut pt = [0u8; 64];
        let (_, sess) = hi.try_read_msg2_bound(&imm, &m2[..n2], &mut pt).unwrap();

        node.install_open_rescue_initiator_session_at(v_open_id, sess, 0x9000, 7, 5_000)
            .unwrap();

        let replaced = node
            .replay
            .iter()
            .find(|s| s.used && s.peer_id == v_open_id)
            .expect("re-anchored slot must exist");
        assert_eq!(replaced.ble_first_mask, 0);
        assert_eq!(replaced.ble_first_sec, 0);
        assert_eq!(replaced.window.raw_parts(), (0x9000, 7, 1));
        assert!(node.replay_needs_persist());
    }

    /// Combined review Medium #5 (`@claude` 1798869934855, attaches to Item 1):
    /// A heartbeat-held Private DM for an unpinned peer can stay held up to 2 hours while the
    /// victim's SOS is active, exceeding `IDLE_UNPINNED_SESSION_TTL_MS` (1 hour). The idle
    /// session reaper MUST NOT reap an unpinned Private session (nor purge its held DM) while
    /// this node holds an active heartbeat-held/deferred plaintext DM for that peer; normal
    /// idle reaping resumes once the held DM is released and drained.
    #[test]
    #[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::similar_names)]
    fn review_med5_unpinned_session_not_reaped_while_heartbeat_dm_held() {
        let alice_id = NodeIdentity::from_seeds([0xA1; 32], [0xA2; 32]).unwrap();
        let alice_nid = *alice_id.node_id();
        let bob_id = NodeIdentity::from_seeds([0xB1; 32], [0xB2; 32]).unwrap();
        let bob_nid = *bob_id.node_id();

        let mut alice: KestrelNode<16, 8, 2> = KestrelNode::new(
            NodeIdentity::from_seeds([0xA1; 32], [0xA2; 32]).unwrap(),
            NodeRole::Client,
            1,
            1000,
        )
        .unwrap();
        alice.set_lora_tx_enabled(true);
        // Observe Bob (UNPINNED — pinned == false).
        let _ =
            alice
                .keystore_mut()
                .restore_observed(bob_nid, *bob_id.ed_pub(), *bob_id.x_pub(), 1, 1);
        assert!(!alice.keystore().get(&bob_nid).unwrap().pinned);

        // Establish a normal Private DM session with unpinned Bob at t = 10_000 ms.
        let mut hi = NoiseHandshake::new(
            &alice_id,
            bob_nid,
            *bob_id.ed_pub(),
            *bob_id.x_pub(),
            true,
            [0x51; 32],
            None,
        )
        .unwrap();
        let mut hr = NoiseHandshake::new(
            &bob_id,
            alice_nid,
            *alice_id.ed_pub(),
            *alice_id.x_pub(),
            false,
            [0x52; 32],
            None,
        )
        .unwrap();
        let imm = [0x11u8; 20];
        let mut m1 = [0u8; 255];
        let n1 = hi.write_msg1_bound(&imm, &[], &mut m1).unwrap();
        let mut p1 = [0u8; 64];
        let _ = hr.read_msg1_bound(&imm, &m1[..n1], &mut p1).unwrap();
        let mut m2 = [0u8; 160];
        let (n2, _) = hr.write_msg2_bound(&imm, &[], &mut m2).unwrap();
        let mut pt = [0u8; 64];
        let (_, sess) = hi.try_read_msg2_bound(&imm, &m2[..n2], &mut pt).unwrap();
        alice.install_dm_session_at(bob_nid, sess, 10_000).unwrap();

        // Queue a heartbeat-held Private DM for unpinned Bob at t = 20_000 ms.
        let mut out = [0u8; LORA_MAX_FRAME_LEN];
        alice
            .send_dm_held_for_heartbeat(bob_nid, b"\xa1\x01\x62hi", 3, 20_000, &mut out)
            .unwrap();
        assert_eq!(alice.held_dm_count_for(&bob_nid), 1);

        // Advance well past the 1-hour IDLE_UNPINNED_SESSION_TTL_MS (e.g. 90 min).
        let t_late = 10_000 + IDLE_UNPINNED_SESSION_TTL_MS + 1_800_000;
        alice.tick(t_late);

        assert_eq!(
            alice.held_dm_count_for(&bob_nid),
            1,
            "Medium #5: 1-hour idle reaper must NOT purge heartbeat-held DM for unpinned peer"
        );
        assert!(
            alice.release_one_held_dm_for_heartbeat(&bob_nid, t_late + 100),
            "held DM must still be releasable after > 1 hour hold"
        );
        let tx = alice.poll_reliable_dm_retry(t_late + 200, &mut out);
        assert!(
            tx.is_some(),
            "Medium #5: Private session must survive > 1 hour hold so released DM encrypts cleanly"
        );
    }

    /// Combined review Round 2 confirmed Medium (`@claude` 1798875284817, attaches to Item 1):
    /// 1. `install_dm_session_inner` MUST NOT evict an unpinned `Private` session that holds an
    ///    active heartbeat-held/deferred DM when unpinned sessions hit `unpinned_cap` (6 of 8)
    ///    and the held peer is oldest idle (`tier3_expired` >= 10 min).
    /// 2. Same-peer session replacement (peer reboot re-handshake / reinstall / pending promotion)
    ///    MUST purge only stale already-encrypted ciphertexts — NEVER unencrypted `held_plaintext`
    ///    slots, which encrypt cleanly under the fresh session keys when released.
    #[test]
    #[allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::similar_names,
        clippy::too_many_lines
    )]
    fn review_med5_round2_held_dm_survives_unpinned_eviction_and_rehandshake() {
        let mk_sess = |alice_id: &NodeIdentity, peer_id: &NodeIdentity, seed: u8| {
            let mut hi = NoiseHandshake::new(
                alice_id,
                *peer_id.node_id(),
                *peer_id.ed_pub(),
                *peer_id.x_pub(),
                true,
                [seed; 32],
                None,
            )
            .unwrap();
            let mut hr = NoiseHandshake::new(
                peer_id,
                *alice_id.node_id(),
                *alice_id.ed_pub(),
                *alice_id.x_pub(),
                false,
                [seed.wrapping_add(1); 32],
                None,
            )
            .unwrap();
            let imm = [seed; 20];
            let mut m1 = [0u8; 255];
            let n1 = hi.write_msg1_bound(&imm, &[], &mut m1).unwrap();
            let mut p1 = [0u8; 64];
            let _ = hr.read_msg1_bound(&imm, &m1[..n1], &mut p1).unwrap();
            let mut m2 = [0u8; 160];
            let (n2, sess_r) = hr.write_msg2_bound(&imm, &[], &mut m2).unwrap();
            let mut pt = [0u8; 64];
            let (_, sess_i) = hi.try_read_msg2_bound(&imm, &m2[..n2], &mut pt).unwrap();
            (sess_i, sess_r)
        };

        let alice_id = NodeIdentity::from_seeds([0xC1; 32], [0xC2; 32]).unwrap();
        let mut alice: KestrelNode<16, 8, 2> = KestrelNode::new(
            NodeIdentity::from_seeds([0xC1; 32], [0xC2; 32]).unwrap(),
            NodeRole::Client,
            1,
            1_000,
        )
        .unwrap();
        alice.set_lora_tx_enabled(true);

        // Fill all 6 unpinned slots (`MAX_SESSIONS - 2 = 6`) with locally-engaged peers;
        // peer 0 (Bob) is the OLDEST idle (`t = 10_000`) and holds a heartbeat plaintext DM.
        let mut peers = [0u8; 7];
        for (idx, p) in peers.iter_mut().enumerate() {
            *p = 0x20 + idx as u8;
        }
        let bob_id = NodeIdentity::from_seeds([peers[0]; 32], [peers[0] ^ 0x55; 32]).unwrap();
        let bob_nid = *bob_id.node_id();
        let _ =
            alice
                .keystore_mut()
                .restore_observed(bob_nid, *bob_id.ed_pub(), *bob_id.x_pub(), 1, 1);
        let (bob_sess_1, _) = mk_sess(&alice_id, &bob_id, 0x31);
        alice
            .install_dm_session_at(bob_nid, bob_sess_1, 10_000)
            .unwrap();

        let mut out = [0u8; LORA_MAX_FRAME_LEN];
        alice
            .send_dm_held_for_heartbeat(bob_nid, b"\xa1\x01\x64hold", 3, 15_000, &mut out)
            .unwrap();
        assert_eq!(alice.held_dm_count_for(&bob_nid), 1);

        // Peers 1..=5 are newer locally-engaged unpinned sessions (`t = 20_000..=60_000`).
        for (idx, &seed) in peers.iter().enumerate().take(6).skip(1) {
            let pid = NodeIdentity::from_seeds([seed; 32], [seed ^ 0x55; 32]).unwrap();
            let nid = *pid.node_id();
            let _ = alice
                .keystore_mut()
                .restore_observed(nid, *pid.ed_pub(), *pid.x_pub(), 1, 1);
            let (sess, _) = mk_sess(&alice_id, &pid, 0x40 + (idx as u8) * 2);
            alice
                .install_dm_session_at(nid, sess, 10_000 + (idx as u64) * 10_000)
                .unwrap();
        }

        // Advance past 10-min `RECENT_UNPINNED_SESSION_PROTECT_MS` so all 6 are `tier3_expired`
        // with Bob strictly the oldest. A 7th unpinned stranger arrives via responder handshake.
        let t_evict = 10_000 + RECENT_UNPINNED_SESSION_PROTECT_MS + 60_000;
        let stranger_id = NodeIdentity::from_seeds([peers[6]; 32], [peers[6] ^ 0x55; 32]).unwrap();
        let stranger_nid = *stranger_id.node_id();
        let _ = alice.keystore_mut().restore_observed(
            stranger_nid,
            *stranger_id.ed_pub(),
            *stranger_id.x_pub(),
            1,
            1,
        );
        let (_, stranger_resp_sess) = mk_sess(&stranger_id, &alice_id, 0x61);
        let _ = alice
            .install_responder_dm_session(stranger_nid, 1, stranger_resp_sess, t_evict)
            .unwrap();

        assert_eq!(
            alice.held_dm_count_for(&bob_nid),
            1,
            "Round 2 Medium: unpinned session eviction MUST NOT evict a peer with a held DM"
        );
        assert!(
            alice.has_dm_session(&bob_nid),
            "Round 2 Medium: Bob's Private session must remain installed after stranger eviction"
        );

        // Part 2: Bob reboots and re-handshakes with a higher epoch (`epoch = 2`) while his DM is
        // still held. The unencrypted held plaintext MUST survive same-peer session replacement
        // and encrypt cleanly under Bob's fresh session keys when released.
        let (mut bob_fresh_i, bob_fresh_r) = mk_sess(&bob_id, &alice_id, 0x75);
        alice
            .install_dm_session_at(bob_nid, bob_fresh_r, t_evict + 1_000)
            .unwrap();
        assert_eq!(
            alice.held_dm_count_for(&bob_nid),
            1,
            "Round 2 Medium: same-peer session replacement must preserve unencrypted held plaintext"
        );
        assert!(alice.release_one_held_dm_for_heartbeat(&bob_nid, t_evict + 2_000));
        let tx = alice.poll_reliable_dm_retry(t_evict + 2_100, &mut out);
        let retry = tx.expect(
            "held plaintext must encrypt and transmit under the fresh session after re-handshake",
        );
        let mut dec = [0u8; 64];
        let (_, pt_len) = bob_fresh_i
            .decrypt_dm(&out[..retry.frame_len], &mut dec)
            .expect("released held DM must decrypt under Bob's fresh post-rehandshake session");
        assert_eq!(&dec[..pt_len], b"\xa1\x01\x64hold");
    }

    /// Combined review Round 3 Medium #1 (`@claude` 1798876861772, `@duet` 1798876946188,
    /// `@muse` 1798876983171):
    /// Fill all 6 unpinned slots of `KestrelNode<16, 8, 2>` with 4 distinct held-DM peers +
    /// 2 distinct `sos_protected` peers. A 7th unpinned stranger handshake MUST still succeed
    /// (never `TableFull`) by evicting the oldest held-DM peer via Tier 4, purging its held DM
    /// cleanly (never orphaned), and recording exactly one eviction notice (plus preserving two
    /// back-to-back notices in the 2-slot queue without losing either).
    #[test]
    #[allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::similar_names,
        clippy::too_many_lines
    )]
    fn review_med5_round3_full_table_4_held_2_sos_evicts_oldest_and_notifies() {
        let mk_sess = |a: &NodeIdentity, b: &NodeIdentity, seed: u8| {
            let mut hi = NoiseHandshake::new(
                a,
                *b.node_id(),
                *b.ed_pub(),
                *b.x_pub(),
                true,
                [seed; 32],
                None,
            )
            .unwrap();
            let mut hr = NoiseHandshake::new(
                b,
                *a.node_id(),
                *a.ed_pub(),
                *a.x_pub(),
                false,
                [seed.wrapping_add(1); 32],
                None,
            )
            .unwrap();
            let imm = [seed; 20];
            let mut m1 = [0u8; 255];
            let n1 = hi.write_msg1_bound(&imm, &[], &mut m1).unwrap();
            let mut p1 = [0u8; 64];
            let _ = hr.read_msg1_bound(&imm, &m1[..n1], &mut p1).unwrap();
            let mut m2 = [0u8; 160];
            let (n2, sess_r) = hr.write_msg2_bound(&imm, &[], &mut m2).unwrap();
            let mut pt = [0u8; 64];
            let (_, sess_i) = hi.try_read_msg2_bound(&imm, &m2[..n2], &mut pt).unwrap();
            (sess_i, sess_r)
        };

        let alice_id = NodeIdentity::from_seeds([0xD1; 32], [0xD2; 32]).unwrap();
        let mut alice: KestrelNode<16, 8, 2> = KestrelNode::new(
            NodeIdentity::from_seeds([0xD1; 32], [0xD2; 32]).unwrap(),
            NodeRole::Client,
            1,
            1_000,
        )
        .unwrap();
        alice.set_lora_tx_enabled(true);

        // 4 distinct unpinned peers with active heartbeat-held DMs (oldest at idx 0, t = 10_000).
        let mut held_nids = [[0u8; 8]; 4];
        let mut out = [0u8; LORA_MAX_FRAME_LEN];
        for (idx, dst) in held_nids.iter_mut().enumerate() {
            let s = 0x10 + idx as u8;
            let pid = NodeIdentity::from_seeds([s; 32], [s ^ 0x5A; 32]).unwrap();
            let nid = *pid.node_id();
            *dst = nid;
            let _ = alice
                .keystore_mut()
                .restore_observed(nid, *pid.ed_pub(), *pid.x_pub(), 1, 1);
            let (sess, _) = mk_sess(&alice_id, &pid, 0x20 + (idx as u8) * 2);
            alice
                .install_dm_session_at(nid, sess, 10_000 + (idx as u64) * 10_000)
                .unwrap();
            alice
                .send_dm_held_for_heartbeat(
                    nid,
                    b"\xa1\x01\x62hi",
                    3,
                    15_000 + (idx as u64) * 10_000,
                    &mut out,
                )
                .unwrap();
            assert_eq!(alice.held_dm_count_for(&nid), 1);
        }

        // 2 distinct unpinned `sos_protected` peers filling slots 5 and 6 of `unpinned_cap = 6`.
        let mut sos_nids = [[0u8; 8]; 2];
        for (idx, dst) in sos_nids.iter_mut().enumerate() {
            let s = 0x50 + idx as u8;
            let pid = NodeIdentity::from_seeds([s; 32], [s ^ 0x5A; 32]).unwrap();
            let nid = *pid.node_id();
            *dst = nid;
            let _ = alice
                .keystore_mut()
                .restore_observed(nid, *pid.ed_pub(), *pid.x_pub(), 1, 1);
            let (sess, _) = mk_sess(&alice_id, &pid, 0x60 + (idx as u8) * 2);
            alice
                .install_dm_session_at(nid, sess, 60_000 + (idx as u64) * 10_000)
                .unwrap();
        }
        alice.set_sos_protected_peers([Some(sos_nids[0]), Some(sos_nids[1])]);

        // Unsolicited stranger arrives when 4 held + 2 sos_protected fill all 6 unpinned slots:
        // MUST get TableFull (KC-01: strangers may never evict held-DM sessions).
        let stranger = NodeIdentity::from_seeds([0x80; 32], [0x89; 32]).unwrap();
        let stranger_nid = *stranger.node_id();
        let _ = alice.keystore_mut().restore_observed(
            stranger_nid,
            *stranger.ed_pub(),
            *stranger.x_pub(),
            1,
            1,
        );
        let (_, stranger_resp) = mk_sess(&stranger, &alice_id, 0x8F);
        assert_eq!(
            alice.install_responder_dm_session(stranger_nid, 1, stranger_resp, 85_000),
            Err(NodeError::TableFull),
            "Round 3 gate: unsolicited stranger MUST get TableFull when 4 held + 2 sos_protected fill table"
        );
        assert_eq!(alice.held_dm_count_for(&held_nids[0]), 1);
        assert_eq!(alice.take_last_reclaimed_held_dm_peer(), None);

        // Owner-added group newcomer (KC-97) and automatic recovery handshakes (KC-98,
        // `allow_owner_evict == false`) may only take idle group slots on main — NEVER evict
        // an active held-DM session when 4 held + 2 sos_protected fill the unpinned slots.
        let mut grp =
            GroupChannel::<16>::new([0x77u8; 32], GroupMode::SignedSenderKeys, None).unwrap();
        grp.allow_member(*alice_id.node_id()).unwrap();
        alice.install_group(grp).unwrap();

        let grp_peer = NodeIdentity::from_seeds([0x90; 32], [0x99; 32]).unwrap();
        let grp_nid = *grp_peer.node_id();
        let _ = alice.keystore_mut().restore_observed(
            grp_nid,
            *grp_peer.ed_pub(),
            *grp_peer.x_pub(),
            1,
            1,
        );
        alice.allow_group_member(0, grp_nid).unwrap();
        let (_, grp_resp) = mk_sess(&grp_peer, &alice_id, 0x9A);
        assert_eq!(
            alice.install_responder_dm_session(grp_nid, 1, grp_resp, 86_000),
            Err(NodeError::TableFull),
            "Round 4 gate: owner-group newcomer MUST get TableFull when 4 held + 2 sos_protected fill table"
        );
        let (grp_rec, _) = mk_sess(&alice_id, &grp_peer, 0x9B);
        assert_eq!(
            alice.install_recovery_dm_session_at(grp_nid, grp_rec, 86_500),
            Err(NodeError::TableFull),
            "Round 4 gate: unpinned recovery handshake MUST get TableFull without dropping held DMs"
        );

        // Also fill both pinned-reserve slots so a pinned recovery handshake (`is_pinned == true`,
        // `allow_owner_evict == false`) enters eviction and MUST be refused with TableFull.
        for idx in 0..PINNED_SESSION_RESERVE {
            let s = 0xA0 + idx as u8;
            let p = NodeIdentity::from_seeds([s; 32], [s ^ 0x5A; 32]).unwrap();
            let pnid = *p.node_id();
            alice
                .keystore_mut()
                .pin_peer(pnid, *p.ed_pub(), *p.x_pub())
                .unwrap();
            let (psess, _) = mk_sess(&alice_id, &p, 0xA8 + (idx as u8) * 2);
            alice
                .install_dm_session_at(pnid, psess, 87_000 + (idx as u64) * 100)
                .unwrap();
        }
        let pin_rec_peer = NodeIdentity::from_seeds([0xAE; 32], [0xAF; 32]).unwrap();
        let pin_rec_nid = *pin_rec_peer.node_id();
        alice
            .keystore_mut()
            .pin_peer(pin_rec_nid, *pin_rec_peer.ed_pub(), *pin_rec_peer.x_pub())
            .unwrap();
        let (pin_rec_sess, _) = mk_sess(&alice_id, &pin_rec_peer, 0xB8);
        assert_eq!(
            alice.install_recovery_dm_session_at(pin_rec_nid, pin_rec_sess, 88_000),
            Err(NodeError::TableFull),
            "Round 4 gate: pinned recovery handshake MUST get TableFull without dropping held DMs"
        );
        assert_eq!(alice.held_dm_count_for(&held_nids[0]), 1);
        assert_eq!(alice.take_last_reclaimed_held_dm_peer(), None);

        // Owner-initiated newcomer arrives -> MUST NOT TableFull; evicts oldest held-DM peer (held_nids[0]).
        let s1 = NodeIdentity::from_seeds([0x81; 32], [0x82; 32]).unwrap();
        let s1_nid = *s1.node_id();
        let _ = alice
            .keystore_mut()
            .restore_observed(s1_nid, *s1.ed_pub(), *s1.x_pub(), 1, 1);
        let (s1_init, _) = mk_sess(&alice_id, &s1, 0x91);
        alice.install_dm_session_at(s1_nid, s1_init, 90_000).expect(
            "Round 3 #1: owner-initiated newcomer must evict oldest held-DM peer via Tier 4",
        );

        assert!(alice.has_dm_session(&s1_nid));
        assert!(!alice.has_dm_session(&held_nids[0]));
        assert_eq!(
            alice.held_dm_count_for(&held_nids[0]),
            0,
            "Round 3 #1: evicted tier-4 held DM must be purged cleanly, never orphaned"
        );
        assert_eq!(
            alice.take_last_reclaimed_held_dm_peer(),
            Some(held_nids[0]),
            "Round 3 #1: exactly one eviction notice for oldest held-DM peer must be queued"
        );
        assert_eq!(alice.take_last_reclaimed_held_dm_peer(), None);

        // Hold a DM on s1 (restoring 4 held + 2 sos_protected) so two back-to-back owner-initiated
        // installs hit Tier 4 and verify the 2-slot FIFO keeps both notices in order.
        alice
            .send_dm_held_for_heartbeat(s1_nid, b"\xa1\x01\x62hi", 3, 95_000, &mut out)
            .unwrap();
        let s3 = NodeIdentity::from_seeds([0x85; 32], [0x86; 32]).unwrap();
        let s3_nid = *s3.node_id();
        let _ = alice
            .keystore_mut()
            .restore_observed(s3_nid, *s3.ed_pub(), *s3.x_pub(), 1, 1);
        let (s3_init, _) = mk_sess(&alice_id, &s3, 0xA5);
        alice
            .install_dm_session_at(s3_nid, s3_init, 105_000)
            .unwrap();
        alice
            .send_dm_held_for_heartbeat(s3_nid, b"\xa1\x01\x62hi", 3, 106_000, &mut out)
            .unwrap();
        let s4 = NodeIdentity::from_seeds([0x87; 32], [0x88; 32]).unwrap();
        let s4_nid = *s4.node_id();
        let _ = alice
            .keystore_mut()
            .restore_observed(s4_nid, *s4.ed_pub(), *s4.x_pub(), 1, 1);
        let (s4_init, _) = mk_sess(&alice_id, &s4, 0xB1);
        alice
            .install_dm_session_at(s4_nid, s4_init, 110_000)
            .unwrap();

        assert_eq!(alice.take_last_reclaimed_held_dm_peer(), Some(held_nids[1]));
        assert_eq!(alice.take_last_reclaimed_held_dm_peer(), Some(held_nids[2]));
        assert_eq!(alice.take_last_reclaimed_held_dm_peer(), None);
        assert_eq!(alice.reclaimed_held_dm_drops(), 0);

        // Verify a 3rd push before draining increments `reclaimed_held_dm_drops` cleanly.
        alice.push_reclaimed_held_dm_peer([1; 8], true);
        alice.push_reclaimed_held_dm_peer([2; 8], true);
        alice.push_reclaimed_held_dm_peer([3; 8], true);
        assert_eq!(alice.reclaimed_held_dm_drops(), 1);
        assert_eq!(alice.take_last_reclaimed_held_dm_peer(), Some([2; 8]));
        assert_eq!(alice.take_last_reclaimed_held_dm_peer(), Some([3; 8]));
        assert_eq!(alice.take_last_reclaimed_held_dm_peer(), None);
    }
}
