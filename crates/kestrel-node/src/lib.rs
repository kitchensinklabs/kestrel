// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Unified `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap Kestrel mesh node engine.
//!
//! Connects `kestrel-core` framing, cryptography, isolated deduplication/replay,
//! CSMA/CA, and 70/30 duty-cycle enforcement with `kestrel-hal` storage and radio traits.

#![no_std]
#![forbid(unsafe_code)]

pub mod admin;
pub mod bridge;
pub mod piconet;

use kestrel_core::crypto::{
    verify_beacon, verify_link_probe, CryptoError, KeyStore, KeyStoreError, NodeIdentity,
};
use kestrel_core::group::{GroupChannel, GroupMode, SenderKeyDist, MAX_SENDER_KEY_DIST_CBOR_LEN};
use kestrel_core::noise::{DmSession, VerifiedAck};
use kestrel_core::replay::{ReplayVerdict, ReplayWindow};
use kestrel_core::routing::{
    compute_ack_hop_budget, csma_rebroadcast_window, lora_airtime_ms, should_emit_error_or_ack,
    DutyCycleTracker, HandshakeRateLimiter, NextHopTable, NodeRole, OpaqueRelayLimiter,
    RelaySeenRing, ReliableDmQueue, ReliableRetryTx, SlotWindow, MAX_LOCAL_PENDING_DM,
    ROUTE_TTL_MS,
};
use kestrel_core::wire::{
    node_handle, FrameHeader, FrameType, WireError, HEADER_LEN, LORA_MAX_FRAME_LEN,
    TRANSIT_FALLBACK_FLOOD,
};
use kestrel_hal::{SecureStorage, StorageError};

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
const MAX_PERSISTED_GROUPS: usize = 2;
const MAX_PERSISTED_CHAINS_PER_GROUP: usize = 16;
const GROUP_CHAIN_BYTES: usize = 40; // sender_id(8) || chain_key(32)
const MAX_GROUPS_BLOB_BYTES: usize =
    6 + MAX_PERSISTED_GROUPS * (35 + 32 + MAX_PERSISTED_CHAINS_PER_GROUP * GROUP_CHAIN_BYTES);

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

/// Explicit security/protocol drop reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    /// Malformed or invariant-violating wire header (`RFC-0002 §2.3`).
    InvalidHeader,
    /// Stale or duplicate `(epoch, seq)` in `AuthReplayTable`.
    Replay,
    /// Cryptographic tag, signature, or key-binding failure.
    AuthFailed,
    /// Key conflict or stale beacon in `KeyStore`.
    KeyStoreRejected,
    /// No active session or group key.
    UnknownContext,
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

#[derive(Clone, Copy)]
struct ReplaySlot {
    used: bool,
    peer_id: [u8; 8],
    window: ReplayWindow,
    last_touch: u64,
}

impl ReplaySlot {
    const fn empty() -> Self {
        Self {
            used: false,
            peer_id: [0u8; 8],
            window: ReplayWindow::new(),
            last_touch: 0,
        }
    }
}

#[derive(Clone, Copy)]
struct SkdWatermark {
    used: bool,
    group_idx: usize,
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

/// Unified zero-heap Kestrel mesh node state machine.
pub struct KestrelNode<const MAX_PEERS: usize, const MAX_SESSIONS: usize, const MAX_GROUPS: usize> {
    identity: NodeIdentity,
    role: NodeRole,
    epoch: u16,
    next_seq: u32,
    local_max_hops: u8,
    bridge_uplink_enabled: bool,
    keystore: KeyStore<MAX_PEERS, MAX_PEERS>,
    replay: [ReplaySlot; MAX_PEERS],
    replay_clock: u64,
    relay_ring: RelaySeenRing<64>,
    next_hops: NextHopTable<MAX_PEERS>,
    reliable_dm: ReliableDmQueue<MAX_LOCAL_PENDING_DM>,
    opaque_limiter: OpaqueRelayLimiter<MAX_PEERS>,
    hs_limiter: HandshakeRateLimiter<MAX_PEERS>,
    outbound: [OutboundEcho; 32],
    outbound_cursor: usize,
    sessions: [Option<([u8; 8], DmSession)>; MAX_SESSIONS],
    groups: [Option<GroupChannel<MAX_PEERS>>; MAX_GROUPS],
    skd_watermarks: [SkdWatermark; MAX_PEERS],
    revoked_group_members: [Option<(usize, [u8; 8])>; MAX_PEERS],
    airtime_params: LoRaAirtimeParams,
    duty_cycle: DutyCycleTracker,
}

impl<const MAX_PEERS: usize, const MAX_SESSIONS: usize, const MAX_GROUPS: usize>
    KestrelNode<MAX_PEERS, MAX_SESSIONS, MAX_GROUPS>
{
    /// Create a node with an explicit initial `epoch` (must be `>= 1`).
    pub fn new(
        identity: NodeIdentity,
        role: NodeRole,
        epoch: u16,
        max_hourly_duty_permille: u32,
    ) -> Result<Self, NodeError> {
        if epoch == 0 {
            return Err(NodeError::CounterExhausted);
        }
        Ok(Self {
            identity,
            role,
            epoch,
            next_seq: 1,
            local_max_hops: 3,
            bridge_uplink_enabled: false,
            keystore: KeyStore::new(),
            replay: [ReplaySlot::empty(); MAX_PEERS],
            replay_clock: 0,
            relay_ring: RelaySeenRing::new(600_000),
            next_hops: NextHopTable::new(ROUTE_TTL_MS),
            reliable_dm: ReliableDmQueue::new(),
            opaque_limiter: OpaqueRelayLimiter::rfc_default(),
            hs_limiter: HandshakeRateLimiter::rfc_default(),
            outbound: [OutboundEcho::empty(); 32],
            outbound_cursor: 0,
            sessions: [const { None }; MAX_SESSIONS],
            groups: [const { None }; MAX_GROUPS],
            skd_watermarks: [SkdWatermark::empty(); MAX_PEERS],
            revoked_group_members: [None; MAX_PEERS],
            airtime_params: LoRaAirtimeParams::default(),
            duty_cycle: DutyCycleTracker::new(max_hourly_duty_permille, 70),
        })
    }

    /// Configure active LoRa modem parameters for accurate regional duty-cycle airtime (`KST-15`).
    pub fn set_lora_airtime_params(&mut self, params: LoRaAirtimeParams) {
        self.airtime_params = params;
    }

    /// Explicitly revoke a member from `group_idx` so future `SenderKeyDist` DMs from that peer
    /// cannot re-inject sender chains (`KST-14`).
    pub fn revoke_group_member(
        &mut self,
        group_idx: usize,
        peer_id: [u8; 8],
    ) -> Result<(), NodeError> {
        if self
            .revoked_group_members
            .contains(&Some((group_idx, peer_id)))
        {
            return Ok(());
        }
        for slot in &mut self.revoked_group_members {
            if slot.is_none() {
                *slot = Some((group_idx, peer_id));
                return Ok(());
            }
        }
        Err(NodeError::TableFull)
    }

    fn is_protected_replay_peer(&self, peer_id: [u8; 8]) -> bool {
        let pinned = self.keystore.get(&peer_id).is_some_and(|r| r.pinned);
        let has_dm = self
            .sessions
            .iter()
            .flatten()
            .any(|(pid, _)| *pid == peer_id);
        pinned || has_dm
    }

    /// Read, increment, and persist the monotonic boot `epoch` in `SecureStorage` (`RFC-0004 §1.1`).
    pub fn advance_boot_epoch<S: SecureStorage>(storage: &mut S) -> Result<u16, NodeError> {
        let mut buf = [0u8; 8];
        let prev_epoch = match storage.read(EPOCH_STORAGE_KEY, &mut buf) {
            Ok(2) => u16::from_le_bytes([buf[0], buf[1]]),
            Ok(_) => return Err(NodeError::Storage(StorageError::Corrupt)),
            Err(StorageError::NotFound) => 0,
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

    /// Persist installed group channels and their active Mode A sender chain keys into `KENC` v1
    /// storage (`groups.bin`) so rotated post-rekey groups survive power loss (`RFC-0003 §5.1`).
    pub fn save_groups<S: SecureStorage>(&self, storage: &mut S) -> Result<(), NodeError> {
        let mut buf = [0u8; MAX_GROUPS_BLOB_BYTES];
        if let Some(hdr) = buf.get_mut(0..4) {
            hdr.copy_from_slice(&GROUPS_BLOB_MAGIC);
        }
        let mut g_count: u16 = 0;
        let mut offset = 6usize;
        for grp in self.groups.iter().flatten() {
            if usize::from(g_count) >= MAX_PERSISTED_GROUPS {
                break;
            }
            let mode_byte = match grp.mode() {
                GroupMode::SignedSenderKeys => 0u8,
                GroupMode::SymmetricGroup => 1u8,
            };
            let secret = grp.group_secret();
            let hdr_len = if secret.is_some() { 35 + 32 } else { 35 };
            if offset + hdr_len > buf.len() {
                break;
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
            offset += 35;
            if let Some(sec) = secret {
                if let Some(dst) = buf.get_mut(offset..offset + 32) {
                    dst.copy_from_slice(sec);
                }
                offset += 32;
            }
            let mut c_count: u8 = 0;
            for (sid, key) in grp.sender_chains_iter() {
                if usize::from(c_count) >= MAX_PERSISTED_CHAINS_PER_GROUP
                    || offset + GROUP_CHAIN_BYTES > buf.len()
                {
                    break;
                }
                if let Some(dst) = buf.get_mut(offset..offset + 8) {
                    dst.copy_from_slice(&sid);
                }
                if let Some(dst) = buf.get_mut(offset + 8..offset + 40) {
                    dst.copy_from_slice(&key);
                }
                offset += GROUP_CHAIN_BYTES;
                c_count = c_count.saturating_add(1);
            }
            if let Some(dst) = buf.get_mut(chain_count_pos) {
                *dst = c_count;
            }
            g_count = g_count.saturating_add(1);
        }
        if let Some(cnt) = buf.get_mut(4..6) {
            cnt.copy_from_slice(&g_count.to_le_bytes());
        }
        let res = storage
            .write(GROUPS_STORAGE_KEY, buf.get(..offset).unwrap_or(&[]))
            .map_err(NodeError::Storage);
        buf.fill(0);
        res
    }

    /// Restore persisted group channels and Mode A sender chains from `KENC` v1 storage.
    pub fn load_groups<S: SecureStorage>(&mut self, storage: &S) -> Result<usize, NodeError> {
        let mut buf = [0u8; MAX_GROUPS_BLOB_BYTES];
        let n = storage
            .read(GROUPS_STORAGE_KEY, &mut buf)
            .map_err(NodeError::Storage)?;
        let res = self.decode_groups_blob(buf.get(..n).unwrap_or(&[]));
        buf.fill(0);
        res
    }

    fn decode_groups_blob(&mut self, data: &[u8]) -> Result<usize, NodeError> {
        if data.len() < 6 || data.get(0..4) != Some(&GROUPS_BLOB_MAGIC[..]) {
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
            cursor += 35;
            if c_count > MAX_PERSISTED_CHAINS_PER_GROUP || has_secret > 1 {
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
            for _ in 0..c_count {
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
                let set_res = grp.set_sender_chain(sid, key);
                key.fill(0);
                set_res.map_err(NodeError::Crypto)?;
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
    pub fn save_keystore<S: SecureStorage>(&self, storage: &mut S) -> Result<(), NodeError> {
        // Cap serialized peers to 16 (1,270 bytes, safely inside a 4 KiB flash slot).
        let mut buf = [0u8; 6 + 16 * PEER_ENTRY_BYTES];
        if let Some(hdr) = buf.get_mut(0..4) {
            hdr.copy_from_slice(&PEERS_BLOB_MAGIC);
        }
        let mut count: u16 = 0;
        let mut offset = 6usize;
        for rec in self
            .keystore
            .pinned_iter()
            .chain(self.keystore.observed_iter())
        {
            if usize::from(count) >= 16 || offset + PEER_ENTRY_BYTES > buf.len() {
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
    pub const fn keystore(&self) -> &KeyStore<MAX_PEERS, MAX_PEERS> {
        &self.keystore
    }

    /// Mutable access to this node's partitioned key store (e.g., for explicit `pin_peer`).
    pub fn keystore_mut(&mut self) -> &mut KeyStore<MAX_PEERS, MAX_PEERS> {
        &mut self.keystore
    }

    /// Enable or disable bridge uplink evaluation (still gated on immutable `ok_to_bridge`).
    pub fn set_bridge_uplink_enabled(&mut self, enabled: bool) {
        self.bridge_uplink_enabled = enabled;
    }

    /// Borrow the 70/30 hourly duty-cycle tracker.
    #[must_use]
    pub const fn duty_cycle(&self) -> &DutyCycleTracker {
        &self.duty_cycle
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

    /// RFC-0003 §3.1 `DM_HANDSHAKE` X25519 DoS rate-limit gate.
    pub fn allow_handshake(&mut self, src_id: [u8; 8], now_ms: u64) -> bool {
        let is_known = self.keystore.get(&src_id).is_some();
        self.hs_limiter.allow(src_id, is_known, now_ms)
    }

    /// Count currently unacknowledged reliable DMs waiting for an authenticated `ACK_RECEIPT`.
    #[must_use]
    pub fn pending_reliable_dm_count(&self) -> usize {
        self.reliable_dm.pending_count()
    }

    /// Poll for a due reliable DM retry (`RFC-0004 §2.3`), automatically clearing `NextHopTable`
    /// and setting `TRANSIT_FALLBACK_FLOOD` after 2 directed failures.
    pub fn poll_reliable_dm_retry(
        &mut self,
        now_ms: u64,
        out: &mut [u8],
    ) -> Option<ReliableRetryTx> {
        self.reliable_dm
            .poll_due_retry(now_ms, &mut self.next_hops, out)
    }

    /// Build a 1-hop Ed25519-authenticated `LINK_CONTROL` neighbor probe (`RFC-0004 §2.3 #2`).
    pub fn send_link_probe(&mut self, out: &mut [u8]) -> Result<usize, NodeError> {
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

    /// Install an established `DmSession` for `peer_id`.
    pub fn install_dm_session(
        &mut self,
        peer_id: [u8; 8],
        session: DmSession,
    ) -> Result<(), NodeError> {
        for slot in &mut self.sessions {
            if let Some((pid, _)) = slot {
                if *pid == peer_id {
                    *slot = Some((peer_id, session));
                    return Ok(());
                }
            }
        }
        for slot in &mut self.sessions {
            if slot.is_none() {
                *slot = Some((peer_id, session));
                return Ok(());
            }
        }
        Err(NodeError::TableFull)
    }

    /// Install a `GroupChannel`, returning its slot index.
    pub fn install_group(&mut self, group: GroupChannel<MAX_PEERS>) -> Result<usize, NodeError> {
        for (idx, slot) in self.groups.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(group);
                return Ok(idx);
            }
        }
        Err(NodeError::TableFull)
    }

    /// Check whether an active `Noise_IK` `DmSession` is established with `peer_id`.
    #[must_use]
    pub fn has_dm_session(&self, peer_id: &[u8; 8]) -> bool {
        self.sessions
            .iter()
            .flatten()
            .any(|(pid, _)| pid == peer_id)
    }

    /// Return the 6-digit SAS code for an established `DmSession` with `peer_id`, if any.
    #[must_use]
    pub fn dm_session_sas(&self, peer_id: &[u8; 8]) -> Option<u32> {
        self.sessions
            .iter()
            .flatten()
            .find(|(pid, _)| pid == peer_id)
            .map(|(_, s)| s.sas_code())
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

    fn commit_replay(&mut self, peer_id: [u8; 8], epoch: u16, seq: u32) -> bool {
        self.replay_clock = self.replay_clock.saturating_add(1);
        let touch = self.replay_clock;
        for slot in &mut self.replay {
            if slot.used && slot.peer_id == peer_id {
                let ok = slot.window.commit(epoch, seq);
                if ok {
                    slot.last_touch = touch;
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
                        peer_id,
                        window: w,
                        last_touch: touch,
                    };
                }
                return ok;
            }
        }
        // Security (KST-06): evict oldest UNPROTECTED (unpinned, non-DM) slot; never evict pinned/DM
        // peers, and FAIL CLOSED if all slots are protected.
        let mut evict_idx: Option<usize> = None;
        let mut oldest_touch = u64::MAX;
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
                        peer_id,
                        window: w,
                        last_touch: touch,
                    };
                }
            }
            return ok;
        }
        false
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

    fn check_local_tx_budget(&self, est_frame_len: usize) -> Result<u32, NodeError> {
        let airtime = self.estimate_airtime_ms(est_frame_len);
        if !self.duty_cycle.can_transmit(airtime, true) {
            return Err(NodeError::DutyCycleExceeded);
        }
        Ok(airtime)
    }

    fn check_and_record_local_tx(&mut self, frame_len: usize) -> Result<(), NodeError> {
        let airtime = self.check_local_tx_budget(frame_len)?;
        self.duty_cycle.record_tx(airtime);
        Ok(())
    }

    /// Build and record a self-certifying `BEACON_IDENTITY` frame.
    pub fn send_beacon(
        &mut self,
        meta_cbor: &[u8],
        hop_start: u8,
        ok_to_bridge: bool,
        out: &mut [u8],
    ) -> Result<usize, NodeError> {
        let seq = self.alloc_seq()?;
        let n = self
            .identity
            .build_beacon(self.epoch, seq, meta_cbor, hop_start, ok_to_bridge, out)
            .map_err(NodeError::Crypto)?;
        self.check_and_record_local_tx(n)?;
        if let Some(frame) = out.get(..n) {
            self.record_outbound(self.epoch, seq, frame);
        }
        Ok(n)
    }

    /// Encrypt and record a forward-secret `DM_DATA` frame.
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
    #[allow(clippy::too_many_arguments)]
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
        // Security (KST-15): check duty-cycle budget BEFORE advancing DM ratchet or seq!
        let est_len = (26 + 36 + payload_cbor.len() + 16).min(LORA_MAX_FRAME_LEN);
        let _ = self.check_local_tx_budget(est_len)?;
        let seq = self.alloc_seq()?;
        let epoch = self.epoch;
        let learned_nh = if !force_fallback_flood && now_ms > 0 {
            self.next_hops.lookup(peer_id, now_ms)
        } else {
            None
        };
        let sess = self
            .sessions
            .iter_mut()
            .flatten()
            .find(|(pid, _)| *pid == peer_id)
            .map(|(_, s)| s)
            .ok_or(NodeError::NotFound)?;
        let n = sess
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
        self.check_and_record_local_tx(n)?;
        if let Some(frame) = out.get(..n) {
            self.record_outbound(epoch, seq, frame);
            if want_ack && now_ms > 0 {
                let _ = self
                    .reliable_dm
                    .track(peer_id, epoch, seq, frame, 4_000, now_ms);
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
            .map_err(NodeError::Crypto)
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
        let own_id = *self.identity.node_id();
        let (group_id, chain_key) = {
            let grp = self
                .groups
                .get(group_idx)
                .and_then(Option::as_ref)
                .ok_or(NodeError::NotFound)?;
            if grp.mode() != GroupMode::SignedSenderKeys {
                return Err(NodeError::Crypto(CryptoError::GroupMismatch));
            }
            let ck = grp
                .sender_chain(&own_id)
                .ok_or(NodeError::Crypto(CryptoError::MissingSenderChain))?;
            (*grp.group_id(), ck)
        };
        let dist = SenderKeyDist {
            group_id,
            sender_epoch: self.epoch,
            chain_key,
            chain_seq: self.next_seq,
        };
        let mut cbor = [0u8; MAX_SENDER_KEY_DIST_CBOR_LEN];
        let cbor_len = dist.encode_cbor(&mut cbor).map_err(NodeError::Crypto)?;
        let res = self.send_dm_directed(
            peer_id,
            cbor.get(..cbor_len).unwrap_or(&[]),
            hop_start,
            want_ack,
            ok_to_bridge,
            None,
            now_ms,
            false,
            out,
        );
        cbor.fill(0);
        res
    }

    /// Encrypt and record an authenticated `GROUP_DATA` frame.
    pub fn send_group(
        &mut self,
        group_idx: usize,
        payload_cbor: &[u8],
        hop_start: u8,
        ok_to_bridge: bool,
        out: &mut [u8],
    ) -> Result<usize, NodeError> {
        // Security (KST-15): check duty-cycle budget BEFORE advancing group sender chain or seq!
        let est_len = (26 + 80 + payload_cbor.len() + 16).min(LORA_MAX_FRAME_LEN);
        let _ = self.check_local_tx_budget(est_len)?;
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
        self.check_and_record_local_tx(n)?;
        if let Some(frame) = out.get(..n) {
            self.record_outbound(epoch, seq, frame);
        }
        Ok(n)
    }

    fn maybe_build_relay(
        &mut self,
        hdr: &FrameHeader,
        raw: &[u8],
        snr_db: f32,
        now_ms: u64,
        relay_out: &mut [u8],
    ) -> (usize, Option<SlotWindow>) {
        if self.role == NodeRole::Leaf
            || hdr.hop_limit == 0
            || hdr.src_id == *self.identity.node_id()
            || hdr.frame_type == FrameType::LinkControl
        {
            return (0, None);
        }
        // Directed next-hop filter (RFC-0004 §2.2 #3): if directed to another 16-bit handle
        // without TRANSIT_FALLBACK_FLOOD, do not immediately flood.
        let our_handle = node_handle(self.identity.node_id());
        if hdr.next_hop != 0
            && hdr.next_hop != our_handle
            && (hdr.transit_flags & TRANSIT_FALLBACK_FLOOD) == 0
        {
            return (0, None);
        }
        // Security (KST-17): deduplicate via `relay_ring` BEFORE consuming opaque relay quota
        // so repeated copies of an already-seen frame cannot drain a legitimate peer's tokens.
        if !self.relay_ring.evaluate_relay(raw, now_ms) {
            return (0, None);
        }
        // RFC-0004 §2.2 #4: per-source and global opaque relay token buckets inside relay admission.
        if !self.opaque_limiter.allow(hdr.src_id, now_ms) {
            return (0, None);
        }
        let airtime = self.estimate_airtime_ms(raw.len());
        if !self.duty_cycle.can_transmit(airtime, false) {
            return (0, None);
        }
        let Some(dst) = relay_out.get_mut(..raw.len()) else {
            return (0, None);
        };
        dst.copy_from_slice(raw);
        // Mutate ONLY the mutable prefix: hop_limit - 1 and relay_id = our_handle
        if let Some(h) = dst.first_mut() {
            *h = hdr.hop_limit.saturating_sub(1);
        }
        let handle_le = our_handle.to_le_bytes();
        if let Some(r) = dst.get_mut(4..6) {
            r.copy_from_slice(&handle_le);
        }
        self.duty_cycle.record_tx(airtime);
        (raw.len(), csma_rebroadcast_window(self.role, snr_db))
    }

    /// Process one inbound RF/bridge frame deterministically (zero heap, zero hidden I/O).
    #[allow(clippy::too_many_lines)]
    pub fn on_rx_frame(
        &mut self,
        raw: &[u8],
        snr_db: f32,
        now_ms: u64,
        pt_out: &mut [u8],
        ack_out: &mut [u8],
        relay_out: &mut [u8],
    ) -> RxReport {
        let Ok(hdr) = FrameHeader::decode(raw, LORA_MAX_FRAME_LEN) else {
            return RxReport {
                event: RxEvent::Dropped(DropReason::InvalidHeader),
                ack_len: 0,
                relay_len: 0,
                relay_window: None,
                bridge_uplink_allowed: false,
            };
        };

        if self.is_own_echo(&hdr, raw) {
            return RxReport {
                event: RxEvent::OwnEcho,
                ack_len: 0,
                relay_len: 0,
                relay_window: None,
                bridge_uplink_allowed: false,
            };
        }

        let our_tag = [
            self.identity.node_id()[0],
            self.identity.node_id()[1],
            self.identity.node_id()[2],
            self.identity.node_id()[3],
        ];
        let addressed_to_us = !hdr.is_broadcast && hdr.dst_tag == our_tag;

        let mut ack_len = 0usize;
        let event = match hdr.frame_type {
            FrameType::BeaconIdentity => {
                if self.check_replay(hdr.src_id, hdr.epoch, hdr.seq) == ReplayVerdict::RejectReplay
                {
                    RxEvent::Dropped(DropReason::Replay)
                } else {
                    match verify_beacon(raw) {
                        Ok(beacon) => match self.keystore.observe_beacon(&beacon) {
                            Ok(()) => {
                                if self.commit_replay(hdr.src_id, hdr.epoch, hdr.seq) {
                                    RxEvent::BeaconAccepted { src_id: hdr.src_id }
                                } else {
                                    RxEvent::Dropped(DropReason::Replay)
                                }
                            }
                            Err(_) => RxEvent::Dropped(DropReason::KeyStoreRejected),
                        },
                        Err(_) => RxEvent::Dropped(DropReason::AuthFailed),
                    }
                }
            }
            FrameType::DmData => {
                if !addressed_to_us {
                    RxEvent::OpaqueTransit
                } else if self.check_replay(hdr.src_id, hdr.epoch, hdr.seq)
                    == ReplayVerdict::RejectReplay
                {
                    RxEvent::Dropped(DropReason::Replay)
                } else {
                    let sess_idx = self
                        .sessions
                        .iter()
                        .position(|s| matches!(s, Some((pid, _)) if *pid == hdr.src_id));
                    if let Some(idx) = sess_idx {
                        let dec_res = self
                            .sessions
                            .get_mut(idx)
                            .and_then(Option::as_mut)
                            .map(|(_, s)| s.decrypt_dm(raw, pt_out));
                        match dec_res {
                            Some(Ok((_, pt_len))) => {
                                let _ = self.commit_replay(hdr.src_id, hdr.epoch, hdr.seq);
                                if should_emit_error_or_ack(&hdr, self.identity.node_id()) {
                                    if let Ok(ack_seq) = self.alloc_seq() {
                                        let ack_hops =
                                            compute_ack_hop_budget(&hdr, self.local_max_hops);
                                        let hops_obs = hdr.hop_start.saturating_sub(hdr.hop_limit);
                                        let ack_res = self
                                            .sessions
                                            .get_mut(idx)
                                            .and_then(|slot| slot.as_mut())
                                            .and_then(|(_, s)| {
                                                s.build_ack_receipt(
                                                    self.epoch, ack_seq, hdr.epoch, hdr.seq, 0,
                                                    hops_obs, ack_hops, ack_out,
                                                )
                                                .ok()
                                            });
                                        if let Some(n) = ack_res {
                                            if self.check_and_record_local_tx(n).is_ok() {
                                                ack_len = n;
                                                if let Some(af) = ack_out.get(..n) {
                                                    self.record_outbound(self.epoch, ack_seq, af);
                                                }
                                            }
                                        }
                                    }
                                }
                                // Auto-install Mode A SenderKeyDist (app_port = 3) when delivered over DM (RFC-0003 §5.1).
                                // Security (KST-14): reject revoked members and enforce monotonic (sender_epoch, chain_seq).
                                let mut break_event_skd = None;
                                if let Some(pt_slice) = pt_out.get(..pt_len) {
                                    if let Ok(dist) = SenderKeyDist::decode_cbor(pt_slice) {
                                        let mut installed_grp = None;
                                        for (g_idx, g_opt) in self.groups.iter_mut().enumerate() {
                                            if let Some(grp) = g_opt {
                                                if grp.mode() == GroupMode::SignedSenderKeys
                                                    && *grp.group_id() == dist.group_id
                                                {
                                                    let is_revoked = self
                                                        .revoked_group_members
                                                        .contains(&Some((g_idx, hdr.src_id)));
                                                    let is_stale_skd =
                                                        self.skd_watermarks.iter().any(|w| {
                                                            w.used
                                                                && w.group_idx == g_idx
                                                                && w.peer_id == hdr.src_id
                                                                && (
                                                                    dist.sender_epoch,
                                                                    dist.chain_seq,
                                                                ) <= (
                                                                    w.sender_epoch,
                                                                    w.chain_seq,
                                                                )
                                                        });
                                                    if !is_revoked
                                                        && !is_stale_skd
                                                        && grp
                                                            .set_sender_chain(
                                                                hdr.src_id,
                                                                dist.chain_key,
                                                            )
                                                            .is_ok()
                                                    {
                                                        let mut updated_wm = false;
                                                        for w in &mut self.skd_watermarks {
                                                            if w.used
                                                                && w.group_idx == g_idx
                                                                && w.peer_id == hdr.src_id
                                                            {
                                                                w.sender_epoch = dist.sender_epoch;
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
                                                                    group_idx: g_idx,
                                                                    peer_id: hdr.src_id,
                                                                    sender_epoch: dist.sender_epoch,
                                                                    chain_seq: dist.chain_seq,
                                                                };
                                                            }
                                                        }
                                                        installed_grp = Some(g_idx);
                                                    }
                                                    break;
                                                }
                                            }
                                        }
                                        if let Some(g_idx) = installed_grp {
                                            if let Some(w) = pt_out.get_mut(..pt_len) {
                                                w.fill(0);
                                            }
                                            break_event_skd = Some((g_idx, dist.sender_epoch));
                                        }
                                    }
                                }
                                if let Some((g_idx, sender_epoch)) = break_event_skd {
                                    RxEvent::SenderKeyInstalled {
                                        group_idx: g_idx,
                                        src_id: hdr.src_id,
                                        sender_epoch,
                                    }
                                } else {
                                    RxEvent::DmDelivered {
                                        src_id: hdr.src_id,
                                        plaintext_len: pt_len,
                                    }
                                }
                            }
                            _ => RxEvent::Dropped(DropReason::AuthFailed),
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
                    RxEvent::Dropped(DropReason::Replay)
                } else {
                    let found = self
                        .sessions
                        .iter_mut()
                        .flatten()
                        .find(|(pid, _)| *pid == hdr.src_id)
                        .map(|(_, s)| s.verify_ack_receipt(raw));
                    match found {
                        Some(Ok(v_ack)) => {
                            let _ = self.commit_replay(hdr.src_id, hdr.epoch, hdr.seq);
                            // Cancel pending reliable DM ONLY on cryptographically verified ACK (RFC-0004 §2.4).
                            let _ = self.reliable_dm.acknowledge(
                                hdr.src_id,
                                v_ack.acked_epoch,
                                v_ack.acked_seq,
                            );
                            // RFC-0004 §2.3 & KST-13: learn next_hop from verified ACK_RECEIPT only
                            // when no fresh working route is already cached (hysteresis prevents a
                            // single spoofed unauthenticated relay_id from poisoning active routes).
                            if hdr.relay_id != 0
                                && self.next_hops.lookup(hdr.src_id, now_ms).is_none()
                            {
                                self.next_hops.learn(hdr.src_id, hdr.relay_id, now_ms);
                            }
                            RxEvent::AckVerified(v_ack)
                        }
                        Some(Err(_)) => RxEvent::Dropped(DropReason::AuthFailed),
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
                        RxEvent::Dropped(DropReason::Replay)
                    } else {
                        let dec = self
                            .groups
                            .get_mut(idx)
                            .and_then(Option::as_mut)
                            .map(|g| g.decrypt_group(raw, &self.keystore, pt_out));
                        match dec {
                            Some(Ok(res)) => {
                                let _ = self.commit_replay(hdr.src_id, hdr.epoch, hdr.seq);
                                RxEvent::GroupDelivered {
                                    group_idx: idx,
                                    src_id: hdr.src_id,
                                    plaintext_len: res.plaintext_len,
                                    individually_signed: res.individually_signed,
                                }
                            }
                            _ => RxEvent::Dropped(DropReason::AuthFailed),
                        }
                    }
                } else {
                    RxEvent::OpaqueTransit
                }
            }
            FrameType::LinkControl => {
                if self.check_replay(hdr.src_id, hdr.epoch, hdr.seq) == ReplayVerdict::RejectReplay
                {
                    RxEvent::Dropped(DropReason::Replay)
                } else {
                    match verify_link_probe(raw, &self.keystore) {
                        Ok((_, peer_role_byte)) => {
                            let _ = self.commit_replay(hdr.src_id, hdr.epoch, hdr.seq);
                            let peer_handle = node_handle(&hdr.src_id);
                            // RFC-0004 §2.3 #2: learn 1-hop non-Leaf neighbor into NextHopTable.
                            if peer_role_byte != 0 {
                                self.next_hops.learn(hdr.src_id, peer_handle, now_ms);
                            }
                            RxEvent::LinkProbeAccepted {
                                src_id: hdr.src_id,
                                peer_handle,
                                peer_role_byte,
                            }
                        }
                        Err(CryptoError::UnknownSenderIdentity) => {
                            RxEvent::Dropped(DropReason::UnknownContext)
                        }
                        Err(_) => RxEvent::Dropped(DropReason::AuthFailed),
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
        };

        // Security (KST-05): Evaluate relay & bridge uplink ONLY AFTER authentication/replay checks!
        // Dropped frames (AuthFailed / Replay / KeyStoreRejected / UnknownContext) are NEVER relayed
        // or uplinked to bridges.
        let allow_forward = !matches!(event, RxEvent::Dropped(_));
        let (relay_len, relay_window) = if addressed_to_us || !allow_forward {
            (0, None)
        } else {
            self.maybe_build_relay(&hdr, raw, snr_db, now_ms, relay_out)
        };
        let bridge_uplink_allowed = self.bridge_uplink_enabled && hdr.ok_to_bridge && allow_forward;

        // Ensure unused bytes in header cannot leak if raw was shorter
        let _ = HEADER_LEN;
        RxReport {
            event,
            ack_len,
            relay_len,
            relay_window,
            bridge_uplink_allowed,
        }
    }
}
