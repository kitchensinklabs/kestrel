// SPDX-License-Identifier: Apache-2.0 OR MIT

//! RFC-0006 BLE piconet peer tracking, multi-transport routing preference,
//! `KS-BLE-1` per-link chunk reassembly, and `KENC`-persisted `BridgePolicyEngine`.
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap allocation.

use kestrel_core::gateway::{
    BridgeDecision, BridgePolicyEngine, GatewayEnvelope, GatewayError, GW_POLICY_STORAGE_KEY,
    MAX_GW_POLICY_BLOB_BYTES,
};
use kestrel_core::piconet::{
    BleChunkReassembler, BleFrameError, PiconetInfoRecord, ReassembledFrame, MAX_PICONET_PEERS,
    ROLE_FLAG_GATEWAY,
};
use kestrel_hal::{SecureStorage, StorageError, TransportKind};

/// Stale threshold for considering a connected BLE piconet peer active (`30 s`).
pub const PICONET_PEER_ACTIVE_TTL_MS: u64 = 30_000;

/// Tracked state of one direct BLE piconet peer or gateway peripheral.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PiconetPeerSlot {
    /// Whether this slot currently holds a connected peer.
    pub connected: bool,
    /// Peer's public 64-bit Kestrel `NodeId`.
    pub node_id: [u8; 8],
    /// Peer's `KS_PICONET_INFO` discovery capabilities.
    pub info: PiconetInfoRecord,
    /// Last monotonic timestamp (ms) when BLE activity was observed.
    pub last_seen_ms: u64,
    /// Latest BLE link RSSI in dBm.
    pub ble_rssi_dbm: i16,
    /// Cryptographically verified 64-bit Kestrel `NodeId` after live 1-RTT Ed25519 link-auth
    /// (`RFC-0006 §3.4`). `None` until our fresh per-connection challenge is strictly verified.
    pub verified_node_id: Option<[u8; 8]>,
    /// Single-use 128-bit CSPRNG challenge nonce currently outstanding for this connection.
    pending_challenge_nonce: Option<[u8; 16]>,
}

impl PiconetPeerSlot {
    const fn empty() -> Self {
        Self {
            connected: false,
            node_id: [0u8; 8],
            info: PiconetInfoRecord {
                proto_ver: 0,
                node_id: [0u8; 8],
                role_flags: 0,
                gw_family_mask: 0,
                max_frame_len: 255,
            },
            last_seen_ms: 0,
            ble_rssi_dbm: 0,
            verified_node_id: None,
            pending_challenge_nonce: None,
        }
    }
}

/// Zero-heap BLE piconet connection manager + `KENC`-persisted selective bridge controller.
pub struct PiconetManager {
    peers: [PiconetPeerSlot; MAX_PICONET_PEERS],
    reassemblers: [BleChunkReassembler; MAX_PICONET_PEERS],
    policy: BridgePolicyEngine,
}

impl Default for PiconetManager {
    fn default() -> Self {
        Self::new()
    }
}

impl PiconetManager {
    /// Create an empty piconet manager with fail-closed `BridgePolicyEngine`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            peers: [PiconetPeerSlot::empty(); MAX_PICONET_PEERS],
            reassemblers: [const { BleChunkReassembler::new() }; MAX_PICONET_PEERS],
            policy: BridgePolicyEngine::new(),
        }
    }

    /// Borrow the underlying `BridgePolicyEngine`.
    #[must_use]
    pub const fn policy(&self) -> &BridgePolicyEngine {
        &self.policy
    }

    /// Mutably borrow the underlying `BridgePolicyEngine`.
    pub fn policy_mut(&mut self) -> &mut BridgePolicyEngine {
        &mut self.policy
    }

    /// Register or refresh a connected BLE piconet peer in `slot` (`0..MAX_PICONET_PEERS`).
    pub fn set_peer_connected(
        &mut self,
        slot: usize,
        info: PiconetInfoRecord,
        ble_rssi_dbm: i16,
        now_ms: u64,
    ) -> bool {
        let Some(entry) = self.peers.get_mut(slot) else {
            return false;
        };
        *entry = PiconetPeerSlot {
            connected: true,
            node_id: info.node_id,
            info,
            last_seen_ms: now_ms,
            ble_rssi_dbm,
            verified_node_id: None,
            pending_challenge_nonce: None,
        };
        if let Some(rx) = self.reassemblers.get_mut(slot) {
            rx.reset();
        }
        true
    }

    /// Mark a BLE piconet peer slot disconnected and zeroize its reassembly buffer.
    pub fn set_peer_disconnected(&mut self, slot: usize) {
        if let Some(entry) = self.peers.get_mut(slot) {
            *entry = PiconetPeerSlot::empty();
        }
        if let Some(rx) = self.reassemblers.get_mut(slot) {
            rx.reset();
        }
    }

    /// Refresh last-seen timestamp and BLE RSSI for a connected slot.
    pub fn touch_peer(&mut self, slot: usize, ble_rssi_dbm: i16, now_ms: u64) {
        if let Some(entry) = self.peers.get_mut(slot) {
            if entry.connected {
                entry.last_seen_ms = now_ms;
                entry.ble_rssi_dbm = ble_rssi_dbm;
            }
        }
    }

    /// Returns `true` when `slot` is currently connected.
    #[must_use]
    pub fn is_slot_connected(&self, slot: usize) -> bool {
        self.peers.get(slot).is_some_and(|p| p.connected)
    }

    /// Store a fresh 1-use CSPRNG link-auth challenge nonce for connected `slot`.
    pub fn set_slot_challenge_nonce(&mut self, slot: usize, nonce: [u8; 16]) -> bool {
        let Some(entry) = self.peers.get_mut(slot) else {
            return false;
        };
        if !entry.connected {
            return false;
        }
        entry.pending_challenge_nonce = Some(nonce);
        true
    }

    /// Return the outstanding link-auth challenge nonce for connected `slot`.
    #[must_use]
    pub fn pending_challenge_nonce(&self, slot: usize) -> Option<[u8; 16]> {
        self.peers
            .get(slot)
            .filter(|p| p.connected)
            .and_then(|p| p.pending_challenge_nonce)
    }

    /// Record live Ed25519 verification for connected `slot`, consuming its 1-use nonce.
    pub fn mark_slot_verified(&mut self, slot: usize, verified_id: [u8; 8], now_ms: u64) -> bool {
        let Some(entry) = self.peers.get_mut(slot) else {
            return false;
        };
        if !entry.connected {
            return false;
        }
        entry.verified_node_id = Some(verified_id);
        entry.node_id = verified_id;
        entry.info.node_id = verified_id;
        entry.pending_challenge_nonce = None;
        entry.last_seen_ms = now_ms;
        true
    }

    /// Return the cryptographically verified `NodeId` bound to connected `slot`, if any.
    #[must_use]
    pub fn verified_peer_id(&self, slot: usize) -> Option<[u8; 8]> {
        self.peers
            .get(slot)
            .filter(|p| p.connected)
            .and_then(|p| p.verified_node_id)
    }

    /// Number of connected BLE piconet slots that completed live Ed25519 link-auth.
    #[must_use]
    pub fn verified_count(&self) -> usize {
        self.peers
            .iter()
            .filter(|p| p.connected && p.verified_node_id.is_some())
            .count()
    }

    /// Find the active, cryptographically verified BLE piconet slot for `node_id`.
    #[must_use]
    pub fn verified_slot_for(&self, node_id: &[u8; 8], now_ms: u64) -> Option<usize> {
        self.peers.iter().position(|p| {
            p.connected
                && p.verified_node_id == Some(*node_id)
                && now_ms.saturating_sub(p.last_seen_ms) <= PICONET_PEER_ACTIVE_TTL_MS
        })
    }

    /// Number of currently connected BLE piconet peers.
    #[must_use]
    pub fn connected_count(&self) -> usize {
        self.peers.iter().filter(|p| p.connected).count()
    }

    /// Borrow peer slot `slot`.
    #[must_use]
    pub fn peer(&self, slot: usize) -> Option<&PiconetPeerSlot> {
        self.peers.get(slot).filter(|p| p.connected)
    }

    /// Find the active BLE piconet slot for `node_id`, if connected and fresh.
    #[must_use]
    pub fn active_slot_for(&self, node_id: &[u8; 8], now_ms: u64) -> Option<usize> {
        self.peers.iter().position(|p| {
            p.connected
                && &p.node_id == node_id
                && now_ms.saturating_sub(p.last_seen_ms) <= PICONET_PEER_ACTIVE_TTL_MS
        })
    }

    /// Multi-transport routing precedence (`RFC-0006 §2.3`): prefer `BlePiconet` for fresh
    /// connected piconet peers (zero LoRa airtime), falling back transparently to `LoRa`.
    #[must_use]
    pub fn preferred_transport_for(&self, dst_id: &[u8; 8], now_ms: u64) -> TransportKind {
        if self.active_slot_for(dst_id, now_ms).is_some() {
            TransportKind::BlePiconet
        } else {
            TransportKind::LoRa
        }
    }

    /// Locate a connected piconet gateway node serving external `net_family_id`.
    #[must_use]
    pub fn gateway_for_family(&self, net_family_id: u8, now_ms: u64) -> Option<(usize, [u8; 8])> {
        if net_family_id == 0 || net_family_id >= 32 {
            return None;
        }
        let bit = 1u32 << u32::from(net_family_id);
        for (idx, p) in self.peers.iter().enumerate() {
            if p.connected
                && now_ms.saturating_sub(p.last_seen_ms) <= PICONET_PEER_ACTIVE_TTL_MS
                && (p.info.role_flags & ROLE_FLAG_GATEWAY) != 0
                && (p.info.gw_family_mask & bit) != 0
            {
                return Some((idx, p.node_id));
            }
        }
        None
    }

    /// Feed one incoming `KS-BLE-1` GATT chunk from connection `slot`.
    pub fn push_ble_chunk(
        &mut self,
        slot: usize,
        chunk: &[u8],
        ble_rssi_dbm: i16,
        now_ms: u64,
        frame_out: &mut [u8],
    ) -> Result<Option<ReassembledFrame>, BleFrameError> {
        self.touch_peer(slot, ble_rssi_dbm, now_ms);
        let Some(rx) = self.reassemblers.get_mut(slot) else {
            return Err(BleFrameError::UnexpectedChunk);
        };
        rx.push_chunk(chunk, now_ms, frame_out)
    }

    /// Expire stale partial chunk reassemblies across all slots.
    pub fn expire_stale_reassemblies(&mut self, now_ms: u64) {
        for rx in &mut self.reassemblers {
            let _ = rx.expire_if_stale(now_ms);
        }
    }

    /// Evaluate a candidate cross-network bridge envelope against persisted policy.
    pub fn evaluate_bridge(
        &mut self,
        env: &mut GatewayEnvelope,
        src_ok_to_bridge: bool,
        now_ms: u64,
    ) -> BridgeDecision {
        self.policy.evaluate(env, src_ok_to_bridge, now_ms)
    }

    /// Persist `BridgePolicyEngine` into `KENC` v1 storage (`gw_pol.bin`, `RFC-0006 §5.1`).
    pub fn save_policy<S: SecureStorage>(&self, storage: &mut S) -> Result<(), StorageError> {
        let mut blob = [0u8; MAX_GW_POLICY_BLOB_BYTES];
        let len = self
            .policy
            .encode_policy_blob(&mut blob)
            .map_err(|_| StorageError::Corrupt)?;
        storage.write(GW_POLICY_STORAGE_KEY, blob.get(..len).unwrap_or(&[]))
    }

    /// Load `BridgePolicyEngine` from `KENC` v1 storage (`gw_pol.bin`).
    ///
    /// Returns `Ok(false)` if no policy record has been stored yet (remaining fail-closed).
    pub fn load_policy<S: SecureStorage>(&mut self, storage: &S) -> Result<bool, StorageError> {
        let mut blob = [0u8; MAX_GW_POLICY_BLOB_BYTES];
        let len = match storage.read(GW_POLICY_STORAGE_KEY, &mut blob) {
            Ok(n) => n,
            Err(StorageError::NotFound) => return Ok(false),
            Err(e) => return Err(e),
        };
        let loaded = BridgePolicyEngine::decode_policy_blob(blob.get(..len).unwrap_or(&[]))
            .map_err(|e| match e {
                GatewayError::CorruptPolicyBlob => StorageError::Corrupt,
                _ => StorageError::Io,
            })?;
        self.policy = loaded;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kestrel_core::gateway::{
        net_family, BridgePolicyRule, TrustTier, KIND_MASK_TEXT, MAX_NET_TAG_LEN,
    };
    use kestrel_core::piconet::{KS_BLE_PROTO_VERSION, ROLE_FLAG_LESC_REQUIRED};

    struct MemStore {
        has_pol: bool,
        buf: [u8; MAX_GW_POLICY_BLOB_BYTES],
        len: usize,
    }

    impl SecureStorage for MemStore {
        fn read(&self, key: &str, out: &mut [u8]) -> Result<usize, StorageError> {
            if key != GW_POLICY_STORAGE_KEY || !self.has_pol {
                return Err(StorageError::NotFound);
            }
            if out.len() < self.len {
                return Err(StorageError::Io);
            }
            if let (Some(dst), Some(src)) = (out.get_mut(..self.len), self.buf.get(..self.len)) {
                dst.copy_from_slice(src);
            }
            Ok(self.len)
        }

        fn write(&mut self, key: &str, value: &[u8]) -> Result<(), StorageError> {
            if key != GW_POLICY_STORAGE_KEY || value.len() > self.buf.len() {
                return Err(StorageError::Io);
            }
            if let Some(dst) = self.buf.get_mut(..value.len()) {
                dst.copy_from_slice(value);
            }
            self.len = value.len();
            self.has_pol = true;
            Ok(())
        }
    }

    #[test]
    fn prefers_ble_fast_path_and_falls_back_to_lora() {
        let mut mgr = PiconetManager::new();
        let gw_id = [0xAA, 0xBB, 0xCC, 0xDD, 1, 2, 3, 4];
        let info = PiconetInfoRecord {
            proto_ver: KS_BLE_PROTO_VERSION,
            node_id: gw_id,
            role_flags: ROLE_FLAG_GATEWAY | ROLE_FLAG_LESC_REQUIRED,
            gw_family_mask: 1 << net_family::EXT_LORA_PSK,
            max_frame_len: 512,
        };
        assert_eq!(
            mgr.preferred_transport_for(&gw_id, 1_000),
            TransportKind::LoRa
        );
        assert!(mgr.set_peer_connected(0, info, -52, 1_000));
        assert_eq!(
            mgr.preferred_transport_for(&gw_id, 5_000),
            TransportKind::BlePiconet
        );
        assert_eq!(
            mgr.gateway_for_family(net_family::EXT_LORA_PSK, 5_000),
            Some((0, gw_id))
        );
        // After TTL expiry, automatically falls back to LoRa
        assert_eq!(
            mgr.preferred_transport_for(&gw_id, 1_000 + PICONET_PEER_ACTIVE_TTL_MS + 1),
            TransportKind::LoRa
        );
        mgr.set_peer_disconnected(0);
        assert_eq!(mgr.connected_count(), 0);
    }

    #[test]
    fn persists_and_restores_gateway_policy_in_storage() {
        let mut store = MemStore {
            has_pol: false,
            buf: [0u8; MAX_GW_POLICY_BLOB_BYTES],
            len: 0,
        };
        let mut mgr = PiconetManager::new();
        assert_eq!(mgr.load_policy(&store), Ok(false));

        let mut stag = [0u8; MAX_NET_TAG_LEN];
        let mut dtag = [0u8; MAX_NET_TAG_LEN];
        if let Some(s) = stag.get_mut(..6) {
            s.copy_from_slice(b"ext-lf");
        }
        if let Some(d) = dtag.get_mut(..8) {
            d.copy_from_slice(b"ks-bench");
        }
        let rule = BridgePolicyRule {
            rule_id: 0,
            enabled: true,
            src_net_family: net_family::EXT_LORA_PSK,
            src_net_tag: stag,
            src_net_tag_len: 6,
            dst_net_family: net_family::KESTREL,
            dst_net_tag: dtag,
            dst_net_tag_len: 8,
            allowed_kinds: KIND_MASK_TEXT,
            max_trust_tier: TrustTier::ExternalSharedSecret as u8,
            max_bridge_hops: 1,
            max_msgs_per_min: 6,
        };
        assert_eq!(mgr.policy_mut().upsert_rule(rule), Ok(()));
        mgr.policy_mut().set_master_enabled(true);
        assert_eq!(mgr.save_policy(&mut store), Ok(()));

        let mut mgr2 = PiconetManager::new();
        assert_eq!(mgr2.load_policy(&store), Ok(true));
        assert!(mgr2.policy().is_master_enabled());
        assert_eq!(mgr2.policy().get_rule(0), Some(&rule));
    }
}
