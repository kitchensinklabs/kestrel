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
    open_ble_auth_frame, seal_ble_auth_frame, BleAuthFrameMeta, BleChunkReassembler, BleFrameError,
    BleLinkHello, BleLinkSessionKeys, PiconetInfoRecord, ReassembledFrame, MAX_PICONET_PEERS,
    ROLE_FLAG_GATEWAY,
};
use kestrel_hal::{SecureStorage, StorageError, TransportKind};
use zeroize::Zeroize;

/// Stale threshold for considering a connected BLE piconet peer active (`30 s`).
pub const PICONET_PEER_ACTIVE_TTL_MS: u64 = 30_000;

/// Interval between `KSLA` v2 `Init` resends while awaiting `Resp` (`1 s`).
pub const BLE_AUTH_RESEND_MS: u64 = 1_000;

/// Maximum `KSLA` v2 `Init` transmission attempts per connection.
pub const BLE_AUTH_MAX_ATTEMPTS: u8 = 5;

/// Unverified BLE slot authentication timeout after connect/subscribe (`10 s`).
pub const BLE_AUTH_TIMEOUT_MS: u64 = 10_000;

/// Interval between `KSLA` v2 `Confirm` resends while awaiting first valid `KSLF` (`2 s`).
pub const BLE_AUTH_CONFIRM_RESEND_MS: u64 = 2_000;

/// Maximum `KSLA` v2 `Confirm` transmission attempts per connection.
pub const BLE_AUTH_CONFIRM_MAX_ATTEMPTS: u8 = 3;

/// Half-open stall timeout: if a `Verified` slot receives zero valid `KSLF` frames within `12 s`,
/// treat the link as half-open (e.g. lost `Confirm`), zeroize keys, and disconnect to recover.
pub const BLE_AUTH_CONFIRM_TIMEOUT_MS: u64 = 12_000;

/// Maximum inbound `KSLA` v2 auth frames accepted per slot in a 5-second window (CPU DoS guard).
pub const BLE_AUTH_RX_MAX_PER_5S: u8 = 8;

/// TTL for remembering a handheld `NodeId` vouched behind a verified radio-less hub (`60 s`).
pub const HUB_VOUCHED_HANDHELD_TTL_MS: u64 = 60_000;

enum BleSlotAuthState {
    Idle,
    InitSent {
        local_init: BleLinkHello,
        local_eph_priv: [u8; 32],
        last_sent_ms: u64,
        attempts: u8,
    },
    RespSent {
        peer_init: BleLinkHello,
        local_resp: BleLinkHello,
        resp_ed_sig: [u8; 64],
        local_eph_priv: [u8; 32],
    },
    Verified {
        keys: BleLinkSessionKeys,
        tx_seq: u32,
        last_rx_seq: u32,
        confirmed_rx: bool,
        verified_at_ms: u64,
        confirm_resend: Option<([u8; 8], [u8; 8], [u8; 64])>,
        confirm_last_sent_ms: u64,
        confirm_attempts: u8,
    },
    TimedOut,
}

impl BleSlotAuthState {
    fn clear_and_zeroize(&mut self) {
        match self {
            Self::InitSent { local_eph_priv, .. } | Self::RespSent { local_eph_priv, .. } => {
                local_eph_priv.zeroize();
            }
            Self::Verified { keys, .. } => {
                keys.zeroize();
            }
            Self::Idle | Self::TimedOut => {}
        }
        *self = Self::Idle;
    }
}

/// Tracked state of one direct BLE piconet peer or gateway peripheral.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct PiconetPeerSlot {
    /// Whether this slot currently holds a connected peer.
    pub connected: bool,
    /// Whether the peer's GATT RX CCCD is subscribed (ready for `KSLA` v2 notifications).
    pub subscribed: bool,
    /// Peer's public 64-bit Kestrel `NodeId`.
    pub node_id: [u8; 8],
    /// Peer's `KS_PICONET_INFO` discovery capabilities.
    pub info: PiconetInfoRecord,
    /// Monotonic timestamp (ms) when the slot connected or subscribed.
    pub connected_at_ms: u64,
    /// Last monotonic timestamp (ms) when BLE activity was observed.
    pub last_seen_ms: u64,
    /// Latest BLE link RSSI in dBm.
    pub ble_rssi_dbm: i16,
    /// Cryptographically verified 64-bit Kestrel `NodeId` after mutual `KSLA` v2 X25519+Ed25519
    /// handshake (`RFC-0006 §3.4`). `None` until verified.
    pub verified_node_id: Option<[u8; 8]>,
    /// Peer's signed `radio_less` capability flag from `KSLA` v2 (`false` until verified).
    pub verified_radio_less: bool,
    /// Peer's signed `mesh_id` from `KSLA` v2 (`0` until verified).
    pub verified_mesh_id: u32,
    /// True if hybrid BLE DM fast-path was temporarily demoted after BLE exhaustion.
    pub dm_fast_path_demoted: bool,
    auth_rx_window_ms: u64,
    auth_rx_count: u8,
    vouched_handhelds: [([u8; 8], u64); 4],
}

impl PiconetPeerSlot {
    const fn empty() -> Self {
        Self {
            connected: false,
            subscribed: false,
            node_id: [0u8; 8],
            info: PiconetInfoRecord {
                proto_ver: 0,
                node_id: [0u8; 8],
                role_flags: 0,
                gw_family_mask: 0,
                max_frame_len: 255,
            },
            connected_at_ms: 0,
            last_seen_ms: 0,
            ble_rssi_dbm: 0,
            verified_node_id: None,
            verified_radio_less: false,
            verified_mesh_id: 0,
            dm_fast_path_demoted: false,
            auth_rx_window_ms: 0,
            auth_rx_count: 0,
            vouched_handhelds: [([0u8; 8], 0); 4],
        }
    }
}

/// Zero-heap BLE piconet connection manager + `KENC`-persisted selective bridge controller.
///
/// `REASM_SLOTS` defaults to `MAX_PICONET_PEERS` (`4`) for standalone callers that invoke
/// [`Self::push_ble_chunk`]; firmware targets whose BLE task reassembles chunks before handing
/// complete frames to `BenchApp::on_ble_rx_frame` may instantiate `PiconetManager<0>` to reclaim
/// `4 × size_of::<BleChunkReassembler>()` (`~2.2 KiB`) of unused static RAM.
pub struct PiconetManager<const REASM_SLOTS: usize = MAX_PICONET_PEERS> {
    peers: [PiconetPeerSlot; MAX_PICONET_PEERS],
    auth: [BleSlotAuthState; MAX_PICONET_PEERS],
    reassemblers: [BleChunkReassembler; REASM_SLOTS],
    policy: BridgePolicyEngine,
}

impl PiconetManager<MAX_PICONET_PEERS> {
    /// Create an empty piconet manager with fail-closed `BridgePolicyEngine` and `MAX_PICONET_PEERS`
    /// inline BLE chunk reassemblers.
    #[must_use]
    pub const fn new() -> Self {
        Self::new_with_reassemblers()
    }
}

impl<const REASM_SLOTS: usize> Default for PiconetManager<REASM_SLOTS> {
    fn default() -> Self {
        Self::new_with_reassemblers()
    }
}

impl<const REASM_SLOTS: usize> PiconetManager<REASM_SLOTS> {
    /// Create an empty piconet manager with fail-closed `BridgePolicyEngine` and `REASM_SLOTS`
    /// inline BLE chunk reassemblers (use `PiconetManager::<0>::new_with_reassemblers()` when
    /// chunk reassembly lives in a dedicated firmware BLE task).
    #[must_use]
    pub const fn new_with_reassemblers() -> Self {
        Self {
            peers: [PiconetPeerSlot::empty(); MAX_PICONET_PEERS],
            auth: [const { BleSlotAuthState::Idle }; MAX_PICONET_PEERS],
            reassemblers: [const { BleChunkReassembler::new() }; REASM_SLOTS],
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
            subscribed: false,
            node_id: info.node_id,
            info,
            connected_at_ms: now_ms,
            last_seen_ms: now_ms,
            ble_rssi_dbm,
            verified_node_id: None,
            verified_radio_less: false,
            verified_mesh_id: 0,
            dm_fast_path_demoted: false,
            auth_rx_window_ms: now_ms,
            auth_rx_count: 0,
            vouched_handhelds: [([0u8; 8], 0); 4],
        };
        if let Some(a) = self.auth.get_mut(slot) {
            a.clear_and_zeroize();
        }
        if let Some(rx) = self.reassemblers.get_mut(slot) {
            rx.reset();
        }
        true
    }

    /// Mark a BLE piconet peer slot disconnected and zeroize its keys and reassembly buffer.
    pub fn set_peer_disconnected(&mut self, slot: usize) {
        if let Some(entry) = self.peers.get_mut(slot) {
            *entry = PiconetPeerSlot::empty();
        }
        if let Some(a) = self.auth.get_mut(slot) {
            a.clear_and_zeroize();
        }
        if let Some(rx) = self.reassemblers.get_mut(slot) {
            rx.reset();
        }
    }

    /// Mark connected `slot` as CCCD-subscribed (ready to transmit `KSLA` v2 notifications).
    /// Returns `false` if already subscribed (`LV-2`: repeated CCCD writes MUST NOT reset the
    /// 10 s `auth_timeout` window or hold an unauthenticated hub slot indefinitely).
    pub fn set_slot_subscribed(&mut self, slot: usize, now_ms: u64) -> bool {
        if matches!(self.auth.get(slot), Some(BleSlotAuthState::TimedOut)) {
            return false;
        }
        let Some(entry) = self.peers.get_mut(slot) else {
            return false;
        };
        if !entry.connected || entry.subscribed {
            return false;
        }
        entry.subscribed = true;
        entry.connected_at_ms = now_ms;
        entry.last_seen_ms = now_ms;
        true
    }

    /// Returns `true` when `slot` is connected and CCCD-subscribed.
    #[must_use]
    pub fn is_slot_subscribed(&self, slot: usize) -> bool {
        self.peers
            .get(slot)
            .is_some_and(|p| p.connected && p.subscribed)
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

    /// Per-slot rate limit for inbound `KSLA` v2 frames (CPU DoS guard).
    pub fn allow_auth_rx(&mut self, slot: usize, now_ms: u64) -> bool {
        let Some(entry) = self.peers.get_mut(slot) else {
            return false;
        };
        if !entry.connected {
            return false;
        }
        if now_ms.saturating_sub(entry.auth_rx_window_ms) >= 5_000 {
            entry.auth_rx_window_ms = now_ms;
            entry.auth_rx_count = 1;
            return true;
        }
        if entry.auth_rx_count < BLE_AUTH_RX_MAX_PER_5S {
            entry.auth_rx_count = entry.auth_rx_count.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// Begin `KSLA` v2 handshake on connected `slot` as Initiator.
    pub fn set_auth_init_sent(
        &mut self,
        slot: usize,
        local_init: BleLinkHello,
        local_eph_priv: [u8; 32],
        now_ms: u64,
    ) -> bool {
        if !self.is_slot_connected(slot) {
            return false;
        }
        let Some(a) = self.auth.get_mut(slot) else {
            return false;
        };
        a.clear_and_zeroize();
        *a = BleSlotAuthState::InitSent {
            local_init,
            local_eph_priv,
            last_sent_ms: now_ms,
            attempts: 1,
        };
        true
    }

    /// Check whether connected `slot` should resend its pending `KSLA` v2 `Init` message.
    pub fn poll_auth_init_resend(&mut self, slot: usize, now_ms: u64) -> Option<BleLinkHello> {
        if !self.is_slot_subscribed(slot) {
            return None;
        }
        let a = self.auth.get_mut(slot)?;
        if let BleSlotAuthState::InitSent {
            local_init,
            last_sent_ms,
            attempts,
            ..
        } = a
        {
            if *attempts < BLE_AUTH_MAX_ATTEMPTS
                && now_ms.saturating_sub(*last_sent_ms) >= BLE_AUTH_RESEND_MS
            {
                *last_sent_ms = now_ms;
                *attempts = attempts.saturating_add(1);
                return Some(*local_init);
            }
        }
        None
    }

    /// Check whether `slot` has exceeded any authentication liveness timeout:
    /// - unsubscribed peripheral stall (`10 s` after connect without CCCD write),
    /// - unverified `KSLA` v2 timeout (`10 s` after subscribe), or
    /// - half-open `Verified` stall (`12 s` with zero valid `KSLF` frames received).
    ///
    /// Transitions to `TimedOut` (zeroizing all keys and clearing verified state) and returns
    /// the timeout reason once on expiry so the caller can trigger an active BLE disconnect.
    pub fn poll_auth_timeout(&mut self, slot: usize, now_ms: u64) -> Option<&'static str> {
        let p = self.peers.get_mut(slot)?;
        if !p.connected {
            return None;
        }
        let a = self.auth.get_mut(slot)?;
        if matches!(a, BleSlotAuthState::TimedOut) {
            return None;
        }
        if let BleSlotAuthState::Verified {
            confirmed_rx,
            verified_at_ms,
            ..
        } = a
        {
            if !*confirmed_rx
                && now_ms.saturating_sub(*verified_at_ms) >= BLE_AUTH_CONFIRM_TIMEOUT_MS
            {
                a.clear_and_zeroize();
                *a = BleSlotAuthState::TimedOut;
                p.verified_node_id = None;
                p.verified_radio_less = false;
                p.verified_mesh_id = 0;
                p.vouched_handhelds = [([0u8; 8], 0); 4];
                return Some("confirm_stall_timeout");
            }
            return None;
        }
        if p.verified_node_id.is_some() {
            return None;
        }
        if now_ms.saturating_sub(p.connected_at_ms) < BLE_AUTH_TIMEOUT_MS {
            return None;
        }
        let reason = if p.subscribed {
            "auth_timeout"
        } else {
            "unsubscribed_timeout"
        };
        a.clear_and_zeroize();
        *a = BleSlotAuthState::TimedOut;
        Some(reason)
    }

    /// Abort `KSLA` v2 authentication on `slot` (e.g. policy reject or invalid signature/DH),
    /// zeroizing all session/ephemeral keys, clearing verified state, and marking `TimedOut` so
    /// no further handshakes proceed before the driver drops the BLE connection.
    pub fn abort_slot_auth(&mut self, slot: usize) {
        if let Some(a) = self.auth.get_mut(slot) {
            a.clear_and_zeroize();
            *a = BleSlotAuthState::TimedOut;
        }
        if let Some(p) = self.peers.get_mut(slot) {
            p.verified_node_id = None;
            p.verified_radio_less = false;
            p.verified_mesh_id = 0;
            p.vouched_handhelds = [([0u8; 8], 0); 4];
        }
    }

    /// Returns `true` when `slot` has timed out or been aborted pending driver disconnect.
    #[must_use]
    pub fn is_slot_auth_aborted(&self, slot: usize) -> bool {
        matches!(self.auth.get(slot), Some(BleSlotAuthState::TimedOut))
    }

    /// Check whether an Initiator `Verified` slot awaiting its first valid `KSLF` should resend
    /// its cached `KSLA` v2 `Confirm` message to recover from a dropped `Confirm`.
    pub fn poll_auth_confirm_resend(
        &mut self,
        slot: usize,
        now_ms: u64,
    ) -> Option<([u8; 8], [u8; 8], [u8; 64])> {
        if !self.is_slot_subscribed(slot) {
            return None;
        }
        let a = self.auth.get_mut(slot)?;
        if let BleSlotAuthState::Verified {
            confirmed_rx,
            confirm_resend,
            confirm_last_sent_ms,
            confirm_attempts,
            ..
        } = a
        {
            if !*confirmed_rx
                && *confirm_attempts < BLE_AUTH_CONFIRM_MAX_ATTEMPTS
                && now_ms.saturating_sub(*confirm_last_sent_ms) >= BLE_AUTH_CONFIRM_RESEND_MS
            {
                if let Some(conf) = *confirm_resend {
                    *confirm_last_sent_ms = now_ms;
                    *confirm_attempts = confirm_attempts.saturating_add(1);
                    return Some(conf);
                }
            }
        }
        None
    }

    /// If `slot` is an Initiator in `Verified` awaiting its first `KSLF` (`!confirmed_rx`),
    /// return its cached `Confirm` tuple so a duplicate `Resp` from the peer triggers immediate
    /// `Confirm` re-transmission instead of tearing down or re-keying.
    #[must_use]
    pub fn cached_confirm_for_unconfirmed_slot(
        &self,
        slot: usize,
        responder_id: &[u8; 8],
    ) -> Option<([u8; 8], [u8; 8], [u8; 64])> {
        if !self.is_slot_connected(slot) {
            return None;
        }
        match self.auth.get(slot)? {
            BleSlotAuthState::Verified {
                confirmed_rx: false,
                confirm_resend: Some(conf),
                ..
            } if &conf.1 == responder_id => Some(*conf),
            _ => None,
        }
    }

    /// Borrow pending Initiator `(local_init, local_eph_priv)` for `slot`, if in `InitSent`.
    #[must_use]
    pub fn pending_auth_init(&self, slot: usize) -> Option<(&BleLinkHello, &[u8; 32])> {
        if !self.is_slot_connected(slot) {
            return None;
        }
        match self.auth.get(slot)? {
            BleSlotAuthState::InitSent {
                local_init,
                local_eph_priv,
                ..
            } => Some((local_init, local_eph_priv)),
            _ => None,
        }
    }

    /// Record Responder state (`RespSent`) after replying to `peer_init`, caching `resp_ed_sig`
    /// so an identical `Init` resend replays the exact same `Resp` without re-keying.
    pub fn set_auth_resp_sent(
        &mut self,
        slot: usize,
        peer_init: BleLinkHello,
        local_resp: BleLinkHello,
        resp_ed_sig: [u8; 64],
        local_eph_priv: [u8; 32],
    ) -> bool {
        if !self.is_slot_connected(slot) {
            return false;
        }
        let Some(a) = self.auth.get_mut(slot) else {
            return false;
        };
        a.clear_and_zeroize();
        *a = BleSlotAuthState::RespSent {
            peer_init,
            local_resp,
            resp_ed_sig,
            local_eph_priv,
        };
        true
    }

    /// If `slot` is already in `RespSent` for the exact same `peer_init` (e.g. a 1 s `Init`
    /// resend crossed our `Resp` in flight), return the cached `(local_resp, resp_ed_sig)` so
    /// the Responder retransmits identically without re-keying.
    #[must_use]
    pub fn cached_resp_for_init(
        &self,
        slot: usize,
        init_hello: &BleLinkHello,
    ) -> Option<(BleLinkHello, [u8; 64])> {
        if !self.is_slot_connected(slot) {
            return None;
        }
        match self.auth.get(slot)? {
            BleSlotAuthState::RespSent {
                peer_init,
                local_resp,
                resp_ed_sig,
                ..
            } if peer_init == init_hello => Some((*local_resp, *resp_ed_sig)),
            _ => None,
        }
    }

    /// Borrow pending Responder `(peer_init, local_resp, local_eph_priv)` for `slot`, if in `RespSent`.
    #[must_use]
    pub fn pending_auth_resp(
        &self,
        slot: usize,
    ) -> Option<(&BleLinkHello, &BleLinkHello, &[u8; 32])> {
        if !self.is_slot_connected(slot) {
            return None;
        }
        match self.auth.get(slot)? {
            BleSlotAuthState::RespSent {
                peer_init,
                local_resp,
                local_eph_priv,
                ..
            } => Some((peer_init, local_resp, local_eph_priv)),
            _ => None,
        }
    }

    /// Complete mutual `KSLA` v2 verification for connected `slot`, storing directional link keys
    /// and signed peer capabilities (`radio_less`, `mesh_id`), and zeroizing ephemeral private keys.
    ///
    /// `confirm_resend` is `Some((initiator_id, responder_id, ed_sig))` on the Initiator side so
    /// a lost `Confirm` can be retransmitted until the first valid `KSLF` arrives (`confirmed_rx`).
    pub fn complete_slot_verified(
        &mut self,
        slot: usize,
        peer_hello: &BleLinkHello,
        keys: BleLinkSessionKeys,
        confirm_resend: Option<([u8; 8], [u8; 8], [u8; 64])>,
        now_ms: u64,
    ) -> bool {
        let Some(entry) = self.peers.get_mut(slot) else {
            return false;
        };
        if !entry.connected {
            return false;
        }
        let Some(a) = self.auth.get_mut(slot) else {
            return false;
        };
        a.clear_and_zeroize();
        *a = BleSlotAuthState::Verified {
            keys,
            tx_seq: 0,
            last_rx_seq: 0,
            confirmed_rx: false,
            verified_at_ms: now_ms,
            confirm_resend,
            confirm_last_sent_ms: now_ms,
            confirm_attempts: 1,
        };
        entry.verified_node_id = Some(peer_hello.node_id);
        entry.verified_radio_less = peer_hello.is_radio_less();
        entry.verified_mesh_id = peer_hello.mesh_id;
        entry.node_id = peer_hello.node_id;
        entry.info.node_id = peer_hello.node_id;
        entry.dm_fast_path_demoted = false;
        entry.last_seen_ms = now_ms;
        true
    }

    /// Returns `true` once `slot` has both completed `KSLA` v2 AND received at least one valid
    /// `KSLF`-authenticated frame from the peer (proving the link is not half-open).
    #[must_use]
    pub fn is_slot_confirmed(&self, slot: usize) -> bool {
        self.is_slot_connected(slot)
            && matches!(
                self.auth.get(slot),
                Some(BleSlotAuthState::Verified {
                    confirmed_rx: true,
                    ..
                })
            )
    }

    /// Seal a Kestrel wire frame into a MAC-authenticated `KSLF` envelope for verified `slot`.
    pub fn seal_slot_frame(
        &mut self,
        slot: usize,
        orig_non_lora: bool,
        origin_mesh_id: u32,
        vouched_src_id: Option<[u8; 8]>,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, BleFrameError> {
        if !self.is_slot_connected(slot) {
            return Err(BleFrameError::UnexpectedChunk);
        }
        let Some(BleSlotAuthState::Verified { keys, tx_seq, .. }) = self.auth.get_mut(slot) else {
            return Err(BleFrameError::UnexpectedChunk);
        };
        let next_seq = tx_seq.checked_add(1).ok_or(BleFrameError::InvalidFlags)?;
        let meta = BleAuthFrameMeta {
            orig_non_lora,
            seq: next_seq,
            origin_mesh_id,
            vouched_src_id,
        };
        let len = seal_ble_auth_frame(&keys.tx_key, &meta, payload, out)?;
        *tx_seq = next_seq;
        Ok(len)
    }

    /// Verify and unwrap an inbound `KSLF` envelope on verified `slot`, advancing `last_rx_seq`
    /// and marking the slot confirmed (`confirmed_rx = true`).
    pub fn open_slot_frame(
        &mut self,
        slot: usize,
        raw: &[u8],
        payload_out: &mut [u8],
    ) -> Result<(BleAuthFrameMeta, usize), BleFrameError> {
        if !self.is_slot_connected(slot) {
            return Err(BleFrameError::UnexpectedChunk);
        }
        let Some(BleSlotAuthState::Verified {
            keys,
            last_rx_seq,
            confirmed_rx,
            confirm_resend,
            ..
        }) = self.auth.get_mut(slot)
        else {
            return Err(BleFrameError::UnexpectedChunk);
        };
        let (meta, len) = open_ble_auth_frame(&keys.rx_key, *last_rx_seq, raw, payload_out)?;
        *last_rx_seq = meta.seq;
        *confirmed_rx = true;
        *confirm_resend = None;
        Ok((meta, len))
    }

    /// Record a handheld `NodeId` vouched behind a verified radio-less hub on `slot`.
    pub fn record_hub_vouched_handheld(&mut self, slot: usize, handheld_id: [u8; 8], now_ms: u64) {
        let Some(entry) = self.peers.get_mut(slot) else {
            return;
        };
        if !entry.connected || !entry.verified_radio_less || entry.verified_node_id.is_none() {
            return;
        }
        let ts = now_ms.max(1);
        for item in &mut entry.vouched_handhelds {
            if item.0 == handheld_id {
                item.1 = ts;
                return;
            }
        }
        let mut oldest_idx = 0usize;
        let mut oldest_ts = u64::MAX;
        for (i, item) in entry.vouched_handhelds.iter().enumerate() {
            if item.1 == 0 {
                oldest_idx = i;
                break;
            }
            if item.1 < oldest_ts {
                oldest_ts = item.1;
                oldest_idx = i;
            }
        }
        if let Some(slot_ent) = entry.vouched_handhelds.get_mut(oldest_idx) {
            *slot_ent = (handheld_id, ts);
        }
    }

    /// Returns `true` when `handheld_id` was recently vouched on verified radio-less hub `slot`.
    #[must_use]
    pub fn is_hub_vouched_handheld(&self, slot: usize, handheld_id: &[u8; 8], now_ms: u64) -> bool {
        let Some(entry) = self.peers.get(slot) else {
            return false;
        };
        if !entry.connected
            || !entry.verified_radio_less
            || entry.verified_node_id.is_none()
            || entry.dm_fast_path_demoted
        {
            return false;
        }
        entry.vouched_handhelds.iter().any(|&(id, ts)| {
            ts > 0 && &id == handheld_id && now_ms.saturating_sub(ts) <= HUB_VOUCHED_HANDHELD_TTL_MS
        })
    }

    /// Locate a verified radio-less hub slot that recently vouched for `handheld_id`.
    #[must_use]
    pub fn verified_hub_slot_for_handheld(
        &self,
        handheld_id: &[u8; 8],
        now_ms: u64,
    ) -> Option<usize> {
        (0..MAX_PICONET_PEERS).find(|&s| self.is_hub_vouched_handheld(s, handheld_id, now_ms))
    }

    /// Demote the BLE DM fast-path for `peer_id` after BLE reliable-DM exhaustion on a hybrid node.
    pub fn demote_dm_fast_path_for(&mut self, peer_id: &[u8; 8]) {
        for entry in &mut self.peers {
            if !entry.connected {
                continue;
            }
            if entry.verified_node_id == Some(*peer_id) {
                entry.dm_fast_path_demoted = true;
            }
            for item in &mut entry.vouched_handhelds {
                if &item.0 == peer_id {
                    *item = ([0u8; 8], 0);
                }
            }
        }
    }

    /// Return the cryptographically verified `NodeId` bound to connected `slot`, if any.
    #[must_use]
    pub fn verified_peer_id(&self, slot: usize) -> Option<[u8; 8]> {
        self.peers
            .get(slot)
            .filter(|p| p.connected)
            .and_then(|p| p.verified_node_id)
    }

    /// Returns `true` when connected `slot` is verified and signed `BLE_LINK_FLAG_RADIO_LESS`.
    #[must_use]
    pub fn verified_peer_radio_less(&self, slot: usize) -> bool {
        self.peers
            .get(slot)
            .is_some_and(|p| p.connected && p.verified_node_id.is_some() && p.verified_radio_less)
    }

    /// Return the signed `mesh_id` of verified `slot`, or `0` if unverified.
    #[must_use]
    pub fn verified_peer_mesh_id(&self, slot: usize) -> u32 {
        self.peers
            .get(slot)
            .filter(|p| p.connected && p.verified_node_id.is_some())
            .map_or(0, |p| p.verified_mesh_id)
    }

    /// Number of connected BLE piconet slots that completed mutual `KSLA` v2 link-auth.
    #[must_use]
    pub fn verified_count(&self) -> usize {
        self.peers
            .iter()
            .filter(|p| p.connected && p.verified_node_id.is_some())
            .count()
    }

    /// Find the active, cryptographically verified (and non-demoted) BLE piconet slot for `node_id`.
    ///
    /// Live verified GATT connections remain routable across quiet idle periods without expiring
    /// on 30 s chat silence (`RFC-0006 §2.3`, `ve2`); link loss clears the slot via disconnect.
    #[must_use]
    pub fn verified_slot_for(&self, node_id: &[u8; 8], _now_ms: u64) -> Option<usize> {
        self.peers.iter().position(|p| {
            p.connected && !p.dm_fast_path_demoted && p.verified_node_id == Some(*node_id)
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
