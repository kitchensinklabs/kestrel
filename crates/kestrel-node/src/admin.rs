// SPDX-License-Identifier: Apache-2.0 OR MIT

//! RFC-0005 §3 & §6 DM-Only Remote Administration (`app_port = 4`) and Signed OTA
//! Manifest Authorization inside `#![no_std]` `#![forbid(unsafe_code)]`.
//!
//! Security invariants enforced by construction:
//! 1. **DM-Only:** `Admin` commands MUST arrive inside a forward-secret `DM_DATA`
//!    session (`RxEvent::DmDelivered`). Group frames (`RxEvent::GroupDelivered`)
//!    and unauthenticated frames are unconditionally rejected (`GroupForbidden`).
//! 2. **Constant-Time Admin Authorization:** Sender's authenticated `ed25519` public
//!    key (bound to `src_id` in the node's keystore) is matched against `admin_pubkeys`
//!    using `subtle::ConstantTimeEq`.
//! 3. **Host-Pinned Immutability:** When `host_pinned == true`, `admin_pubkeys` cannot
//!    be modified over the mesh (`HostPinned`).
//! 4. **1-Use 60-Second Challenge Nonce:** Destructive operations (`FactoryReset`,
//!    `RotateKeys`, `StageOta`) require a fresh 16-byte hardware-TRNG challenge bound
//!    to the requesting admin `node_id`, verified in constant time, bounded to
//!    `60_000 ms`, and consumed unconditionally on verification.
//! 5. **Signed OTA Enforcement:** `StageOta` verifies the Ed25519-signed Deterministic
//!    CBOR manifest against compile-time/host-pinned release public keys, exact
//!    `target_board_id`, and monotonic `security_version >= current_security_version`.

use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use kestrel_core::cbor::{validate_deterministic_cbor, CborReader, CborWriter};
use kestrel_core::crypto::{CryptoError, KeyStore};
use kestrel_core::ota::{verify_ota_manifest, OtaManifest, MAX_OTA_MANIFEST_LEN};
use kestrel_core::routing::NodeRole;
use kestrel_hal::{CryptoRng, SecureStorage, StorageError};

use crate::RxEvent;

/// `KENC` v1 storage key for persisted host-authorized admin keys and monotonic OTA floor.
pub const ADMIN_STORAGE_KEY: &str = "admin.bin";
const ADMIN_BLOB_MAGIC: [u8; 4] = *b"KADM";
const MAX_PERSISTED_ADMINS: usize = 4;
const MAX_ADMIN_BLOB_BYTES: usize = 9 + MAX_PERSISTED_ADMINS * 32;

/// RFC-0002 / RFC-0005 `app_port` reserved for DM-only remote administration.
pub const APP_PORT_ADMIN: u64 = 4;

/// Maximum lifetime of a 1-use per-admin destructive-action challenge (`60 s`, `RFC-0005 §3.3`).
pub const ADMIN_CHALLENGE_TTL_MS: u64 = 60_000;

/// Admin operation opcode constants inside Deterministic CBOR (`key 1`).
pub const ADMIN_OP_GET_STATUS: u64 = 1;
/// Request a fresh 16-byte 1-use challenge nonce for a destructive operation.
pub const ADMIN_OP_REQUEST_CHALLENGE: u64 = 2;
/// Update forwarding role (`key 2`: `0=Leaf`, `1=Client`, `2=RouterBackbone`, `3=RouterFill`).
pub const ADMIN_OP_SET_ROLE: u64 = 3;
/// Destructive factory reset (`key 2`: 16-byte challenge nonce).
pub const ADMIN_OP_FACTORY_RESET: u64 = 4;
/// Destructive identity key rotation (`key 2`: 16-byte challenge nonce).
pub const ADMIN_OP_ROTATE_KEYS: u64 = 5;
/// Destructive OTA manifest staging (`key 2`: 16-byte challenge, `key 3`: signed manifest bytes).
pub const ADMIN_OP_STAGE_OTA: u64 = 6;

/// Errors returned by the DM-only remote administration gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminError {
    /// Attempted to invoke `Admin` over `GROUP_DATA` or non-DM path (`RFC-0005 §3.1`).
    GroupForbidden,
    /// Sender is not present in the node's authenticated keystore or not in `admin_pubkeys`.
    Unauthorized,
    /// Admin key list is host-pinned and immutable over the mesh (`RFC-0005 §3.2`).
    HostPinned,
    /// Admin allowlist is full.
    TableFull,
    /// Malformed or non-deterministic CBOR admin payload.
    InvalidPayload,
    /// Hardware TRNG failed while issuing a challenge nonce.
    RngFault,
    /// Missing, mismatched, expired (>60 s), or already-consumed challenge nonce.
    InvalidChallenge,
    /// OTA manifest signature, board ID, or anti-rollback check failed.
    OtaRejected(CryptoError),
}

/// Decoded remote administration request (`app_port = 4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminCommand<'a> {
    /// Read-only node telemetry/status query.
    GetStatus,
    /// Issue a fresh 16-byte 1-use challenge nonce for this admin.
    RequestChallenge,
    /// Non-destructive forwarding role update.
    SetRole(NodeRole),
    /// Destructive factory reset with 1-use challenge nonce.
    FactoryReset {
        /// 16-byte challenge previously issued to this admin.
        challenge: [u8; 16],
    },
    /// Destructive key rotation with 1-use challenge nonce.
    RotateKeys {
        /// 16-byte challenge previously issued to this admin.
        challenge: [u8; 16],
    },
    /// Destructive signed OTA manifest staging request.
    StageOta {
        /// 16-byte challenge previously issued to this admin.
        challenge: [u8; 16],
        /// Signed Deterministic CBOR OTA envelope (`manifest_cbor || ed25519_sig(64)`).
        signed_manifest: &'a [u8],
    },
}

/// Authorized outcome after validating sender identity, challenge, and (for OTA) manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizedAdminAction<'a> {
    /// Return status telemetry to requesting admin.
    GetStatus {
        /// Authenticated admin NodeId.
        admin_id: [u8; 8],
    },
    /// Newly issued 16-byte challenge nonce to return over the DM session.
    ChallengeIssued {
        /// Authenticated admin NodeId.
        admin_id: [u8; 8],
        /// Fresh 16-byte 1-use challenge (valid for `60_000 ms`).
        challenge: [u8; 16],
    },
    /// Apply non-destructive role update.
    SetRole {
        /// Authenticated admin NodeId.
        admin_id: [u8; 8],
        /// Requested role.
        role: NodeRole,
    },
    /// Execute destructive factory reset (1-use challenge already consumed).
    FactoryReset {
        /// Authenticated admin NodeId.
        admin_id: [u8; 8],
    },
    /// Execute destructive identity rotation (1-use challenge already consumed).
    RotateKeys {
        /// Authenticated admin NodeId.
        admin_id: [u8; 8],
    },
    /// Stage verified OTA image matching `manifest` (challenge consumed + signature/board/rollback verified).
    StageOta {
        /// Authenticated admin NodeId.
        admin_id: [u8; 8],
        /// Fully verified OTA manifest (`RFC-0005 §6`).
        manifest: OtaManifest<'a>,
    },
}

#[derive(Clone, Copy)]
struct PendingChallenge {
    active: bool,
    admin_id: [u8; 8],
    nonce: [u8; 16],
    issued_at_ms: u64,
}

impl PendingChallenge {
    const fn empty() -> Self {
        Self {
            active: false,
            admin_id: [0u8; 8],
            nonce: [0u8; 16],
            issued_at_ms: 0,
        }
    }

    fn clear(&mut self) {
        self.active = false;
        self.admin_id.zeroize();
        self.nonce.zeroize();
        self.issued_at_ms = 0;
    }
}

/// Encode a Deterministic CBOR `app_port = 4` admin command into `out`.
pub fn encode_admin_command(cmd: AdminCommand<'_>, out: &mut [u8]) -> Result<usize, AdminError> {
    let mut w = CborWriter::new(out);
    match cmd {
        AdminCommand::GetStatus => {
            w.write_map_header(2)
                .map_err(|_| AdminError::InvalidPayload)?;
            w.write_uint(0).map_err(|_| AdminError::InvalidPayload)?;
            w.write_uint(APP_PORT_ADMIN)
                .map_err(|_| AdminError::InvalidPayload)?;
            w.write_uint(1).map_err(|_| AdminError::InvalidPayload)?;
            w.write_uint(ADMIN_OP_GET_STATUS)
                .map_err(|_| AdminError::InvalidPayload)?;
        }
        AdminCommand::RequestChallenge => {
            w.write_map_header(2)
                .map_err(|_| AdminError::InvalidPayload)?;
            w.write_uint(0).map_err(|_| AdminError::InvalidPayload)?;
            w.write_uint(APP_PORT_ADMIN)
                .map_err(|_| AdminError::InvalidPayload)?;
            w.write_uint(1).map_err(|_| AdminError::InvalidPayload)?;
            w.write_uint(ADMIN_OP_REQUEST_CHALLENGE)
                .map_err(|_| AdminError::InvalidPayload)?;
        }
        AdminCommand::SetRole(role) => {
            let code = match role {
                NodeRole::Leaf => 0u64,
                NodeRole::Client => 1u64,
                NodeRole::RouterBackbone => 2u64,
                NodeRole::RouterFill => 3u64,
            };
            w.write_map_header(3)
                .map_err(|_| AdminError::InvalidPayload)?;
            w.write_uint(0).map_err(|_| AdminError::InvalidPayload)?;
            w.write_uint(APP_PORT_ADMIN)
                .map_err(|_| AdminError::InvalidPayload)?;
            w.write_uint(1).map_err(|_| AdminError::InvalidPayload)?;
            w.write_uint(ADMIN_OP_SET_ROLE)
                .map_err(|_| AdminError::InvalidPayload)?;
            w.write_uint(2).map_err(|_| AdminError::InvalidPayload)?;
            w.write_uint(code).map_err(|_| AdminError::InvalidPayload)?;
        }
        AdminCommand::FactoryReset { challenge } => {
            w.write_map_header(3)
                .map_err(|_| AdminError::InvalidPayload)?;
            w.write_uint(0).map_err(|_| AdminError::InvalidPayload)?;
            w.write_uint(APP_PORT_ADMIN)
                .map_err(|_| AdminError::InvalidPayload)?;
            w.write_uint(1).map_err(|_| AdminError::InvalidPayload)?;
            w.write_uint(ADMIN_OP_FACTORY_RESET)
                .map_err(|_| AdminError::InvalidPayload)?;
            w.write_uint(2).map_err(|_| AdminError::InvalidPayload)?;
            w.write_bstr(&challenge)
                .map_err(|_| AdminError::InvalidPayload)?;
        }
        AdminCommand::RotateKeys { challenge } => {
            w.write_map_header(3)
                .map_err(|_| AdminError::InvalidPayload)?;
            w.write_uint(0).map_err(|_| AdminError::InvalidPayload)?;
            w.write_uint(APP_PORT_ADMIN)
                .map_err(|_| AdminError::InvalidPayload)?;
            w.write_uint(1).map_err(|_| AdminError::InvalidPayload)?;
            w.write_uint(ADMIN_OP_ROTATE_KEYS)
                .map_err(|_| AdminError::InvalidPayload)?;
            w.write_uint(2).map_err(|_| AdminError::InvalidPayload)?;
            w.write_bstr(&challenge)
                .map_err(|_| AdminError::InvalidPayload)?;
        }
        AdminCommand::StageOta {
            challenge,
            signed_manifest,
        } => {
            if signed_manifest.len() > MAX_OTA_MANIFEST_LEN + 64 {
                return Err(AdminError::InvalidPayload);
            }
            w.write_map_header(4)
                .map_err(|_| AdminError::InvalidPayload)?;
            w.write_uint(0).map_err(|_| AdminError::InvalidPayload)?;
            w.write_uint(APP_PORT_ADMIN)
                .map_err(|_| AdminError::InvalidPayload)?;
            w.write_uint(1).map_err(|_| AdminError::InvalidPayload)?;
            w.write_uint(ADMIN_OP_STAGE_OTA)
                .map_err(|_| AdminError::InvalidPayload)?;
            w.write_uint(2).map_err(|_| AdminError::InvalidPayload)?;
            w.write_bstr(&challenge)
                .map_err(|_| AdminError::InvalidPayload)?;
            w.write_uint(3).map_err(|_| AdminError::InvalidPayload)?;
            w.write_bstr(signed_manifest)
                .map_err(|_| AdminError::InvalidPayload)?;
        }
    }
    Ok(w.len())
}

/// Strictly decode a Deterministic CBOR `app_port = 4` remote admin command.
pub fn decode_admin_command(cbor: &[u8]) -> Result<AdminCommand<'_>, AdminError> {
    validate_deterministic_cbor(cbor).map_err(|_| AdminError::InvalidPayload)?;
    let first = *cbor.first().ok_or(AdminError::InvalidPayload)?;
    if !(0xA2..=0xA4).contains(&first) {
        return Err(AdminError::InvalidPayload);
    }
    let pair_count = usize::from(first - 0xA0);
    let body = cbor.get(1..).ok_or(AdminError::InvalidPayload)?;
    let mut r = CborReader::new(body);

    if r.read_uint().map_err(|_| AdminError::InvalidPayload)? != 0 {
        return Err(AdminError::InvalidPayload);
    }
    if r.read_uint().map_err(|_| AdminError::InvalidPayload)? != APP_PORT_ADMIN {
        return Err(AdminError::InvalidPayload);
    }
    if r.read_uint().map_err(|_| AdminError::InvalidPayload)? != 1 {
        return Err(AdminError::InvalidPayload);
    }
    let op = r.read_uint().map_err(|_| AdminError::InvalidPayload)?;

    let cmd = match (op, pair_count) {
        (ADMIN_OP_GET_STATUS, 2) => AdminCommand::GetStatus,
        (ADMIN_OP_REQUEST_CHALLENGE, 2) => AdminCommand::RequestChallenge,
        (ADMIN_OP_SET_ROLE, 3) => {
            if r.read_uint().map_err(|_| AdminError::InvalidPayload)? != 2 {
                return Err(AdminError::InvalidPayload);
            }
            let role = match r.read_uint().map_err(|_| AdminError::InvalidPayload)? {
                0 => NodeRole::Leaf,
                1 => NodeRole::Client,
                2 => NodeRole::RouterBackbone,
                3 => NodeRole::RouterFill,
                _ => return Err(AdminError::InvalidPayload),
            };
            AdminCommand::SetRole(role)
        }
        (ADMIN_OP_FACTORY_RESET, 3) => {
            if r.read_uint().map_err(|_| AdminError::InvalidPayload)? != 2 {
                return Err(AdminError::InvalidPayload);
            }
            let ch = read_challenge_16(&mut r)?;
            AdminCommand::FactoryReset { challenge: ch }
        }
        (ADMIN_OP_ROTATE_KEYS, 3) => {
            if r.read_uint().map_err(|_| AdminError::InvalidPayload)? != 2 {
                return Err(AdminError::InvalidPayload);
            }
            let ch = read_challenge_16(&mut r)?;
            AdminCommand::RotateKeys { challenge: ch }
        }
        (ADMIN_OP_STAGE_OTA, 4) => {
            if r.read_uint().map_err(|_| AdminError::InvalidPayload)? != 2 {
                return Err(AdminError::InvalidPayload);
            }
            let ch = read_challenge_16(&mut r)?;
            if r.read_uint().map_err(|_| AdminError::InvalidPayload)? != 3 {
                return Err(AdminError::InvalidPayload);
            }
            let signed_manifest = r.read_bytes().map_err(|_| AdminError::InvalidPayload)?;
            AdminCommand::StageOta {
                challenge: ch,
                signed_manifest,
            }
        }
        _ => return Err(AdminError::InvalidPayload),
    };
    r.finish().map_err(|_| AdminError::InvalidPayload)?;
    Ok(cmd)
}

fn read_challenge_16(r: &mut CborReader<'_>) -> Result<[u8; 16], AdminError> {
    let slice = r.read_bytes().map_err(|_| AdminError::InvalidPayload)?;
    if slice.len() != 16 {
        return Err(AdminError::InvalidPayload);
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(slice);
    Ok(out)
}

/// Zero-heap, constant-time DM-only admin gate and signed OTA authorizer.
pub struct AdminController<const MAX_ADMINS: usize = 4, const MAX_OTA_KEYS: usize = 2> {
    admin_pubkeys: [Option<[u8; 32]>; MAX_ADMINS],
    host_pinned: bool,
    challenges: [PendingChallenge; MAX_ADMINS],
    ota_pubkeys: [[u8; 32]; MAX_OTA_KEYS],
    ota_key_count: usize,
    local_board_id: u32,
    current_security_version: u32,
}

impl<const MAX_ADMINS: usize, const MAX_OTA_KEYS: usize> AdminController<MAX_ADMINS, MAX_OTA_KEYS> {
    /// Construct a new admin controller bound to `local_board_id` and anti-rollback floor.
    #[must_use]
    pub const fn new(
        host_pinned: bool,
        local_board_id: u32,
        current_security_version: u32,
    ) -> Self {
        Self {
            admin_pubkeys: [None; MAX_ADMINS],
            host_pinned,
            challenges: [PendingChallenge::empty(); MAX_ADMINS],
            ota_pubkeys: [[0u8; 32]; MAX_OTA_KEYS],
            ota_key_count: 0,
            local_board_id,
            current_security_version,
        }
    }

    /// Add an authorized admin Ed25519 public key (fails closed if `host_pinned` and `from_mesh`).
    pub fn add_admin_pubkey(
        &mut self,
        ed_pub: [u8; 32],
        from_mesh: bool,
    ) -> Result<(), AdminError> {
        if self.host_pinned && from_mesh {
            return Err(AdminError::HostPinned);
        }
        if self.is_admin_pubkey(&ed_pub) {
            return Ok(());
        }
        for slot in &mut self.admin_pubkeys {
            if slot.is_none() {
                *slot = Some(ed_pub);
                return Ok(());
            }
        }
        Err(AdminError::TableFull)
    }

    /// Register a trusted Ed25519 release signing key for OTA manifest verification (`RFC-0005 §6`).
    pub fn add_ota_release_pubkey(&mut self, ed_pub: [u8; 32]) -> Result<(), AdminError> {
        if let Some(slot) = self.ota_pubkeys.get_mut(self.ota_key_count) {
            *slot = ed_pub;
            self.ota_key_count += 1;
            Ok(())
        } else {
            Err(AdminError::TableFull)
        }
    }

    /// Constant-time check whether `ed_pub` is in `admin_pubkeys`.
    #[must_use]
    pub fn is_admin_pubkey(&self, ed_pub: &[u8; 32]) -> bool {
        let mut matched = 0u8;
        for pk in self.admin_pubkeys.iter().flatten() {
            matched |= pk.ct_eq(ed_pub).unwrap_u8();
        }
        matched == 1
    }

    /// Number of currently authorized admin Ed25519 public keys.
    #[must_use]
    pub fn admin_count(&self) -> usize {
        self.admin_pubkeys.iter().flatten().count()
    }

    /// Iterate over all currently authorized remote admin Ed25519 public keys (public metadata only).
    pub fn admin_pubkeys_iter(&self) -> impl Iterator<Item = [u8; 32]> + '_ {
        self.admin_pubkeys.iter().flatten().copied()
    }

    /// Current monotonic OTA anti-rollback security version floor (`RFC-0005 §6`).
    #[must_use]
    pub const fn current_security_version(&self) -> u32 {
        self.current_security_version
    }

    /// Monotonically advance the OTA anti-rollback floor (`new_ver > current`).
    /// Never downgrades. Returns `true` if the floor increased.
    pub fn advance_security_version(&mut self, new_ver: u32) -> bool {
        if new_ver > self.current_security_version {
            self.current_security_version = new_ver;
            true
        } else {
            false
        }
    }

    /// Persist host-authorized admin Ed25519 keys and monotonic OTA security version floor
    /// into `KENC` v1 storage (`admin.bin`) so authorization & anti-rollback survive power loss.
    pub fn save_state<S: SecureStorage>(&self, storage: &mut S) -> Result<(), StorageError> {
        let mut buf = [0u8; MAX_ADMIN_BLOB_BYTES];
        if let Some(hdr) = buf.get_mut(0..4) {
            hdr.copy_from_slice(&ADMIN_BLOB_MAGIC);
        }
        if let Some(sv) = buf.get_mut(4..8) {
            sv.copy_from_slice(&self.current_security_version.to_le_bytes());
        }
        let mut count: u8 = 0;
        let mut offset = 9usize;
        for pk in self.admin_pubkeys.iter().flatten() {
            if usize::from(count) >= MAX_PERSISTED_ADMINS || offset + 32 > buf.len() {
                break;
            }
            if let Some(dst) = buf.get_mut(offset..offset + 32) {
                dst.copy_from_slice(pk);
            }
            offset += 32;
            count = count.saturating_add(1);
        }
        if let Some(c) = buf.get_mut(8) {
            *c = count;
        }
        storage.write(ADMIN_STORAGE_KEY, buf.get(..offset).unwrap_or(&[]))
    }

    /// Restore host-authorized admin keys and monotonic OTA security version floor from `KENC` v1
    /// storage (`admin.bin`). Never downgrades `current_security_version`.
    pub fn load_state<S: SecureStorage>(&mut self, storage: &S) -> Result<usize, StorageError> {
        let mut buf = [0u8; MAX_ADMIN_BLOB_BYTES];
        let n = storage.read(ADMIN_STORAGE_KEY, &mut buf)?;
        if n < 9 || buf.get(0..4) != Some(&ADMIN_BLOB_MAGIC[..]) {
            return Err(StorageError::Corrupt);
        }
        let sv_bytes: [u8; 4] = buf
            .get(4..8)
            .and_then(|s| s.try_into().ok())
            .ok_or(StorageError::Corrupt)?;
        let stored_sv = u32::from_le_bytes(sv_bytes);
        let count = usize::from(*buf.get(8).ok_or(StorageError::Corrupt)?);
        if count > MAX_PERSISTED_ADMINS || count > MAX_ADMINS || n != 9 + count * 32 {
            return Err(StorageError::Corrupt);
        }
        // Monotonic floor ratchet: never downgrade below compiled/current floor.
        let _ = self.advance_security_version(stored_sv);
        let mut restored = 0usize;
        for i in 0..count {
            let base = 9 + i * 32;
            let pk: [u8; 32] = buf
                .get(base..base + 32)
                .and_then(|s| s.try_into().ok())
                .ok_or(StorageError::Corrupt)?;
            if pk.iter().all(|&b| b == 0) {
                return Err(StorageError::Corrupt);
            }
            if self.add_admin_pubkey(pk, false).is_ok() {
                restored += 1;
            }
        }
        Ok(restored)
    }

    /// Authorize and dispatch an incoming mesh payload strictly enforcing:
    /// - `RxEvent::DmDelivered` only (rejects `GroupDelivered` and all other events),
    /// - constant-time `admin_pubkeys` match via `keystore`,
    /// - 1-use 60s challenge verification for destructive ops,
    /// - Ed25519 + board ID + anti-rollback verification for `StageOta`.
    pub fn authorize_rx<'a, const MAX_PINNED: usize, const MAX_OBSERVED: usize, G: CryptoRng>(
        &mut self,
        event: &RxEvent,
        plaintext: &'a [u8],
        keystore: &KeyStore<MAX_PINNED, MAX_OBSERVED>,
        rng: &mut G,
        now_ms: u64,
    ) -> Result<AuthorizedAdminAction<'a>, AdminError> {
        let src_id = match event {
            RxEvent::DmDelivered { src_id, .. } => *src_id,
            RxEvent::GroupDelivered { .. } => return Err(AdminError::GroupForbidden),
            _ => return Err(AdminError::Unauthorized),
        };

        let Some(peer) = keystore.get(&src_id) else {
            return Err(AdminError::Unauthorized);
        };
        if !self.is_admin_pubkey(&peer.ed_pub) {
            return Err(AdminError::Unauthorized);
        }

        let cmd = decode_admin_command(plaintext)?;
        match cmd {
            AdminCommand::GetStatus => Ok(AuthorizedAdminAction::GetStatus { admin_id: src_id }),
            AdminCommand::RequestChallenge => {
                let challenge = self.issue_challenge(src_id, rng, now_ms)?;
                Ok(AuthorizedAdminAction::ChallengeIssued {
                    admin_id: src_id,
                    challenge,
                })
            }
            AdminCommand::SetRole(role) => Ok(AuthorizedAdminAction::SetRole {
                admin_id: src_id,
                role,
            }),
            AdminCommand::FactoryReset { challenge } => {
                self.consume_challenge(src_id, &challenge, now_ms)?;
                Ok(AuthorizedAdminAction::FactoryReset { admin_id: src_id })
            }
            AdminCommand::RotateKeys { challenge } => {
                self.consume_challenge(src_id, &challenge, now_ms)?;
                Ok(AuthorizedAdminAction::RotateKeys { admin_id: src_id })
            }
            AdminCommand::StageOta {
                challenge,
                signed_manifest,
            } => {
                self.consume_challenge(src_id, &challenge, now_ms)?;
                let keys = self
                    .ota_pubkeys
                    .get(..self.ota_key_count)
                    .ok_or(AdminError::OtaRejected(CryptoError::InvalidSignature))?;
                let manifest = verify_ota_manifest(
                    signed_manifest,
                    keys,
                    self.local_board_id,
                    self.current_security_version,
                )
                .map_err(AdminError::OtaRejected)?;
                Ok(AuthorizedAdminAction::StageOta {
                    admin_id: src_id,
                    manifest,
                })
            }
        }
    }

    fn issue_challenge<G: CryptoRng>(
        &mut self,
        admin_id: [u8; 8],
        rng: &mut G,
        now_ms: u64,
    ) -> Result<[u8; 16], AdminError> {
        let mut nonce = [0u8; 16];
        rng.fill_bytes(&mut nonce)
            .map_err(|_| AdminError::RngFault)?;

        // Overwrite existing challenge for this admin, else claim first inactive/oldest slot.
        let mut target_idx: Option<usize> = None;
        for (i, c) in self.challenges.iter().enumerate() {
            if c.active && c.admin_id == admin_id {
                target_idx = Some(i);
                break;
            }
            if !c.active && target_idx.is_none() {
                target_idx = Some(i);
            }
        }
        let idx = target_idx.unwrap_or(0);
        if let Some(slot) = self.challenges.get_mut(idx) {
            slot.active = true;
            slot.admin_id = admin_id;
            slot.nonce = nonce;
            slot.issued_at_ms = now_ms;
            Ok(nonce)
        } else {
            Err(AdminError::TableFull)
        }
    }

    fn consume_challenge(
        &mut self,
        admin_id: [u8; 8],
        presented: &[u8; 16],
        now_ms: u64,
    ) -> Result<(), AdminError> {
        for slot in &mut self.challenges {
            if slot.active && slot.admin_id == admin_id {
                let not_expired = now_ms >= slot.issued_at_ms
                    && now_ms.saturating_sub(slot.issued_at_ms) <= ADMIN_CHALLENGE_TTL_MS;
                let nonce_ok = slot.nonce.ct_eq(presented).unwrap_u8() == 1;
                // Unconditionally consume (1-use) so replay or brute-force is impossible.
                slot.clear();
                return if not_expired && nonce_ok {
                    Ok(())
                } else {
                    Err(AdminError::InvalidChallenge)
                };
            }
        }
        Err(AdminError::InvalidChallenge)
    }
}
