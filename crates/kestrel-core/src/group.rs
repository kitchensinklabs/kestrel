// SPDX-License-Identifier: Apache-2.0 OR MIT

//! RFC-0003 §5 authenticated group channels:
//! - Mode A: Ed25519-Signed Sender Keys (mitigates Adversary A3 intra-group spoofing)
//! - Mode B: Per-sender HKDF symmetric group key (opt-in for trusted closed teams)

use ed25519_dalek::{Signature, VerifyingKey};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::cbor::{validate_deterministic_cbor, CborReader, CborWriter};
use crate::crypto::{
    aead_decrypt, aead_encrypt_in_place, derive_group_tag, hkdf_expand_32, CryptoError, KeyStore,
    NodeIdentity, APP_PORT_ADMIN, APP_PORT_GATEWAY_CONTROL, APP_PORT_GATEWAY_ENVELOPE,
    APP_PORT_SENDER_KEY_DIST, APP_PORT_SOS_GROUP_NOTICE, BLE_FIRST_RELAY_MARK_TTL_SECS,
};
use crate::noise::build_nonce;
use crate::open::derive_open_src_id;
use crate::wire::{
    immutable_header_slice, FrameHeader, FrameType, AEAD_TAG_LEN, HEADER_LEN, LORA_MAX_FRAME_LEN,
};

const DOMAIN_GROUP_DATA: u16 = 0x0002;
const DIR_GROUP_OR_LINK: u16 = 0x0000;

/// Maximum bounded forward sender-chain ratchet lookahead on packet loss (`RFC-0003 §5`, `KA-35`, `KC-53`).
///
/// Only evaluated *after* strict Ed25519 signature verification succeeds in Mode A,
/// preventing unauthenticated CPU exhaustion while allowing seamless recovery across
/// larger write-ahead persistence strides (saving flash endurance on 10k-cycle NVMC).
pub const MAX_SENDER_RATCHET_SKIP: usize = 128;
/// Maximum cached skipped Mode A chain keys for out-of-order group delivery (`KA-10`).
pub const MAX_GROUP_SKIPPED_KEYS: usize = 8;
/// Maximum forward epoch jumps permitted on RX when one-way ratcheting `epoch_root` (`KA-10`).
/// Evaluated strictly after Ed25519 signature verification (`vk.verify_strict`) over the
/// immutable header, so untrusted frames never reach this loop while honest nodes survive
/// hundreds of silent brown-out reboots without needing a fresh SKD.
pub const MAX_EPOCH_RATCHET_JUMP: u16 = 512;

/// Group authentication mode (`RFC-0003 §5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupMode {
    /// Mode A (Default): Per-sender chain key + Ed25519 signature over ciphertext + AAD.
    SignedSenderKeys,
    /// Mode B (Opt-in): Per-sender `HKDF(group_secret, group_id || src_id)` without signature.
    SymmetricGroup,
}

#[derive(Clone, Copy, Zeroize)]
struct SenderChain {
    used: bool,
    #[zeroize(skip)]
    sender_id: [u8; 8],
    #[zeroize(skip)]
    sender_epoch: u16,
    chain_key: [u8; 32],
    /// One-way forward-ratcheted epoch root (`root_{e+1} = HKDF(root_e, "kestrel-v1-grp-epoch-root")`)
    /// so sender/receiver reboots resynchronize without breaking past-epoch forward secrecy (`KA-10`).
    epoch_root: [u8; 32],
}

impl SenderChain {
    const fn empty() -> Self {
        Self {
            used: false,
            sender_id: [0u8; 8],
            sender_epoch: 0,
            chain_key: [0u8; 32],
            epoch_root: [0u8; 32],
        }
    }
}

#[derive(Clone, Copy, Zeroize)]
struct SkippedGroupKey {
    used: bool,
    #[zeroize(skip)]
    sender_id: [u8; 8],
    #[zeroize(skip)]
    epoch: u16,
    chain_key: [u8; 32],
}

impl SkippedGroupKey {
    const fn empty() -> Self {
        Self {
            used: false,
            sender_id: [0u8; 8],
            epoch: 0,
            chain_key: [0u8; 32],
        }
    }
}

/// One-way epoch root ratchet (`KA-10`, `KC-59`):
/// `next_root` ALWAYS stores `R_{E+1}` (the root for the NEXT boot epoch, never the current
/// boot's `R_E`), so neither `SenderKeyDist` nor `groups.bin` at rest can ever re-derive the
/// first chain key of the current boot!
///
/// Advancing `steps >= 1` boots applies `steps - 1` root hops to reach `R_{E+steps}`, derives
/// `ck = HKDF(R_{E+steps}, "kestrel-v1-grp-epoch-chain")`, and returns `(R_{E+steps+1}, ck)`.
fn advance_epoch_root_one_way(mut next_root: [u8; 32], steps: u16) -> ([u8; 32], [u8; 32]) {
    debug_assert!(steps >= 1);
    for _ in 1..steps {
        next_root = hkdf_expand_32(&next_root, &[b"kestrel-v1-grp-epoch-root"]);
    }
    let ck = hkdf_expand_32(&next_root, &[b"kestrel-v1-grp-epoch-chain"]);
    let future_next_root = hkdf_expand_32(&next_root, &[b"kestrel-v1-grp-epoch-root"]);
    next_root.zeroize();
    (future_next_root, ck)
}

/// Derive the initial `next_epoch_root` (`R_{E+1}`) from a fresh chain key (`KC-59`, `KA-10`).
pub(crate) fn derive_initial_next_epoch_root(chain_key: &[u8; 32]) -> [u8; 32] {
    let mut cur = hkdf_expand_32(chain_key, &[b"kestrel-v1-grp-epoch-init"]);
    let next = hkdf_expand_32(&cur, &[b"kestrel-v1-grp-epoch-root"]);
    cur.zeroize();
    next
}

fn build_group_aad(frame: &[u8], group_id: &[u8; 32]) -> Result<[u8; 14 + 20 + 32], CryptoError> {
    let imm = immutable_header_slice(frame).map_err(|_| CryptoError::TruncatedFrame)?;
    let mut out = [0u8; 66];
    out[0..14].copy_from_slice(b"kestrel-v1-grp");
    out[14..34].copy_from_slice(imm);
    out[34..66].copy_from_slice(group_id);
    Ok(out)
}

fn check_group_allowed_port(mode: GroupMode, cbor_payload: &[u8]) -> Result<(), CryptoError> {
    validate_deterministic_cbor(cbor_payload).map_err(|_| CryptoError::InvalidMetadata)?;
    // Validate top-level is a non-empty map starting with key 0 (`app_port`)
    let Some(&head) = cbor_payload.first() else {
        return Err(CryptoError::InvalidMetadata);
    };
    if (head >> 5) != 5 {
        return Err(CryptoError::InvalidMetadata);
    }
    let ai = head & 0x1F;
    if ai == 0 {
        // Security (KST-26): reject empty CBOR map (`0xA0`); group payloads MUST carry key 0 (`app_port`).
        return Err(CryptoError::InvalidMetadata);
    }
    let map_hdr_len = match ai {
        1..=23 => 1,
        24 => 2,
        25 => 3,
        _ => return Err(CryptoError::InvalidMetadata),
    };
    let rest = cbor_payload
        .get(map_hdr_len..)
        .ok_or(CryptoError::InvalidMetadata)?;
    let mut r = CborReader::new(rest);
    let k0 = r.read_uint().map_err(|_| CryptoError::InvalidMetadata)?;
    if k0 != 0 {
        return Err(CryptoError::InvalidMetadata);
    }
    let port = r.read_uint().map_err(|_| CryptoError::InvalidMetadata)?;
    if port == APP_PORT_ADMIN
        || port == APP_PORT_SENDER_KEY_DIST
        || port == APP_PORT_GATEWAY_CONTROL
        || (mode == GroupMode::SymmetricGroup
            && (port == APP_PORT_GATEWAY_ENVELOPE || port == APP_PORT_SOS_GROUP_NOTICE))
    {
        return Err(CryptoError::DmOnlyPortForbiddenInGroup);
    }
    Ok(())
}

/// Maximum encoded length of a `SenderKeyDist` (`app_port = 3`) Deterministic CBOR payload
/// (accommodates optional key `5: epoch_root` for mid-chain reboot synchronization, `KC-05`).
pub const MAX_SENDER_KEY_DIST_CBOR_LEN: usize = 140;

/// Maximum encoded length of a `SosGroupNotice` (`app_port = 8`) Deterministic CBOR payload.
pub const MAX_SOS_GROUP_NOTICE_CBOR_LEN: usize = 112;

/// Default incident-bound group-notice hold expiry (`6 h` = `21_600 s`, renewed by heartbeats).
pub const DEFAULT_SOS_GROUP_NOTICE_EXPIRY_SECS: u32 = 21_600;

/// Maximum permitted `expiry_secs` accepted on receive (`24 h`, prevents unbounded hold pinning).
pub const MAX_SOS_GROUP_NOTICE_EXPIRY_SECS: u32 = 86_400;

/// Kind of R-07 Mode A group SOS control frame (`app_port = 8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SosGroupNoticeKind {
    /// Initial departure notice sent on home before retuning to rendezvous (`M13`).
    Notice = 0,
    /// Periodic "still in SOS" heartbeat renewing expiry & GNSS fix (`3 min`, `15 min`, `30 min`).
    Heartbeat = 1,
    /// Signed all-clear stand-down on deliberate cancel (`§3.4`, `§4` needs 2 & 3).
    StandDown = 2,
}

impl SosGroupNoticeKind {
    const fn from_u64(v: u64) -> Option<Self> {
        match v {
            0 => Some(Self::Notice),
            1 => Some(Self::Heartbeat),
            2 => Some(Self::StandDown),
            _ => None,
        }
    }
}

/// R-07 v2.1–v2.3 Mode A group-only SOS notice / heartbeat / stand-down payload (`app_port = 8`).
///
/// Carried strictly inside an Ed25519-signed Mode A `GROUP_DATA` frame (`check_group_allowed_port`
/// rejects `app_port = 8` in Mode B `SymmetricGroup` — M2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SosGroupNotice {
    /// Notice, Heartbeat, or StandDown.
    pub kind: SosGroupNoticeKind,
    /// Victim's active/closed 64-bit SOS `incident_id` (M3 / §4 need 3).
    pub incident_id: [u8; 8],
    /// Victim's 32-byte open Ed25519 public key (`open_pub`, M3 binding).
    pub open_pub: [u8; 32],
    /// Monotonic per-incident notice/heartbeat/stand-down sequence number.
    pub seq: u16,
    /// Elapsed seconds since SOS activation at send time.
    pub secs_since_activation: u32,
    /// Incident-bound hold expiry in seconds (default `21_600` = 6 h; `1..=86_400`).
    pub expiry_secs: u32,
    /// `true` iff sender's home preset differs from its rendezvous preset (e.g. `EU868_G1`),
    /// telling group members whether off-home R4 listen and §5.5 heartbeat-hold apply (`v2.3 §1`).
    pub off_home: bool,
    /// Optional last known WGS84 position `(lat_e7, lon_e7)` matching the DISTRESS fix.
    pub position: Option<(i32, i32)>,
}

impl SosGroupNotice {
    /// Derive the victim's 64-bit self-certifying `open_src_id` from `self.open_pub`.
    pub fn open_src_id(&self) -> Result<[u8; 8], CryptoError> {
        derive_open_src_id(&self.open_pub)
    }

    /// Encode as a strict Deterministic CBOR map (`app_port = 8`).
    pub fn encode_cbor(&self, out: &mut [u8]) -> Result<usize, CryptoError> {
        if self.incident_id == [0u8; 8]
            || self.expiry_secs == 0
            || self.expiry_secs > MAX_SOS_GROUP_NOTICE_EXPIRY_SECS
        {
            return Err(CryptoError::InvalidMetadata);
        }
        let _ = derive_open_src_id(&self.open_pub)?;
        if let Some((lat_e7, lon_e7)) = self.position {
            if !(-900_000_000..=900_000_000).contains(&lat_e7)
                || !(-1_800_000_000..=1_800_000_000).contains(&lon_e7)
            {
                return Err(CryptoError::InvalidMetadata);
            }
        }
        let mut w = CborWriter::new(out);
        let pairs = if self.position.is_some() { 10 } else { 8 };
        w.write_map_header(pairs)
            .map_err(|_| CryptoError::FrameTooLarge)?;
        w.write_uint(0).map_err(|_| CryptoError::FrameTooLarge)?;
        w.write_uint(APP_PORT_SOS_GROUP_NOTICE)
            .map_err(|_| CryptoError::FrameTooLarge)?;
        w.write_uint(1).map_err(|_| CryptoError::FrameTooLarge)?;
        w.write_uint(u64::from(self.kind as u8))
            .map_err(|_| CryptoError::FrameTooLarge)?;
        w.write_uint(2).map_err(|_| CryptoError::FrameTooLarge)?;
        w.write_bstr(&self.incident_id)
            .map_err(|_| CryptoError::FrameTooLarge)?;
        w.write_uint(3).map_err(|_| CryptoError::FrameTooLarge)?;
        w.write_bstr(&self.open_pub)
            .map_err(|_| CryptoError::FrameTooLarge)?;
        w.write_uint(4).map_err(|_| CryptoError::FrameTooLarge)?;
        w.write_uint(u64::from(self.seq))
            .map_err(|_| CryptoError::FrameTooLarge)?;
        w.write_uint(5).map_err(|_| CryptoError::FrameTooLarge)?;
        w.write_uint(u64::from(self.secs_since_activation))
            .map_err(|_| CryptoError::FrameTooLarge)?;
        w.write_uint(6).map_err(|_| CryptoError::FrameTooLarge)?;
        w.write_uint(u64::from(self.expiry_secs))
            .map_err(|_| CryptoError::FrameTooLarge)?;
        w.write_uint(7).map_err(|_| CryptoError::FrameTooLarge)?;
        w.write_uint(u64::from(self.off_home))
            .map_err(|_| CryptoError::FrameTooLarge)?;
        if let Some((lat_e7, lon_e7)) = self.position {
            w.write_uint(8).map_err(|_| CryptoError::FrameTooLarge)?;
            w.write_int(i64::from(lat_e7))
                .map_err(|_| CryptoError::FrameTooLarge)?;
            w.write_uint(9).map_err(|_| CryptoError::FrameTooLarge)?;
            w.write_int(i64::from(lon_e7))
                .map_err(|_| CryptoError::FrameTooLarge)?;
        }
        Ok(w.len())
    }

    /// Strictly decode and validate a Deterministic CBOR `SosGroupNotice` (`app_port = 8`).
    pub fn decode_cbor(cbor: &[u8]) -> Result<Self, CryptoError> {
        validate_deterministic_cbor(cbor).map_err(|_| CryptoError::InvalidMetadata)?;
        let has_pos = match cbor.first().copied() {
            Some(0xA8) => false,
            Some(0xAA) => true,
            _ => return Err(CryptoError::InvalidMetadata),
        };
        let rest = cbor.get(1..).ok_or(CryptoError::InvalidMetadata)?;
        let mut r = CborReader::new(rest);

        if r.read_uint().map_err(|_| CryptoError::InvalidMetadata)? != 0
            || r.read_uint().map_err(|_| CryptoError::InvalidMetadata)? != APP_PORT_SOS_GROUP_NOTICE
        {
            return Err(CryptoError::InvalidMetadata);
        }
        if r.read_uint().map_err(|_| CryptoError::InvalidMetadata)? != 1 {
            return Err(CryptoError::InvalidMetadata);
        }
        let kind =
            SosGroupNoticeKind::from_u64(r.read_uint().map_err(|_| CryptoError::InvalidMetadata)?)
                .ok_or(CryptoError::InvalidMetadata)?;

        if r.read_uint().map_err(|_| CryptoError::InvalidMetadata)? != 2 {
            return Err(CryptoError::InvalidMetadata);
        }
        let inc_s = r.read_bytes().map_err(|_| CryptoError::InvalidMetadata)?;
        if inc_s.len() != 8 {
            return Err(CryptoError::InvalidMetadata);
        }
        let mut incident_id = [0u8; 8];
        incident_id.copy_from_slice(inc_s);
        if incident_id == [0u8; 8] {
            return Err(CryptoError::InvalidMetadata);
        }

        if r.read_uint().map_err(|_| CryptoError::InvalidMetadata)? != 3 {
            return Err(CryptoError::InvalidMetadata);
        }
        let pub_s = r.read_bytes().map_err(|_| CryptoError::InvalidMetadata)?;
        if pub_s.len() != 32 {
            return Err(CryptoError::InvalidMetadata);
        }
        let mut open_pub = [0u8; 32];
        open_pub.copy_from_slice(pub_s);
        let _ = derive_open_src_id(&open_pub)?;

        if r.read_uint().map_err(|_| CryptoError::InvalidMetadata)? != 4 {
            return Err(CryptoError::InvalidMetadata);
        }
        let seq = u16::try_from(r.read_uint().map_err(|_| CryptoError::InvalidMetadata)?)
            .map_err(|_| CryptoError::InvalidMetadata)?;

        if r.read_uint().map_err(|_| CryptoError::InvalidMetadata)? != 5 {
            return Err(CryptoError::InvalidMetadata);
        }
        let secs_since_activation =
            u32::try_from(r.read_uint().map_err(|_| CryptoError::InvalidMetadata)?)
                .map_err(|_| CryptoError::InvalidMetadata)?;

        if r.read_uint().map_err(|_| CryptoError::InvalidMetadata)? != 6 {
            return Err(CryptoError::InvalidMetadata);
        }
        let expiry_secs = u32::try_from(r.read_uint().map_err(|_| CryptoError::InvalidMetadata)?)
            .map_err(|_| CryptoError::InvalidMetadata)?;
        if expiry_secs == 0 || expiry_secs > MAX_SOS_GROUP_NOTICE_EXPIRY_SECS {
            return Err(CryptoError::InvalidMetadata);
        }

        if r.read_uint().map_err(|_| CryptoError::InvalidMetadata)? != 7 {
            return Err(CryptoError::InvalidMetadata);
        }
        let off_home = match r.read_uint().map_err(|_| CryptoError::InvalidMetadata)? {
            0 => false,
            1 => true,
            _ => return Err(CryptoError::InvalidMetadata),
        };

        let position = if has_pos {
            if r.read_uint().map_err(|_| CryptoError::InvalidMetadata)? != 8 {
                return Err(CryptoError::InvalidMetadata);
            }
            let lat_e7 = i32::try_from(r.read_int().map_err(|_| CryptoError::InvalidMetadata)?)
                .map_err(|_| CryptoError::InvalidMetadata)?;
            if r.read_uint().map_err(|_| CryptoError::InvalidMetadata)? != 9 {
                return Err(CryptoError::InvalidMetadata);
            }
            let lon_e7 = i32::try_from(r.read_int().map_err(|_| CryptoError::InvalidMetadata)?)
                .map_err(|_| CryptoError::InvalidMetadata)?;
            if !(-900_000_000..=900_000_000).contains(&lat_e7)
                || !(-1_800_000_000..=1_800_000_000).contains(&lon_e7)
            {
                return Err(CryptoError::InvalidMetadata);
            }
            Some((lat_e7, lon_e7))
        } else {
            None
        };

        r.finish().map_err(|_| CryptoError::InvalidMetadata)?;
        Ok(Self {
            kind,
            incident_id,
            open_pub,
            seq,
            secs_since_activation,
            expiry_secs,
            off_home,
            position,
        })
    }
}

/// RFC-0003 §5.1 Mode A Sender Key Distribution payload (`app_port = 3`, DM-only).
///
/// Carried strictly inside an authenticated, forward-secret `DM_DATA` frame —
/// never permitted inside `GROUP_DATA` (`check_group_allowed_port` rejects `app_port = 3`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SenderKeyDist {
    /// 256-bit group identifier.
    #[zeroize(skip)]
    pub group_id: [u8; 32],
    /// Sender's monotonic boot epoch when this chain key was generated (`>= 1`).
    #[zeroize(skip)]
    pub sender_epoch: u16,
    /// 256-bit Mode A sender chain key at the sender's current ratchet position.
    pub chain_key: [u8; 32],
    /// Current sender chain sequence number.
    #[zeroize(skip)]
    pub chain_seq: u32,
    /// Optional 256-bit one-way `epoch_root` for `sender_epoch` (`KC-05`) so mid-chain
    /// distribution stays synchronized across future sender reboots.
    pub epoch_root: Option<[u8; 32]>,
}

impl SenderKeyDist {
    /// Encode as RFC-0002 §4 Deterministic CBOR (`{0..=4}` or `{0..=5}` with `epoch_root`).
    pub fn encode_cbor(&self, out: &mut [u8]) -> Result<usize, CryptoError> {
        if self.sender_epoch == 0 || self.chain_key.iter().all(|&b| b == 0) {
            return Err(CryptoError::InvalidMetadata);
        }
        if let Some(root) = self.epoch_root {
            if root.iter().all(|&b| b == 0) {
                return Err(CryptoError::InvalidMetadata);
            }
        }
        let mut w = CborWriter::new(out);
        let pair_count = if self.epoch_root.is_some() { 6 } else { 5 };
        w.write_map_header(pair_count)
            .map_err(|_| CryptoError::FrameTooLarge)?;
        w.write_uint(0).map_err(|_| CryptoError::FrameTooLarge)?;
        w.write_uint(APP_PORT_SENDER_KEY_DIST)
            .map_err(|_| CryptoError::FrameTooLarge)?;
        w.write_uint(1).map_err(|_| CryptoError::FrameTooLarge)?;
        w.write_bstr(&self.group_id)
            .map_err(|_| CryptoError::FrameTooLarge)?;
        w.write_uint(2).map_err(|_| CryptoError::FrameTooLarge)?;
        w.write_uint(u64::from(self.sender_epoch))
            .map_err(|_| CryptoError::FrameTooLarge)?;
        w.write_uint(3).map_err(|_| CryptoError::FrameTooLarge)?;
        w.write_bstr(&self.chain_key)
            .map_err(|_| CryptoError::FrameTooLarge)?;
        w.write_uint(4).map_err(|_| CryptoError::FrameTooLarge)?;
        w.write_uint(u64::from(self.chain_seq))
            .map_err(|_| CryptoError::FrameTooLarge)?;
        if let Some(root) = self.epoch_root {
            w.write_uint(5).map_err(|_| CryptoError::FrameTooLarge)?;
            w.write_bstr(&root)
                .map_err(|_| CryptoError::FrameTooLarge)?;
        }
        Ok(w.len())
    }

    /// Decode and strictly validate a Deterministic CBOR `SenderKeyDist` payload (`app_port = 3`).
    pub fn decode_cbor(cbor: &[u8]) -> Result<Self, CryptoError> {
        validate_deterministic_cbor(cbor).map_err(|_| CryptoError::InvalidMetadata)?;
        let has_root = match cbor.first().copied() {
            Some(0xA5) => false,
            Some(0xA6) => true,
            _ => return Err(CryptoError::InvalidMetadata),
        };
        let rest = cbor.get(1..).ok_or(CryptoError::InvalidMetadata)?;
        let mut r = CborReader::new(rest);

        if r.read_uint().map_err(|_| CryptoError::InvalidMetadata)? != 0
            || r.read_uint().map_err(|_| CryptoError::InvalidMetadata)? != APP_PORT_SENDER_KEY_DIST
        {
            return Err(CryptoError::InvalidMetadata);
        }
        if r.read_uint().map_err(|_| CryptoError::InvalidMetadata)? != 1 {
            return Err(CryptoError::InvalidMetadata);
        }
        let gid_slice = r.read_bytes().map_err(|_| CryptoError::InvalidMetadata)?;
        if gid_slice.len() != 32 {
            return Err(CryptoError::InvalidMetadata);
        }
        let mut group_id = [0u8; 32];
        group_id.copy_from_slice(gid_slice);

        if r.read_uint().map_err(|_| CryptoError::InvalidMetadata)? != 2 {
            return Err(CryptoError::InvalidMetadata);
        }
        let ep_u64 = r.read_uint().map_err(|_| CryptoError::InvalidMetadata)?;
        let sender_epoch = u16::try_from(ep_u64).map_err(|_| CryptoError::InvalidMetadata)?;
        if sender_epoch == 0 {
            return Err(CryptoError::InvalidMetadata);
        }

        if r.read_uint().map_err(|_| CryptoError::InvalidMetadata)? != 3 {
            return Err(CryptoError::InvalidMetadata);
        }
        let ck_slice = r.read_bytes().map_err(|_| CryptoError::InvalidMetadata)?;
        if ck_slice.len() != 32 || ck_slice.iter().all(|&b| b == 0) {
            return Err(CryptoError::InvalidMetadata);
        }
        let mut chain_key = [0u8; 32];
        chain_key.copy_from_slice(ck_slice);

        if r.read_uint().map_err(|_| CryptoError::InvalidMetadata)? != 4 {
            return Err(CryptoError::InvalidMetadata);
        }
        let seq_u64 = r.read_uint().map_err(|_| CryptoError::InvalidMetadata)?;
        let chain_seq = u32::try_from(seq_u64).map_err(|_| CryptoError::InvalidMetadata)?;

        let epoch_root = if has_root {
            if r.read_uint().map_err(|_| CryptoError::InvalidMetadata)? != 5 {
                return Err(CryptoError::InvalidMetadata);
            }
            let rt_slice = r.read_bytes().map_err(|_| CryptoError::InvalidMetadata)?;
            if rt_slice.len() != 32 || rt_slice.iter().all(|&b| b == 0) {
                return Err(CryptoError::InvalidMetadata);
            }
            let mut root = [0u8; 32];
            root.copy_from_slice(rt_slice);
            Some(root)
        } else {
            None
        };

        r.finish().map_err(|_| CryptoError::InvalidMetadata)?;

        Ok(Self {
            group_id,
            sender_epoch,
            chain_key,
            chain_seq,
            epoch_root,
        })
    }
}

/// Maximum encoded length of a `SenderKeyReq` (`app_port = 3`, DM-only) Deterministic CBOR
/// recovery request (`{0: 3, 1: bstr(32)}`, 38 bytes exact).
pub const MAX_SENDER_KEY_REQ_CBOR_LEN: usize = 40;

/// Mode A Sender Key recovery request (`app_port = 3`, DM-only, `KC-98`, `KA-10`).
///
/// Sent strictly inside an authenticated, forward-secret `DM_DATA` frame by an allow-listed
/// group member whose local sender chain is missing or out of sync (for example after a receiver
/// power cycle inside an SKD throttle window or > 128 frames past its last `groups.bin` save).
/// Distinct on the wire from [`SenderKeyDist`] by map length (`0xA2` vs `0xA5`/`0xA6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SenderKeyReq {
    /// 256-bit group identifier for which the sender's current Mode A key is requested.
    pub group_id: [u8; 32],
}

impl SenderKeyReq {
    /// Encode as RFC-0002 §4 Deterministic CBOR (`{0: 3, 1: group_id}`).
    pub fn encode_cbor(&self, out: &mut [u8]) -> Result<usize, CryptoError> {
        let mut w = CborWriter::new(out);
        w.write_map_header(2)
            .map_err(|_| CryptoError::FrameTooLarge)?;
        w.write_uint(0).map_err(|_| CryptoError::FrameTooLarge)?;
        w.write_uint(APP_PORT_SENDER_KEY_DIST)
            .map_err(|_| CryptoError::FrameTooLarge)?;
        w.write_uint(1).map_err(|_| CryptoError::FrameTooLarge)?;
        w.write_bstr(&self.group_id)
            .map_err(|_| CryptoError::FrameTooLarge)?;
        Ok(w.len())
    }

    /// Decode and strictly validate a Deterministic CBOR `SenderKeyReq` payload (`app_port = 3`).
    pub fn decode_cbor(cbor: &[u8]) -> Result<Self, CryptoError> {
        validate_deterministic_cbor(cbor).map_err(|_| CryptoError::InvalidMetadata)?;
        if cbor.first().copied() != Some(0xA2) {
            return Err(CryptoError::InvalidMetadata);
        }
        let rest = cbor.get(1..).ok_or(CryptoError::InvalidMetadata)?;
        let mut r = CborReader::new(rest);
        if r.read_uint().map_err(|_| CryptoError::InvalidMetadata)? != 0
            || r.read_uint().map_err(|_| CryptoError::InvalidMetadata)? != APP_PORT_SENDER_KEY_DIST
        {
            return Err(CryptoError::InvalidMetadata);
        }
        if r.read_uint().map_err(|_| CryptoError::InvalidMetadata)? != 1 {
            return Err(CryptoError::InvalidMetadata);
        }
        let gid_slice = r.read_bytes().map_err(|_| CryptoError::InvalidMetadata)?;
        if gid_slice.len() != 32 {
            return Err(CryptoError::InvalidMetadata);
        }
        r.finish().map_err(|_| CryptoError::InvalidMetadata)?;
        let mut group_id = [0u8; 32];
        group_id.copy_from_slice(gid_slice);
        Ok(Self { group_id })
    }
}

/// Decrypted group payload result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecryptedGroupFrame {
    /// Decoded wire header.
    pub header: FrameHeader,
    /// Decrypted CBOR byte length written into caller's output buffer.
    pub plaintext_len: usize,
    /// `true` for Mode A (Ed25519-verified individual sender), `false` for Mode B.
    pub individually_signed: bool,
}

#[inline]
fn group_ble_mark_now_s(now_ms: u64) -> u32 {
    u32::try_from(now_ms / 1000)
        .unwrap_or(u32::MAX - 1)
        .saturating_add(1)
}

#[derive(Clone, Copy)]
struct SymReplaySlot {
    /// `last_epoch == 0` marks an unused slot (valid wire frames require `epoch >= 1`).
    ble_first_mask: u16,
    last_epoch: u16,
    ble_first_sec: u32,
    max_seq: u32,
    lru_tick: u32,
    sender_id: [u8; 8],
    bitmap: u64,
}

impl SymReplaySlot {
    const fn empty() -> Self {
        Self {
            ble_first_mask: 0,
            last_epoch: 0,
            ble_first_sec: 0,
            max_seq: 0,
            lru_tick: 0,
            sender_id: [0u8; 8],
            bitmap: 0,
        }
    }

    #[inline]
    const fn is_used(&self) -> bool {
        self.last_epoch != 0
    }
}

/// Fixed-size, zero-heap group channel state.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct GroupChannel<const MAX_MEMBERS: usize> {
    #[zeroize(skip)]
    group_id: [u8; 32],
    #[zeroize(skip)]
    group_tag: [u8; 4],
    #[zeroize(skip)]
    mode: GroupMode,
    group_secret: Option<[u8; 32]>,
    #[zeroize(skip)]
    allowed_members: [Option<[u8; 8]>; MAX_MEMBERS],
    /// Tracks whether each `allowed_members[i]` entry was explicitly authorized by the local
    /// owner (`allow_member`) vs automatically enrolled in `bench-dev` (`allow_member_auto`).
    /// Only owner-added members are eligible for group-slot session eviction (`KC-01`, `KC-97`).
    #[zeroize(skip)]
    owner_added: [bool; MAX_MEMBERS],
    chains: [SenderChain; MAX_MEMBERS],
    skipped_keys: [SkippedGroupKey; MAX_GROUP_SKIPPED_KEYS],
    #[zeroize(skip)]
    skipped_cursor: usize,
    #[zeroize(skip)]
    last_tx: Option<(u16, u32)>,
    /// Optional reserved-ahead TX ceiling persisted for Mode B (`KA-26`) so an epoch reset
    /// cannot reuse a keystream even if `save_groups` was only called before sends.
    #[zeroize(skip)]
    sym_tx_reserved: Option<(u16, u32)>,
    #[zeroize(skip)]
    sym_replay: [SymReplaySlot; MAX_MEMBERS],
    #[zeroize(skip)]
    sym_replay_tick: u32,
}

impl<const MAX_MEMBERS: usize> GroupChannel<MAX_MEMBERS> {
    /// Create a group channel with its derived `group_tag`.
    pub fn new(
        group_id: [u8; 32],
        mode: GroupMode,
        group_secret: Option<[u8; 32]>,
    ) -> Result<Self, CryptoError> {
        if mode == GroupMode::SymmetricGroup && group_secret.is_none() {
            return Err(CryptoError::InvalidKeyLength);
        }
        Ok(Self {
            group_id,
            group_tag: derive_group_tag(&group_id),
            mode,
            group_secret,
            allowed_members: [None; MAX_MEMBERS],
            owner_added: [false; MAX_MEMBERS],
            chains: [SenderChain::empty(); MAX_MEMBERS],
            skipped_keys: [SkippedGroupKey::empty(); MAX_GROUP_SKIPPED_KEYS],
            skipped_cursor: 0,
            last_tx: None,
            sym_tx_reserved: None,
            sym_replay: [SymReplaySlot::empty(); MAX_MEMBERS],
            sym_replay_tick: 0,
        })
    }

    /// Authorize `member_id` in this Mode A group's explicit owner allowlist (`KA-33`).
    pub fn allow_member(&mut self, member_id: [u8; 8]) -> Result<(), CryptoError> {
        self.allow_member_with_origin(member_id, true)
    }

    /// Automatically enroll `member_id` in a `bench-dev` auto-group without marking it as
    /// owner-added (`KC-01`, `KC-97`). If `member_id` is already owner-added, its owner flag is
    /// preserved.
    pub fn allow_member_auto(&mut self, member_id: [u8; 8]) -> Result<(), CryptoError> {
        self.allow_member_with_origin(member_id, false)
    }

    fn allow_member_with_origin(
        &mut self,
        member_id: [u8; 8],
        owner_added: bool,
    ) -> Result<(), CryptoError> {
        for (i, slot) in self.allowed_members.iter().enumerate() {
            if *slot == Some(member_id) {
                if owner_added {
                    if let Some(flag) = self.owner_added.get_mut(i) {
                        *flag = true;
                    }
                }
                return Ok(());
            }
        }
        for (i, slot) in self.allowed_members.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(member_id);
                if let Some(flag) = self.owner_added.get_mut(i) {
                    *flag = owner_added;
                }
                return Ok(());
            }
        }
        Err(CryptoError::MemberTableFull)
    }

    /// Clear `owner_added` flags for all entries except `keep_member` (used on `bench-dev` boot
    /// after loading `BENCH_GROUP_ID` from storage so auto-enrolled bench peers cannot evict
    /// protected owner DM sessions, `KC-01`).
    pub fn clear_auto_group_owner_flags(&mut self, keep_member: [u8; 8]) {
        for (i, slot) in self.allowed_members.iter().enumerate() {
            if let Some(flag) = self.owner_added.get_mut(i) {
                *flag = *slot == Some(keep_member);
            }
        }
    }

    /// Revoke `member_id` from the group allowlist, zeroizing its sender chain and skipped keys (`KA-33`).
    pub fn revoke_member(&mut self, member_id: [u8; 8]) {
        for (i, slot) in self.allowed_members.iter_mut().enumerate() {
            if *slot == Some(member_id) {
                *slot = None;
                if let Some(flag) = self.owner_added.get_mut(i) {
                    *flag = false;
                }
            }
        }
        for chain in &mut self.chains {
            if chain.used && chain.sender_id == member_id {
                chain.zeroize();
                *chain = SenderChain::empty();
            }
        }
        for sk in &mut self.skipped_keys {
            if sk.used && sk.sender_id == member_id {
                sk.zeroize();
                *sk = SkippedGroupKey::empty();
            }
        }
    }

    /// Returns `true` iff `member_id` is explicitly present in this group's allowlist (`KA-33`).
    #[must_use]
    pub fn is_member_allowed(&self, member_id: [u8; 8]) -> bool {
        self.allowed_members.contains(&Some(member_id))
    }

    /// Returns `true` iff `member_id` was explicitly authorized by the local owner (`allow_member`)
    /// rather than auto-enrolled in `bench-dev` (`allow_member_auto`).
    #[must_use]
    pub fn is_member_owner_added(&self, member_id: [u8; 8]) -> bool {
        self.allowed_members
            .iter()
            .zip(self.owner_added.iter())
            .any(|(slot, &owner)| *slot == Some(member_id) && owner)
    }

    /// Iterate over all explicitly authorized `member_id`s in this group.
    pub fn allowed_members_iter(&self) -> impl Iterator<Item = [u8; 8]> + '_ {
        self.allowed_members.iter().flatten().copied()
    }

    /// Return the highest `(epoch, seq)` transmitted on this group (for Mode B persistence, `KA-26`).
    #[must_use]
    pub const fn last_tx(&self) -> Option<(u16, u32)> {
        self.last_tx
    }

    /// Restore the persisted monotonic TX watermark (`KA-26`) so Mode B never reuses `(epoch, seq)`.
    pub fn restore_last_tx(&mut self, epoch: u16, seq: u32) {
        if epoch > 0 && seq > 0 {
            self.last_tx = Some((epoch, seq));
        }
    }

    /// Record a persisted reserved-ahead `(epoch, seq)` ceiling for Mode B (`KA-26`).
    pub fn set_sym_tx_reserved(&mut self, epoch: u16, seq: u32) {
        if epoch > 0 && seq > 0 {
            self.sym_tx_reserved = Some((epoch, seq));
        }
    }

    /// Iterate over persisted Mode B per-group replay entries `(sender_id, epoch, max_seq, bitmap)` (`KA-22`, `KC-18`).
    pub fn sym_replay_iter(&self) -> impl Iterator<Item = ([u8; 8], u16, u32, u64)> + '_ {
        self.sym_replay
            .iter()
            .filter(|s| s.is_used())
            .map(|s| (s.sender_id, s.last_epoch, s.max_seq, s.bitmap))
    }

    /// Restore a persisted Mode B per-group replay entry across receiver reboots (`KA-22`, `KC-18`).
    pub fn restore_sym_replay(
        &mut self,
        sender_id: [u8; 8],
        last_epoch: u16,
        max_seq: u32,
        bitmap: u64,
    ) {
        if last_epoch == 0 {
            return;
        }
        self.sym_replay_tick = self.sym_replay_tick.wrapping_add(1);
        let tick = self.sym_replay_tick;
        for slot in &mut self.sym_replay {
            if !slot.is_used() || slot.sender_id == sender_id {
                *slot = SymReplaySlot {
                    ble_first_mask: 0,
                    last_epoch,
                    ble_first_sec: 0,
                    max_seq,
                    lru_tick: tick,
                    sender_id,
                    bitmap,
                };
                return;
            }
        }
    }

    /// Inspect an installed sender chain's full `(sender_epoch, chain_key, epoch_root)` state (`KC-05`, `KC-16`).
    #[must_use]
    pub fn sender_chain_full(&self, sender_id: &[u8; 8]) -> Option<(u16, [u8; 32], [u8; 32])> {
        self.chains
            .iter()
            .find(|s| s.used && &s.sender_id == sender_id)
            .map(|s| (s.sender_epoch, s.chain_key, s.epoch_root))
    }

    /// Eagerly synchronize our OWN Mode A sender chain to `target_epoch` via the one-way
    /// epoch root ratchet (`KC-05`, `KA-10`). Local own-chain advancement has no untrusted remote
    /// DoS surface, so it advances across arbitrary reboot counts (e.g. > 64 idle brown-out boots)
    /// without bricking group TX!
    pub fn advance_sender_chain_to_epoch(
        &mut self,
        sender_id: [u8; 8],
        target_epoch: u16,
    ) -> Result<([u8; 32], [u8; 32]), CryptoError> {
        if target_epoch == 0 {
            return Err(CryptoError::InvalidMetadata);
        }
        let slot = self
            .find_chain_mut(sender_id)
            .ok_or(CryptoError::MissingSenderChain)?;
        if slot.sender_epoch == 0 {
            slot.sender_epoch = target_epoch;
        } else if target_epoch > slot.sender_epoch {
            let jump = target_epoch - slot.sender_epoch;
            let (nr, nck) = advance_epoch_root_one_way(slot.epoch_root, jump);
            slot.epoch_root = nr;
            slot.chain_key = nck;
            slot.sender_epoch = target_epoch;
        }
        Ok((slot.chain_key, slot.epoch_root))
    }

    /// Full 256-bit group identifier.
    #[must_use]
    pub const fn group_id(&self) -> &[u8; 32] {
        &self.group_id
    }

    /// Configured authentication mode (Mode A `SignedSenderKeys` or Mode B `SymmetricGroup`).
    #[must_use]
    pub const fn mode(&self) -> GroupMode {
        self.mode
    }

    /// 32-bit wire routing tag for this group.
    #[must_use]
    pub const fn group_tag(&self) -> &[u8; 4] {
        &self.group_tag
    }

    /// Optional 256-bit shared group secret (present for Mode B `SymmetricGroup`).
    #[must_use]
    pub const fn group_secret(&self) -> Option<&[u8; 32]> {
        self.group_secret.as_ref()
    }

    /// Iterate over all installed `(sender_id, chain_key)` pairs in this group.
    pub fn sender_chains_iter(&self) -> impl Iterator<Item = ([u8; 8], [u8; 32])> + '_ {
        self.chains
            .iter()
            .filter(|slot| slot.used)
            .map(|slot| (slot.sender_id, slot.chain_key))
    }

    /// Read a copy of an installed member's current 32-byte Sender Chain key.
    #[must_use]
    pub fn sender_chain(&self, sender_id: &[u8; 8]) -> Option<[u8; 32]> {
        self.chains
            .iter()
            .find(|slot| slot.used && slot.sender_id == *sender_id)
            .map(|slot| slot.chain_key)
    }

    /// Rotate a sender's chain key to a fresh high-entropy 32-byte secret (rejects all-zero key).
    pub fn rotate_sender_chain(
        &mut self,
        sender_id: [u8; 8],
        new_chain_key: [u8; 32],
    ) -> Result<(), CryptoError> {
        if new_chain_key.iter().all(|&b| b == 0) {
            return Err(CryptoError::InvalidKeyLength);
        }
        self.set_sender_chain(sender_id, new_chain_key)
    }

    /// Iterate over all installed `(sender_id, sender_epoch, chain_key, epoch_root)` tuples.
    pub fn sender_chains_full_iter(
        &self,
    ) -> impl Iterator<Item = ([u8; 8], u16, [u8; 32], [u8; 32])> + '_ {
        self.chains.iter().filter(|slot| slot.used).map(|slot| {
            (
                slot.sender_id,
                slot.sender_epoch,
                slot.chain_key,
                slot.epoch_root,
            )
        })
    }

    /// Install or update an authorized member's 32-byte Sender Chain key (`KA-33`).
    ///
    /// For Mode A (`SignedSenderKeys`), `sender_id` MUST already be authorized via
    /// [`Self::allow_member`] (otherwise returns [`CryptoError::UnauthorizedMember`]).
    pub fn set_sender_chain(
        &mut self,
        sender_id: [u8; 8],
        chain_key: [u8; 32],
    ) -> Result<(), CryptoError> {
        self.set_sender_chain_for_epoch(sender_id, 0, chain_key)
    }

    /// Install an authorized member's Sender Chain key bound to `sender_epoch` (`KA-10`, `KA-33`, `KC-59`).
    /// Stores `next_epoch_root = R_{E+1}` (never the current epoch's root) so current-boot
    /// messages remain forward-secret against late joiners and at-rest dumps.
    pub fn set_sender_chain_for_epoch(
        &mut self,
        sender_id: [u8; 8],
        sender_epoch: u16,
        chain_key: [u8; 32],
    ) -> Result<(), CryptoError> {
        let next_epoch_root = derive_initial_next_epoch_root(&chain_key);
        self.set_sender_chain_with_epoch(sender_id, sender_epoch, chain_key, next_epoch_root)
    }

    /// Bind an uninitialized (`sender_epoch == 0`) sender chain slot to `epoch` (`KA-10`).
    pub fn bind_sender_epoch(&mut self, sender_id: [u8; 8], epoch: u16) {
        if epoch == 0 {
            return;
        }
        if let Some(slot) = self.find_chain_mut(sender_id) {
            if slot.sender_epoch == 0 {
                slot.sender_epoch = epoch;
            }
        }
    }

    /// Install or restore an authorized member's sender chain together with its one-way
    /// epoch root (`KA-10`, `KA-33`).
    pub fn set_sender_chain_with_epoch(
        &mut self,
        sender_id: [u8; 8],
        sender_epoch: u16,
        chain_key: [u8; 32],
        epoch_root: [u8; 32],
    ) -> Result<(), CryptoError> {
        if self.mode == GroupMode::SignedSenderKeys && !self.is_member_allowed(sender_id) {
            return Err(CryptoError::UnauthorizedMember);
        }
        for slot in &mut self.chains {
            if slot.used && slot.sender_id == sender_id {
                slot.sender_epoch = sender_epoch;
                slot.chain_key = chain_key;
                slot.epoch_root = epoch_root;
                return Ok(());
            }
        }
        for slot in &mut self.chains {
            if !slot.used {
                *slot = SenderChain {
                    used: true,
                    sender_id,
                    sender_epoch,
                    chain_key,
                    epoch_root,
                };
                return Ok(());
            }
        }
        Err(CryptoError::MemberTableFull)
    }

    /// Check whether a Sender Chain key is installed for `sender_id`.
    #[must_use]
    pub fn has_sender_chain(&self, sender_id: [u8; 8]) -> bool {
        self.chains
            .iter()
            .any(|slot| slot.used && slot.sender_id == sender_id)
    }

    /// Return the installed `sender_epoch` for `sender_id`, if any.
    #[must_use]
    pub fn sender_chain_epoch(&self, sender_id: &[u8; 8]) -> Option<u16> {
        self.chains
            .iter()
            .find(|slot| slot.used && &slot.sender_id == sender_id)
            .map(|slot| slot.sender_epoch)
    }

    /// Return `true` iff `sender_id` already has an installed chain with the exact same
    /// `(target_epoch, target_root)` whose `chain_key` equals `target_ck` or reaches it within
    /// `max_steps` forward ratchet derivations (`KC-98`).
    ///
    /// Prevents a reciprocated or re-sent SKD after 1–32 missed group frames from burning
    /// repeat-save flash caps or discarding skipped-key reachability for in-flight frames,
    /// while still installing rotated keys (`target_root` changed), new epochs, or > `max_steps`
    /// catch-ups (`KA-10`).
    #[must_use]
    pub fn is_chain_reachable_within(
        &self,
        sender_id: &[u8; 8],
        target_epoch: u16,
        target_ck: &[u8; 32],
        target_root: &[u8; 32],
        max_steps: usize,
    ) -> bool {
        let Some(slot) = self
            .chains
            .iter()
            .find(|slot| slot.used && &slot.sender_id == sender_id)
        else {
            return false;
        };
        if slot.sender_epoch != target_epoch || slot.epoch_root != *target_root {
            return false;
        }
        if slot.chain_key == *target_ck {
            return true;
        }
        let mut ck = slot.chain_key;
        let mut matched = false;
        for _ in 0..max_steps {
            let next = hkdf_expand_32(&ck, &[b"kestrel-v1-grp-ck"]);
            ck.zeroize();
            ck = next;
            if ck == *target_ck {
                matched = true;
                break;
            }
        }
        ck.zeroize();
        matched
    }

    fn find_chain_mut(&mut self, sender_id: [u8; 8]) -> Option<&mut SenderChain> {
        self.chains
            .iter_mut()
            .find(|slot| slot.used && slot.sender_id == sender_id)
    }

    fn is_sym_replay(&self, sender_id: [u8; 8], epoch: u16, seq: u32) -> bool {
        for slot in &self.sym_replay {
            if !slot.is_used() || slot.sender_id != sender_id {
                continue;
            }
            if epoch < slot.last_epoch {
                return true;
            }
            if epoch > slot.last_epoch {
                return false;
            }
            if seq > slot.max_seq {
                return false;
            }
            let diff = slot.max_seq - seq;
            if diff >= 64 {
                return true;
            }
            return ((slot.bitmap >> diff) & 1) != 0;
        }
        false
    }

    fn record_sym_seen(&mut self, sender_id: [u8; 8], epoch: u16, seq: u32) {
        self.sym_replay_tick = self.sym_replay_tick.wrapping_add(1);
        let tick = self.sym_replay_tick;
        let mut free_idx: Option<usize> = None;
        let mut lru_idx: usize = 0;
        let mut lru_tick: u32 = u32::MAX;
        for (i, slot) in self.sym_replay.iter_mut().enumerate() {
            if slot.is_used() && slot.sender_id == sender_id {
                if epoch > slot.last_epoch {
                    slot.last_epoch = epoch;
                    slot.max_seq = seq;
                    slot.bitmap = 1;
                    slot.ble_first_mask = 0;
                    slot.ble_first_sec = 0;
                } else if epoch == slot.last_epoch {
                    if seq > slot.max_seq {
                        let shift = seq - slot.max_seq;
                        slot.bitmap = if shift >= 64 {
                            1
                        } else {
                            (slot.bitmap << shift) | 1
                        };
                        slot.ble_first_mask = if shift >= 16 {
                            slot.ble_first_sec = 0;
                            0
                        } else {
                            slot.ble_first_mask << shift
                        };
                        slot.max_seq = seq;
                    } else {
                        let diff = slot.max_seq - seq;
                        if diff < 64 {
                            slot.bitmap |= 1u64 << diff;
                        }
                    }
                }
                slot.lru_tick = tick;
                return;
            }
            if !slot.is_used() && free_idx.is_none() {
                free_idx = Some(i);
            }
            if slot.is_used() && slot.lru_tick < lru_tick {
                lru_tick = slot.lru_tick;
                lru_idx = i;
            }
        }
        let target = free_idx.unwrap_or(lru_idx);
        if let Some(dst) = self.sym_replay.get_mut(target) {
            *dst = SymReplaySlot {
                ble_first_mask: 0,
                last_epoch: epoch,
                ble_first_sec: 0,
                max_seq: seq,
                lru_tick: tick,
                sender_id,
                bitmap: 1,
            };
        }
    }

    /// Mark that Mode B frame `(sender_id, epoch, seq)` arrived over BLE first and owes one LoRa
    /// relay within [`BLE_FIRST_RELAY_MARK_TTL_SECS`] (60 s).
    pub fn mark_sym_ble_first_pending(
        &mut self,
        sender_id: [u8; 8],
        epoch: u16,
        seq: u32,
        now_ms: u64,
    ) {
        let cur_sec = group_ble_mark_now_s(now_ms);
        for slot in &mut self.sym_replay {
            if slot.is_used()
                && slot.sender_id == sender_id
                && slot.last_epoch == epoch
                && seq <= slot.max_seq
            {
                if slot.ble_first_sec != 0
                    && cur_sec.saturating_sub(slot.ble_first_sec) >= BLE_FIRST_RELAY_MARK_TTL_SECS
                {
                    slot.ble_first_mask = 0;
                }
                let diff = slot.max_seq - seq;
                if diff < 16 {
                    slot.ble_first_mask |= 1u16 << diff;
                    slot.ble_first_sec = cur_sec;
                }
                return;
            }
        }
    }

    /// Peek whether Mode B frame `(sender_id, epoch, seq)` has an unexpired BLE-first LoRa relay
    /// mark WITHOUT consuming it (so callers authenticate the LoRa frame BEFORE taking the mark).
    #[must_use]
    pub fn has_sym_ble_first_pending(
        &self,
        sender_id: [u8; 8],
        epoch: u16,
        seq: u32,
        now_ms: u64,
    ) -> bool {
        let cur_sec = group_ble_mark_now_s(now_ms);
        for slot in &self.sym_replay {
            if slot.is_used()
                && slot.sender_id == sender_id
                && slot.last_epoch == epoch
                && seq <= slot.max_seq
            {
                if slot.ble_first_sec == 0
                    || cur_sec.saturating_sub(slot.ble_first_sec) >= BLE_FIRST_RELAY_MARK_TTL_SECS
                {
                    return false;
                }
                let diff = slot.max_seq - seq;
                return diff < 16 && (slot.ble_first_mask & (1u16 << diff)) != 0;
            }
        }
        false
    }

    /// Consume the unexpired BLE-first LoRa relay mark for Mode B frame `(sender_id, epoch, seq)`.
    pub fn take_sym_ble_first_pending(
        &mut self,
        sender_id: [u8; 8],
        epoch: u16,
        seq: u32,
        now_ms: u64,
    ) -> bool {
        let cur_sec = group_ble_mark_now_s(now_ms);
        for slot in &mut self.sym_replay {
            if slot.is_used()
                && slot.sender_id == sender_id
                && slot.last_epoch == epoch
                && seq <= slot.max_seq
            {
                if slot.ble_first_sec == 0
                    || cur_sec.saturating_sub(slot.ble_first_sec) >= BLE_FIRST_RELAY_MARK_TTL_SECS
                {
                    slot.ble_first_mask = 0;
                    slot.ble_first_sec = 0;
                    return false;
                }
                let diff = slot.max_seq - seq;
                if diff < 16 {
                    let bit = 1u16 << diff;
                    if (slot.ble_first_mask & bit) != 0 {
                        slot.ble_first_mask &= !bit;
                        if slot.ble_first_mask == 0 {
                            slot.ble_first_sec = 0;
                        }
                        return true;
                    }
                }
                return false;
            }
        }
        false
    }

    /// Cryptographically verify a Mode A `GROUP_DATA` frame's Ed25519 signature + allowlist
    /// WITHOUT mutating any sender-chain, skipped-key, or replay state (`M3-FORGE`).
    #[must_use]
    pub fn verify_mode_a_signature_readonly<const P: usize, const O: usize>(
        &self,
        frame: &[u8],
        keystore: &KeyStore<P, O>,
    ) -> bool {
        if self.mode != GroupMode::SignedSenderKeys {
            return false;
        }
        let Ok(hdr) = FrameHeader::decode(frame, LORA_MAX_FRAME_LEN) else {
            return false;
        };
        if hdr.frame_type != FrameType::GroupData
            || hdr.dst_tag != self.group_tag
            || !self.is_member_allowed(hdr.src_id)
        {
            return false;
        }
        let Some(body) = frame.get(HEADER_LEN..) else {
            return false;
        };
        if body.len() < AEAD_TAG_LEN + 64 + 1 {
            return false;
        }
        let ct_end = body.len() - 64;
        let (Some(ct), Some(sig_slice)) = (body.get(..ct_end), body.get(ct_end..)) else {
            return false;
        };
        let Some(peer) = keystore.get(&hdr.src_id) else {
            return false;
        };
        let Ok(vk) = VerifyingKey::from_bytes(&peer.ed_pub) else {
            return false;
        };
        let mut sig_bytes = [0u8; 64];
        sig_bytes.copy_from_slice(sig_slice);
        let sig = Signature::from_bytes(&sig_bytes);
        let Ok(imm) = immutable_header_slice(frame) else {
            return false;
        };
        let mut sig_input = [0u8; 18 + 20 + 32 + 255];
        let sig_in_len = 18 + 20 + 32 + ct.len();
        if sig_in_len > sig_input.len() {
            return false;
        }
        if let Some(s) = sig_input.get_mut(0..18) {
            s.copy_from_slice(b"kestrel-v1-grp-sig");
        }
        if let Some(s) = sig_input.get_mut(18..38) {
            s.copy_from_slice(imm);
        }
        if let Some(s) = sig_input.get_mut(38..70) {
            s.copy_from_slice(&self.group_id);
        }
        if let Some(s) = sig_input.get_mut(70..sig_in_len) {
            s.copy_from_slice(ct);
        }
        sig_input
            .get(..sig_in_len)
            .is_some_and(|m| vk.verify_strict(m, &sig).is_ok())
    }

    /// Cryptographically verify a Mode B `GROUP_DATA` frame's ChaCha20-Poly1305 AEAD tag and
    /// allowed group port WITHOUT mutating `sym_replay` (`M3-FORGE`).
    #[must_use]
    pub fn verify_mode_b_auth_readonly(&self, frame: &[u8]) -> bool {
        if self.mode != GroupMode::SymmetricGroup {
            return false;
        }
        let Ok(hdr) = FrameHeader::decode(frame, LORA_MAX_FRAME_LEN) else {
            return false;
        };
        if hdr.frame_type != FrameType::GroupData || hdr.dst_tag != self.group_tag {
            return false;
        }
        let Some(secret) = self.group_secret else {
            return false;
        };
        let Ok(aad) = build_group_aad(frame, &self.group_id) else {
            return false;
        };
        let Some(body) = frame.get(HEADER_LEN..) else {
            return false;
        };
        let nonce = build_nonce(DOMAIN_GROUP_DATA, DIR_GROUP_OR_LINK, hdr.epoch, hdr.seq);
        let mut k_sender = hkdf_expand_32(
            &secret,
            &[b"kestrel-v1-symgrp", &self.group_id, &hdr.src_id],
        );
        let mut pt_scratch = [0u8; LORA_MAX_FRAME_LEN];
        let ok = match aead_decrypt(&k_sender, &nonce, &aad, body, &mut pt_scratch) {
            Ok(pt_len) => pt_scratch
                .get(..pt_len)
                .is_some_and(|pt| check_group_allowed_port(self.mode, pt).is_ok()),
            Err(_) => false,
        };
        k_sender.zeroize();
        pt_scratch.zeroize();
        ok
    }

    /// Encrypt (and in Mode A, Ed25519-sign) a `GROUP_DATA` frame into `out`.
    /// Enforces strictly monotonic `(epoch, seq)` across sends so Mode B (and
    /// Mode A) can never reuse a ChaCha20-Poly1305 `(key, nonce)` pair. Callers
    /// MUST persist and increment `epoch` across reboots before resetting `seq`.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn encrypt_group(
        &mut self,
        sender: &NodeIdentity,
        epoch: u16,
        seq: u32,
        cbor_payload: &[u8],
        hop_start: u8,
        ok_to_bridge: bool,
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        check_group_allowed_port(self.mode, cbor_payload)?;
        if let Some((last_ep, last_seq)) = self.last_tx {
            let strictly_newer = epoch > last_ep || (epoch == last_ep && seq > last_seq);
            if !strictly_newer {
                return Err(CryptoError::ReplayOrMissingSkippedKey);
            }
        }
        // KA-26: If a persisted Mode B reserved TX floor exists (set when loading `groups.bin`),
        // enforce strictly greater than the persisted floor (same as `last_tx`).
        if self.mode == GroupMode::SymmetricGroup {
            if let Some((res_ep, res_seq)) = self.sym_tx_reserved {
                let strictly_newer = epoch > res_ep || (epoch == res_ep && seq > res_seq);
                if !strictly_newer {
                    return Err(CryptoError::ReplayOrMissingSkippedKey);
                }
            }
        }

        let sig_overhead = if self.mode == GroupMode::SignedSenderKeys {
            64
        } else {
            0
        };
        let total = HEADER_LEN + cbor_payload.len() + AEAD_TAG_LEN + sig_overhead;
        if total > LORA_MAX_FRAME_LEN || total > out.len() {
            return Err(CryptoError::FrameTooLarge);
        }

        let hdr = FrameHeader {
            hop_limit: hop_start,
            transit_flags: 0,
            next_hop: 0,
            relay_id: 0,
            frame_type: FrameType::GroupData,
            hop_start,
            want_ack: false,
            ok_to_bridge,
            is_broadcast: true,
            qos_class: 1,
            src_id: *sender.node_id(),
            dst_tag: self.group_tag,
            epoch,
            seq,
        };
        hdr.encode(out).map_err(|_| CryptoError::FrameTooLarge)?;

        let aad = build_group_aad(out, &self.group_id)?;
        let nonce = build_nonce(DOMAIN_GROUP_DATA, DIR_GROUP_OR_LINK, epoch, seq);

        let (mut mk, mut next_state_opt) = match self.mode {
            GroupMode::SignedSenderKeys => {
                let slot = self
                    .find_chain_mut(*sender.node_id())
                    .ok_or(CryptoError::MissingSenderChain)?;
                // KA-10: One-way epoch root advancement on sender reboot (forward-secret across boots).
                // Own sender chain advances across arbitrary boot counts without 64-boot bricking.
                let (eff_epoch, eff_root, eff_ck) = if slot.sender_epoch == 0 {
                    (epoch, slot.epoch_root, slot.chain_key)
                } else if epoch > slot.sender_epoch {
                    let jump = epoch - slot.sender_epoch;
                    let (nr, nck) = advance_epoch_root_one_way(slot.epoch_root, jump);
                    (epoch, nr, nck)
                } else {
                    (slot.sender_epoch, slot.epoch_root, slot.chain_key)
                };
                let ep_le = epoch.to_le_bytes();
                let sq_le = seq.to_le_bytes();
                let key = hkdf_expand_32(&eff_ck, &[b"kestrel-v1-grp-mk", &ep_le, &sq_le]);
                let next_ck = hkdf_expand_32(&eff_ck, &[b"kestrel-v1-grp-ck"]);
                (key, Some((eff_epoch, eff_root, next_ck)))
            }
            GroupMode::SymmetricGroup => {
                let secret = self.group_secret.ok_or(CryptoError::InvalidKeyLength)?;
                let key = hkdf_expand_32(
                    &secret,
                    &[b"kestrel-v1-symgrp", &self.group_id, sender.node_id()],
                );
                (key, None)
            }
        };

        if let Some(pt_dst) = out.get_mut(HEADER_LEN..HEADER_LEN + cbor_payload.len()) {
            pt_dst.copy_from_slice(cbor_payload);
        }
        let ct_res = aead_encrypt_in_place(
            &mk,
            &nonce,
            &aad,
            out.get_mut(HEADER_LEN..)
                .ok_or(CryptoError::FrameTooLarge)?,
            cbor_payload.len(),
        );
        mk.zeroize();
        let ct_len = match ct_res {
            Ok(n) => n,
            Err(e) => {
                if let Some((_, ref mut r, ref mut ck)) = next_state_opt {
                    r.zeroize();
                    ck.zeroize();
                }
                return Err(e);
            }
        };

        let out_len = if self.mode == GroupMode::SignedSenderKeys {
            let imm = immutable_header_slice(out).map_err(|_| CryptoError::TruncatedFrame)?;
            let ct = out
                .get(HEADER_LEN..HEADER_LEN + ct_len)
                .ok_or(CryptoError::FrameTooLarge)?;
            let mut sig_input = [0u8; 18 + 20 + 32 + 255];
            let sig_in_len = 18 + 20 + 32 + ct.len();
            if sig_in_len > sig_input.len() {
                if let Some((_, ref mut r, ref mut ck)) = next_state_opt {
                    r.zeroize();
                    ck.zeroize();
                }
                return Err(CryptoError::FrameTooLarge);
            }
            if let Some(s) = sig_input.get_mut(0..18) {
                s.copy_from_slice(b"kestrel-v1-grp-sig");
            }
            if let Some(s) = sig_input.get_mut(18..38) {
                s.copy_from_slice(imm);
            }
            if let Some(s) = sig_input.get_mut(38..70) {
                s.copy_from_slice(&self.group_id);
            }
            if let Some(s) = sig_input.get_mut(70..sig_in_len) {
                s.copy_from_slice(ct);
            }
            let sig = sender.sign(
                sig_input
                    .get(..sig_in_len)
                    .ok_or(CryptoError::FrameTooLarge)?,
            );
            if let Some(dst) = out.get_mut(HEADER_LEN + ct_len..HEADER_LEN + ct_len + 64) {
                dst.copy_from_slice(&sig);
            }
            if let (Some(slot), Some((eff_ep, eff_root, next_ck))) =
                (self.find_chain_mut(*sender.node_id()), next_state_opt)
            {
                slot.sender_epoch = eff_ep;
                slot.epoch_root = eff_root;
                slot.chain_key = next_ck;
            }
            if let Some((_, ref mut r, ref mut ck)) = next_state_opt {
                r.zeroize();
                ck.zeroize();
            }
            HEADER_LEN + ct_len + 64
        } else {
            HEADER_LEN + ct_len
        };
        self.last_tx = Some((epoch, seq));
        Ok(out_len)
    }

    /// Decrypt and authenticate a `GROUP_DATA` frame into `pt_out` under the LoRa 255 B MTU.
    pub fn decrypt_group<const P: usize, const O: usize>(
        &mut self,
        frame: &[u8],
        keystore: &KeyStore<P, O>,
        pt_out: &mut [u8],
    ) -> Result<DecryptedGroupFrame, CryptoError> {
        self.decrypt_group_with_mtu(frame, keystore, LORA_MAX_FRAME_LEN, pt_out)
    }

    /// Decrypt and authenticate a `GROUP_DATA` frame up to `max_frame_len` bytes (`KA-32`).
    #[allow(clippy::too_many_lines)]
    pub fn decrypt_group_with_mtu<const P: usize, const O: usize>(
        &mut self,
        frame: &[u8],
        keystore: &KeyStore<P, O>,
        max_frame_len: usize,
        pt_out: &mut [u8],
    ) -> Result<DecryptedGroupFrame, CryptoError> {
        let hdr =
            FrameHeader::decode(frame, max_frame_len).map_err(|_| CryptoError::TruncatedFrame)?;
        if hdr.frame_type != FrameType::GroupData || hdr.dst_tag != self.group_tag {
            return Err(CryptoError::GroupMismatch);
        }

        let aad = build_group_aad(frame, &self.group_id)?;
        let nonce = build_nonce(DOMAIN_GROUP_DATA, DIR_GROUP_OR_LINK, hdr.epoch, hdr.seq);
        let body = frame.get(HEADER_LEN..).ok_or(CryptoError::TruncatedFrame)?;

        let (pt_len, individually_signed) = match self.mode {
            GroupMode::SignedSenderKeys => {
                if body.len() < AEAD_TAG_LEN + 64 + 1 {
                    return Err(CryptoError::TruncatedFrame);
                }
                let ct_end = body.len() - 64;
                let ct = body.get(..ct_end).ok_or(CryptoError::TruncatedFrame)?;
                let mut sig_bytes = [0u8; 64];
                sig_bytes.copy_from_slice(body.get(ct_end..).ok_or(CryptoError::TruncatedFrame)?);

                // Security (KA-33): enforce explicit per-group member allowlist.
                if !self.is_member_allowed(hdr.src_id) {
                    return Err(CryptoError::UnauthorizedMember);
                }
                let peer = keystore
                    .get(&hdr.src_id)
                    .ok_or(CryptoError::UnknownSenderIdentity)?;
                let vk = VerifyingKey::from_bytes(&peer.ed_pub)
                    .map_err(|_| CryptoError::InvalidSignature)?;
                let sig = Signature::from_bytes(&sig_bytes);

                let imm = immutable_header_slice(frame).map_err(|_| CryptoError::TruncatedFrame)?;
                let mut sig_input = [0u8; 18 + 20 + 32 + 255];
                let sig_in_len = 18 + 20 + 32 + ct.len();
                if sig_in_len > sig_input.len() {
                    return Err(CryptoError::FrameTooLarge);
                }
                if let Some(s) = sig_input.get_mut(0..18) {
                    s.copy_from_slice(b"kestrel-v1-grp-sig");
                }
                if let Some(s) = sig_input.get_mut(18..38) {
                    s.copy_from_slice(imm);
                }
                if let Some(s) = sig_input.get_mut(38..70) {
                    s.copy_from_slice(&self.group_id);
                }
                if let Some(s) = sig_input.get_mut(70..sig_in_len) {
                    s.copy_from_slice(ct);
                }
                vk.verify_strict(
                    sig_input
                        .get(..sig_in_len)
                        .ok_or(CryptoError::FrameTooLarge)?,
                    &sig,
                )
                .map_err(|_| CryptoError::InvalidSignature)?;

                let ep_le = hdr.epoch.to_le_bytes();
                let sq_le = hdr.seq.to_le_bytes();

                // KA-10: Check cached skipped chain keys first for out-of-order group delivery.
                let mut skipped_hit: Option<usize> = None;
                for i in 0..MAX_GROUP_SKIPPED_KEYS {
                    if let Some(sk) = self.skipped_keys.get(i) {
                        if sk.used && sk.sender_id == hdr.src_id && sk.epoch == hdr.epoch {
                            let mut mk = hkdf_expand_32(
                                &sk.chain_key,
                                &[b"kestrel-v1-grp-mk", &ep_le, &sq_le],
                            );
                            let dec = aead_decrypt(&mk, &nonce, &aad, ct, pt_out);
                            mk.zeroize();
                            if let Ok(n) = dec {
                                skipped_hit = Some(n);
                                if let Some(s_mut) = self.skipped_keys.get_mut(i) {
                                    s_mut.zeroize();
                                    *s_mut = SkippedGroupKey::empty();
                                }
                                break;
                            }
                        }
                    }
                }
                if let Some(n) = skipped_hit {
                    (n, true)
                } else {
                    let (cur_epoch, cur_root, cur_ck) = {
                        let slot = self
                            .find_chain_mut(hdr.src_id)
                            .ok_or(CryptoError::MissingSenderChain)?;
                        (slot.sender_epoch, slot.epoch_root, slot.chain_key)
                    };
                    // KA-10: One-way forward epoch root advancement when sender rebooted into a higher epoch.
                    let (cand_epoch, mut cand_root, mut candidate_ck) = if cur_epoch == 0 {
                        (hdr.epoch, cur_root, cur_ck)
                    } else if hdr.epoch > cur_epoch {
                        let jump = hdr.epoch - cur_epoch;
                        if jump > MAX_EPOCH_RATCHET_JUMP {
                            return Err(CryptoError::SkipLimitExceeded);
                        }
                        let (nr, nck) = advance_epoch_root_one_way(cur_root, jump);
                        (hdr.epoch, nr, nck)
                    } else if hdr.epoch == cur_epoch {
                        (cur_epoch, cur_root, cur_ck)
                    } else {
                        return Err(CryptoError::SkipLimitExceeded);
                    };

                    // Bounded forward ratchet recovery with skipped-key staging (`KA-10`, `KA-35`).
                    let mut staged = [[0u8; 32]; MAX_GROUP_SKIPPED_KEYS];
                    let mut staged_len = 0usize;
                    let mut decrypted_len = None;
                    let mut final_next_ck = [0u8; 32];
                    for step in 0..=MAX_SENDER_RATCHET_SKIP {
                        let mut mk =
                            hkdf_expand_32(&candidate_ck, &[b"kestrel-v1-grp-mk", &ep_le, &sq_le]);
                        let dec = aead_decrypt(&mk, &nonce, &aad, ct, pt_out);
                        mk.zeroize();
                        if let Ok(n) = dec {
                            final_next_ck = hkdf_expand_32(&candidate_ck, &[b"kestrel-v1-grp-ck"]);
                            decrypted_len = Some(n);
                            break;
                        }
                        if step < MAX_SENDER_RATCHET_SKIP {
                            if staged_len < MAX_GROUP_SKIPPED_KEYS {
                                if let Some(s) = staged.get_mut(staged_len) {
                                    *s = candidate_ck;
                                    staged_len += 1;
                                }
                            } else {
                                staged.copy_within(1.., 0);
                                if let Some(last) = staged.last_mut() {
                                    *last = candidate_ck;
                                }
                            }
                            candidate_ck = hkdf_expand_32(&candidate_ck, &[b"kestrel-v1-grp-ck"]);
                        }
                    }
                    candidate_ck.zeroize();
                    let Some(n) = decrypted_len else {
                        cand_root.zeroize();
                        for s in &mut staged {
                            s.zeroize();
                        }
                        return Err(CryptoError::SkipLimitExceeded);
                    };
                    // Commit advanced chain + one-way epoch root + staged skipped keys ONLY after AEAD verified!
                    if let Some(slot) = self.find_chain_mut(hdr.src_id) {
                        slot.sender_epoch = cand_epoch;
                        slot.epoch_root = cand_root;
                        slot.chain_key = final_next_ck;
                    }
                    cand_root.zeroize();
                    final_next_ck.zeroize();
                    for ck in staged.iter_mut().take(staged_len) {
                        let idx = self.skipped_cursor % MAX_GROUP_SKIPPED_KEYS;
                        if let Some(dst) = self.skipped_keys.get_mut(idx) {
                            dst.zeroize();
                            *dst = SkippedGroupKey {
                                used: true,
                                sender_id: hdr.src_id,
                                epoch: cand_epoch,
                                chain_key: *ck,
                            };
                            self.skipped_cursor = self.skipped_cursor.wrapping_add(1);
                        }
                        ck.zeroize();
                    }
                    (n, true)
                }
            }
            GroupMode::SymmetricGroup => {
                if self.is_sym_replay(hdr.src_id, hdr.epoch, hdr.seq) {
                    return Err(CryptoError::ReplayOrMissingSkippedKey);
                }
                let secret = self.group_secret.ok_or(CryptoError::InvalidKeyLength)?;
                let mut k_sender = hkdf_expand_32(
                    &secret,
                    &[b"kestrel-v1-symgrp", &self.group_id, &hdr.src_id],
                );
                let dec = aead_decrypt(&k_sender, &nonce, &aad, body, pt_out);
                k_sender.zeroize();
                (dec?, false)
            }
        };

        let pt_slice = pt_out.get(..pt_len).ok_or(CryptoError::TruncatedFrame)?;
        if let Err(e) = check_group_allowed_port(self.mode, pt_slice) {
            if let Some(w) = pt_out.get_mut(..pt_len) {
                w.zeroize();
            }
            return Err(e);
        }
        if self.mode == GroupMode::SymmetricGroup {
            self.record_sym_seen(hdr.src_id, hdr.epoch, hdr.seq);
        }
        Ok(DecryptedGroupFrame {
            header: hdr,
            plaintext_len: pt_len,
            individually_signed,
        })
    }
}
