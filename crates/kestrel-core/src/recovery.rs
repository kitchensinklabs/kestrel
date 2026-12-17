// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Zero-heap `#![no_std]` `#![forbid(unsafe_code)]` RFC-0005 §2.3–§2.4 companion
//! guarded-enrollment, multi-slot (`KCS1`), recovery anchor (`KRA1`), metadata (`KEM1`/`KCL1`),
//! canonical BIP-350 Bech32m (`KSRK1`), and public-only `trust_digest` codecs & cryptography.

use blake2::{Blake2s256, Digest};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::crypto::{blake2s_256_parts, is_low_order_x25519, CryptoError};

/// `KENC` filename for multi-slot companion bonds (`KCS1`).
pub const COMPANION_SLOTS_STORAGE_KEY: &str = "companion_slots.bin";
/// `KENC` filename for registered recovery anchor (`KRA1`).
pub const RECOVERY_ANCHOR_STORAGE_KEY: &str = "recovery_anchor.bin";
/// `KENC` filename for enrollment metadata (`KEM1`, `enrolled_before`).
pub const ENROLL_META_STORAGE_KEY: &str = "enroll_meta.bin";
/// `KENC` filename for standalone lock (`KCL1`, `companion_locked`).
pub const COMPANION_LOCK_STORAGE_KEY: &str = "companion_lock.bin";

/// Maximum concurrent bonded companion slots (`D4`, `N = 4`).
pub const MAX_COMPANION_SLOTS: usize = 4;
/// Maximum UTF-8 byte length for a companion slot label.
pub const MAX_SLOT_LABEL_LEN: usize = 16;
/// Header length for `KCS1` (`magic[4] || ver[1] || count[1]`).
pub const KCS1_HDR_LEN: usize = 6;
/// Per-slot binary length in `KCS1` (`slot_id[1] || flags[1] || created_epoch[4] || s_pub[32] || label_len[1] || label[16]`).
pub const KCS1_SLOT_LEN: usize = 55;
/// Maximum binary size of `companion_slots.bin` (`6 + 4 * 55 = 226 B`).
pub const KCS1_MAX_LEN: usize = KCS1_HDR_LEN + MAX_COMPANION_SLOTS * KCS1_SLOT_LEN;

/// Exact binary size of `recovery_anchor.bin` (`KRA1`: `4 + 1 + 1 + 1 + 4 + 32 = 43 B`).
pub const KRA1_LEN: usize = 43;
/// Anchor type `0x01`: Type-1 Ed25519 Paper / `.ksrb` Recovery Key.
pub const KRA_ANCHOR_TYPE_PAPER: u8 = 0x01;
/// `KRA1` flag bit 0: factory-provisioned initial anchor (`factory <=> epoch == 0`).
pub const KRA_FLAG_FACTORY: u8 = 0x01;

/// Exact binary size of `enroll_meta.bin` (`KEM1`: `4 + 1 + 1 = 6 B`).
pub const KEM1_LEN: usize = 6;
/// `KEM1` flag bit 0: radio has completed at least one `enroll_commit` (or migrated from legacy bond).
pub const KEM_FLAG_ENROLLED_BEFORE: u8 = 0x01;

/// Exact binary size of `companion_lock.bin` (`KCL1`: `4 + 1 = 5 B`).
pub const KCL1_LEN: usize = 5;

/// Canonical grouped uppercase length of a `KSRK1` paper recovery string
/// (`"KSRK1"` + 8 groups of `"-XXXX"` = `45` ASCII bytes).
pub const KSRK1_CANONICAL_LEN: usize = 45;

const KCS1_MAGIC: [u8; 4] = *b"KCS1";
const KRA1_MAGIC: [u8; 4] = *b"KRA1";
const KEM1_MAGIC: [u8; 4] = *b"KEM1";
const KCL1_MAGIC: [u8; 4] = *b"KCL1";

const RECOVERY_SEED_DOMAIN: &[u8] = b"kestrel-v1-recovery-anchor-ed25519-v1";
const RECOVERY_SET_POP_DOMAIN: &[u8] = b"kestrel-v1-recovery-set-v1";
const RECOVERY_CHAL_DOMAIN: &[u8] = b"kestrel-v1-companion-recover-v1";
const TRUST_DIGEST_DOMAIN: &[u8] = b"kestrel-v1-trust-digest-v1";

const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32M_CONST: u32 = 0x2bc8_30a3;
const KSRK_HRP: &[u8; 4] = b"ksrk";

/// Validate a printable ASCII companion slot label (0..=16 bytes, no control chars or spaces).
#[must_use]
pub fn is_valid_slot_label(label: &[u8]) -> bool {
    if label.len() > MAX_SLOT_LABEL_LEN {
        return false;
    }
    label.iter().all(|&b| (0x21..=0x7E).contains(&b))
}

/// One persisted bonded companion slot inside `KCS1` (`companion_slots.bin`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompanionSlot {
    /// Stable slot index (`0..=3`).
    pub slot_id: u8,
    /// Monotonic node boot epoch when this slot was created.
    pub created_epoch: u32,
    /// Companion client's static X25519 public key.
    pub s_pub: [u8; 32],
    /// Human-readable label length (`0..=16`).
    pub label_len: u8,
    /// UTF-8 printable ASCII label bytes, zero-padded past `label_len`.
    pub label: [u8; MAX_SLOT_LABEL_LEN],
}

impl CompanionSlot {
    /// Empty placeholder slot.
    pub const EMPTY: Self = Self {
        slot_id: 0,
        created_epoch: 0,
        s_pub: [0u8; 32],
        label_len: 0,
        label: [0u8; MAX_SLOT_LABEL_LEN],
    };

    /// Construct a validated companion slot.
    pub fn new(
        slot_id: u8,
        created_epoch: u32,
        s_pub: [u8; 32],
        label: &str,
    ) -> Result<Self, CryptoError> {
        if usize::from(slot_id) >= MAX_COMPANION_SLOTS {
            return Err(CryptoError::InvalidMetadata);
        }
        if is_low_order_x25519(&s_pub) {
            return Err(CryptoError::WeakX25519Key);
        }
        let lb = label.as_bytes();
        if !is_valid_slot_label(lb) {
            return Err(CryptoError::InvalidMetadata);
        }
        let mut label_buf = [0u8; MAX_SLOT_LABEL_LEN];
        if let Some(dst) = label_buf.get_mut(..lb.len()) {
            dst.copy_from_slice(lb);
        }
        Ok(Self {
            slot_id,
            created_epoch,
            s_pub,
            label_len: lb.len() as u8,
            label: label_buf,
        })
    }

    /// Validated label string slice.
    #[must_use]
    pub fn label_str(&self) -> &str {
        let len = usize::from(self.label_len).min(MAX_SLOT_LABEL_LEN);
        core::str::from_utf8(self.label.get(..len).unwrap_or(&[])).unwrap_or("")
    }
}

/// Multi-slot bonded companion table (`N = 4`, `KCS1` format).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompanionSlots {
    entries: [CompanionSlot; MAX_COMPANION_SLOTS],
    len: usize,
}

impl Default for CompanionSlots {
    fn default() -> Self {
        Self::new()
    }
}

impl CompanionSlots {
    /// Create an empty companion slot table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [CompanionSlot::EMPTY; MAX_COMPANION_SLOTS],
            len: 0,
        }
    }

    /// Number of bonded companion slots (`0..=4`).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// True when no companion slots are bonded.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Slice of active bonded slots.
    #[must_use]
    pub fn as_slice(&self) -> &[CompanionSlot] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Look up a slot by remote static X25519 public key in constant time.
    #[must_use]
    pub fn find_by_pub(&self, peer_pub: &[u8; 32]) -> Option<&CompanionSlot> {
        let mut found: Option<usize> = None;
        for (idx, slot) in self.as_slice().iter().enumerate() {
            if bool::from(slot.s_pub.ct_eq(peer_pub)) {
                found = Some(idx);
            }
        }
        found.and_then(|i| self.entries.get(i))
    }

    /// Look up a slot by its stable `slot_id` (`0..=3`).
    #[must_use]
    pub fn find_by_id(&self, slot_id: u8) -> Option<&CompanionSlot> {
        self.as_slice().iter().find(|s| s.slot_id == slot_id)
    }

    /// Allocate the lowest unused `slot_id` (`0..=3`), or `None` if full.
    #[must_use]
    pub fn next_free_slot_id(&self) -> Option<u8> {
        (0..4u8).find(|&cand| self.find_by_id(cand).is_none())
    }

    /// Insert a new companion slot (rejects full table, duplicate `slot_id`, or duplicate `s_pub`).
    pub fn insert(&mut self, slot: CompanionSlot) -> Result<(), CryptoError> {
        if self.len >= MAX_COMPANION_SLOTS {
            return Err(CryptoError::FrameTooLarge);
        }
        if usize::from(slot.slot_id) >= MAX_COMPANION_SLOTS || is_low_order_x25519(&slot.s_pub) {
            return Err(CryptoError::InvalidMetadata);
        }
        if self.find_by_id(slot.slot_id).is_some() || self.find_by_pub(&slot.s_pub).is_some() {
            return Err(CryptoError::InvalidMetadata);
        }
        if let Some(dst) = self.entries.get_mut(self.len) {
            *dst = slot;
            self.len += 1;
            Ok(())
        } else {
            Err(CryptoError::FrameTooLarge)
        }
    }

    /// Remove a slot by `slot_id`, preserving deterministic order. Returns the removed slot.
    pub fn remove_by_id(&mut self, slot_id: u8) -> Option<CompanionSlot> {
        let pos = self.as_slice().iter().position(|s| s.slot_id == slot_id)?;
        let removed = *self.entries.get(pos)?;
        let mut i = pos;
        while i + 1 < self.len {
            if let Some(next_val) = self.entries.get(i + 1).copied() {
                if let Some(dst) = self.entries.get_mut(i) {
                    *dst = next_val;
                }
            }
            i += 1;
        }
        self.len = self.len.saturating_sub(1);
        if let Some(tail) = self.entries.get_mut(self.len) {
            *tail = CompanionSlot::EMPTY;
        }
        Some(removed)
    }

    /// Clear all bonded slots in RAM.
    pub fn clear(&mut self) {
        self.entries = [CompanionSlot::EMPTY; MAX_COMPANION_SLOTS];
        self.len = 0;
    }

    /// Encode to canonical `KCS1` bytes into `out`.
    pub fn encode(&self, out: &mut [u8; KCS1_MAX_LEN]) -> usize {
        let count = self.len.min(MAX_COMPANION_SLOTS);
        if let Some(hdr) = out.get_mut(..4) {
            hdr.copy_from_slice(&KCS1_MAGIC);
        }
        if let Some(v) = out.get_mut(4) {
            *v = 1;
        }
        if let Some(c) = out.get_mut(5) {
            *c = count as u8;
        }
        let mut off = KCS1_HDR_LEN;
        for slot in self.as_slice().iter().take(count) {
            if let Some(chunk) = out.get_mut(off..off + KCS1_SLOT_LEN) {
                if let Some(b) = chunk.get_mut(0) {
                    *b = slot.slot_id;
                }
                if let Some(b) = chunk.get_mut(1) {
                    *b = 0;
                }
                if let Some(ep) = chunk.get_mut(2..6) {
                    ep.copy_from_slice(&slot.created_epoch.to_le_bytes());
                }
                if let Some(pk) = chunk.get_mut(6..38) {
                    pk.copy_from_slice(&slot.s_pub);
                }
                if let Some(ll) = chunk.get_mut(38) {
                    *ll = slot.label_len;
                }
                if let Some(lb) = chunk.get_mut(39..55) {
                    lb.copy_from_slice(&slot.label);
                }
            }
            off += KCS1_SLOT_LEN;
        }
        off
    }

    /// Strictly validate and decode `KCS1` bytes (two-pass fail-closed; rejects any corruption).
    pub fn decode(raw: &[u8]) -> Result<Self, CryptoError> {
        if raw.len() < KCS1_HDR_LEN {
            return Err(CryptoError::TruncatedFrame);
        }
        if raw.get(..4) != Some(KCS1_MAGIC.as_slice()) || raw.get(4) != Some(&1u8) {
            return Err(CryptoError::InvalidMetadata);
        }
        let count = usize::from(*raw.get(5).ok_or(CryptoError::TruncatedFrame)?);
        if count > MAX_COMPANION_SLOTS {
            return Err(CryptoError::InvalidMetadata);
        }
        let expected_len = KCS1_HDR_LEN + count * KCS1_SLOT_LEN;
        if raw.len() != expected_len {
            return Err(CryptoError::InvalidMetadata);
        }
        let mut parsed = Self::new();
        for i in 0..count {
            let off = KCS1_HDR_LEN + i * KCS1_SLOT_LEN;
            let chunk = raw
                .get(off..off + KCS1_SLOT_LEN)
                .ok_or(CryptoError::TruncatedFrame)?;
            let slot_id = *chunk.first().ok_or(CryptoError::TruncatedFrame)?;
            let flags = *chunk.get(1).ok_or(CryptoError::TruncatedFrame)?;
            if usize::from(slot_id) >= MAX_COMPANION_SLOTS || flags != 0 {
                return Err(CryptoError::InvalidMetadata);
            }
            let ep_bytes: [u8; 4] = chunk
                .get(2..6)
                .ok_or(CryptoError::TruncatedFrame)?
                .try_into()
                .map_err(|_| CryptoError::TruncatedFrame)?;
            let created_epoch = u32::from_le_bytes(ep_bytes);
            let s_pub: [u8; 32] = chunk
                .get(6..38)
                .ok_or(CryptoError::TruncatedFrame)?
                .try_into()
                .map_err(|_| CryptoError::TruncatedFrame)?;
            if is_low_order_x25519(&s_pub) {
                return Err(CryptoError::WeakX25519Key);
            }
            let label_len = *chunk.get(38).ok_or(CryptoError::TruncatedFrame)?;
            let label_len_u = usize::from(label_len);
            if label_len_u > MAX_SLOT_LABEL_LEN {
                return Err(CryptoError::InvalidMetadata);
            }
            let label_raw: [u8; MAX_SLOT_LABEL_LEN] = chunk
                .get(39..55)
                .ok_or(CryptoError::TruncatedFrame)?
                .try_into()
                .map_err(|_| CryptoError::TruncatedFrame)?;
            let active_label = label_raw
                .get(..label_len_u)
                .ok_or(CryptoError::InvalidMetadata)?;
            if !is_valid_slot_label(active_label) {
                return Err(CryptoError::InvalidMetadata);
            }
            let pad = label_raw
                .get(label_len_u..)
                .ok_or(CryptoError::InvalidMetadata)?;
            if pad.iter().any(|&b| b != 0) {
                return Err(CryptoError::InvalidMetadata);
            }
            let slot = CompanionSlot {
                slot_id,
                created_epoch,
                s_pub,
                label_len,
                label: label_raw,
            };
            parsed.insert(slot)?;
        }
        Ok(parsed)
    }
}

/// Registered Type-1 Recovery Anchor (`KRA1` format in `recovery_anchor.bin`).
///
/// Enforces the single-source-of-truth invariant on both construction and decode:
/// `(flags & KRA_FLAG_FACTORY != 0) <=> (epoch == 0)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryAnchor {
    /// Anchor type (`KRA_ANCHOR_TYPE_PAPER = 0x01`).
    pub anchor_type: u8,
    /// Anchor flags (`bit 0 = KRA_FLAG_FACTORY`, all other bits strictly `0`).
    pub flags: u8,
    /// Anchor epoch (`0` iff factory anchor; `>= 1` for owner-registered/rotated anchors).
    pub epoch: u32,
    /// Ed25519 verifying public key of the recovery anchor.
    pub r_pub: [u8; 32],
}

impl RecoveryAnchor {
    /// Construct a validated recovery anchor (`factory <=> epoch == 0`).
    pub fn new(r_pub: [u8; 32], epoch: u32, factory: bool) -> Result<Self, CryptoError> {
        if factory && epoch != 0 {
            return Err(CryptoError::InvalidMetadata);
        }
        if !factory && epoch == 0 {
            return Err(CryptoError::InvalidMetadata);
        }
        validate_ed25519_pubkey(&r_pub)?;
        Ok(Self {
            anchor_type: KRA_ANCHOR_TYPE_PAPER,
            flags: if factory { KRA_FLAG_FACTORY } else { 0 },
            epoch,
            r_pub,
        })
    }

    /// True iff this is an initial factory-provisioned anchor (single source of truth).
    #[must_use]
    pub const fn is_factory(&self) -> bool {
        (self.flags & KRA_FLAG_FACTORY) != 0
    }

    /// Encode to canonical 43-byte `KRA1` binary record.
    #[must_use]
    pub fn encode(&self) -> [u8; KRA1_LEN] {
        let mut out = [0u8; KRA1_LEN];
        if let Some(m) = out.get_mut(0..4) {
            m.copy_from_slice(&KRA1_MAGIC);
        }
        if let Some(v) = out.get_mut(4) {
            *v = 1;
        }
        if let Some(t) = out.get_mut(5) {
            *t = self.anchor_type;
        }
        if let Some(f) = out.get_mut(6) {
            *f = self.flags;
        }
        if let Some(ep) = out.get_mut(7..11) {
            ep.copy_from_slice(&self.epoch.to_le_bytes());
        }
        if let Some(pk) = out.get_mut(11..43) {
            pk.copy_from_slice(&self.r_pub);
        }
        out
    }

    /// Strictly validate and decode 43-byte `KRA1` record (fail-closed).
    pub fn decode(raw: &[u8]) -> Result<Self, CryptoError> {
        if raw.len() != KRA1_LEN {
            return Err(CryptoError::InvalidMetadata);
        }
        if raw.get(0..4) != Some(KRA1_MAGIC.as_slice()) || raw.get(4) != Some(&1u8) {
            return Err(CryptoError::InvalidMetadata);
        }
        let anchor_type = *raw.get(5).ok_or(CryptoError::TruncatedFrame)?;
        let flags = *raw.get(6).ok_or(CryptoError::TruncatedFrame)?;
        if anchor_type != KRA_ANCHOR_TYPE_PAPER || (flags & !KRA_FLAG_FACTORY) != 0 {
            return Err(CryptoError::InvalidMetadata);
        }
        let ep_bytes: [u8; 4] = raw
            .get(7..11)
            .ok_or(CryptoError::TruncatedFrame)?
            .try_into()
            .map_err(|_| CryptoError::TruncatedFrame)?;
        let epoch = u32::from_le_bytes(ep_bytes);
        let r_pub: [u8; 32] = raw
            .get(11..43)
            .ok_or(CryptoError::TruncatedFrame)?
            .try_into()
            .map_err(|_| CryptoError::TruncatedFrame)?;
        let factory = (flags & KRA_FLAG_FACTORY) != 0;
        Self::new(r_pub, epoch, factory)
    }
}

/// Enrollment metadata persisted in `enroll_meta.bin` (`KEM1`, `6 B`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct EnrollMeta {
    /// True once the unit has completed at least one `enroll_commit` (or migrated a legacy bond).
    pub enrolled_before: bool,
}

impl EnrollMeta {
    /// Encode `KEM1` record (`6 B`).
    #[must_use]
    pub const fn encode(&self) -> [u8; KEM1_LEN] {
        [
            KEM1_MAGIC[0],
            KEM1_MAGIC[1],
            KEM1_MAGIC[2],
            KEM1_MAGIC[3],
            1,
            if self.enrolled_before {
                KEM_FLAG_ENROLLED_BEFORE
            } else {
                0
            },
        ]
    }

    /// Strictly decode `KEM1` record (`6 B`).
    pub fn decode(raw: &[u8]) -> Result<Self, CryptoError> {
        if raw.len() != KEM1_LEN {
            return Err(CryptoError::InvalidMetadata);
        }
        if raw.get(0..4) != Some(KEM1_MAGIC.as_slice()) || raw.get(4) != Some(&1u8) {
            return Err(CryptoError::InvalidMetadata);
        }
        let flags = *raw.get(5).ok_or(CryptoError::TruncatedFrame)?;
        if (flags & !KEM_FLAG_ENROLLED_BEFORE) != 0 {
            return Err(CryptoError::InvalidMetadata);
        }
        Ok(Self {
            enrolled_before: (flags & KEM_FLAG_ENROLLED_BEFORE) != 0,
        })
    }
}

/// Standalone companion lock persisted in `companion_lock.bin` (`KCL1`, `5 B`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct CompanionLock {
    /// When true, `ENROLL_WINDOW`, unbonded `XX1V2`, and `RECOVER_INIT` are all refused.
    pub locked: bool,
}

impl CompanionLock {
    /// Encode `KCL1` record (`5 B`).
    #[must_use]
    pub const fn encode(&self) -> [u8; KCL1_LEN] {
        [
            KCL1_MAGIC[0],
            KCL1_MAGIC[1],
            KCL1_MAGIC[2],
            KCL1_MAGIC[3],
            if self.locked { 1 } else { 0 },
        ]
    }

    /// Strictly decode `KCL1` record (`5 B`).
    pub fn decode(raw: &[u8]) -> Result<Self, CryptoError> {
        if raw.len() != KCL1_LEN || raw.get(0..4) != Some(KCL1_MAGIC.as_slice()) {
            return Err(CryptoError::InvalidMetadata);
        }
        match raw.get(4) {
            Some(&0) => Ok(Self { locked: false }),
            Some(&1) => Ok(Self { locked: true }),
            _ => Err(CryptoError::InvalidMetadata),
        }
    }
}

/// Validate that `pk` is a non-zero valid compressed Ed25519 public key.
pub fn validate_ed25519_pubkey(pk: &[u8; 32]) -> Result<VerifyingKey, CryptoError> {
    if pk.iter().all(|&b| b == 0) {
        return Err(CryptoError::InvalidSignature);
    }
    VerifyingKey::from_bytes(pk).map_err(|_| CryptoError::InvalidSignature)
}

/// Derive `(r_ed_seed, r_pub)` deterministically from 128-bit recovery entropy (`RFC-0005 §2.4.1`).
///
/// Caller MUST zeroize `r_ed_seed` immediately after signing.
#[must_use]
pub fn derive_recovery_keypair(entropy: &[u8; 16]) -> ([u8; 32], [u8; 32]) {
    let r_seed = blake2s_256_parts(&[RECOVERY_SEED_DOMAIN, entropy]);
    let sk = SigningKey::from_bytes(&r_seed);
    let r_pub = sk.verifying_key().to_bytes();
    (r_seed, r_pub)
}

/// Sign proof-of-possession for `enroll_commit 01` or `recovery_set 01`:
/// `Ed25519::sign(r_priv, "kestrel-v1-recovery-set-v1" || noise_handshake_hash)`.
#[must_use]
pub fn sign_recovery_pop(r_seed: &[u8; 32], handshake_hash: &[u8; 32]) -> [u8; 64] {
    let mut msg = [0u8; 58];
    if let Some(d) = msg.get_mut(..26) {
        d.copy_from_slice(RECOVERY_SET_POP_DOMAIN);
    }
    if let Some(h) = msg.get_mut(26..58) {
        h.copy_from_slice(handshake_hash);
    }
    let sk = SigningKey::from_bytes(r_seed);
    let sig = sk.sign(&msg).to_bytes();
    msg.zeroize();
    sig
}

/// Strictly verify proof-of-possession (`verify_strict`, rejects malleable/small-order sigs).
pub fn verify_recovery_pop(
    r_pub: &[u8; 32],
    handshake_hash: &[u8; 32],
    sig_bytes: &[u8; 64],
) -> Result<(), CryptoError> {
    let vk = validate_ed25519_pubkey(r_pub)?;
    let sig = Signature::from_bytes(sig_bytes);
    let mut msg = [0u8; 58];
    if let Some(d) = msg.get_mut(..26) {
        d.copy_from_slice(RECOVERY_SET_POP_DOMAIN);
    }
    if let Some(h) = msg.get_mut(26..58) {
        h.copy_from_slice(handshake_hash);
    }
    vk.verify_strict(&msg, &sig)
        .map_err(|_| CryptoError::InvalidSignature)
}

/// Sign `RECOVER_PROOF` challenge:
/// `Ed25519::sign(r_priv, "kestrel-v1-companion-recover-v1" || node_id[8] || radio_s_pub[32] || challenge[16] || new_s_pub[32])`.
#[must_use]
pub fn sign_recovery_challenge(
    r_seed: &[u8; 32],
    node_id: [u8; 8],
    radio_s_pub: &[u8; 32],
    challenge: &[u8; 16],
    new_s_pub: &[u8; 32],
) -> [u8; 64] {
    let msg = build_recover_chal_msg(node_id, radio_s_pub, challenge, new_s_pub);
    let sk = SigningKey::from_bytes(r_seed);
    sk.sign(&msg).to_bytes()
}

/// Strictly verify `RECOVER_PROOF` signature (`verify_strict`).
pub fn verify_recovery_challenge(
    r_pub: &[u8; 32],
    node_id: [u8; 8],
    radio_s_pub: &[u8; 32],
    challenge: &[u8; 16],
    new_s_pub: &[u8; 32],
    sig_bytes: &[u8; 64],
) -> Result<(), CryptoError> {
    let vk = validate_ed25519_pubkey(r_pub)?;
    let sig = Signature::from_bytes(sig_bytes);
    let msg = build_recover_chal_msg(node_id, radio_s_pub, challenge, new_s_pub);
    vk.verify_strict(&msg, &sig)
        .map_err(|_| CryptoError::InvalidSignature)
}

fn build_recover_chal_msg(
    node_id: [u8; 8],
    radio_s_pub: &[u8; 32],
    challenge: &[u8; 16],
    new_s_pub: &[u8; 32],
) -> [u8; 119] {
    let mut msg = [0u8; 119];
    if let Some(d) = msg.get_mut(0..31) {
        d.copy_from_slice(RECOVERY_CHAL_DOMAIN);
    }
    if let Some(n) = msg.get_mut(31..39) {
        n.copy_from_slice(&node_id);
    }
    if let Some(rp) = msg.get_mut(39..71) {
        rp.copy_from_slice(radio_s_pub);
    }
    if let Some(ch) = msg.get_mut(71..87) {
        ch.copy_from_slice(challenge);
    }
    if let Some(np) = msg.get_mut(87..119) {
        np.copy_from_slice(new_s_pub);
    }
    msg
}

// ---- Canonical BIP-350 Bech32m `KSRK1` Paper Recovery Code Codec ----

fn bech32_polymod_step(chk: u32, v: u8) -> u32 {
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let top = chk >> 25;
    let mut c = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
    for (i, &g) in GEN.iter().enumerate() {
        if ((top >> i) & 1) != 0 {
            c ^= g;
        }
    }
    c
}

fn bech32_hrp_expand_chk(hrp: &[u8]) -> u32 {
    let mut chk = 1u32;
    for &b in hrp {
        chk = bech32_polymod_step(chk, b >> 5);
    }
    chk = bech32_polymod_step(chk, 0);
    for &b in hrp {
        chk = bech32_polymod_step(chk, b & 0x1f);
    }
    chk
}

/// Encode 16-byte recovery entropy as canonical grouped uppercase BIP-350 Bech32m `KSRK1`:
/// `KSRK1-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX` (`45` ASCII bytes).
#[must_use]
pub fn encode_ksrk1(entropy: &[u8; 16]) -> [u8; KSRK1_CANONICAL_LEN] {
    // 1. Convert 16 bytes (128 bits) -> 26 5-bit symbols (130 bits, 2 zero pad bits).
    let mut syms = [0u8; 32];
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut idx = 0usize;
    for &byte in entropy {
        acc = (acc << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            if let Some(dst) = syms.get_mut(idx) {
                *dst = ((acc >> bits) & 0x1f) as u8;
            }
            idx += 1;
        }
    }
    if bits > 0 {
        if let Some(dst) = syms.get_mut(idx) {
            *dst = ((acc << (5 - bits)) & 0x1f) as u8;
        }
    }
    // 2. Compute 6-symbol BIP-350 Bech32m checksum.
    let mut chk = bech32_hrp_expand_chk(KSRK_HRP);
    for &v in syms.get(..26).unwrap_or(&[]) {
        chk = bech32_polymod_step(chk, v);
    }
    for _ in 0..6 {
        chk = bech32_polymod_step(chk, 0);
    }
    let polymod = chk ^ BECH32M_CONST;
    for i in 0..6usize {
        if let Some(dst) = syms.get_mut(26 + i) {
            *dst = ((polymod >> (5 * (5 - i))) & 0x1f) as u8;
        }
    }
    // 3. Format uppercase `"KSRK1"` + 8 groups of `"-XXXX"`.
    let mut out = [0u8; KSRK1_CANONICAL_LEN];
    if let Some(prefix) = out.get_mut(..5) {
        prefix.copy_from_slice(b"KSRK1");
    }
    let mut pos = 5usize;
    for (i, &sym) in syms.iter().enumerate() {
        if i % 4 == 0 {
            if let Some(d) = out.get_mut(pos) {
                *d = b'-';
            }
            pos += 1;
        }
        let ch = BECH32_CHARSET
            .get(usize::from(sym))
            .copied()
            .unwrap_or(b'q')
            .to_ascii_uppercase();
        if let Some(d) = out.get_mut(pos) {
            *d = ch;
        }
        pos += 1;
    }
    syms.zeroize();
    out
}

/// Strictly decode a `KSRK1` paper recovery code (strips `-` and ASCII whitespace, case-folds,
/// verifies HRP `"ksrk"`, BIP-350 Bech32m checksum, and 2 zero pad bits; NEVER auto-corrects).
pub fn decode_ksrk1(input: &str) -> Result<[u8; 16], CryptoError> {
    let mut cleaned = [0u8; 40];
    let mut clen = 0usize;
    for b in input.bytes() {
        if b == b'-' || b.is_ascii_whitespace() {
            continue;
        }
        if !b.is_ascii() {
            return Err(CryptoError::InvalidMetadata);
        }
        if clen >= cleaned.len() {
            return Err(CryptoError::InvalidMetadata);
        }
        if let Some(dst) = cleaned.get_mut(clen) {
            *dst = b.to_ascii_lowercase();
        }
        clen += 1;
    }
    // Exact length: "ksrk" (4) + '1' (1) + 26 data + 6 checksum = 37 chars.
    if clen != 37 || cleaned.get(..5) != Some(b"ksrk1".as_slice()) {
        cleaned.zeroize();
        return Err(CryptoError::InvalidMetadata);
    }
    let mut syms = [0u8; 32];
    for (i, &ch) in cleaned.get(5..37).unwrap_or(&[]).iter().enumerate() {
        let Some(pos) = BECH32_CHARSET.iter().position(|&c| c == ch) else {
            cleaned.zeroize();
            syms.zeroize();
            return Err(CryptoError::InvalidMetadata);
        };
        if let Some(dst) = syms.get_mut(i) {
            *dst = pos as u8;
        }
    }
    cleaned.zeroize();

    // Verify BIP-350 Bech32m checksum == BECH32M_CONST.
    let mut chk = bech32_hrp_expand_chk(KSRK_HRP);
    for &v in &syms {
        chk = bech32_polymod_step(chk, v);
    }
    if chk != BECH32M_CONST {
        syms.zeroize();
        return Err(CryptoError::AuthFailed);
    }

    // Convert 26 5-bit symbols back to 16 bytes with strict zero pad-bit verification.
    let mut out = [0u8; 16];
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut oidx = 0usize;
    for &v in syms.get(..26).unwrap_or(&[]) {
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            if let Some(dst) = out.get_mut(oidx) {
                *dst = ((acc >> bits) & 0xff) as u8;
            }
            oidx += 1;
        }
    }
    syms.zeroize();
    // 26 * 5 = 130 bits = 16 * 8 + 2 remaining pad bits; MUST be strictly zero!
    if oidx != 16 || bits != 2 || (acc & 0x03) != 0 {
        out.zeroize();
        return Err(CryptoError::InvalidMetadata);
    }
    Ok(out)
}

// ---- Canonical Public-Only `trust_digest` Streaming Hasher (`RFC-0005 §2.3.2`, `R2`) ----

/// Streaming BLAKE2s-256 hasher for canonical public-only `trust_digest` (`E4` / `R2`).
///
/// Covers EVERY persisted trust & configuration field (ZERO secret key material):
/// `flags`, `node_role`, `region_code`, `tx_drive_dbm`, `ble_uplink_target_id`,
/// `configured_mesh_id`, sorted pinned `node_id`s, sorted `gw_peer` `node_id`s, sorted `KBC3`
/// allowlist `(kind, flags, id)` entries, sorted public `group_id`s, sorted remote `admin`
/// Ed25519 pubkeys, and sorted canonical `gw_rule` tuples.
pub struct TrustDigestHasher {
    hasher: Blake2s256,
}

impl TrustDigestHasher {
    /// Start a fresh canonical `trust_digest` calculation with header fields.
    #[must_use]
    pub fn start(
        flags: u8,
        node_role: u8,
        region_code: u8,
        tx_drive_dbm: i8,
        ble_uplink_target_id: [u8; 8],
        configured_mesh_id: u32,
    ) -> Self {
        let mut hasher = Blake2s256::new();
        hasher.update(TRUST_DIGEST_DOMAIN);
        hasher.update([flags, node_role, region_code, tx_drive_dbm as u8]);
        hasher.update(ble_uplink_target_id);
        hasher.update(configured_mesh_id.to_le_bytes());
        Self { hasher }
    }

    /// Feed a sorted list of 8-byte IDs (`pinned` or `gw_peers`) prefixed by `u16 LE` count.
    pub fn update_id8_list(&mut self, sorted_ids: &[[u8; 8]]) {
        self.hasher.update((sorted_ids.len() as u16).to_le_bytes());
        for id in sorted_ids {
            self.hasher.update(id);
        }
    }

    /// Feed a sorted list of 10-byte `KBC3` allowlist entries `(kind, flags, id[8])`.
    pub fn update_ble_allow_list(&mut self, sorted_entries: &[(u8, u8, [u8; 8])]) {
        self.hasher
            .update((sorted_entries.len() as u16).to_le_bytes());
        for &(kind, flags, id) in sorted_entries {
            self.hasher.update([kind, flags]);
            self.hasher.update(id);
        }
    }

    /// Feed a sorted list of 4-byte public group tags/IDs (ZERO secret key bytes!).
    pub fn update_group_id_list(&mut self, sorted_group_ids: &[[u8; 4]]) {
        self.hasher
            .update((sorted_group_ids.len() as u16).to_le_bytes());
        for gid in sorted_group_ids {
            self.hasher.update(gid);
        }
    }

    /// Feed a sorted list of 32-byte public remote admin Ed25519 keys.
    pub fn update_admin_pubkeys(&mut self, sorted_pubkeys: &[[u8; 32]]) {
        self.hasher
            .update((sorted_pubkeys.len() as u16).to_le_bytes());
        for pk in sorted_pubkeys {
            self.hasher.update(pk);
        }
    }

    /// Feed a sorted list of canonical 18-byte gateway bridge rule tuples `(fam, dir, src[8], dst[8])`.
    pub fn update_gw_rules(&mut self, sorted_rules: &[(u8, u8, [u8; 8], [u8; 8])]) {
        self.hasher
            .update((sorted_rules.len() as u16).to_le_bytes());
        for &(fam, dir, src, dst) in sorted_rules {
            self.hasher.update([fam, dir]);
            self.hasher.update(src);
            self.hasher.update(dst);
        }
    }

    /// Feed a canonical serialized public gateway policy blob (`BridgePolicy::encode_policy_blob`,
    /// sorted by `rule_id`, zero secret material) prefixed by `u16 LE` length.
    pub fn update_gw_policy_blob(&mut self, canonical_blob: &[u8]) {
        self.hasher
            .update((canonical_blob.len() as u16).to_le_bytes());
        self.hasher.update(canonical_blob);
    }

    /// Finalize the 32-byte BLAKE2s-256 `trust_digest`.
    #[must_use]
    pub fn finish(self) -> [u8; 32] {
        self.hasher.finalize().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::x25519_public;

    #[test]
    fn ksrk1_bech32m_round_trip_and_strict_error_rejection() {
        let entropy = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ];
        let encoded = encode_ksrk1(&entropy);
        let text = core::str::from_utf8(&encoded).unwrap_or("");
        assert_eq!(text.len(), KSRK1_CANONICAL_LEN);
        assert!(text.starts_with("KSRK1-"));
        assert_eq!(decode_ksrk1(text), Ok(entropy));

        // Lowercase and without hyphens/whitespace still decodes identically.
        let mut lower_buf = [0u8; 45];
        for (dst, &b) in lower_buf.iter_mut().zip(encoded.iter()) {
            *dst = b.to_ascii_lowercase();
        }
        assert_eq!(
            decode_ksrk1(core::str::from_utf8(&lower_buf).unwrap_or("")),
            Ok(entropy)
        );

        // Single-character flip MUST fail checksum (never auto-correct).
        let mut bad = encoded;
        if let Some(ch) = bad.get_mut(11) {
            *ch = if *ch == b'Q' { b'P' } else { b'Q' };
        }
        assert_eq!(
            decode_ksrk1(core::str::from_utf8(&bad).unwrap_or("")),
            Err(CryptoError::AuthFailed)
        );

        // Adjacent swap MUST fail checksum.
        let mut swapped = encoded;
        let a = swapped[6];
        let b = swapped[7];
        if a != b {
            swapped[6] = b;
            swapped[7] = a;
            assert_eq!(
                decode_ksrk1(core::str::from_utf8(&swapped).unwrap_or("")),
                Err(CryptoError::AuthFailed)
            );
        }

        // Non-zero 2 trailing pad bits with recomputed valid Bech32m checksum MUST still fail!
        let mut bad_syms = [0u8; 32];
        bad_syms[25] = 0x01; // non-zero pad bit in 26th symbol!
        let mut chk = bech32_hrp_expand_chk(KSRK_HRP);
        for &v in &bad_syms[..26] {
            chk = bech32_polymod_step(chk, v);
        }
        for _ in 0..6 {
            chk = bech32_polymod_step(chk, 0);
        }
        let pm = chk ^ BECH32M_CONST;
        for i in 0..6usize {
            if let Some(dst) = bad_syms.get_mut(26 + i) {
                *dst = ((pm >> (5 * (5 - i))) & 0x1f) as u8;
            }
        }
        let mut bad_pad_str = [0u8; 37];
        bad_pad_str[..5].copy_from_slice(b"ksrk1");
        for (i, &sym) in bad_syms.iter().enumerate() {
            if let Some(dst) = bad_pad_str.get_mut(5 + i) {
                *dst = BECH32_CHARSET
                    .get(usize::from(sym))
                    .copied()
                    .unwrap_or(b'q');
            }
        }
        assert_eq!(
            decode_ksrk1(core::str::from_utf8(&bad_pad_str).unwrap_or("")),
            Err(CryptoError::InvalidMetadata)
        );
    }

    #[test]
    fn kra1_single_source_of_truth_and_recovery_signatures() {
        let entropy = [0xA5u8; 16];
        let (seed, r_pub) = derive_recovery_keypair(&entropy);

        // Factory anchor: factory=true requires epoch==0; factory=false requires epoch>=1.
        assert!(RecoveryAnchor::new(r_pub, 1, true).is_err());
        assert!(RecoveryAnchor::new(r_pub, 0, false).is_err());
        let fact = RecoveryAnchor::new(r_pub, 0, true).unwrap_or_else(|_| unreachable!());
        assert!(fact.is_factory());
        assert_eq!(RecoveryAnchor::decode(&fact.encode()), Ok(fact));

        let owner = RecoveryAnchor::new(r_pub, 1, false).unwrap_or_else(|_| unreachable!());
        assert!(!owner.is_factory());
        assert_eq!(RecoveryAnchor::decode(&owner.encode()), Ok(owner));

        // Corrupt KRA1 cases fail closed.
        let mut bad_flags = owner.encode();
        bad_flags[6] = 0x02;
        assert!(RecoveryAnchor::decode(&bad_flags).is_err());
        let mut bad_invar = fact.encode();
        bad_invar[7] = 1; // factory flag set with epoch=1 -> invalid!
        assert!(RecoveryAnchor::decode(&bad_invar).is_err());
        let mut zero_pk = owner.encode();
        zero_pk[11..43].fill(0);
        assert!(RecoveryAnchor::decode(&zero_pk).is_err());

        // Proof-of-possession & recovery challenge signatures verify and reject 1-bit flips.
        let h = [0x33u8; 32];
        let mut pop = sign_recovery_pop(&seed, &h);
        assert!(verify_recovery_pop(&r_pub, &h, &pop).is_ok());
        pop[0] ^= 0x01;
        assert!(verify_recovery_pop(&r_pub, &h, &pop).is_err());

        let nid = [0x11u8; 8];
        let radio_s = x25519_public(&[0x22u8; 32]).unwrap_or_else(|_| unreachable!());
        let chal = [0x44u8; 16];
        let new_s = x25519_public(&[0x55u8; 32]).unwrap_or_else(|_| unreachable!());
        let mut sig = sign_recovery_challenge(&seed, nid, &radio_s, &chal, &new_s);
        assert!(verify_recovery_challenge(&r_pub, nid, &radio_s, &chal, &new_s, &sig).is_ok());
        sig[63] ^= 0x80;
        assert!(verify_recovery_challenge(&r_pub, nid, &radio_s, &chal, &new_s, &sig).is_err());
    }

    #[test]
    fn kcs1_slots_codec_and_fail_closed_validation() {
        let mut slots = CompanionSlots::new();
        for i in 0..4u8 {
            let pk = x25519_public(&[0x10 + i; 32]).unwrap_or_else(|_| unreachable!());
            let slot = CompanionSlot::new(i, 10 + u32::from(i), pk, "laptop")
                .unwrap_or_else(|_| unreachable!());
            assert!(slots.insert(slot).is_ok());
        }
        // 5th slot rejected.
        let pk5 = x25519_public(&[0x99u8; 32]).unwrap_or_else(|_| unreachable!());
        assert!(slots
            .insert(CompanionSlot::new(0, 99, pk5, "extra").unwrap_or_else(|_| unreachable!()))
            .is_err());

        let mut buf = [0u8; KCS1_MAX_LEN];
        let n = slots.encode(&mut buf);
        assert_eq!(n, KCS1_MAX_LEN);
        assert_eq!(
            CompanionSlots::decode(buf.get(..n).unwrap_or(&[])),
            Ok(slots)
        );

        // Corrupt cases fail closed: trailing byte, reserved flag, non-zero label pad, dup s_pub.
        assert!(CompanionSlots::decode(buf.get(..n - 1).unwrap_or(&[])).is_err());
        let mut bad_flag = buf;
        bad_flag[KCS1_HDR_LEN + 1] = 0x01;
        assert!(CompanionSlots::decode(bad_flag.get(..n).unwrap_or(&[])).is_err());
        let mut bad_pad = buf;
        bad_pad[KCS1_HDR_LEN + 54] = b'X';
        assert!(CompanionSlots::decode(bad_pad.get(..n).unwrap_or(&[])).is_err());
        let mut dup_pk = buf;
        let pk0 = dup_pk[KCS1_HDR_LEN + 6..KCS1_HDR_LEN + 38].to_vec();
        dup_pk[KCS1_HDR_LEN + KCS1_SLOT_LEN + 6..KCS1_HDR_LEN + KCS1_SLOT_LEN + 38]
            .copy_from_slice(&pk0);
        assert!(CompanionSlots::decode(dup_pk.get(..n).unwrap_or(&[])).is_err());

        // Remove slot 1 cleanly and re-check free slot allocation.
        assert!(slots.remove_by_id(1).is_some());
        assert_eq!(slots.len(), 3);
        assert_eq!(slots.next_free_slot_id(), Some(1));
    }

    #[test]
    fn kem1_and_kcl1_round_trip_and_reject_corrupt() {
        let m = EnrollMeta {
            enrolled_before: true,
        };
        assert_eq!(EnrollMeta::decode(&m.encode()), Ok(m));
        let mut bad_m = m.encode();
        bad_m[5] = 0x02;
        assert!(EnrollMeta::decode(&bad_m).is_err());

        let l = CompanionLock { locked: true };
        assert_eq!(CompanionLock::decode(&l.encode()), Ok(l));
        let mut bad_l = l.encode();
        bad_l[4] = 2;
        assert!(CompanionLock::decode(&bad_l).is_err());
    }
}
