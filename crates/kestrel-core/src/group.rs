// SPDX-License-Identifier: Apache-2.0 OR MIT

//! RFC-0003 §5 authenticated group channels:
//! - Mode A: Ed25519-Signed Sender Keys (mitigates Adversary A3 intra-group spoofing)
//! - Mode B: Per-sender HKDF symmetric group key (opt-in for trusted closed teams)

use ed25519_dalek::{Signature, VerifyingKey};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::cbor::{validate_deterministic_cbor, CborReader};
use crate::crypto::{
    aead_decrypt, aead_encrypt_in_place, derive_group_tag, hkdf_expand_32, CryptoError, KeyStore,
    NodeIdentity, APP_PORT_ADMIN, APP_PORT_SENDER_KEY_DIST,
};
use crate::noise::build_nonce;
use crate::wire::{
    immutable_header_slice, FrameHeader, FrameType, AEAD_TAG_LEN, HEADER_LEN, LORA_MAX_FRAME_LEN,
};

const DOMAIN_GROUP_DATA: u16 = 0x0002;
const DIR_GROUP_OR_LINK: u16 = 0x0000;

/// Maximum bounded forward sender-chain ratchet lookahead on packet loss (`RFC-0003 §5`).
///
/// Only evaluated *after* strict Ed25519 signature verification succeeds in Mode A,
/// preventing unauthenticated CPU exhaustion while allowing seamless recovery when
/// LoRa half-duplex collisions drop up to 32 consecutive group frames.
pub const MAX_SENDER_RATCHET_SKIP: usize = 32;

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
    chain_key: [u8; 32],
}

impl SenderChain {
    const fn empty() -> Self {
        Self {
            used: false,
            sender_id: [0u8; 8],
            chain_key: [0u8; 32],
        }
    }
}

fn build_group_aad(frame: &[u8], group_id: &[u8; 32]) -> Result<[u8; 14 + 20 + 32], CryptoError> {
    let imm = immutable_header_slice(frame).map_err(|_| CryptoError::TruncatedFrame)?;
    let mut out = [0u8; 66];
    out[0..14].copy_from_slice(b"kestrel-v1-grp");
    out[14..34].copy_from_slice(imm);
    out[34..66].copy_from_slice(group_id);
    Ok(out)
}

fn check_group_allowed_port(cbor_payload: &[u8]) -> Result<(), CryptoError> {
    validate_deterministic_cbor(cbor_payload).map_err(|_| CryptoError::InvalidMetadata)?;
    // Validate top-level is a non-empty map starting with key 0 (`app_port`)
    let Some(&head) = cbor_payload.first() else {
        return Err(CryptoError::InvalidMetadata);
    };
    if (head >> 5) != 5 {
        return Err(CryptoError::InvalidMetadata);
    }
    let ai = head & 0x1F;
    let map_hdr_len = match ai {
        0..=23 => 1,
        24 => 2,
        25 => 3,
        _ => return Err(CryptoError::InvalidMetadata),
    };
    let rest = cbor_payload
        .get(map_hdr_len..)
        .ok_or(CryptoError::InvalidMetadata)?;
    let mut r = CborReader::new(rest);
    if let Ok(k0) = r.read_uint() {
        if k0 == 0 {
            if let Ok(port) = r.read_uint() {
                if port == APP_PORT_ADMIN || port == APP_PORT_SENDER_KEY_DIST {
                    return Err(CryptoError::DmOnlyPortForbiddenInGroup);
                }
            }
        }
    }
    Ok(())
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
    chains: [SenderChain; MAX_MEMBERS],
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
            chains: [SenderChain::empty(); MAX_MEMBERS],
        })
    }

    /// 32-bit wire routing tag for this group.
    #[must_use]
    pub const fn group_tag(&self) -> &[u8; 4] {
        &self.group_tag
    }

    /// Install or update a member's 32-byte Sender Chain key.
    pub fn set_sender_chain(
        &mut self,
        sender_id: [u8; 8],
        chain_key: [u8; 32],
    ) -> Result<(), CryptoError> {
        for slot in &mut self.chains {
            if slot.used && slot.sender_id == sender_id {
                slot.chain_key = chain_key;
                return Ok(());
            }
        }
        for slot in &mut self.chains {
            if !slot.used {
                *slot = SenderChain {
                    used: true,
                    sender_id,
                    chain_key,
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

    fn find_chain_mut(&mut self, sender_id: [u8; 8]) -> Option<&mut SenderChain> {
        self.chains
            .iter_mut()
            .find(|slot| slot.used && slot.sender_id == sender_id)
    }

    /// Encrypt (and in Mode A, Ed25519-sign) a `GROUP_DATA` frame into `out`.
    #[allow(clippy::too_many_arguments)]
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
        check_group_allowed_port(cbor_payload)?;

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

        let mut mk = match self.mode {
            GroupMode::SignedSenderKeys => {
                let slot = self
                    .find_chain_mut(*sender.node_id())
                    .ok_or(CryptoError::MissingSenderChain)?;
                let ep_le = epoch.to_le_bytes();
                let sq_le = seq.to_le_bytes();
                let key = hkdf_expand_32(&slot.chain_key, &[b"kestrel-v1-grp-mk", &ep_le, &sq_le]);
                slot.chain_key = hkdf_expand_32(&slot.chain_key, &[b"kestrel-v1-grp-ck"]);
                key
            }
            GroupMode::SymmetricGroup => {
                let secret = self.group_secret.ok_or(CryptoError::InvalidKeyLength)?;
                hkdf_expand_32(
                    &secret,
                    &[b"kestrel-v1-symgrp", &self.group_id, sender.node_id()],
                )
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
        let ct_len = ct_res?;

        if self.mode == GroupMode::SignedSenderKeys {
            let imm = immutable_header_slice(out).map_err(|_| CryptoError::TruncatedFrame)?;
            let ct = out
                .get(HEADER_LEN..HEADER_LEN + ct_len)
                .ok_or(CryptoError::FrameTooLarge)?;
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
            let sig = sender.sign(
                sig_input
                    .get(..sig_in_len)
                    .ok_or(CryptoError::FrameTooLarge)?,
            );
            if let Some(dst) = out.get_mut(HEADER_LEN + ct_len..HEADER_LEN + ct_len + 64) {
                dst.copy_from_slice(&sig);
            }
            Ok(HEADER_LEN + ct_len + 64)
        } else {
            Ok(HEADER_LEN + ct_len)
        }
    }

    /// Decrypt and authenticate a `GROUP_DATA` frame into `pt_out`.
    pub fn decrypt_group<const P: usize, const O: usize>(
        &mut self,
        frame: &[u8],
        keystore: &KeyStore<P, O>,
        pt_out: &mut [u8],
    ) -> Result<DecryptedGroupFrame, CryptoError> {
        let hdr = FrameHeader::decode(frame, LORA_MAX_FRAME_LEN)
            .map_err(|_| CryptoError::TruncatedFrame)?;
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

                let slot = self
                    .find_chain_mut(hdr.src_id)
                    .ok_or(CryptoError::MissingSenderChain)?;
                let ep_le = hdr.epoch.to_le_bytes();
                let sq_le = hdr.seq.to_le_bytes();
                // Bounded forward ratchet recovery for lost LoRa group frames.
                // Safe against unauthenticated DoS because Ed25519 strict verification
                // over (imm_hdr || group_id || ct) already succeeded above.
                let mut candidate_ck = slot.chain_key;
                let mut decrypted_len = None;
                for step in 0..=MAX_SENDER_RATCHET_SKIP {
                    let mut mk =
                        hkdf_expand_32(&candidate_ck, &[b"kestrel-v1-grp-mk", &ep_le, &sq_le]);
                    let dec = aead_decrypt(&mk, &nonce, &aad, ct, pt_out);
                    mk.zeroize();
                    if let Ok(n) = dec {
                        slot.chain_key = hkdf_expand_32(&candidate_ck, &[b"kestrel-v1-grp-ck"]);
                        decrypted_len = Some(n);
                        break;
                    }
                    if step < MAX_SENDER_RATCHET_SKIP {
                        candidate_ck = hkdf_expand_32(&candidate_ck, &[b"kestrel-v1-grp-ck"]);
                    }
                }
                candidate_ck.zeroize();
                let n = decrypted_len.ok_or(CryptoError::AuthFailed)?;
                (n, true)
            }
            GroupMode::SymmetricGroup => {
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
        check_group_allowed_port(pt_slice)?;
        Ok(DecryptedGroupFrame {
            header: hdr,
            plaintext_len: pt_len,
            individually_signed,
        })
    }
}
