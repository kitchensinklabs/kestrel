// SPDX-License-Identifier: Apache-2.0 OR MIT

//! RFC-0003 §3–§4: `Noise_IK_25519_ChaChaPoly_BLAKE2s` (+ `IKpsk2`),
//! directional symmetric + DH ratcheting (`DmSession`), SAS derivation,
//! and domain-separated `ACK_RECEIPT`.

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::{
    aead_decrypt, aead_encrypt_in_place, blake2s_256, blake2s_256_parts, hkdf_expand_32,
    hkdf_expand_4, hkdf_extract, is_low_order_x25519, noise_hkdf_2, noise_hkdf_3, x25519_dh,
    x25519_public, CryptoError,
};
use crate::wire::{
    immutable_header_slice, FrameHeader, FrameType, AEAD_TAG_LEN, HEADER_LEN, LORA_MAX_FRAME_LEN,
};

/// Maximum skipped out-of-order message keys retained per DM session (`RFC-0003 §3.3`).
pub const MAX_SKIPPED_KEYS: usize = 16;
/// Maximum ratchet step jump allowed in a single inbound frame (`RFC-0003 §3.3`).
pub const MAX_SKIP_ADVANCE: u16 = 32;

const DOMAIN_DM_DATA: u16 = 0x0001;
const DOMAIN_ACK_RECEIPT: u16 = 0x0003;
const DIR_INIT_TO_RESP: u16 = 0x0001;
const DIR_RESP_TO_INIT: u16 = 0x0002;

#[derive(Zeroize, ZeroizeOnDrop)]
struct NoiseCipherState {
    k: Option<[u8; 32]>,
    #[zeroize(skip)]
    n: u64,
}

impl NoiseCipherState {
    const fn new() -> Self {
        Self { k: None, n: 0 }
    }

    fn initialize_key(&mut self, key: [u8; 32]) {
        self.k = Some(key);
        self.n = 0;
    }

    fn nonce(&self) -> [u8; 12] {
        let mut n = [0u8; 12];
        let nb = self.n.to_le_bytes();
        n[4..12].copy_from_slice(&nb);
        n
    }

    fn encrypt_with_ad(
        &mut self,
        ad: &[u8],
        pt: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        let Some(k) = self.k else {
            let Some(dst) = out.get_mut(..pt.len()) else {
                return Err(CryptoError::FrameTooLarge);
            };
            dst.copy_from_slice(pt);
            return Ok(pt.len());
        };
        let Some(dst) = out.get_mut(..pt.len()) else {
            return Err(CryptoError::FrameTooLarge);
        };
        dst.copy_from_slice(pt);
        let nonce = self.nonce();
        let written = aead_encrypt_in_place(&k, &nonce, ad, out, pt.len())?;
        self.n = self.n.saturating_add(1);
        Ok(written)
    }

    fn decrypt_with_ad(
        &mut self,
        ad: &[u8],
        ct: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        let Some(k) = self.k else {
            let Some(dst) = out.get_mut(..ct.len()) else {
                return Err(CryptoError::FrameTooLarge);
            };
            dst.copy_from_slice(ct);
            return Ok(ct.len());
        };
        let nonce = self.nonce();
        let n = aead_decrypt(&k, &nonce, ad, ct, out)?;
        self.n = self.n.saturating_add(1);
        Ok(n)
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct SymmetricState {
    cs: NoiseCipherState,
    ck: [u8; 32],
    #[zeroize(skip)]
    h: [u8; 32],
}

impl SymmetricState {
    fn new(protocol_name: &[u8]) -> Self {
        let h = if protocol_name.len() <= 32 {
            let mut b = [0u8; 32];
            if let Some(dst) = b.get_mut(..protocol_name.len()) {
                dst.copy_from_slice(protocol_name);
            }
            b
        } else {
            blake2s_256(protocol_name)
        };
        Self {
            cs: NoiseCipherState::new(),
            ck: h,
            h,
        }
    }

    fn mix_key(&mut self, ikm: &[u8]) {
        let (ck_next, mut temp_k) = noise_hkdf_2(&self.ck, ikm);
        self.ck = ck_next;
        self.cs.initialize_key(temp_k);
        temp_k.zeroize();
    }

    fn mix_hash(&mut self, data: &[u8]) {
        self.h = blake2s_256_parts(&[&self.h, data]);
    }

    fn mix_key_and_hash(&mut self, ikm: &[u8]) {
        let (ck_next, temp_h, mut temp_k) = noise_hkdf_3(&self.ck, ikm);
        self.ck = ck_next;
        self.mix_hash(&temp_h);
        self.cs.initialize_key(temp_k);
        temp_k.zeroize();
    }

    fn encrypt_and_hash(&mut self, pt: &[u8], out: &mut [u8]) -> Result<usize, CryptoError> {
        let n = self.cs.encrypt_with_ad(&self.h, pt, out)?;
        let ct = out.get(..n).ok_or(CryptoError::FrameTooLarge)?;
        self.mix_hash(ct);
        Ok(n)
    }

    fn decrypt_and_hash(&mut self, ct: &[u8], out: &mut [u8]) -> Result<usize, CryptoError> {
        let n = self.cs.decrypt_with_ad(&self.h, ct, out)?;
        self.mix_hash(ct);
        Ok(n)
    }
}

/// Build the 12-byte RFC-0002 §3.1 AEAD nonce.
#[must_use]
pub fn build_nonce(domain_id: u16, sub_key_dir: u16, epoch: u16, seq: u32) -> [u8; 12] {
    let d = domain_id.to_le_bytes();
    let dir = sub_key_dir.to_le_bytes();
    let e = epoch.to_le_bytes();
    let s = seq.to_le_bytes();
    [
        d[0], d[1], dir[0], dir[1], e[0], e[1], s[0], s[1], s[2], s[3], 0, 0,
    ]
}

fn build_unicast_aad(
    frame: &[u8],
    full_dst_id: [u8; 8],
    ratchet_hdr: &[u8],
    out: &mut [u8; 14 + 20 + 8 + 36],
) -> Result<usize, CryptoError> {
    let imm = immutable_header_slice(frame).map_err(|_| CryptoError::TruncatedFrame)?;
    let total = 14 + 20 + 8 + ratchet_hdr.len();
    if total > out.len() {
        return Err(CryptoError::FrameTooLarge);
    }
    if let Some(s) = out.get_mut(0..14) {
        s.copy_from_slice(b"kestrel-v1-uni");
    }
    if let Some(s) = out.get_mut(14..34) {
        s.copy_from_slice(imm);
    }
    if let Some(s) = out.get_mut(34..42) {
        s.copy_from_slice(&full_dst_id);
    }
    if let Some(s) = out.get_mut(42..total) {
        s.copy_from_slice(ratchet_hdr);
    }
    Ok(total)
}

/// Noise_IK / Noise_IKpsk2 handshake state (`RFC-0003 §3.1`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct NoiseHandshake {
    #[zeroize(skip)]
    local_node_id: [u8; 8],
    #[zeroize(skip)]
    remote_node_id: [u8; 8],
    local_x_priv: [u8; 32],
    #[zeroize(skip)]
    local_x_pub: [u8; 32],
    #[zeroize(skip)]
    remote_x_pub: [u8; 32],
    #[zeroize(skip)]
    initiator: bool,
    e_priv: [u8; 32],
    #[zeroize(skip)]
    e_pub: [u8; 32],
    #[zeroize(skip)]
    re_pub: Option<[u8; 32]>,
    psk: Option<[u8; 32]>,
    ss: SymmetricState,
}

impl NoiseHandshake {
    /// Initialize a `Noise_IK_25519_ChaChaPoly_BLAKE2s` (or `IKpsk2` when `psk.is_some()`) handshake.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        local: &crate::crypto::NodeIdentity,
        remote_node_id: [u8; 8],
        remote_ed_pub: [u8; 32],
        remote_x_pub: [u8; 32],
        initiator: bool,
        ephemeral_priv: [u8; 32],
        psk: Option<[u8; 32]>,
    ) -> Result<Self, CryptoError> {
        if is_low_order_x25519(&remote_x_pub) {
            return Err(CryptoError::WeakX25519Key);
        }
        let e_pub = x25519_public(&ephemeral_priv)?;
        let proto: &[u8] = if psk.is_some() {
            b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
        } else {
            b"Noise_IK_25519_ChaChaPoly_BLAKE2s"
        };
        let mut ss = SymmetricState::new(proto);

        let mut prologue = [0u8; 16 + 8 + 8 + 32 + 32];
        if let Some(s) = prologue.get_mut(0..16) {
            s.copy_from_slice(b"kestrel-v1-dm-hs");
        }
        if initiator {
            if let Some(s) = prologue.get_mut(16..24) {
                s.copy_from_slice(local.node_id());
            }
            if let Some(s) = prologue.get_mut(24..32) {
                s.copy_from_slice(&remote_node_id);
            }
            if let Some(s) = prologue.get_mut(32..64) {
                s.copy_from_slice(local.ed_pub());
            }
            if let Some(s) = prologue.get_mut(64..96) {
                s.copy_from_slice(&remote_ed_pub);
            }
            ss.mix_hash(&prologue);
            ss.mix_hash(&remote_x_pub);
        } else {
            if let Some(s) = prologue.get_mut(16..24) {
                s.copy_from_slice(&remote_node_id);
            }
            if let Some(s) = prologue.get_mut(24..32) {
                s.copy_from_slice(local.node_id());
            }
            if let Some(s) = prologue.get_mut(32..64) {
                s.copy_from_slice(&remote_ed_pub);
            }
            if let Some(s) = prologue.get_mut(64..96) {
                s.copy_from_slice(local.ed_pub());
            }
            ss.mix_hash(&prologue);
            ss.mix_hash(local.x_pub());
        }

        Ok(Self {
            local_node_id: *local.node_id(),
            remote_node_id,
            local_x_priv: *local.x_priv(),
            local_x_pub: *local.x_pub(),
            remote_x_pub,
            initiator,
            e_priv: ephemeral_priv,
            e_pub,
            re_pub: None,
            psk,
            ss,
        })
    }

    /// Initiator writes Noise_IK message 1 (`e, es, s, ss` + encrypted payload).
    pub fn write_msg1(&mut self, payload: &[u8], out: &mut [u8]) -> Result<usize, CryptoError> {
        if !self.initiator {
            return Err(CryptoError::InvalidHandshakeState);
        }
        if out.len() < 32 + 48 + payload.len() + 16 {
            return Err(CryptoError::FrameTooLarge);
        }
        if let Some(dst) = out.get_mut(..32) {
            dst.copy_from_slice(&self.e_pub);
        }
        self.ss.mix_hash(&self.e_pub);
        if self.psk.is_some() {
            self.ss.mix_key(&self.e_pub);
        }
        let mut es = x25519_dh(&self.e_priv, &self.remote_x_pub)?;
        self.ss.mix_key(&es);
        es.zeroize();

        let s_len = self.ss.encrypt_and_hash(
            &self.local_x_pub,
            out.get_mut(32..).ok_or(CryptoError::FrameTooLarge)?,
        )?;
        let mut ss_dh = x25519_dh(&self.local_x_priv, &self.remote_x_pub)?;
        self.ss.mix_key(&ss_dh);
        ss_dh.zeroize();

        let p_len = self.ss.encrypt_and_hash(
            payload,
            out.get_mut(32 + s_len..)
                .ok_or(CryptoError::FrameTooLarge)?,
        )?;
        Ok(32 + s_len + p_len)
    }

    /// Responder reads Noise_IK message 1 and outputs decrypted payload into `payload_out`.
    pub fn read_msg1(&mut self, msg: &[u8], payload_out: &mut [u8]) -> Result<usize, CryptoError> {
        if self.initiator || msg.len() < 32 + 48 + 16 {
            return Err(CryptoError::InvalidHandshakeState);
        }
        let mut re = [0u8; 32];
        re.copy_from_slice(msg.get(..32).ok_or(CryptoError::TruncatedFrame)?);
        if is_low_order_x25519(&re) {
            return Err(CryptoError::WeakX25519Key);
        }
        self.re_pub = Some(re);
        self.ss.mix_hash(&re);
        if self.psk.is_some() {
            self.ss.mix_key(&re);
        }
        let mut es = x25519_dh(&self.local_x_priv, &re)?;
        self.ss.mix_key(&es);
        es.zeroize();

        let mut rs_dec = [0u8; 32];
        let rs_ct = msg.get(32..80).ok_or(CryptoError::TruncatedFrame)?;
        let n_rs = self.ss.decrypt_and_hash(rs_ct, &mut rs_dec)?;
        if n_rs != 32 || rs_dec.ct_eq(&self.remote_x_pub).unwrap_u8() == 0 {
            return Err(CryptoError::StaticKeyMismatch);
        }
        let mut ss_dh = x25519_dh(&self.local_x_priv, &rs_dec)?;
        self.ss.mix_key(&ss_dh);
        ss_dh.zeroize();

        let p_ct = msg.get(80..).ok_or(CryptoError::TruncatedFrame)?;
        self.ss.decrypt_and_hash(p_ct, payload_out)
    }

    /// Responder writes Noise_IK message 2 and transitions into a `DmSession`.
    pub fn write_msg2(
        mut self,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<(usize, DmSession), CryptoError> {
        let Some(re) = self.re_pub else {
            return Err(CryptoError::InvalidHandshakeState);
        };
        if self.initiator || out.len() < 32 + payload.len() + 16 {
            return Err(CryptoError::FrameTooLarge);
        }
        if let Some(dst) = out.get_mut(..32) {
            dst.copy_from_slice(&self.e_pub);
        }
        self.ss.mix_hash(&self.e_pub);
        if self.psk.is_some() {
            self.ss.mix_key(&self.e_pub);
        }
        let mut ee = x25519_dh(&self.e_priv, &re)?;
        self.ss.mix_key(&ee);
        ee.zeroize();
        let mut se = x25519_dh(&self.e_priv, &self.remote_x_pub)?;
        self.ss.mix_key(&se);
        se.zeroize();
        if let Some(psk) = self.psk {
            self.ss.mix_key_and_hash(&psk);
        }
        let p_len = self.ss.encrypt_and_hash(
            payload,
            out.get_mut(32..).ok_or(CryptoError::FrameTooLarge)?,
        )?;
        let session = self.split();
        Ok((32 + p_len, session))
    }

    /// Initiator reads Noise_IK message 2 and transitions into a `DmSession`.
    pub fn read_msg2(
        mut self,
        msg: &[u8],
        payload_out: &mut [u8],
    ) -> Result<(usize, DmSession), CryptoError> {
        if !self.initiator || msg.len() < 32 + 16 {
            return Err(CryptoError::InvalidHandshakeState);
        }
        let mut re = [0u8; 32];
        re.copy_from_slice(msg.get(..32).ok_or(CryptoError::TruncatedFrame)?);
        if is_low_order_x25519(&re) {
            return Err(CryptoError::WeakX25519Key);
        }
        self.re_pub = Some(re);
        self.ss.mix_hash(&re);
        if self.psk.is_some() {
            self.ss.mix_key(&re);
        }
        let mut ee = x25519_dh(&self.e_priv, &re)?;
        self.ss.mix_key(&ee);
        ee.zeroize();
        let mut se = x25519_dh(&self.local_x_priv, &re)?;
        self.ss.mix_key(&se);
        se.zeroize();
        if let Some(psk) = self.psk {
            self.ss.mix_key_and_hash(&psk);
        }
        let p_ct = msg.get(32..).ok_or(CryptoError::TruncatedFrame)?;
        let n = self.ss.decrypt_and_hash(p_ct, payload_out)?;
        let session = self.split();
        Ok((n, session))
    }

    fn split(&self) -> DmSession {
        let ck_hs = &self.ss.ck;
        let h = self.ss.h;
        let root_key = hkdf_expand_32(ck_hs, &[b"kestrel-v1-rk", &h]);
        let ck_i2r = hkdf_expand_32(ck_hs, &[b"kestrel-v1-i2r", &h]);
        let ck_r2i = hkdf_expand_32(ck_hs, &[b"kestrel-v1-r2i", &h]);
        let ack_i2r = hkdf_expand_32(ck_hs, &[b"kestrel-v1-ack-i2r", &h]);
        let ack_r2i = hkdf_expand_32(ck_hs, &[b"kestrel-v1-ack-r2i", &h]);
        let sas_bytes = hkdf_expand_4(ck_hs, &[b"kestrel-v1-sas", &h]);
        let sas_code = u32::from_le_bytes(sas_bytes) % 1_000_000;

        DmSession {
            local_node_id: self.local_node_id,
            remote_node_id: self.remote_node_id,
            is_initiator: self.initiator,
            root_key,
            ck_send: if self.initiator { ck_i2r } else { ck_r2i },
            ck_recv: if self.initiator { ck_r2i } else { ck_i2r },
            ack_key_send: if self.initiator { ack_i2r } else { ack_r2i },
            ack_key_recv: if self.initiator { ack_r2i } else { ack_i2r },
            sas_code,
            handshake_hash: h,
            dh_priv: self.e_priv,
            dh_pub: self.e_pub,
            peer_dh_pub: self.re_pub.unwrap_or(self.remote_x_pub),
            dh_gen_send: 0,
            dh_gen_recv: 0,
            send_step: 0,
            recv_step: 0,
            skipped: [SkippedKey::empty(); MAX_SKIPPED_KEYS],
            skipped_len: 0,
        }
    }
}

#[derive(Clone, Copy, Zeroize)]
struct SkippedKey {
    used: bool,
    dh_gen: u8,
    step: u16,
    mk: [u8; 32],
}

impl SkippedKey {
    const fn empty() -> Self {
        Self {
            used: false,
            dh_gen: 0,
            step: 0,
            mk: [0u8; 32],
        }
    }
}

/// Decoded authenticated `ACK_RECEIPT` fields (`RFC-0003 §4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedAck {
    /// Wire header of the receipt frame.
    pub header: FrameHeader,
    /// Epoch of acknowledged frame.
    pub acked_epoch: u16,
    /// Sequence number of acknowledged frame.
    pub acked_seq: u32,
    /// Status code (`0 = OK`).
    pub status_code: u8,
    /// Hops observed by recipient.
    pub hops_observed: u8,
}

/// Forward-secret ratcheted DM session with separated `ACK_RECEIPT` keys.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DmSession {
    #[zeroize(skip)]
    local_node_id: [u8; 8],
    #[zeroize(skip)]
    remote_node_id: [u8; 8],
    #[zeroize(skip)]
    is_initiator: bool,
    root_key: [u8; 32],
    ck_send: [u8; 32],
    ck_recv: [u8; 32],
    ack_key_send: [u8; 32],
    ack_key_recv: [u8; 32],
    #[zeroize(skip)]
    sas_code: u32,
    #[zeroize(skip)]
    handshake_hash: [u8; 32],
    dh_priv: [u8; 32],
    #[zeroize(skip)]
    dh_pub: [u8; 32],
    #[zeroize(skip)]
    peer_dh_pub: [u8; 32],
    #[zeroize(skip)]
    dh_gen_send: u8,
    #[zeroize(skip)]
    dh_gen_recv: u8,
    #[zeroize(skip)]
    send_step: u16,
    #[zeroize(skip)]
    recv_step: u16,
    skipped: [SkippedKey; MAX_SKIPPED_KEYS],
    #[zeroize(skip)]
    skipped_len: usize,
}

impl DmSession {
    /// 6-digit Short Authentication String (`000000..=999999`) derived from Noise handshake hash.
    #[must_use]
    pub const fn sas_code(&self) -> u32 {
        self.sas_code
    }

    /// 32-byte final Noise handshake hash `h`.
    #[must_use]
    pub const fn handshake_hash(&self) -> &[u8; 32] {
        &self.handshake_hash
    }

    const fn send_dir(&self) -> u16 {
        if self.is_initiator {
            DIR_INIT_TO_RESP
        } else {
            DIR_RESP_TO_INIT
        }
    }

    const fn recv_dir(&self) -> u16 {
        if self.is_initiator {
            DIR_RESP_TO_INIT
        } else {
            DIR_INIT_TO_RESP
        }
    }

    fn step_chain(ck: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
        let mk = hkdf_expand_32(ck, &[b"kestrel-v1-mk"]);
        let ck_next = hkdf_expand_32(ck, &[b"kestrel-v1-ck"]);
        (ck_next, mk)
    }

    fn push_skipped(&mut self, dh_gen: u8, step: u16, mk: [u8; 32]) {
        if self.skipped_len >= MAX_SKIPPED_KEYS {
            if let Some(first) = self.skipped.first_mut() {
                first.zeroize();
            }
            self.skipped.copy_within(1.., 0);
            self.skipped_len = MAX_SKIPPED_KEYS - 1;
        }
        if let Some(slot) = self.skipped.get_mut(self.skipped_len) {
            *slot = SkippedKey {
                used: true,
                dh_gen,
                step,
                mk,
            };
            self.skipped_len += 1;
        }
    }

    fn take_skipped(&mut self, dh_gen: u8, step: u16) -> Option<[u8; 32]> {
        for i in 0..self.skipped_len {
            if let Some(slot) = self.skipped.get(i) {
                if slot.used && slot.dh_gen == dh_gen && slot.step == step {
                    let mk = slot.mk;
                    if let Some(slice) = self.skipped.get_mut(..self.skipped_len) {
                        slice.copy_within(i + 1.., i);
                    }
                    self.skipped_len = self.skipped_len.saturating_sub(1);
                    if let Some(tail) = self.skipped.get_mut(self.skipped_len) {
                        tail.zeroize();
                    }
                    return Some(mk);
                }
            }
        }
        None
    }

    /// Encrypt a forward-secret `DM_DATA` frame into `out`, optionally performing a DH ratchet step.
    #[allow(clippy::too_many_arguments)]
    pub fn encrypt_dm(
        &mut self,
        epoch: u16,
        seq: u32,
        payload_cbor: &[u8],
        hop_start: u8,
        want_ack: bool,
        ok_to_bridge: bool,
        new_dh_priv: Option<[u8; 32]>,
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        let mut r_hdr = [0u8; 36];
        let r_len: usize;
        if let Some(mut dh_priv) = new_dh_priv {
            let new_pub = x25519_public(&dh_priv)?;
            let mut dh_out = x25519_dh(&dh_priv, &self.peer_dh_pub)?;
            let mut prk = hkdf_extract(&self.root_key, &dh_out);
            self.root_key = hkdf_expand_32(&prk, &[b"kestrel-v1-dhrk"]);
            self.ck_send = hkdf_expand_32(&prk, &[b"kestrel-v1-dhck"]);
            dh_out.zeroize();
            prk.zeroize();
            self.dh_priv = dh_priv;
            dh_priv.zeroize();
            self.dh_pub = new_pub;
            self.dh_gen_send = self.dh_gen_send.wrapping_add(1);
            self.send_step = 0;

            let step_le = self.send_step.to_le_bytes();
            r_hdr[0] = 0x01;
            r_hdr[1] = self.dh_gen_send;
            r_hdr[2] = step_le[0];
            r_hdr[3] = step_le[1];
            r_hdr[4..36].copy_from_slice(&new_pub);
            r_len = 36;
        } else {
            let step_le = self.send_step.to_le_bytes();
            r_hdr[0] = 0x00;
            r_hdr[1] = self.dh_gen_send;
            r_hdr[2] = step_le[0];
            r_hdr[3] = step_le[1];
            r_len = 4;
        }

        let total = HEADER_LEN + r_len + payload_cbor.len() + AEAD_TAG_LEN;
        if total > LORA_MAX_FRAME_LEN || total > out.len() {
            return Err(CryptoError::FrameTooLarge);
        }

        let (ck_next, mut mk) = Self::step_chain(&self.ck_send);
        self.ck_send = ck_next;
        self.send_step = self.send_step.wrapping_add(1);

        let dst_tag = [
            self.remote_node_id[0],
            self.remote_node_id[1],
            self.remote_node_id[2],
            self.remote_node_id[3],
        ];
        let hdr = FrameHeader {
            hop_limit: hop_start,
            transit_flags: 0,
            next_hop: 0,
            relay_id: 0,
            frame_type: FrameType::DmData,
            hop_start,
            want_ack,
            ok_to_bridge,
            is_broadcast: false,
            qos_class: 2,
            src_id: self.local_node_id,
            dst_tag,
            epoch,
            seq,
        };
        hdr.encode(out).map_err(|_| CryptoError::FrameTooLarge)?;
        let r_slice = r_hdr.get(..r_len).ok_or(CryptoError::FrameTooLarge)?;
        if let Some(dst) = out.get_mut(HEADER_LEN..HEADER_LEN + r_len) {
            dst.copy_from_slice(r_slice);
        }

        let mut aad_buf = [0u8; 14 + 20 + 8 + 36];
        let aad_len = build_unicast_aad(out, self.remote_node_id, r_slice, &mut aad_buf)?;
        let aad = aad_buf.get(..aad_len).ok_or(CryptoError::FrameTooLarge)?;
        let nonce = build_nonce(DOMAIN_DM_DATA, self.send_dir(), epoch, seq);

        let body_start = HEADER_LEN + r_len;
        if let Some(pt_dst) = out.get_mut(body_start..body_start + payload_cbor.len()) {
            pt_dst.copy_from_slice(payload_cbor);
        }
        let ct_len = aead_encrypt_in_place(
            &mk,
            &nonce,
            aad,
            out.get_mut(body_start..)
                .ok_or(CryptoError::FrameTooLarge)?,
            payload_cbor.len(),
        );
        mk.zeroize();
        let written = ct_len?;
        Ok(body_start + written)
    }

    /// Decrypt and authenticate a `DM_DATA` frame into `pt_out` without mutating state on error.
    #[allow(clippy::too_many_lines)]
    pub fn decrypt_dm(
        &mut self,
        frame: &[u8],
        pt_out: &mut [u8],
    ) -> Result<(FrameHeader, usize), CryptoError> {
        let hdr = FrameHeader::decode(frame, LORA_MAX_FRAME_LEN)
            .map_err(|_| CryptoError::TruncatedFrame)?;
        if hdr.frame_type != FrameType::DmData {
            return Err(CryptoError::WrongFrameType);
        }
        let expected_tag = [
            self.local_node_id[0],
            self.local_node_id[1],
            self.local_node_id[2],
            self.local_node_id[3],
        ];
        if hdr.src_id != self.remote_node_id || hdr.dst_tag != expected_tag {
            return Err(CryptoError::AddressMismatch);
        }

        let body = frame.get(HEADER_LEN..).ok_or(CryptoError::TruncatedFrame)?;
        if body.len() < 4 + AEAD_TAG_LEN + 1 {
            return Err(CryptoError::TruncatedFrame);
        }
        let r_flags = *body.first().ok_or(CryptoError::TruncatedFrame)?;
        let dh_gen = *body.get(1).ok_or(CryptoError::TruncatedFrame)?;
        let msg_step = u16::from_le_bytes([
            *body.get(2).ok_or(CryptoError::TruncatedFrame)?,
            *body.get(3).ok_or(CryptoError::TruncatedFrame)?,
        ]);
        if (r_flags & !0x01) != 0 {
            return Err(CryptoError::InvalidRatchetHeader);
        }
        let has_dh = (r_flags & 0x01) != 0;
        let (r_hdr, peer_new_pub, ct) = if has_dh {
            if body.len() < 36 + AEAD_TAG_LEN + 1 {
                return Err(CryptoError::TruncatedFrame);
            }
            let mut pub_b = [0u8; 32];
            pub_b.copy_from_slice(body.get(4..36).ok_or(CryptoError::TruncatedFrame)?);
            (
                body.get(..36).ok_or(CryptoError::TruncatedFrame)?,
                Some(pub_b),
                body.get(36..).ok_or(CryptoError::TruncatedFrame)?,
            )
        } else {
            (
                body.get(..4).ok_or(CryptoError::TruncatedFrame)?,
                None,
                body.get(4..).ok_or(CryptoError::TruncatedFrame)?,
            )
        };

        let mut aad_buf = [0u8; 14 + 20 + 8 + 36];
        let aad_len = build_unicast_aad(frame, self.local_node_id, r_hdr, &mut aad_buf)?;
        let aad = aad_buf.get(..aad_len).ok_or(CryptoError::FrameTooLarge)?;
        let nonce = build_nonce(DOMAIN_DM_DATA, self.recv_dir(), hdr.epoch, hdr.seq);

        // 1. Check skipped-key cache (peek first so failed auth doesn't consume key)
        for i in 0..self.skipped_len {
            if let Some(slot) = self.skipped.get(i) {
                if slot.used && slot.dh_gen == dh_gen && slot.step == msg_step {
                    let n = aead_decrypt(&slot.mk, &nonce, aad, ct, pt_out)?;
                    let _ = self.take_skipped(dh_gen, msg_step);
                    return Ok((hdr, n));
                }
            }
        }

        // 2. Candidate ratchet advance (committed ONLY on Poly1305 success)
        let mut cand_root = self.root_key;
        let mut cand_ck = self.ck_recv;
        let mut cand_peer_pub = self.peer_dh_pub;
        let mut cand_dh_gen = self.dh_gen_recv;
        let mut cand_recv_step = self.recv_step;

        if has_dh && dh_gen != self.dh_gen_recv {
            let new_pub = peer_new_pub.ok_or(CryptoError::InvalidRatchetHeader)?;
            let mut dh_out = x25519_dh(&self.dh_priv, &new_pub)?;
            let mut prk = hkdf_extract(&cand_root, &dh_out);
            cand_root = hkdf_expand_32(&prk, &[b"kestrel-v1-dhrk"]);
            cand_ck = hkdf_expand_32(&prk, &[b"kestrel-v1-dhck"]);
            dh_out.zeroize();
            prk.zeroize();
            cand_peer_pub = new_pub;
            cand_dh_gen = dh_gen;
            cand_recv_step = 0;
        } else if dh_gen != self.dh_gen_recv {
            return Err(CryptoError::UnknownDhGeneration);
        }

        if msg_step < cand_recv_step {
            return Err(CryptoError::ReplayOrMissingSkippedKey);
        }
        let skip = msg_step - cand_recv_step;
        if skip > MAX_SKIP_ADVANCE {
            return Err(CryptoError::SkipLimitExceeded);
        }

        let mut staged = [SkippedKey::empty(); MAX_SKIP_ADVANCE as usize];
        let mut staged_len = 0usize;
        let mut s = cand_recv_step;
        while s < msg_step {
            let (next_ck, skipped_mk) = Self::step_chain(&cand_ck);
            cand_ck = next_ck;
            if let Some(slot) = staged.get_mut(staged_len) {
                *slot = SkippedKey {
                    used: true,
                    dh_gen: cand_dh_gen,
                    step: s,
                    mk: skipped_mk,
                };
                staged_len += 1;
            }
            s += 1;
        }
        let (next_ck, mut mk) = Self::step_chain(&cand_ck);
        cand_ck = next_ck;

        let res = aead_decrypt(&mk, &nonce, aad, ct, pt_out);
        mk.zeroize();
        let pt_len = match res {
            Ok(n) => n,
            Err(e) => {
                cand_root.zeroize();
                cand_ck.zeroize();
                for entry in staged.iter_mut().take(staged_len) {
                    entry.zeroize();
                }
                return Err(e);
            }
        };

        self.root_key = cand_root;
        self.ck_recv = cand_ck;
        self.peer_dh_pub = cand_peer_pub;
        self.dh_gen_recv = cand_dh_gen;
        self.recv_step = msg_step.wrapping_add(1);
        for i in 0..staged_len {
            if let Some(entry) = staged.get_mut(i) {
                self.push_skipped(entry.dh_gen, entry.step, entry.mk);
                entry.zeroize();
            }
        }
        Ok((hdr, pt_len))
    }

    /// Build a domain-separated authenticated `ACK_RECEIPT` frame (`RFC-0003 §4`).
    #[allow(clippy::too_many_arguments)]
    pub fn build_ack_receipt(
        &self,
        epoch: u16,
        seq: u32,
        acked_epoch: u16,
        acked_seq: u32,
        status_code: u8,
        hops_observed: u8,
        ack_hop_budget: u8,
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        let total = HEADER_LEN + 10 + AEAD_TAG_LEN;
        if total > LORA_MAX_FRAME_LEN || total > out.len() {
            return Err(CryptoError::FrameTooLarge);
        }
        let dst_tag = [
            self.remote_node_id[0],
            self.remote_node_id[1],
            self.remote_node_id[2],
            self.remote_node_id[3],
        ];
        let hdr = FrameHeader {
            hop_limit: ack_hop_budget,
            transit_flags: 0,
            next_hop: 0,
            relay_id: 0,
            frame_type: FrameType::AckReceipt,
            hop_start: ack_hop_budget,
            want_ack: false,
            ok_to_bridge: false,
            is_broadcast: false,
            qos_class: 3,
            src_id: self.local_node_id,
            dst_tag,
            epoch,
            seq,
        };
        hdr.encode(out).map_err(|_| CryptoError::FrameTooLarge)?;

        let ae = acked_epoch.to_le_bytes();
        let asq = acked_seq.to_le_bytes();
        let pt = [
            ae[0],
            ae[1],
            asq[0],
            asq[1],
            asq[2],
            asq[3],
            status_code,
            hops_observed,
            0,
            0,
        ];
        if let Some(dst) = out.get_mut(HEADER_LEN..HEADER_LEN + 10) {
            dst.copy_from_slice(&pt);
        }
        let mut aad_buf = [0u8; 14 + 20 + 8 + 36];
        let aad_len = build_unicast_aad(out, self.remote_node_id, &[], &mut aad_buf)?;
        let aad = aad_buf.get(..aad_len).ok_or(CryptoError::FrameTooLarge)?;
        let nonce = build_nonce(DOMAIN_ACK_RECEIPT, self.send_dir(), epoch, seq);

        let ct_len = aead_encrypt_in_place(
            &self.ack_key_send,
            &nonce,
            aad,
            out.get_mut(HEADER_LEN..)
                .ok_or(CryptoError::FrameTooLarge)?,
            10,
        )?;
        Ok(HEADER_LEN + ct_len)
    }

    /// Verify and decode an authenticated `ACK_RECEIPT` frame.
    pub fn verify_ack_receipt(&self, frame: &[u8]) -> Result<VerifiedAck, CryptoError> {
        let hdr = FrameHeader::decode(frame, LORA_MAX_FRAME_LEN)
            .map_err(|_| CryptoError::TruncatedFrame)?;
        if hdr.frame_type != FrameType::AckReceipt {
            return Err(CryptoError::WrongFrameType);
        }
        let expected_tag = [
            self.local_node_id[0],
            self.local_node_id[1],
            self.local_node_id[2],
            self.local_node_id[3],
        ];
        if hdr.src_id != self.remote_node_id || hdr.dst_tag != expected_tag {
            return Err(CryptoError::AddressMismatch);
        }
        let mut aad_buf = [0u8; 14 + 20 + 8 + 36];
        let aad_len = build_unicast_aad(frame, self.local_node_id, &[], &mut aad_buf)?;
        let aad = aad_buf.get(..aad_len).ok_or(CryptoError::FrameTooLarge)?;
        let nonce = build_nonce(DOMAIN_ACK_RECEIPT, self.recv_dir(), hdr.epoch, hdr.seq);

        let mut pt = [0u8; 16];
        let n = aead_decrypt(
            &self.ack_key_recv,
            &nonce,
            aad,
            frame.get(HEADER_LEN..).ok_or(CryptoError::TruncatedFrame)?,
            &mut pt,
        )?;
        if n != 10 || pt[8] != 0 || pt[9] != 0 {
            return Err(CryptoError::InvalidAckPayload);
        }
        Ok(VerifiedAck {
            header: hdr,
            acked_epoch: u16::from_le_bytes([pt[0], pt[1]]),
            acked_seq: u32::from_le_bytes([pt[2], pt[3], pt[4], pt[5]]),
            status_code: pt[6],
            hops_observed: pt[7],
        })
    }
}
