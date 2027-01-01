// SPDX-License-Identifier: Apache-2.0 OR MIT

//! RFC-0003 §3–§4: `Noise_IK_25519_ChaChaPoly_BLAKE2s` (+ `IKpsk2`),
//! directional symmetric + DH ratcheting (`DmSession`), SAS derivation,
//! and domain-separated `ACK_RECEIPT`.

use ed25519_dalek::{Signature, VerifyingKey};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::{
    aead_decrypt, aead_encrypt_in_place, blake2s_256, blake2s_256_parts, derive_node_id,
    hkdf_expand_32, hkdf_expand_4, hkdf_extract, is_low_order_x25519, noise_hkdf_2, noise_hkdf_3,
    x25519_dh, x25519_public, CryptoError,
};
use crate::open::OpenIdentity;
use crate::wire::{
    immutable_header_slice, FrameHeader, FrameType, AEAD_TAG_LEN, HEADER_LEN, LORA_MAX_FRAME_LEN,
};

/// Maximum skipped out-of-order message keys retained per DM session (`RFC-0003 §3.3`).
pub const MAX_SKIPPED_KEYS: usize = 16;
/// Maximum ratchet step jump allowed in a single inbound frame (`RFC-0003 §3.3`).
pub const MAX_SKIP_ADVANCE: u16 = 32;
/// Minimum Noise_IK Msg1 body length (after `HEADER_LEN + 1 B stage`): `re(32) + enc(rs)(48) + tag(16)`.
pub const NOISE_IK_MSG1_MIN_LEN: usize = 32 + 48 + 16;
/// Exact RFC-0003 §6.4 (`R-01`) open-rescue Msg1 body length (after `HEADER_LEN + 1 B stage`):
/// `re(32) + enc(rs)(48) + enc(ed_pub(32) || sig(64))(112)`.
pub const OPEN_RESCUE_MSG1_LEN: usize = 32 + 48 + 96 + 16;

const DOMAIN_DM_DATA: u16 = 0x0001;
const DOMAIN_ACK_RECEIPT: u16 = 0x0003;
const DIR_INIT_TO_RESP: u16 = 0x0001;
const DIR_RESP_TO_INIT: u16 = 0x0002;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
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
        if self.n == u64::MAX {
            return Err(CryptoError::InvalidHandshakeState);
        }
        let nonce = self.nonce();
        let written = aead_encrypt_in_place(&k, &nonce, ad, out, pt.len())?;
        self.n += 1;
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
        if self.n == u64::MAX {
            return Err(CryptoError::InvalidHandshakeState);
        }
        let nonce = self.nonce();
        let n = aead_decrypt(&k, &nonce, ad, ct, out)?;
        self.n += 1;
        Ok(n)
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum HandshakeStage {
    Init,
    Msg1Done,
    Complete,
}

/// Noise_IK / Noise_IKpsk2 handshake state (`RFC-0003 §3.1`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct NoiseHandshake {
    #[zeroize(skip)]
    local_node_id: [u8; 8],
    #[zeroize(skip)]
    remote_node_id: [u8; 8],
    #[zeroize(skip)]
    rescue_incident_id: [u8; 8],
    local_x_priv: [u8; 32],
    #[zeroize(skip)]
    local_x_pub: [u8; 32],
    #[zeroize(skip)]
    remote_x_pub: [u8; 32],
    #[zeroize(skip)]
    initiator: bool,
    #[zeroize(skip)]
    stage: HandshakeStage,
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
            rescue_incident_id: [0u8; 8],
            local_x_priv: *local.x_priv(),
            local_x_pub: *local.x_pub(),
            remote_x_pub,
            initiator,
            stage: HandshakeStage::Init,
            e_priv: ephemeral_priv,
            e_pub,
            re_pub: None,
            psk,
            ss,
        })
    }

    /// Initialize an RFC-0003 §6.4 (`R-01`) post-SOS rescue `Noise_IK` **initiator** targeting a
    /// victim's unlinkable `(open_src_id, incident_id, open_pub, open_x25519)` learned solely from
    /// a verified `DISTRESS` / `DISTRESS_KEY` beacon.
    ///
    /// Domain-separated with 72-byte prologue `"kestrel-v1-sos-h" || initiator_node_id ||
    /// victim_open_src_id || incident_id || victim_open_ed_pub` so rescue handshakes can never
    /// collide with private node-identity handshakes or replay across victims or incidents.
    pub fn new_open_rescue_initiator(
        local: &crate::crypto::NodeIdentity,
        victim_open_src_id: [u8; 8],
        incident_id: [u8; 8],
        victim_open_ed_pub: [u8; 32],
        victim_open_x_pub: [u8; 32],
        ephemeral_priv: [u8; 32],
    ) -> Result<Self, CryptoError> {
        if is_low_order_x25519(&victim_open_x_pub) {
            return Err(CryptoError::WeakX25519Key);
        }
        let e_pub = x25519_public(&ephemeral_priv)?;
        let mut ss = SymmetricState::new(b"Noise_IK_25519_ChaChaPoly_BLAKE2s");
        let mut prologue = [0u8; 16 + 8 + 8 + 8 + 32];
        prologue[0..16].copy_from_slice(b"kestrel-v1-sos-h");
        prologue[16..24].copy_from_slice(local.node_id());
        prologue[24..32].copy_from_slice(&victim_open_src_id);
        prologue[32..40].copy_from_slice(&incident_id);
        prologue[40..72].copy_from_slice(&victim_open_ed_pub);
        ss.mix_hash(&prologue);
        ss.mix_hash(&victim_open_x_pub);
        Ok(Self {
            local_node_id: *local.node_id(),
            remote_node_id: victim_open_src_id,
            rescue_incident_id: incident_id,
            local_x_priv: *local.x_priv(),
            local_x_pub: *local.x_pub(),
            remote_x_pub: victim_open_x_pub,
            initiator: true,
            stage: HandshakeStage::Init,
            e_priv: ephemeral_priv,
            e_pub,
            re_pub: None,
            psk: None,
            ss,
        })
    }

    /// Initialize an RFC-0003 §6.4 (`R-01`) post-SOS rescue `Noise_IK` **responder** using the
    /// victim's dedicated `OpenIdentity::open_x_priv()` bound to the active `incident_id`, without
    /// requiring the initiating SAR responder to be present in the victim's keystore beforehand.
    pub fn new_open_rescue_responder(
        victim_open: &OpenIdentity,
        incident_id: [u8; 8],
        remote_node_id: [u8; 8],
        ephemeral_priv: [u8; 32],
    ) -> Result<Self, CryptoError> {
        let e_pub = x25519_public(&ephemeral_priv)?;
        let mut ss = SymmetricState::new(b"Noise_IK_25519_ChaChaPoly_BLAKE2s");
        let mut prologue = [0u8; 16 + 8 + 8 + 8 + 32];
        prologue[0..16].copy_from_slice(b"kestrel-v1-sos-h");
        prologue[16..24].copy_from_slice(&remote_node_id);
        prologue[24..32].copy_from_slice(victim_open.open_src_id());
        prologue[32..40].copy_from_slice(&incident_id);
        prologue[40..72].copy_from_slice(victim_open.open_pub());
        ss.mix_hash(&prologue);
        ss.mix_hash(victim_open.open_x25519());
        Ok(Self {
            local_node_id: *victim_open.open_src_id(),
            remote_node_id,
            rescue_incident_id: incident_id,
            local_x_priv: *victim_open.open_x_priv(),
            local_x_pub: *victim_open.open_x25519(),
            remote_x_pub: [0u8; 32],
            initiator: false,
            stage: HandshakeStage::Init,
            e_priv: ephemeral_priv,
            e_pub,
            re_pub: None,
            psk: None,
            ss,
        })
    }

    /// Initiator writes a self-certified RFC-0003 §6.4 rescue Msg1 bound to the 20-byte immutable
    /// frame header (`frame[6..26]`), encrypting `local.ed_pub() || Ed25519.Sign("kestrel-v1-sos-bind"
    /// || local.x_pub() || victim_open_src_id || incident_id)` inside the AEAD payload (`192 B`
    /// Noise body; `219 B` total LoRa wire frame).
    pub fn write_open_rescue_msg1_bound(
        &mut self,
        local: &crate::crypto::NodeIdentity,
        imm_hdr_20: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        if !self.initiator || self.stage != HandshakeStage::Init {
            return Err(CryptoError::InvalidHandshakeState);
        }
        let mut bind_msg = [0u8; 19 + 32 + 8 + 8];
        bind_msg[0..19].copy_from_slice(b"kestrel-v1-sos-bind");
        bind_msg[19..51].copy_from_slice(local.x_pub());
        bind_msg[51..59].copy_from_slice(&self.remote_node_id);
        bind_msg[59..67].copy_from_slice(&self.rescue_incident_id);
        let sig = local.sign(&bind_msg);
        let mut payload = [0u8; 96];
        payload[0..32].copy_from_slice(local.ed_pub());
        payload[32..96].copy_from_slice(&sig);
        self.write_msg1_bound(imm_hdr_20, &payload, out)
    }

    /// Responder transactionally reads and self-certifies an RFC-0003 §6.4 rescue Msg1 bound to
    /// `imm_hdr_20` and `incident_id`, returning the authenticated `(remote_ed_pub, remote_x_pub)`
    /// pair ONLY after Noise AEAD, low-order key rejection, `derive_node_id(remote_ed_pub) ==
    /// remote_node_id`, and strict Ed25519 per-incident binding verification all succeed.
    pub fn read_open_rescue_msg1_bound(
        &mut self,
        imm_hdr_20: &[u8],
        msg: &[u8],
    ) -> Result<([u8; 32], [u8; 32]), CryptoError> {
        if imm_hdr_20.len() != 20 {
            return Err(CryptoError::TruncatedFrame);
        }
        if self.initiator || self.stage != HandshakeStage::Init || msg.len() != OPEN_RESCUE_MSG1_LEN
        {
            return Err(CryptoError::InvalidHandshakeState);
        }
        let mut re = [0u8; 32];
        re.copy_from_slice(msg.get(..32).ok_or(CryptoError::TruncatedFrame)?);
        if is_low_order_x25519(&re) {
            return Err(CryptoError::WeakX25519Key);
        }
        let mut cand_ss = self.ss.clone();
        cand_ss.mix_hash(imm_hdr_20);
        cand_ss.mix_hash(&re);
        let mut es = x25519_dh(&self.local_x_priv, &re)?;
        cand_ss.mix_key(&es);
        es.zeroize();

        let mut rs_dec = [0u8; 32];
        let rs_ct = msg.get(32..80).ok_or(CryptoError::TruncatedFrame)?;
        let n_rs = cand_ss.decrypt_and_hash(rs_ct, &mut rs_dec)?;
        if n_rs != 32 || is_low_order_x25519(&rs_dec) {
            rs_dec.zeroize();
            return Err(CryptoError::WeakX25519Key);
        }
        let mut ss_dh = x25519_dh(&self.local_x_priv, &rs_dec)?;
        cand_ss.mix_key(&ss_dh);
        ss_dh.zeroize();

        let p_ct = msg.get(80..).ok_or(CryptoError::TruncatedFrame)?;
        let mut payload = [0u8; 112];
        let p_len = cand_ss.decrypt_and_hash(p_ct, &mut payload)?;
        if p_len != 96 {
            rs_dec.zeroize();
            payload.zeroize();
            return Err(CryptoError::TruncatedFrame);
        }
        let mut remote_ed_pub = [0u8; 32];
        let mut sig_bytes = [0u8; 64];
        remote_ed_pub.copy_from_slice(&payload[0..32]);
        sig_bytes.copy_from_slice(&payload[32..96]);
        payload.zeroize();

        let derived_id = derive_node_id(&remote_ed_pub)?;
        if derived_id.ct_eq(&self.remote_node_id).unwrap_u8() == 0 {
            rs_dec.zeroize();
            return Err(CryptoError::NodeIdMismatch);
        }
        let vk =
            VerifyingKey::from_bytes(&remote_ed_pub).map_err(|_| CryptoError::InvalidSignature)?;
        let mut bind_msg = [0u8; 19 + 32 + 8 + 8];
        bind_msg[0..19].copy_from_slice(b"kestrel-v1-sos-bind");
        bind_msg[19..51].copy_from_slice(&rs_dec);
        bind_msg[51..59].copy_from_slice(&self.local_node_id);
        bind_msg[59..67].copy_from_slice(&self.rescue_incident_id);
        let sig = Signature::from_bytes(&sig_bytes);
        if vk.verify_strict(&bind_msg, &sig).is_err() {
            rs_dec.zeroize();
            return Err(CryptoError::InvalidSignature);
        }

        self.remote_x_pub = rs_dec;
        self.re_pub = Some(re);
        self.ss = cand_ss;
        self.stage = HandshakeStage::Msg1Done;
        Ok((remote_ed_pub, rs_dec))
    }

    /// Initiator writes Noise_IK message 1 (`e, es, s, ss` + encrypted payload).
    pub fn write_msg1(&mut self, payload: &[u8], out: &mut [u8]) -> Result<usize, CryptoError> {
        self.write_msg1_inner(None, payload, out)
    }

    /// Initiator writes Noise_IK message 1 while binding the 20-byte immutable wire frame header
    /// (`frame[6..26]`, including `epoch` and `seq`) into the Noise handshake hash (`KA-11`, `KA-45`).
    pub fn write_msg1_bound(
        &mut self,
        imm_hdr_20: &[u8],
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        if imm_hdr_20.len() != 20 {
            return Err(CryptoError::TruncatedFrame);
        }
        self.write_msg1_inner(Some(imm_hdr_20), payload, out)
    }

    fn write_msg1_inner(
        &mut self,
        imm_hdr_20: Option<&[u8]>,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        if !self.initiator || self.stage != HandshakeStage::Init {
            return Err(CryptoError::InvalidHandshakeState);
        }
        if out.len() < 32 + 48 + payload.len() + 16 {
            return Err(CryptoError::FrameTooLarge);
        }
        let mut cand_ss = self.ss.clone();
        if let Some(imm) = imm_hdr_20 {
            cand_ss.mix_hash(imm);
        }
        if let Some(dst) = out.get_mut(..32) {
            dst.copy_from_slice(&self.e_pub);
        }
        cand_ss.mix_hash(&self.e_pub);
        if self.psk.is_some() {
            cand_ss.mix_key(&self.e_pub);
        }
        let mut es = x25519_dh(&self.e_priv, &self.remote_x_pub)?;
        cand_ss.mix_key(&es);
        es.zeroize();

        let s_len = cand_ss.encrypt_and_hash(
            &self.local_x_pub,
            out.get_mut(32..).ok_or(CryptoError::FrameTooLarge)?,
        )?;
        let mut ss_dh = x25519_dh(&self.local_x_priv, &self.remote_x_pub)?;
        cand_ss.mix_key(&ss_dh);
        ss_dh.zeroize();

        let p_len = cand_ss.encrypt_and_hash(
            payload,
            out.get_mut(32 + s_len..)
                .ok_or(CryptoError::FrameTooLarge)?,
        )?;
        self.ss = cand_ss;
        self.stage = HandshakeStage::Msg1Done;
        Ok(32 + s_len + p_len)
    }

    /// Responder reads Noise_IK message 1 transactionally (commits ONLY after AEAD authentication).
    pub fn read_msg1(&mut self, msg: &[u8], payload_out: &mut [u8]) -> Result<usize, CryptoError> {
        self.read_msg1_inner(None, msg, payload_out)
    }

    /// Responder reads Noise_IK message 1 transactionally while authenticating the 20-byte
    /// immutable wire frame header (`frame[6..26]`, including `epoch` and `seq`, `KA-11`, `KA-45`).
    pub fn read_msg1_bound(
        &mut self,
        imm_hdr_20: &[u8],
        msg: &[u8],
        payload_out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        if imm_hdr_20.len() != 20 {
            return Err(CryptoError::TruncatedFrame);
        }
        self.read_msg1_inner(Some(imm_hdr_20), msg, payload_out)
    }

    fn read_msg1_inner(
        &mut self,
        imm_hdr_20: Option<&[u8]>,
        msg: &[u8],
        payload_out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        if self.initiator || self.stage != HandshakeStage::Init || msg.len() < NOISE_IK_MSG1_MIN_LEN
        {
            return Err(CryptoError::InvalidHandshakeState);
        }
        let mut re = [0u8; 32];
        re.copy_from_slice(msg.get(..32).ok_or(CryptoError::TruncatedFrame)?);
        if is_low_order_x25519(&re) {
            return Err(CryptoError::WeakX25519Key);
        }
        let mut cand_ss = self.ss.clone();
        if let Some(imm) = imm_hdr_20 {
            cand_ss.mix_hash(imm);
        }
        cand_ss.mix_hash(&re);
        if self.psk.is_some() {
            cand_ss.mix_key(&re);
        }
        let mut es = x25519_dh(&self.local_x_priv, &re)?;
        cand_ss.mix_key(&es);
        es.zeroize();

        let mut rs_dec = [0u8; 32];
        let rs_ct = msg.get(32..80).ok_or(CryptoError::TruncatedFrame)?;
        let n_rs = cand_ss.decrypt_and_hash(rs_ct, &mut rs_dec)?;
        if n_rs != 32 || rs_dec.ct_eq(&self.remote_x_pub).unwrap_u8() == 0 {
            rs_dec.zeroize();
            return Err(CryptoError::StaticKeyMismatch);
        }
        let mut ss_dh = x25519_dh(&self.local_x_priv, &rs_dec)?;
        rs_dec.zeroize();
        cand_ss.mix_key(&ss_dh);
        ss_dh.zeroize();

        let p_ct = msg.get(80..).ok_or(CryptoError::TruncatedFrame)?;
        let p_len = cand_ss.decrypt_and_hash(p_ct, payload_out)?;
        self.re_pub = Some(re);
        self.ss = cand_ss;
        self.stage = HandshakeStage::Msg1Done;
        Ok(p_len)
    }

    /// Responder writes Noise_IK message 2 and transitions into a `DmSession`.
    pub fn write_msg2(
        self,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<(usize, DmSession), CryptoError> {
        self.write_msg2_inner(None, payload, out)
    }

    /// Responder writes Noise_IK message 2 while binding its 20-byte immutable wire frame header
    /// (`frame[6..26]`) into the Noise handshake hash (`KA-11`, `KA-45`).
    pub fn write_msg2_bound(
        self,
        imm_hdr_20: &[u8],
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<(usize, DmSession), CryptoError> {
        if imm_hdr_20.len() != 20 {
            return Err(CryptoError::TruncatedFrame);
        }
        self.write_msg2_inner(Some(imm_hdr_20), payload, out)
    }

    fn write_msg2_inner(
        mut self,
        imm_hdr_20: Option<&[u8]>,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<(usize, DmSession), CryptoError> {
        let Some(re) = self.re_pub else {
            return Err(CryptoError::InvalidHandshakeState);
        };
        if self.initiator || self.stage != HandshakeStage::Msg1Done {
            return Err(CryptoError::InvalidHandshakeState);
        }
        if out.len() < 32 + payload.len() + 16 {
            return Err(CryptoError::FrameTooLarge);
        }
        if let Some(imm) = imm_hdr_20 {
            self.ss.mix_hash(imm);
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
        self.stage = HandshakeStage::Complete;
        let session = self.split();
        Ok((32 + p_len, session))
    }

    /// Initiator reads Noise_IK message 2 transactionally without destroying state on authentication failure.
    pub fn try_read_msg2(
        &mut self,
        msg: &[u8],
        payload_out: &mut [u8],
    ) -> Result<(usize, DmSession), CryptoError> {
        self.try_read_msg2_inner(None, msg, payload_out)
    }

    /// Initiator reads Noise_IK message 2 transactionally while authenticating its 20-byte
    /// immutable wire frame header (`frame[6..26]`, `KA-11`, `KA-45`).
    pub fn try_read_msg2_bound(
        &mut self,
        imm_hdr_20: &[u8],
        msg: &[u8],
        payload_out: &mut [u8],
    ) -> Result<(usize, DmSession), CryptoError> {
        if imm_hdr_20.len() != 20 {
            return Err(CryptoError::TruncatedFrame);
        }
        self.try_read_msg2_inner(Some(imm_hdr_20), msg, payload_out)
    }

    fn try_read_msg2_inner(
        &mut self,
        imm_hdr_20: Option<&[u8]>,
        msg: &[u8],
        payload_out: &mut [u8],
    ) -> Result<(usize, DmSession), CryptoError> {
        if !self.initiator || self.stage != HandshakeStage::Msg1Done || msg.len() < 32 + 16 {
            return Err(CryptoError::InvalidHandshakeState);
        }
        let mut re = [0u8; 32];
        re.copy_from_slice(msg.get(..32).ok_or(CryptoError::TruncatedFrame)?);
        if is_low_order_x25519(&re) {
            return Err(CryptoError::WeakX25519Key);
        }
        let mut cand_ss = self.ss.clone();
        if let Some(imm) = imm_hdr_20 {
            cand_ss.mix_hash(imm);
        }
        cand_ss.mix_hash(&re);
        if self.psk.is_some() {
            cand_ss.mix_key(&re);
        }
        let mut ee = x25519_dh(&self.e_priv, &re)?;
        cand_ss.mix_key(&ee);
        ee.zeroize();
        let mut se = x25519_dh(&self.local_x_priv, &re)?;
        cand_ss.mix_key(&se);
        se.zeroize();
        if let Some(psk) = self.psk {
            cand_ss.mix_key_and_hash(&psk);
        }
        let p_ct = msg.get(32..).ok_or(CryptoError::TruncatedFrame)?;
        let n = cand_ss.decrypt_and_hash(p_ct, payload_out)?;
        self.re_pub = Some(re);
        self.ss = cand_ss;
        self.stage = HandshakeStage::Complete;
        let session = self.split();
        Ok((n, session))
    }

    /// Initiator reads Noise_IK message 2 and transitions into a `DmSession`.
    pub fn read_msg2(
        mut self,
        msg: &[u8],
        payload_out: &mut [u8],
    ) -> Result<(usize, DmSession), CryptoError> {
        self.try_read_msg2(msg, payload_out)
    }

    /// Returns `true` iff this handshake was constructed for an RFC-0003 §6.4 `open_x25519`
    /// post-SOS rescue exchange (`new_open_rescue_initiator` or `new_open_rescue_responder`).
    ///
    /// `[0u8; 8]` is the non-rescue sentinel; open SOS incident IDs are non-zero random IDs
    /// validated at construction time.
    #[must_use]
    pub fn is_open_rescue_handshake(&self) -> bool {
        self.rescue_incident_id != [0u8; 8]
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
            open_rescue_handshake: self.rescue_incident_id != [0u8; 8],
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
            has_prev_dh: false,
            prev_dh_priv: [0u8; 32],
            prev_root_key: [0u8; 32],
            prev_dh_sends: 0,
            has_ratcheted: false,
            dh_send_acked: true,
            dh_step_epoch: 0,
            dh_step_seq: 0,
            last_ack_tx: None,
            dh_gen_send: 0,
            dh_gen_recv: 0,
            send_step: 0,
            recv_step: 0,
            last_dh_step_ms: 0,
            peer_stepped_since_send: false,
            skipped: [SkippedKey::empty(); MAX_SKIPPED_KEYS],
            skipped_len: 0,
        }
    }
}

/// RFC-0003 §3.3 skipped-key retention TTL (15 minutes, `KA-09`).
pub const SKIPPED_KEY_TTL_MS: u64 = 15 * 60 * 1_000;
/// RFC-0003 §3.3 periodic DH ratchet cadence (32 sends or 24 hours, `KA-13`).
pub const DH_RATCHET_MSG_INTERVAL: u16 = 32;
/// RFC-0003 §3.3 periodic DH ratchet time interval (24 hours, `KA-13`).
pub const DH_RATCHET_TIME_INTERVAL_MS: u64 = 24 * 60 * 60 * 1_000;

#[derive(Clone, Copy, Zeroize)]
struct SkippedKey {
    used: bool,
    dh_gen: u8,
    step: u16,
    #[zeroize(skip)]
    created_ms: u64,
    mk: [u8; 32],
}

impl SkippedKey {
    const fn empty() -> Self {
        Self {
            used: false,
            dh_gen: 0,
            step: 0,
            created_ms: 0,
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
    /// 16-bit selective acknowledgment (`SACK`) bitmap for the same `acked_epoch`.
    /// Bit `i` (`0..16`, `1u16 << i`) is `1` iff `(acked_epoch, acked_seq - 1 - i)` was
    /// cryptographically verified and committed by the peer.
    pub sack_bitmap: u16,
}

impl VerifiedAck {
    /// Returns `true` iff this receipt acknowledges `(epoch, seq)` either as the primary
    /// `(acked_epoch, acked_seq)` or via a set bit in `sack_bitmap` within the same epoch.
    #[must_use]
    pub const fn acknowledges(&self, epoch: u16, seq: u32) -> bool {
        if epoch == 0 || seq == 0 || epoch != self.acked_epoch {
            return false;
        }
        if seq == self.acked_seq {
            return true;
        }
        if self.sack_bitmap != 0 && seq < self.acked_seq {
            let delta = self.acked_seq - seq;
            return delta <= 16 && ((self.sack_bitmap >> (delta - 1)) & 1) != 0;
        }
        false
    }
}

/// Compact unpromoted responder DM session (`KC-43`, `KA-11`, `KA-51`).
///
/// A freshly negotiated pending responder session has decrypted zero messages and therefore
/// requires none of `DmSession`'s 32-entry `skipped` key ring (~1.5 KiB). Keeping this ~312 B
/// state directly inside every `SessionSlot` eliminates cross-peer eviction while staying well
/// under the 32 KiB node RAM budget.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PendingDmSession {
    #[zeroize(skip)]
    local_node_id: [u8; 8],
    #[zeroize(skip)]
    remote_node_id: [u8; 8],
    #[zeroize(skip)]
    is_initiator: bool,
    #[zeroize(skip)]
    open_rescue_handshake: bool,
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
}

impl PendingDmSession {
    /// Compress a brand-new `DmSession` (zero skipped keys) into a compact pending slot.
    #[must_use]
    pub const fn from_dm_session(sess: &DmSession) -> Self {
        Self {
            local_node_id: sess.local_node_id,
            remote_node_id: sess.remote_node_id,
            is_initiator: sess.is_initiator,
            open_rescue_handshake: sess.open_rescue_handshake,
            root_key: sess.root_key,
            ck_send: sess.ck_send,
            ck_recv: sess.ck_recv,
            ack_key_send: sess.ack_key_send,
            ack_key_recv: sess.ack_key_recv,
            sas_code: sess.sas_code,
            handshake_hash: sess.handshake_hash,
            dh_priv: sess.dh_priv,
            dh_pub: sess.dh_pub,
            peer_dh_pub: sess.peer_dh_pub,
        }
    }

    /// 6-digit Short Authentication String (`000000..=999999`) for this pending session.
    #[must_use]
    pub const fn sas_code(&self) -> u32 {
        self.sas_code
    }

    /// Materialize a full `DmSession` from this compact pending session without mutating `self`.
    #[must_use]
    pub fn to_dm_session(&self) -> DmSession {
        DmSession {
            local_node_id: self.local_node_id,
            remote_node_id: self.remote_node_id,
            is_initiator: self.is_initiator,
            open_rescue_handshake: self.open_rescue_handshake,
            root_key: self.root_key,
            ck_send: self.ck_send,
            ck_recv: self.ck_recv,
            ack_key_send: self.ack_key_send,
            ack_key_recv: self.ack_key_recv,
            sas_code: self.sas_code,
            handshake_hash: self.handshake_hash,
            dh_priv: self.dh_priv,
            dh_pub: self.dh_pub,
            peer_dh_pub: self.peer_dh_pub,
            has_prev_dh: false,
            prev_dh_priv: [0u8; 32],
            prev_root_key: [0u8; 32],
            prev_dh_sends: 0,
            has_ratcheted: false,
            dh_send_acked: true,
            dh_step_epoch: 0,
            dh_step_seq: 0,
            last_ack_tx: None,
            dh_gen_send: 0,
            dh_gen_recv: 0,
            send_step: 0,
            recv_step: 0,
            last_dh_step_ms: 0,
            peer_stepped_since_send: false,
            skipped: [SkippedKey::empty(); MAX_SKIPPED_KEYS],
            skipped_len: 0,
        }
    }

    /// Attempt to decrypt an inbound `DM_DATA` frame under this pending session; returns the
    /// promoted `DmSession` ONLY if AEAD authentication succeeds.
    pub fn try_promote_on_dm(
        &self,
        frame: &[u8],
        now_ms: u64,
        max_frame_len: usize,
        pt_out: &mut [u8],
    ) -> Result<(DmSession, FrameHeader, usize), CryptoError> {
        let mut cand = self.to_dm_session();
        let (hdr, pt_len) = cand.decrypt_dm_at_with_mtu(frame, now_ms, max_frame_len, pt_out)?;
        Ok((cand, hdr, pt_len))
    }
}

/// Forward-secret ratcheted DM session with separated `ACK_RECEIPT` keys.
#[allow(clippy::struct_excessive_bools)]
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DmSession {
    #[zeroize(skip)]
    local_node_id: [u8; 8],
    #[zeroize(skip)]
    remote_node_id: [u8; 8],
    #[zeroize(skip)]
    is_initiator: bool,
    #[zeroize(skip)]
    open_rescue_handshake: bool,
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
    has_prev_dh: bool,
    prev_dh_priv: [u8; 32],
    prev_root_key: [u8; 32],
    #[zeroize(skip)]
    prev_dh_sends: u8,
    #[zeroize(skip)]
    has_ratcheted: bool,
    #[zeroize(skip)]
    dh_send_acked: bool,
    #[zeroize(skip)]
    dh_step_epoch: u16,
    #[zeroize(skip)]
    dh_step_seq: u32,
    #[zeroize(skip)]
    last_ack_tx: Option<(u16, u32)>,
    #[zeroize(skip)]
    dh_gen_send: u8,
    #[zeroize(skip)]
    dh_gen_recv: u8,
    #[zeroize(skip)]
    send_step: u16,
    #[zeroize(skip)]
    recv_step: u16,
    #[zeroize(skip)]
    last_dh_step_ms: u64,
    #[zeroize(skip)]
    peer_stepped_since_send: bool,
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

    /// `true` when the local node initiated this `Noise_IK` handshake.
    #[must_use]
    pub const fn is_initiator(&self) -> bool {
        self.is_initiator
    }

    /// `true` iff this session was established by an RFC-0003 §6.4 `open_x25519` post-SOS rescue
    /// handshake (`new_open_rescue_initiator` or `new_open_rescue_responder`).
    #[must_use]
    pub const fn is_open_rescue_handshake(&self) -> bool {
        self.open_rescue_handshake
    }

    /// 32-byte final Noise handshake hash `h`.
    #[must_use]
    pub const fn handshake_hash(&self) -> &[u8; 32] {
        &self.handshake_hash
    }

    /// Returns `true` when this session should perform a fresh X25519 DH ratchet step (`KA-13`).
    #[must_use]
    pub fn needs_dh_ratchet(&self, now_ms: u64) -> bool {
        if !self.dh_send_acked || self.has_prev_dh {
            return false;
        }
        self.peer_stepped_since_send
            || self.send_step >= DH_RATCHET_MSG_INTERVAL
            || (self.last_dh_step_ms > 0
                && now_ms.saturating_sub(self.last_dh_step_ms) >= DH_RATCHET_TIME_INTERVAL_MS)
    }

    /// Record timestamp of the most recent outbound DH ratchet step (`KA-13`).
    pub fn note_dh_step_time(&mut self, now_ms: u64) {
        self.last_dh_step_ms = now_ms;
        self.peer_stepped_since_send = false;
    }

    /// Zeroize and evict any cached skipped message keys older than `ttl_ms` (`RFC-0003 §3.3`, `KA-09`).
    pub fn expire_skipped_keys(&mut self, now_ms: u64, ttl_ms: u64) {
        let mut write = 0usize;
        for read in 0..self.skipped_len {
            if let Some(slot) = self.skipped.get(read).copied() {
                let expired = slot.used
                    && slot.created_ms > 0
                    && now_ms.saturating_sub(slot.created_ms) >= ttl_ms;
                if !expired {
                    if write != read {
                        if let Some(dst) = self.skipped.get_mut(write) {
                            *dst = slot;
                        }
                    }
                    write += 1;
                }
            }
        }
        for i in write..self.skipped_len {
            if let Some(slot) = self.skipped.get_mut(i) {
                slot.zeroize();
            }
        }
        self.skipped_len = write;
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

    fn push_skipped(&mut self, dh_gen: u8, step: u16, created_ms: u64, mk: [u8; 32]) {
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
                created_ms,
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

    /// Encrypt a forward-secret `DM_DATA` frame into `out` under the LoRa 255 B MTU, optionally
    /// performing a DH ratchet step.
    /// Computes all state transitions into candidates and commits ONLY after header encoding
    /// and AEAD encryption succeed.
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
        self.encrypt_dm_with_mtu(
            epoch,
            seq,
            payload_cbor,
            hop_start,
            want_ack,
            ok_to_bridge,
            new_dh_priv,
            LORA_MAX_FRAME_LEN,
            out,
        )
    }

    /// Encrypt a forward-secret `DM_DATA` frame with an explicit transport MTU (e.g. `255` B for
    /// LoRa or `512` B for `KS-BLE-1` piconet, `KA-32`).
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn encrypt_dm_with_mtu(
        &mut self,
        epoch: u16,
        seq: u32,
        payload_cbor: &[u8],
        hop_start: u8,
        want_ack: bool,
        ok_to_bridge: bool,
        new_dh_priv: Option<[u8; 32]>,
        max_frame_len: usize,
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        let mut cand_root = self.root_key;
        let mut cand_ck_send = self.ck_send;
        let mut cand_dh_priv = self.dh_priv;
        let mut cand_dh_pub = self.dh_pub;
        let mut cand_dh_gen_send = self.dh_gen_send;
        let mut cand_send_step = self.send_step;
        let mut stepping_dh = false;

        let mut r_hdr = [0u8; 36];
        let r_len: usize;
        if let Some(mut dh_priv) = new_dh_priv {
            if self.has_prev_dh {
                dh_priv.zeroize();
                cand_root.zeroize();
                cand_ck_send.zeroize();
                cand_dh_priv.zeroize();
                return Err(CryptoError::InvalidHandshakeState);
            }
            let new_pub = match x25519_public(&dh_priv) {
                Ok(p) => p,
                Err(e) => {
                    dh_priv.zeroize();
                    cand_root.zeroize();
                    cand_ck_send.zeroize();
                    cand_dh_priv.zeroize();
                    return Err(e);
                }
            };
            let mut dh_out = match x25519_dh(&dh_priv, &self.peer_dh_pub) {
                Ok(d) => d,
                Err(e) => {
                    dh_priv.zeroize();
                    cand_root.zeroize();
                    cand_ck_send.zeroize();
                    cand_dh_priv.zeroize();
                    return Err(e);
                }
            };
            let mut prk = hkdf_extract(&cand_root, &dh_out);
            cand_root = hkdf_expand_32(&prk, &[b"kestrel-v1-dhrk"]);
            cand_ck_send = hkdf_expand_32(&prk, &[b"kestrel-v1-dhck"]);
            dh_out.zeroize();
            prk.zeroize();
            cand_dh_priv = dh_priv;
            dh_priv.zeroize();
            cand_dh_pub = new_pub;
            cand_dh_gen_send = self.dh_gen_send.wrapping_add(1);
            cand_send_step = 0;
            stepping_dh = true;

            let step_le = cand_send_step.to_le_bytes();
            r_hdr[0] = 0x01;
            r_hdr[1] = cand_dh_gen_send;
            r_hdr[2] = step_le[0];
            r_hdr[3] = step_le[1];
            r_hdr[4..36].copy_from_slice(&new_pub);
            r_len = 36;
        } else {
            let repeat_dh = (!self.dh_send_acked && self.has_ratcheted)
                && (HEADER_LEN + 36 + payload_cbor.len() + AEAD_TAG_LEN
                    <= LORA_MAX_FRAME_LEN.min(out.len()));
            let step_le = cand_send_step.to_le_bytes();
            if repeat_dh {
                r_hdr[0] = 0x01;
                r_hdr[1] = cand_dh_gen_send;
                r_hdr[2] = step_le[0];
                r_hdr[3] = step_le[1];
                r_hdr[4..36].copy_from_slice(&cand_dh_pub);
                r_len = 36;
            } else {
                r_hdr[0] = 0x00;
                r_hdr[1] = cand_dh_gen_send;
                r_hdr[2] = step_le[0];
                r_hdr[3] = step_le[1];
                r_len = 4;
            }
        }

        let total = HEADER_LEN + r_len + payload_cbor.len() + AEAD_TAG_LEN;
        if total > max_frame_len || total > out.len() {
            cand_root.zeroize();
            cand_ck_send.zeroize();
            cand_dh_priv.zeroize();
            return Err(CryptoError::FrameTooLarge);
        }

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
        if hdr.encode(out).is_err() {
            cand_root.zeroize();
            cand_ck_send.zeroize();
            cand_dh_priv.zeroize();
            return Err(CryptoError::FrameTooLarge);
        }
        let Some(r_slice) = r_hdr.get(..r_len) else {
            cand_root.zeroize();
            cand_ck_send.zeroize();
            cand_dh_priv.zeroize();
            return Err(CryptoError::FrameTooLarge);
        };
        if let Some(dst) = out.get_mut(HEADER_LEN..HEADER_LEN + r_len) {
            dst.copy_from_slice(r_slice);
        }

        let mut aad_buf = [0u8; 14 + 20 + 8 + 36];
        let aad_len = match build_unicast_aad(out, self.remote_node_id, r_slice, &mut aad_buf) {
            Ok(n) => n,
            Err(e) => {
                cand_root.zeroize();
                cand_ck_send.zeroize();
                cand_dh_priv.zeroize();
                return Err(e);
            }
        };
        let aad = aad_buf.get(..aad_len).ok_or(CryptoError::FrameTooLarge)?;
        let nonce = build_nonce(DOMAIN_DM_DATA, self.send_dir(), epoch, seq);

        let (mut ck_next, mut mk) = Self::step_chain(&cand_ck_send);

        let body_start = HEADER_LEN + r_len;
        if let Some(pt_dst) = out.get_mut(body_start..body_start + payload_cbor.len()) {
            pt_dst.copy_from_slice(payload_cbor);
        }
        let ct_res = aead_encrypt_in_place(
            &mk,
            &nonce,
            aad,
            out.get_mut(body_start..)
                .ok_or(CryptoError::FrameTooLarge)?,
            payload_cbor.len(),
        );
        mk.zeroize();
        let written = match ct_res {
            Ok(n) => n,
            Err(e) => {
                ck_next.zeroize();
                cand_root.zeroize();
                cand_ck_send.zeroize();
                cand_dh_priv.zeroize();
                return Err(e);
            }
        };

        // Commit state atomically ONLY after header + AEAD succeed.
        if stepping_dh {
            self.prev_dh_priv = self.dh_priv;
            self.prev_root_key = self.root_key;
            self.has_prev_dh = true;
            self.prev_dh_sends = 0;
            self.has_ratcheted = true;
            self.dh_send_acked = false;
            self.dh_step_epoch = epoch;
            self.dh_step_seq = seq;
            self.root_key = cand_root;
            self.dh_priv = cand_dh_priv;
            self.dh_pub = cand_dh_pub;
            self.dh_gen_send = cand_dh_gen_send;
        } else if self.has_prev_dh {
            // Bound retention of prev_dh_priv/prev_root_key during unidirectional bursts (KST-16).
            self.prev_dh_sends = self.prev_dh_sends.saturating_add(1);
            if self.prev_dh_sends >= 16 {
                self.prev_dh_priv.zeroize();
                self.prev_root_key.zeroize();
                self.has_prev_dh = false;
                self.prev_dh_sends = 0;
            }
        }
        self.ck_send = ck_next;
        self.send_step = cand_send_step.wrapping_add(1);
        ck_next.zeroize();
        cand_root.zeroize();
        cand_ck_send.zeroize();
        cand_dh_priv.zeroize();
        Ok(body_start + written)
    }

    /// Decrypt and authenticate a `DM_DATA` frame into `pt_out` without mutating state on error.
    pub fn decrypt_dm(
        &mut self,
        frame: &[u8],
        pt_out: &mut [u8],
    ) -> Result<(FrameHeader, usize), CryptoError> {
        self.decrypt_dm_at(frame, 0, pt_out)
    }

    /// Decrypt and authenticate a `DM_DATA` frame at monotonic timestamp `now_ms`, stamping any
    /// newly cached skipped keys for 15-minute TTL expiry (`RFC-0003 §3.3`, `KA-09`).
    pub fn decrypt_dm_at(
        &mut self,
        frame: &[u8],
        now_ms: u64,
        pt_out: &mut [u8],
    ) -> Result<(FrameHeader, usize), CryptoError> {
        self.decrypt_dm_at_with_mtu(frame, now_ms, LORA_MAX_FRAME_LEN, pt_out)
    }

    /// Decrypt and authenticate a `DM_DATA` frame up to `max_frame_len` bytes (`KA-32`).
    #[allow(clippy::too_many_lines)]
    pub fn decrypt_dm_at_with_mtu(
        &mut self,
        frame: &[u8],
        now_ms: u64,
        max_frame_len: usize,
        pt_out: &mut [u8],
    ) -> Result<(FrameHeader, usize), CryptoError> {
        let hdr =
            FrameHeader::decode(frame, max_frame_len).map_err(|_| CryptoError::TruncatedFrame)?;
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

        // 2. Candidate ratchet advance (committed ONLY on Poly1305 success),
        //    supporting idempotent repeated `dh_pub` in the active generation
        //    and canonical reconciliation of simultaneous crossing DH steps.
        if has_dh && dh_gen == self.dh_gen_recv {
            let new_pub = peer_new_pub.ok_or(CryptoError::InvalidRatchetHeader)?;
            if new_pub != self.peer_dh_pub {
                return Err(CryptoError::InvalidRatchetHeader);
            }
        }
        if !has_dh && dh_gen != self.dh_gen_recv {
            return Err(CryptoError::UnknownDhGeneration);
        }

        let peer_stepping = has_dh && dh_gen != self.dh_gen_recv;
        let max_attempts = if peer_stepping && self.has_prev_dh {
            2usize
        } else {
            1usize
        };

        let mut last_err = CryptoError::AuthFailed;
        for attempt in 0..max_attempts {
            let crossing = attempt == 1;
            let mut cand_root = if crossing {
                self.prev_root_key
            } else {
                self.root_key
            };
            let mut cand_ck = self.ck_recv;
            let mut cand_peer_pub = self.peer_dh_pub;
            let mut cand_dh_gen = self.dh_gen_recv;
            let mut cand_recv_step = self.recv_step;

            if peer_stepping {
                let new_pub = peer_new_pub.ok_or(CryptoError::InvalidRatchetHeader)?;
                let local_priv = if crossing {
                    &self.prev_dh_priv
                } else {
                    &self.dh_priv
                };
                let mut dh_out = x25519_dh(local_priv, &new_pub)?;
                let mut prk = hkdf_extract(&cand_root, &dh_out);
                cand_root = hkdf_expand_32(&prk, &[b"kestrel-v1-dhrk"]);
                cand_ck = hkdf_expand_32(&prk, &[b"kestrel-v1-dhck"]);
                dh_out.zeroize();
                prk.zeroize();
                cand_peer_pub = new_pub;
                cand_dh_gen = dh_gen;
                cand_recv_step = 0;
            }

            if msg_step < cand_recv_step {
                cand_root.zeroize();
                cand_ck.zeroize();
                return Err(CryptoError::ReplayOrMissingSkippedKey);
            }
            let skip = msg_step - cand_recv_step;
            if skip > MAX_SKIP_ADVANCE {
                cand_root.zeroize();
                cand_ck.zeroize();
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
                        created_ms: now_ms,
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
                    last_err = e;
                    continue;
                }
            };

            if crossing {
                let mut ikm = [0u8; 64];
                if self.is_initiator {
                    ikm[..32].copy_from_slice(&self.root_key);
                    ikm[32..].copy_from_slice(&cand_root);
                } else {
                    ikm[..32].copy_from_slice(&cand_root);
                    ikm[32..].copy_from_slice(&self.root_key);
                }
                let mut prk_cross = hkdf_extract(&self.prev_root_key, &ikm);
                self.root_key = hkdf_expand_32(&prk_cross, &[b"kestrel-v1-dhcross"]);
                ikm.zeroize();
                prk_cross.zeroize();
                self.prev_dh_priv.zeroize();
                self.prev_root_key.zeroize();
                self.has_prev_dh = false;
            } else {
                self.root_key = cand_root;
                if peer_stepping {
                    self.dh_send_acked = true;
                    self.peer_stepped_since_send = true;
                    if self.has_prev_dh {
                        self.prev_dh_priv.zeroize();
                        self.prev_root_key.zeroize();
                        self.has_prev_dh = false;
                    }
                }
            }
            self.ck_recv = cand_ck;
            self.peer_dh_pub = cand_peer_pub;
            self.dh_gen_recv = cand_dh_gen;
            self.recv_step = msg_step.wrapping_add(1);
            cand_root.zeroize();
            cand_ck.zeroize();
            for i in 0..staged_len {
                if let Some(entry) = staged.get_mut(i) {
                    self.push_skipped(entry.dh_gen, entry.step, now_ms, entry.mk);
                    entry.zeroize();
                }
            }
            return Ok((hdr, pt_len));
        }
        Err(last_err)
    }

    /// Build a domain-separated authenticated `ACK_RECEIPT` frame (`RFC-0003 §4`) with
    /// `sack_bitmap = 0`. Enforces strictly monotonic `(epoch, seq)` across calls to prevent
    /// `ack_key_send` `(key, nonce)` reuse.
    #[allow(clippy::too_many_arguments)]
    pub fn build_ack_receipt(
        &mut self,
        epoch: u16,
        seq: u32,
        acked_epoch: u16,
        acked_seq: u32,
        status_code: u8,
        hops_observed: u8,
        ack_hop_budget: u8,
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.build_ack_receipt_with_sack(
            epoch,
            seq,
            acked_epoch,
            acked_seq,
            status_code,
            hops_observed,
            ack_hop_budget,
            0,
            out,
        )
    }

    /// Build a domain-separated authenticated `ACK_RECEIPT` frame (`RFC-0003 §4`) carrying a
    /// 16-bit same-epoch `sack_bitmap` in plaintext bytes `8..10` (zero wire-size increase).
    /// Enforces strictly monotonic `(epoch, seq)` across calls to prevent `ack_key_send`
    /// `(key, nonce)` reuse.
    #[allow(clippy::too_many_arguments)]
    pub fn build_ack_receipt_with_sack(
        &mut self,
        epoch: u16,
        seq: u32,
        acked_epoch: u16,
        acked_seq: u32,
        status_code: u8,
        hops_observed: u8,
        ack_hop_budget: u8,
        sack_bitmap: u16,
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        if let Some((last_ep, last_seq)) = self.last_ack_tx {
            let strictly_newer = epoch > last_ep || (epoch == last_ep && seq > last_seq);
            if !strictly_newer {
                return Err(CryptoError::ReplayOrMissingSkippedKey);
            }
        }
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
        let sb = sack_bitmap.to_le_bytes();
        let pt = [
            ae[0],
            ae[1],
            asq[0],
            asq[1],
            asq[2],
            asq[3],
            status_code,
            hops_observed,
            sb[0],
            sb[1],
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
        self.last_ack_tx = Some((epoch, seq));
        Ok(HEADER_LEN + ct_len)
    }

    /// Verify and decode an authenticated `ACK_RECEIPT` frame.
    pub fn verify_ack_receipt(&mut self, frame: &[u8]) -> Result<VerifiedAck, CryptoError> {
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
        if n != 10 {
            return Err(CryptoError::InvalidAckPayload);
        }
        let acked_epoch = u16::from_le_bytes([pt[0], pt[1]]);
        let acked_seq = u32::from_le_bytes([pt[2], pt[3], pt[4], pt[5]]);
        let sack_bitmap = u16::from_le_bytes([pt[8], pt[9]]);
        if !self.dh_send_acked {
            let acked_current = acked_epoch > self.dh_step_epoch
                || (acked_epoch == self.dh_step_epoch && acked_seq >= self.dh_step_seq);
            if acked_current {
                // KC-21: Mark our outbound DH pubkey acknowledged so subsequent frames stop
                // repeating the 32-byte DH key, but keep `prev_dh_priv`/`prev_root_key` intact
                // until a crossing or next-gen peer DM arrives (or unidirectional bound expires)
                // so a delayed crossing DH step that arrives after this ACK still reconciles!
                self.dh_send_acked = true;
            }
        }
        Ok(VerifiedAck {
            header: hdr,
            acked_epoch,
            acked_seq,
            status_code: pt[6],
            hops_observed: pt[7],
            sack_bitmap,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_ack(acked_epoch: u16, acked_seq: u32, sack_bitmap: u16) -> VerifiedAck {
        VerifiedAck {
            header: FrameHeader {
                hop_limit: 0,
                transit_flags: 0,
                next_hop: 0,
                relay_id: 0,
                frame_type: FrameType::AckReceipt,
                hop_start: 0,
                want_ack: false,
                ok_to_bridge: false,
                is_broadcast: false,
                qos_class: 3,
                src_id: [0x11u8; 8],
                dst_tag: [0x22u8; 4],
                epoch: 1,
                seq: 1,
            },
            acked_epoch,
            acked_seq,
            status_code: 0,
            hops_observed: 0,
            sack_bitmap,
        }
    }

    #[test]
    fn verified_ack_acknowledges_boundaries_delta_16_17_and_epoch() {
        // High-byte + low-byte bitmap `0x8003` at (epoch=2, acked_seq=17):
        // bit 0 => seq 16 (delta=1), bit 1 => seq 15 (delta=2), bit 15 => seq 1 (delta=16).
        let ack = dummy_ack(2, 17, 0x8003);
        assert!(ack.acknowledges(2, 17)); // primary
        assert!(ack.acknowledges(2, 16)); // delta = 1 (bit 0)
        assert!(ack.acknowledges(2, 15)); // delta = 2 (bit 1)
        assert!(!ack.acknowledges(2, 14)); // delta = 3 (bit 2 = 0)
        assert!(!ack.acknowledges(2, 2)); // delta = 15 (bit 14 = 0)
        assert!(ack.acknowledges(2, 1)); // delta = 16 (bit 15 = 1)
        assert!(!ack.acknowledges(2, 0)); // seq == 0 never matched
        assert!(!ack.acknowledges(2, 18)); // above acked_seq never matched
        assert!(!ack.acknowledges(1, 17)); // cross-epoch primary never matched
        assert!(!ack.acknowledges(1, 16)); // cross-epoch SACK never matched
        assert!(!ack.acknowledges(0, 17)); // epoch == 0 never matched

        // Exact delta = 16 vs delta = 17 boundary with full 0xFFFF bitmap at acked_seq = 25:
        let full = dummy_ack(2, 25, 0xFFFF);
        assert!(full.acknowledges(2, 25)); // primary
        assert!(full.acknowledges(2, 9)); // delta = 16 -> bit 15 -> true
        assert!(!full.acknowledges(2, 8)); // delta = 17 -> outside 16-bit window -> false

        // Underflow guard: acked_seq == 1 with 0xFFFF never matches seq 0 or anything else.
        let first = dummy_ack(2, 1, 0xFFFF);
        assert!(first.acknowledges(2, 1));
        assert!(!first.acknowledges(2, 0));
    }
}
