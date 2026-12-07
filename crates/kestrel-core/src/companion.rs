// SPDX-License-Identifier: Apache-2.0 OR MIT

//! RFC-0005 §2 Noise_XX_25519_ChaChaPoly_BLAKE2s companion transport session
//! for BLE LESC-MITM, USB-CDC, UART, TCP, and WebSocket links.
//!
//! No companion command is accepted until the 3-message `Noise_XX` handshake
//! completes and the peer's static public key is authorized (or paired via SAS).

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::{
    aead_decrypt, aead_encrypt_in_place, blake2s_256, blake2s_256_parts, hkdf_expand_4,
    is_low_order_x25519, noise_hkdf_2, x25519_dh, x25519_public, CryptoError,
};

const COMPANION_PROLOGUE: &[u8] = b"kestrel-v1-companion-xx";
const NOISE_XX_PROTO: &[u8] = b"Noise_XX_25519_ChaChaPoly_BLAKE2s";

#[derive(Zeroize, ZeroizeOnDrop)]
struct CompanionCipher {
    k: Option<[u8; 32]>,
    #[zeroize(skip)]
    n: u64,
}

impl CompanionCipher {
    const fn new() -> Self {
        Self { k: None, n: 0 }
    }

    fn init_key(&mut self, k: [u8; 32]) {
        self.k = Some(k);
        self.n = 0;
    }

    fn nonce(&self) -> [u8; 12] {
        let mut out = [0u8; 12];
        out[4..12].copy_from_slice(&self.n.to_le_bytes());
        out
    }

    fn encrypt(&mut self, ad: &[u8], pt: &[u8], out: &mut [u8]) -> Result<usize, CryptoError> {
        let Some(k) = self.k else {
            let Some(dst) = out.get_mut(..pt.len()) else {
                return Err(CryptoError::FrameTooLarge);
            };
            dst.copy_from_slice(pt);
            return Ok(pt.len());
        };
        if self.n == u64::MAX {
            return Err(CryptoError::InvalidHandshakeState);
        }
        let Some(dst) = out.get_mut(..pt.len()) else {
            return Err(CryptoError::FrameTooLarge);
        };
        dst.copy_from_slice(pt);
        let nonce = self.nonce();
        let written = aead_encrypt_in_place(&k, &nonce, ad, out, pt.len())?;
        self.n += 1;
        Ok(written)
    }

    fn decrypt(&mut self, ad: &[u8], ct: &[u8], out: &mut [u8]) -> Result<usize, CryptoError> {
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

/// Companion `Noise_XX` handshake (`e -> e, ee, s, es -> s, se`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CompanionHandshake {
    s_priv: [u8; 32],
    #[zeroize(skip)]
    s_pub: [u8; 32],
    e_priv: [u8; 32],
    #[zeroize(skip)]
    e_pub: [u8; 32],
    #[zeroize(skip)]
    rs_pub: Option<[u8; 32]>,
    #[zeroize(skip)]
    re_pub: Option<[u8; 32]>,
    #[zeroize(skip)]
    initiator: bool,
    #[zeroize(skip)]
    step: u8,
    ck: [u8; 32],
    #[zeroize(skip)]
    h: [u8; 32],
    cs: CompanionCipher,
}

impl CompanionHandshake {
    /// Start a companion `Noise_XX` handshake (`initiator = true` for client/app, `false` for node).
    pub fn new(s_priv: [u8; 32], e_priv: [u8; 32], initiator: bool) -> Result<Self, CryptoError> {
        let s_pub = x25519_public(&s_priv)?;
        let e_pub = x25519_public(&e_priv)?;
        let h0 = blake2s_256(NOISE_XX_PROTO);
        let h = blake2s_256_parts(&[&h0, COMPANION_PROLOGUE]);
        Ok(Self {
            s_priv,
            s_pub,
            e_priv,
            e_pub,
            rs_pub: None,
            re_pub: None,
            initiator,
            step: 0,
            ck: h0,
            h,
            cs: CompanionCipher::new(),
        })
    }

    fn mix_key(&mut self, ikm: &[u8]) {
        let (ck_next, mut k) = noise_hkdf_2(&self.ck, ikm);
        self.ck = ck_next;
        self.cs.init_key(k);
        k.zeroize();
    }

    fn mix_hash(&mut self, data: &[u8]) {
        self.h = blake2s_256_parts(&[&self.h, data]);
    }

    fn enc_and_hash(&mut self, pt: &[u8], out: &mut [u8]) -> Result<usize, CryptoError> {
        let n = self.cs.encrypt(&self.h, pt, out)?;
        let ct = out.get(..n).ok_or(CryptoError::FrameTooLarge)?;
        self.mix_hash(ct);
        Ok(n)
    }

    fn dec_and_hash(&mut self, ct: &[u8], out: &mut [u8]) -> Result<usize, CryptoError> {
        let n = self.cs.decrypt(&self.h, ct, out)?;
        self.mix_hash(ct);
        Ok(n)
    }

    /// Initiator writes msg1 (`-> e`).
    pub fn write_msg1(&mut self, payload: &[u8], out: &mut [u8]) -> Result<usize, CryptoError> {
        if !self.initiator || self.step != 0 || out.len() < 32 + payload.len() {
            return Err(CryptoError::InvalidHandshakeState);
        }
        let e_pub = self.e_pub;
        if let Some(dst) = out.get_mut(..32) {
            dst.copy_from_slice(&e_pub);
        }
        self.mix_hash(&e_pub);
        let p_len = self.enc_and_hash(
            payload,
            out.get_mut(32..).ok_or(CryptoError::FrameTooLarge)?,
        )?;
        self.step = 1;
        Ok(32 + p_len)
    }

    /// Responder reads msg1 (`-> e`).
    pub fn read_msg1(&mut self, msg: &[u8], payload_out: &mut [u8]) -> Result<usize, CryptoError> {
        if self.initiator || self.step != 0 || msg.len() < 32 {
            return Err(CryptoError::InvalidHandshakeState);
        }
        let mut re = [0u8; 32];
        re.copy_from_slice(msg.get(..32).ok_or(CryptoError::TruncatedFrame)?);
        if is_low_order_x25519(&re) {
            return Err(CryptoError::WeakX25519Key);
        }
        self.re_pub = Some(re);
        self.mix_hash(&re);
        let n = self.dec_and_hash(
            msg.get(32..).ok_or(CryptoError::TruncatedFrame)?,
            payload_out,
        )?;
        self.step = 1;
        Ok(n)
    }

    /// Responder writes msg2 (`<- e, ee, s, es`).
    pub fn write_msg2(&mut self, payload: &[u8], out: &mut [u8]) -> Result<usize, CryptoError> {
        let Some(re) = self.re_pub else {
            return Err(CryptoError::InvalidHandshakeState);
        };
        if self.initiator || self.step != 1 || out.len() < 32 + 48 + payload.len() + 16 {
            return Err(CryptoError::InvalidHandshakeState);
        }
        let e_pub = self.e_pub;
        let s_pub = self.s_pub;
        if let Some(dst) = out.get_mut(..32) {
            dst.copy_from_slice(&e_pub);
        }
        self.mix_hash(&e_pub);
        let mut ee = x25519_dh(&self.e_priv, &re)?;
        self.mix_key(&ee);
        ee.zeroize();

        let s_len =
            self.enc_and_hash(&s_pub, out.get_mut(32..).ok_or(CryptoError::FrameTooLarge)?)?;
        let mut es = x25519_dh(&self.s_priv, &re)?;
        self.mix_key(&es);
        es.zeroize();

        let p_len = self.enc_and_hash(
            payload,
            out.get_mut(32 + s_len..)
                .ok_or(CryptoError::FrameTooLarge)?,
        )?;
        self.step = 2;
        Ok(32 + s_len + p_len)
    }

    /// Initiator reads msg2 (`<- e, ee, s, es`).
    pub fn read_msg2(&mut self, msg: &[u8], payload_out: &mut [u8]) -> Result<usize, CryptoError> {
        if !self.initiator || self.step != 1 || msg.len() < 32 + 48 + 16 {
            return Err(CryptoError::InvalidHandshakeState);
        }
        let mut re = [0u8; 32];
        re.copy_from_slice(msg.get(..32).ok_or(CryptoError::TruncatedFrame)?);
        if is_low_order_x25519(&re) {
            return Err(CryptoError::WeakX25519Key);
        }
        self.re_pub = Some(re);
        self.mix_hash(&re);
        let mut ee = x25519_dh(&self.e_priv, &re)?;
        self.mix_key(&ee);
        ee.zeroize();

        let mut rs = [0u8; 32];
        let n_rs =
            self.dec_and_hash(msg.get(32..80).ok_or(CryptoError::TruncatedFrame)?, &mut rs)?;
        if n_rs != 32 || is_low_order_x25519(&rs) {
            return Err(CryptoError::WeakX25519Key);
        }
        self.rs_pub = Some(rs);
        let mut es = x25519_dh(&self.e_priv, &rs)?;
        self.mix_key(&es);
        es.zeroize();

        let n = self.dec_and_hash(
            msg.get(80..).ok_or(CryptoError::TruncatedFrame)?,
            payload_out,
        )?;
        self.step = 2;
        Ok(n)
    }

    /// Initiator writes msg3 (`-> s, se`) and completes into `CompanionSession`.
    pub fn write_msg3(
        mut self,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<(usize, CompanionSession), CryptoError> {
        let Some(re) = self.re_pub else {
            return Err(CryptoError::InvalidHandshakeState);
        };
        if !self.initiator || self.step != 2 || out.len() < 48 + payload.len() + 16 {
            return Err(CryptoError::InvalidHandshakeState);
        }
        let s_pub = self.s_pub;
        let s_len = self.enc_and_hash(&s_pub, out)?;
        let mut se = x25519_dh(&self.s_priv, &re)?;
        self.mix_key(&se);
        se.zeroize();
        let p_len = self.enc_and_hash(
            payload,
            out.get_mut(s_len..).ok_or(CryptoError::FrameTooLarge)?,
        )?;
        let sess = self.split()?;
        Ok((s_len + p_len, sess))
    }

    /// Responder reads msg3 (`-> s, se`) and completes into `CompanionSession`.
    pub fn read_msg3(
        mut self,
        msg: &[u8],
        payload_out: &mut [u8],
    ) -> Result<(usize, CompanionSession), CryptoError> {
        if self.initiator || self.step != 2 || msg.len() < 48 + 16 {
            return Err(CryptoError::InvalidHandshakeState);
        }
        let mut rs = [0u8; 32];
        let n_rs = self.dec_and_hash(msg.get(..48).ok_or(CryptoError::TruncatedFrame)?, &mut rs)?;
        if n_rs != 32 || is_low_order_x25519(&rs) {
            return Err(CryptoError::WeakX25519Key);
        }
        self.rs_pub = Some(rs);
        let mut se = x25519_dh(&self.e_priv, &rs)?;
        self.mix_key(&se);
        se.zeroize();
        let n = self.dec_and_hash(
            msg.get(48..).ok_or(CryptoError::TruncatedFrame)?,
            payload_out,
        )?;
        let sess = self.split()?;
        Ok((n, sess))
    }

    fn split(&self) -> Result<CompanionSession, CryptoError> {
        let Some(remote_static) = self.rs_pub else {
            return Err(CryptoError::InvalidHandshakeState);
        };
        let (k_i2r, k_r2i) = noise_hkdf_2(&self.ck, &[]);
        let sas_bytes = hkdf_expand_4(&self.ck, &[b"kestrel-v1-companion-sas", &self.h]);
        let sas_code = u32::from_le_bytes(sas_bytes) % 1_000_000;
        let mut send_cs = CompanionCipher::new();
        let mut recv_cs = CompanionCipher::new();
        if self.initiator {
            send_cs.init_key(k_i2r);
            recv_cs.init_key(k_r2i);
        } else {
            send_cs.init_key(k_r2i);
            recv_cs.init_key(k_i2r);
        }
        Ok(CompanionSession {
            remote_static_pub: remote_static,
            handshake_hash: self.h,
            sas_code,
            send_cs,
            recv_cs,
            authorized: false,
        })
    }
}

/// Authenticated Noise transport session for companion links (`RFC-0005 §2`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CompanionSession {
    #[zeroize(skip)]
    remote_static_pub: [u8; 32],
    #[zeroize(skip)]
    handshake_hash: [u8; 32],
    #[zeroize(skip)]
    sas_code: u32,
    send_cs: CompanionCipher,
    recv_cs: CompanionCipher,
    #[zeroize(skip)]
    authorized: bool,
}

impl CompanionSession {
    /// Authenticated peer static X25519 public key (match against paired client list).
    #[must_use]
    pub const fn remote_static_pub(&self) -> &[u8; 32] {
        &self.remote_static_pub
    }

    /// 6-digit out-of-band pairing SAS code (`000000..=999999`).
    #[must_use]
    pub const fn sas_code(&self) -> u32 {
        self.sas_code
    }

    /// 32-byte Noise handshake hash.
    #[must_use]
    pub const fn handshake_hash(&self) -> &[u8; 32] {
        &self.handshake_hash
    }

    /// Mark session authorized once `remote_static_pub` matches bonded client or user confirms SAS.
    pub fn set_authorized(&mut self, authorized: bool) {
        self.authorized = authorized;
    }

    /// True iff this companion link is authorized to execute privileged node API operations.
    #[must_use]
    pub const fn is_authorized(&self) -> bool {
        self.authorized
    }

    /// Encrypt a companion API message into `out` (`ct || tag(16)`).
    pub fn encrypt_message(&mut self, pt: &[u8], out: &mut [u8]) -> Result<usize, CryptoError> {
        self.send_cs.encrypt(&[], pt, out)
    }

    /// Decrypt a companion API message into `out`.
    pub fn decrypt_message(&mut self, ct: &[u8], out: &mut [u8]) -> Result<usize, CryptoError> {
        self.recv_cs.decrypt(&[], ct, out)
    }
}
