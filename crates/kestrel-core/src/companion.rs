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
/// RFC-0005 §2.2 Noise_XX v2 commit-reveal prologue (domain-separated from legacy v1).
pub const COMPANION_V2_PROLOGUE: &[u8] = b"kestrel-v2-companion-xx";
/// RFC-0005 §2.2 domain separation label for session-bound responder commitment.
pub const COMPANION_V2_COMMIT_LABEL: &[u8] = b"kestrel-v2-sas-commit";
/// RFC-0005 §2.2 domain separation label for commit-reveal SAS derivation.
pub const COMPANION_V2_SAS_LABEL: &[u8] = b"kestrel-v2-companion-sas";
/// Byte length of each party's CSPRNG/TRNG commit-reveal nonce (`128` bits).
pub const COMPANION_V2_NONCE_LEN: usize = 16;
/// Exact byte length of v2 `msg1` (`XX1V2`: `e_i[32]`, empty payload).
pub const COMPANION_V2_MSG1_LEN: usize = 32;
/// Exact byte length of v2 `msg2` (`XX2V2`: `e_r[32] || enc(s_r)[48] || enc(commit_r)[48]`).
pub const COMPANION_V2_MSG2_LEN: usize = 128;
/// Exact byte length of v2 `msg3` (`XX3V2`: `enc(s_i)[48] || enc(nonce_c)[32]`).
pub const COMPANION_V2_MSG3_LEN: usize = 80;
/// Maximum plaintext length for a single `@KS MSG` companion command or reply (`RFC-0005 §2.2`).
pub const COMPANION_MAX_PLAINTEXT_LEN: usize = 544;
/// Maximum encrypted `@KS MSG` frame length (`COMPANION_MAX_PLAINTEXT_LEN + 16`-byte Poly1305 tag).
pub const COMPANION_MAX_FRAME_LEN: usize = COMPANION_MAX_PLAINTEXT_LEN + 16;
const NOISE_XX_PROTO: &[u8] = b"Noise_XX_25519_ChaChaPoly_BLAKE2s";

/// Uppercase an ASCII hex nibble byte in `const` context (`'a'..='f'` -> `'A'..='F'`).
#[inline]
const fn ascii_hex_upper(b: u8) -> u8 {
    if b >= b'a' && b <= b'f' {
        b - b'a' + b'A'
    } else {
        b
    }
}

/// Format a 16-byte ASCII hex companion key prefix into `XXXX-XXXX-XXXX-XXXX` (`[u8; 19]`),
/// normalized to uppercase ASCII so radio screens and `kestrel-cli` print identical grouped
/// fingerprints (`A5`, `A6`).
#[must_use]
pub const fn format_key_4x4x4x4(hex16: &[u8; 16]) -> [u8; 19] {
    let &[a0, a1, a2, a3, b0, b1, b2, b3, c0, c1, c2, c3, d0, d1, d2, d3] = hex16;
    [
        ascii_hex_upper(a0),
        ascii_hex_upper(a1),
        ascii_hex_upper(a2),
        ascii_hex_upper(a3),
        b'-',
        ascii_hex_upper(b0),
        ascii_hex_upper(b1),
        ascii_hex_upper(b2),
        ascii_hex_upper(b3),
        b'-',
        ascii_hex_upper(c0),
        ascii_hex_upper(c1),
        ascii_hex_upper(c2),
        ascii_hex_upper(c3),
        b'-',
        ascii_hex_upper(d0),
        ascii_hex_upper(d1),
        ascii_hex_upper(d2),
        ascii_hex_upper(d3),
    ]
}

/// Encode one 4-bit nibble (`0..=15`) as uppercase ASCII hex without indexing.
#[inline]
const fn hex_nibble_upper(n: u8) -> u8 {
    let low = n & 0x0f;
    if low < 10 {
        b'0' + low
    } else {
        b'A' + (low - 10)
    }
}

/// Encode 8 raw public-key prefix bytes directly into uppercase `XXXX-XXXX-XXXX-XXXX` (`[u8; 19]`).
#[must_use]
pub const fn format_key_bytes_4x4x4x4(key8: &[u8; 8]) -> [u8; 19] {
    let &[k0, k1, k2, k3, k4, k5, k6, k7] = key8;
    [
        hex_nibble_upper(k0 >> 4),
        hex_nibble_upper(k0),
        hex_nibble_upper(k1 >> 4),
        hex_nibble_upper(k1),
        b'-',
        hex_nibble_upper(k2 >> 4),
        hex_nibble_upper(k2),
        hex_nibble_upper(k3 >> 4),
        hex_nibble_upper(k3),
        b'-',
        hex_nibble_upper(k4 >> 4),
        hex_nibble_upper(k4),
        hex_nibble_upper(k5 >> 4),
        hex_nibble_upper(k5),
        b'-',
        hex_nibble_upper(k6 >> 4),
        hex_nibble_upper(k6),
        hex_nibble_upper(k7 >> 4),
        hex_nibble_upper(k7),
    ]
}

/// Format a 6-digit Noise_XX SAS code (`0..1_000_000`) into `"DDD DDD"` (`[u8; 7]`) for
/// arm's-length comparison on radio displays and `kestrel-cli`.
#[must_use]
pub const fn format_sas_3x3(sas: u32) -> [u8; 7] {
    let v = sas % 1_000_000;
    [
        b'0' + ((v / 100_000) % 10) as u8,
        b'0' + ((v / 10_000) % 10) as u8,
        b'0' + ((v / 1_000) % 10) as u8,
        b' ',
        b'0' + ((v / 100) % 10) as u8,
        b'0' + ((v / 10) % 10) as u8,
        b'0' + (v % 10) as u8,
    ]
}

/// Maximum ASCII byte length of a shared confirmation modal title (`128×64` OLED 1-line budget).
pub const CONFIRM_TITLE_MAX_LEN: usize = 21;

/// All 11 on-device physical confirmation action kinds shared between firmware focus modals and
/// `kestrel-cli` prompts (`RFC-0005 §2.3–§2.4`, `A4`, `A6`, `M6`).
///
/// Keeping this single title table in `kestrel-core` guarantees that every confirmation label
/// `kestrel-cli` asks the user to verify matches the exact title rendered on the radio screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmModalKind {
    /// Commit initial enrollment (primary bond + optional recovery anchor).
    EnrollCommit,
    /// Full factory wipe initiated during unbonded enrollment.
    EnrollWipe,
    /// Full factory wipe initiated from a bonded session.
    BondedWipe,
    /// Set or rotate the `KRA1` recovery anchor public key.
    RecoverySet,
    /// Clear the stored `KRA1` recovery anchor.
    RecoveryClear,
    /// Two-factor `KRA1` recovery unpair and replacement key authorization.
    RecoverUnpair,
    /// Authorize adding an additional bonded companion slot (`KCS1`).
    BondAdd,
    /// Revoke an existing bonded companion slot (`KCS1`).
    BondRevoke,
    /// Authorize a single-use RAM-only ephemeral `D2` companion session.
    SessionAdd,
    /// Lock the companion port while bonded (`KCL1`).
    CompanionLock,
    /// Lock the companion port in 0-slot standalone mode (`KCL1`).
    EnrollLockStandalone,
}

impl ConfirmModalKind {
    /// Complete ordered list of all 11 confirmation action kinds.
    pub const ALL: [Self; 11] = [
        Self::EnrollCommit,
        Self::EnrollWipe,
        Self::BondedWipe,
        Self::RecoverySet,
        Self::RecoveryClear,
        Self::RecoverUnpair,
        Self::BondAdd,
        Self::BondRevoke,
        Self::SessionAdd,
        Self::CompanionLock,
        Self::EnrollLockStandalone,
    ];
}

/// Formatted ASCII confirmation modal title (`<= CONFIRM_TITLE_MAX_LEN` bytes, `A4`, `A6`, `M11`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfirmTitle {
    buf: [u8; CONFIRM_TITLE_MAX_LEN],
    len: u8,
}

impl ConfirmTitle {
    /// Rendered title string (`<= 21` ASCII bytes).
    #[must_use]
    pub fn as_str(&self) -> &str {
        let slice = self.buf.get(..usize::from(self.len)).unwrap_or(&[]);
        core::str::from_utf8(slice).unwrap_or("")
    }

    /// Fixed-size ASCII backing buffer and valid byte length.
    #[must_use]
    pub const fn raw(&self) -> ([u8; CONFIRM_TITLE_MAX_LEN], usize) {
        (self.buf, self.len as usize)
    }
}

/// Single-source-of-truth confirmation modal title for all 11 [`ConfirmModalKind`] actions (`A4`,
/// `A6`, `M6`, `M11`).
///
/// This is the ONLY public title formatter in `kestrel-core` so firmware modals and `kestrel-cli`
/// prompts cannot drift (including parameterized titles `"SET RECOVERY #<epoch>"` and
/// `"REVOKE SLOT <slot_id>?"`). Pass `arg = 0` for non-parameterized kinds, `epoch` for
/// [`ConfirmModalKind::RecoverySet`], and `u16::from(slot_id)` for [`ConfirmModalKind::BondRevoke`].
#[must_use]
pub fn confirm_title(kind: ConfirmModalKind, arg: u16) -> ConfirmTitle {
    let mut buf = [b' '; CONFIRM_TITLE_MAX_LEN];
    let mut len = 0usize;
    match kind {
        ConfirmModalKind::EnrollCommit => push_ascii_21(&mut buf, &mut len, b"ENROLL COMMIT 3/3"),
        ConfirmModalKind::EnrollWipe | ConfirmModalKind::BondedWipe => {
            push_ascii_21(&mut buf, &mut len, b"CONFIRM FULL WIPE?");
        }
        ConfirmModalKind::RecoverySet => {
            push_ascii_21(&mut buf, &mut len, b"SET RECOVERY #");
            push_u16_21(&mut buf, &mut len, arg);
        }
        ConfirmModalKind::RecoveryClear => push_ascii_21(&mut buf, &mut len, b"CLEAR RECOVERY?"),
        ConfirmModalKind::RecoverUnpair => push_ascii_21(&mut buf, &mut len, b"RECOVER UNPAIR?"),
        ConfirmModalKind::BondAdd => push_ascii_21(&mut buf, &mut len, b"ADD BONDED SLOT?"),
        ConfirmModalKind::BondRevoke => {
            push_ascii_21(&mut buf, &mut len, b"REVOKE SLOT ");
            push_u16_21(&mut buf, &mut len, arg);
            push_ascii_21(&mut buf, &mut len, b"?");
        }
        ConfirmModalKind::SessionAdd => push_ascii_21(&mut buf, &mut len, b"ALLOW TEMP SESS?"),
        ConfirmModalKind::CompanionLock => push_ascii_21(&mut buf, &mut len, b"LOCK COMPANION?"),
        ConfirmModalKind::EnrollLockStandalone => {
            push_ascii_21(&mut buf, &mut len, b"LOCK STANDALONE?");
        }
    }
    ConfirmTitle {
        buf,
        len: len as u8,
    }
}

fn push_ascii_21(buf: &mut [u8; CONFIRM_TITLE_MAX_LEN], len: &mut usize, s: &[u8]) {
    for &b in s {
        if *len >= CONFIRM_TITLE_MAX_LEN {
            break;
        }
        if let Some(slot) = buf.get_mut(*len) {
            *slot = b;
        }
        *len += 1;
    }
}

fn push_u16_21(buf: &mut [u8; CONFIRM_TITLE_MAX_LEN], len: &mut usize, mut val: u16) {
    let mut digits = [0u8; 5];
    let mut count = 0usize;
    if val == 0 {
        if let Some(slot) = digits.get_mut(0) {
            *slot = b'0';
        }
        count = 1;
    } else {
        while val > 0 && count < digits.len() {
            if let Some(slot) = digits.get_mut(count) {
                *slot = b'0' + (val % 10) as u8;
            }
            val /= 10;
            count += 1;
        }
    }
    while count > 0 {
        count -= 1;
        if let Some(&d) = digits.get(count) {
            push_ascii_21(buf, len, &[d]);
        }
    }
}

/// Compute the session-bound responder SAS commitment (`RFC-0005 §2.2`, `G3`):
/// `BLAKE2s-256("kestrel-v2-sas-commit" || h_commit || nonce_r)`.
#[must_use]
pub fn compute_v2_sas_commit(h_commit: &[u8; 32], nonce_r: &[u8; 16]) -> [u8; 32] {
    blake2s_256_parts(&[COMPANION_V2_COMMIT_LABEL, h_commit, nonce_r])
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        if let (Some(&x), Some(&y)) = (a.get(i), b.get(i)) {
            diff |= x ^ y;
        }
    }
    core::hint::black_box(diff) == 0
}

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

/// RFC-0005 §2.2 `Noise_XX` v2 commit-reveal companion handshake (`G1–G6, G9`).
///
/// Closes active-interposer SAS grinding (`B1`):
/// 1. `msg1` (`XX1V2`, `32 B`): initiator sends `e_i` (empty payload).
/// 2. `msg2` (`XX2V2`, `128 B`): responder sends `e_r, ee, s_r, es` with encrypted payload
///    `commit_r = BLAKE2s-256("kestrel-v2-sas-commit" || h_commit || nonce_r)` where `h_commit`
///    is the Noise transcript hash immediately before `msg2`'s payload.
/// 3. `msg3` (`XX3V2`, `80 B`): initiator sends `s_i, se` with encrypted payload `nonce_c[16]`
///    and transitions into [`CompanionPendingReveal`] (compile-time refusal of SAS/transport
///    until the responder's reveal verifies).
/// 4. Reveal (`SASV2`): responder reveals `nonce_r[16]`; initiator calls
///    [`CompanionPendingReveal::verify_reveal`] which verifies `commit_r` in constant time
///    before deriving `SAS = HKDF(ck, "kestrel-v2-companion-sas" || h || nonce_r || nonce_c) % 10^6`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CompanionHandshakeV2 {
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
    local_nonce: [u8; COMPANION_V2_NONCE_LEN],
    #[zeroize(skip)]
    h_commit: Option<[u8; 32]>,
    #[zeroize(skip)]
    peer_commit: Option<[u8; 32]>,
}

impl CompanionHandshakeV2 {
    fn init(
        s_priv: [u8; 32],
        e_priv: [u8; 32],
        local_nonce: [u8; COMPANION_V2_NONCE_LEN],
        initiator: bool,
    ) -> Result<Self, CryptoError> {
        let s_pub = x25519_public(&s_priv)?;
        let e_pub = x25519_public(&e_priv)?;
        let h0 = blake2s_256(NOISE_XX_PROTO);
        let h = blake2s_256_parts(&[&h0, COMPANION_V2_PROLOGUE]);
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
            local_nonce,
            h_commit: None,
            peer_commit: None,
        })
    }

    /// Start a v2 commit-reveal companion handshake as initiator (CLI / browser).
    pub fn new_initiator(
        s_priv: [u8; 32],
        e_priv: [u8; 32],
        nonce_c: [u8; COMPANION_V2_NONCE_LEN],
    ) -> Result<Self, CryptoError> {
        Self::init(s_priv, e_priv, nonce_c, true)
    }

    /// Start a v2 commit-reveal companion handshake as responder (radio).
    pub fn new_responder(
        s_priv: [u8; 32],
        e_priv: [u8; 32],
        nonce_r: [u8; COMPANION_V2_NONCE_LEN],
    ) -> Result<Self, CryptoError> {
        Self::init(s_priv, e_priv, nonce_r, false)
    }

    /// Transcript hash `h_commit` captured at `msg2` commitment time (available after step 2).
    #[must_use]
    pub const fn h_commit(&self) -> Option<&[u8; 32]> {
        self.h_commit.as_ref()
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

    /// Initiator writes v2 `msg1` (`XX1V2`, exact `32 B`, empty payload).
    pub fn write_msg1(&mut self, out: &mut [u8]) -> Result<usize, CryptoError> {
        if !self.initiator || self.step != 0 || out.len() < COMPANION_V2_MSG1_LEN {
            return Err(CryptoError::InvalidHandshakeState);
        }
        let e_pub = self.e_pub;
        if let Some(dst) = out.get_mut(..32) {
            dst.copy_from_slice(&e_pub);
        }
        self.mix_hash(&e_pub);
        let p_len = self.enc_and_hash(&[], out.get_mut(32..).ok_or(CryptoError::FrameTooLarge)?)?;
        self.step = 1;
        Ok(32 + p_len)
    }

    /// Responder reads v2 `msg1` (`XX1V2`, exact `32 B`, empty payload).
    pub fn read_msg1(&mut self, msg: &[u8]) -> Result<(), CryptoError> {
        if self.initiator || self.step != 0 || msg.len() != COMPANION_V2_MSG1_LEN {
            return Err(CryptoError::InvalidHandshakeState);
        }
        let mut re = [0u8; 32];
        re.copy_from_slice(msg.get(..32).ok_or(CryptoError::TruncatedFrame)?);
        if is_low_order_x25519(&re) {
            return Err(CryptoError::WeakX25519Key);
        }
        self.re_pub = Some(re);
        self.mix_hash(&re);
        let mut empty = [0u8; 0];
        let _ = self.dec_and_hash(&[], &mut empty)?;
        self.step = 1;
        Ok(())
    }

    /// Responder writes v2 `msg2` (`XX2V2`, exact `128 B`) carrying encrypted `commit_r`.
    pub fn write_msg2(&mut self, out: &mut [u8]) -> Result<usize, CryptoError> {
        let Some(re) = self.re_pub else {
            return Err(CryptoError::InvalidHandshakeState);
        };
        if self.initiator || self.step != 1 || out.len() < COMPANION_V2_MSG2_LEN {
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

        // Bind commitment to transcript hash immediately before msg2 payload (`G3`).
        let h_commit = self.h;
        self.h_commit = Some(h_commit);
        let commit_r = compute_v2_sas_commit(&h_commit, &self.local_nonce);
        let p_len = self.enc_and_hash(
            &commit_r,
            out.get_mut(32 + s_len..)
                .ok_or(CryptoError::FrameTooLarge)?,
        )?;
        self.step = 2;
        Ok(32 + s_len + p_len)
    }

    /// Initiator reads v2 `msg2` (`XX2V2`, exact `128 B`) and stores `h_commit` + `commit_r`.
    pub fn read_msg2(&mut self, msg: &[u8]) -> Result<(), CryptoError> {
        if !self.initiator || self.step != 1 || msg.len() != COMPANION_V2_MSG2_LEN {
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

        // Capture `h_commit` immediately before decrypting msg2 payload (`G3`).
        let h_commit = self.h;
        let mut commit_r = [0u8; 32];
        let n_commit = self.dec_and_hash(
            msg.get(80..128).ok_or(CryptoError::TruncatedFrame)?,
            &mut commit_r,
        )?;
        if n_commit != 32 {
            return Err(CryptoError::TruncatedFrame);
        }
        self.h_commit = Some(h_commit);
        self.peer_commit = Some(commit_r);
        self.step = 2;
        Ok(())
    }

    /// Initiator writes v2 `msg3` (`XX3V2`, exact `80 B`) carrying encrypted `nonce_c` and
    /// transitions to [`CompanionPendingReveal`] (no SAS or transport available until reveal).
    pub fn write_msg3(
        mut self,
        out: &mut [u8],
    ) -> Result<(usize, CompanionPendingReveal), CryptoError> {
        let Some(re) = self.re_pub else {
            return Err(CryptoError::InvalidHandshakeState);
        };
        let Some(remote_static_pub) = self.rs_pub else {
            return Err(CryptoError::InvalidHandshakeState);
        };
        let Some(h_commit) = self.h_commit else {
            return Err(CryptoError::InvalidHandshakeState);
        };
        let Some(commit_r) = self.peer_commit else {
            return Err(CryptoError::InvalidHandshakeState);
        };
        if !self.initiator || self.step != 2 || out.len() < COMPANION_V2_MSG3_LEN {
            return Err(CryptoError::InvalidHandshakeState);
        }
        let s_pub = self.s_pub;
        let s_len = self.enc_and_hash(&s_pub, out)?;
        let mut se = x25519_dh(&self.s_priv, &re)?;
        self.mix_key(&se);
        se.zeroize();
        let nonce_c = self.local_nonce;
        let p_len = self.enc_and_hash(
            &nonce_c,
            out.get_mut(s_len..).ok_or(CryptoError::FrameTooLarge)?,
        )?;
        let (k_i2r, k_r2i) = noise_hkdf_2(&self.ck, &[]);
        let pending = CompanionPendingReveal {
            remote_static_pub,
            handshake_hash: self.h,
            ck: self.ck,
            h_commit,
            commit_r,
            nonce_c,
            k_i2r,
            k_r2i,
        };
        Ok((s_len + p_len, pending))
    }

    /// Responder reads v2 `msg3` (`XX3V2`, exact `80 B`), derives the commit-reveal SAS, and
    /// returns `(CompanionSession, nonce_r)` so the radio can emit `@KS SASV2 ... <nonce_r>`.
    pub fn read_msg3(
        mut self,
        msg: &[u8],
    ) -> Result<(CompanionSession, [u8; COMPANION_V2_NONCE_LEN]), CryptoError> {
        if self.initiator || self.step != 2 || msg.len() != COMPANION_V2_MSG3_LEN {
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
        let mut nonce_c = [0u8; COMPANION_V2_NONCE_LEN];
        let n_nc = self.dec_and_hash(
            msg.get(48..80).ok_or(CryptoError::TruncatedFrame)?,
            &mut nonce_c,
        )?;
        if n_nc != COMPANION_V2_NONCE_LEN {
            return Err(CryptoError::TruncatedFrame);
        }
        let nonce_r = self.local_nonce;
        let (k_i2r, k_r2i) = noise_hkdf_2(&self.ck, &[]);
        let sas_bytes = hkdf_expand_4(
            &self.ck,
            &[COMPANION_V2_SAS_LABEL, &self.h, &nonce_r, &nonce_c],
        );
        let sas_code = u32::from_le_bytes(sas_bytes) % 1_000_000;
        let mut send_cs = CompanionCipher::new();
        let mut recv_cs = CompanionCipher::new();
        send_cs.init_key(k_r2i);
        recv_cs.init_key(k_i2r);
        let sess = CompanionSession {
            remote_static_pub: rs,
            handshake_hash: self.h,
            sas_code,
            send_cs,
            recv_cs,
            authorized: false,
        };
        Ok((sess, nonce_r))
    }
}

/// Initiator type-state awaiting the responder's `nonce_r` reveal (`RFC-0005 §2.2`, `G4`).
///
/// By construction, this type exposes **no** `sas_code()`, `encrypt_message()`, or
/// `decrypt_message()` methods: the initiator cannot obtain a SAS or transport session until
/// [`CompanionPendingReveal::verify_reveal`] verifies `commit_r` in constant time.
///
/// ```compile_fail
/// use kestrel_core::companion::CompanionHandshakeV2;
///
/// let mut i = CompanionHandshakeV2::new_initiator([0x11; 32], [0x22; 32], [0x33; 16]).unwrap();
/// let mut r = CompanionHandshakeV2::new_responder([0x44; 32], [0x55; 32], [0x66; 16]).unwrap();
/// let mut buf = [0u8; 128];
/// let n1 = i.write_msg1(&mut buf).unwrap();
/// r.read_msg1(&buf[..n1]).unwrap();
/// let n2 = r.write_msg2(&mut buf).unwrap();
/// i.read_msg2(&buf[..n2]).unwrap();
/// let (_, pending) = i.write_msg3(&mut buf).unwrap();
/// // MUST fail to compile: no SAS is exposed before `verify_reveal`.
/// let _ = pending.sas_code();
/// ```
#[must_use]
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CompanionPendingReveal {
    #[zeroize(skip)]
    remote_static_pub: [u8; 32],
    #[zeroize(skip)]
    handshake_hash: [u8; 32],
    ck: [u8; 32],
    #[zeroize(skip)]
    h_commit: [u8; 32],
    #[zeroize(skip)]
    commit_r: [u8; 32],
    nonce_c: [u8; COMPANION_V2_NONCE_LEN],
    k_i2r: [u8; 32],
    k_r2i: [u8; 32],
}

impl CompanionPendingReveal {
    /// Authenticated responder static X25519 public key.
    #[must_use]
    pub const fn remote_static_pub(&self) -> &[u8; 32] {
        &self.remote_static_pub
    }

    /// Final 32-byte Noise handshake hash `h`.
    #[must_use]
    pub const fn handshake_hash(&self) -> &[u8; 32] {
        &self.handshake_hash
    }

    /// Transcript hash `h_commit` bound into `commit_r`.
    #[must_use]
    pub const fn h_commit(&self) -> &[u8; 32] {
        &self.h_commit
    }

    /// Responder's 32-byte commitment received inside `msg2`.
    #[must_use]
    pub const fn peer_commit(&self) -> &[u8; 32] {
        &self.commit_r
    }

    /// Verify the responder's revealed `nonce_r` against `commit_r` in constant time (`G3`, `G4`).
    ///
    /// Consumes `self` by value so all secret handshake material (`ck`, `k_i2r`, `k_r2i`, `nonce_c`)
    /// is immediately zeroized on mismatch without ever producing a SAS or [`CompanionSession`].
    pub fn verify_reveal(
        self,
        nonce_r: [u8; COMPANION_V2_NONCE_LEN],
    ) -> Result<CompanionSession, CryptoError> {
        let expected = compute_v2_sas_commit(&self.h_commit, &nonce_r);
        if !constant_time_eq_32(&expected, &self.commit_r) {
            return Err(CryptoError::InvalidCommitment);
        }
        let sas_bytes = hkdf_expand_4(
            &self.ck,
            &[
                COMPANION_V2_SAS_LABEL,
                &self.handshake_hash,
                &nonce_r,
                &self.nonce_c,
            ],
        );
        let sas_code = u32::from_le_bytes(sas_bytes) % 1_000_000;
        let mut send_cs = CompanionCipher::new();
        let mut recv_cs = CompanionCipher::new();
        send_cs.init_key(self.k_i2r);
        recv_cs.init_key(self.k_r2i);
        Ok(CompanionSession {
            remote_static_pub: self.remote_static_pub,
            handshake_hash: self.handshake_hash,
            sas_code,
            send_cs,
            recv_cs,
            authorized: false,
        })
    }
}

#[cfg(test)]
mod format_tests {
    use super::*;

    #[test]
    fn shared_key_4x4x4x4_and_sas_3x3_formatting() {
        let hex_lower = *b"0123456789abcdef";
        let hex_upper = *b"0123456789ABCDEF";
        let raw8 = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
        let expected = *b"0123-4567-89AB-CDEF";

        assert_eq!(format_key_4x4x4x4(&hex_lower), expected);
        assert_eq!(format_key_4x4x4x4(&hex_upper), expected);
        assert_eq!(format_key_bytes_4x4x4x4(&raw8), expected);
        assert_eq!(format_sas_3x3(0), *b"000 000");
        assert_eq!(format_sas_3x3(2_594), *b"002 594");
        assert_eq!(format_sas_3x3(123_456), *b"123 456");
        assert_eq!(format_sas_3x3(987_654), *b"987 654");
        assert_eq!(format_sas_3x3(999_999), *b"999 999");
        assert_eq!(format_sas_3x3(1_002_594), *b"002 594");

        assert_eq!(
            confirm_title(ConfirmModalKind::RecoverySet, 2).as_str(),
            "SET RECOVERY #2"
        );
        assert_eq!(
            confirm_title(ConfirmModalKind::BondRevoke, 1).as_str(),
            "REVOKE SLOT 1?"
        );
        for kind in ConfirmModalKind::ALL {
            let t = confirm_title(kind, 1);
            assert_ne!(t.as_str(), "");
            assert!(t.as_str().len() <= CONFIRM_TITLE_MAX_LEN);
        }
    }
}
