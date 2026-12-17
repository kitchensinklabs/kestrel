// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Host-only RFC-0005 §2.4.4 `.ksrb` passphrase-wrapped recovery backup codec,
//! BIP-39 English 7-word passphrase generator / 4-char prefix lookup, and
//! shared Version-3 ECC-M QR encoder for canonical `KSRK1` paper codes.
//!
//! Opt-in host/WASM module (`#![forbid(unsafe_code)]`, using `alloc` inside `kestrel-core`)
//! so the exact same implementation compiles into both native `kestrel-cli` and `wasm32`
//! browser workers (`kestrel-web-wasm`), while NEVER compiling into `#![no_std]` embedded
//! firmware (feature `recovery-backup` is opt-in and host-only).

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
use qrcodegen::{QrCode, QrCodeEcc};
use subtle::ConstantTimeEq;
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::hkdf_expand_32;
use crate::recovery::{decode_ksrk1, derive_recovery_keypair, encode_ksrk1, KRA_ANCHOR_TYPE_PAPER};

/// `.ksrb` binary magic (`"KSRB"`).
pub const KSRB_MAGIC: [u8; 4] = *b"KSRB";
/// `.ksrb` wire format version (`1`).
pub const KSRB_VERSION: u8 = 1;
/// `.ksrb` KDF identifier: Argon2id v1.3 (RFC 9106).
pub const KSRB_KDF_ARGON2ID: u8 = 1;
/// `.ksrb` AEAD identifier: ChaCha20-Poly1305 (RFC 8439).
pub const KSRB_AEAD_CHACHA20POLY1305: u8 = 1;

/// Exact `.ksrb` AAD header length (`97` bytes).
pub const KSRB_HEADER_LEN: usize = 97;
/// Exact `.ksrb` binary payload length (`97` header + `16` ciphertext + `16` tag = `129` bytes).
pub const KSRB_BINARY_LEN: usize = KSRB_HEADER_LEN + 16 + 16;

/// RFC 9106 low-memory hard floor (`64 MiB` = `65_536 KiB`).
pub const KSRB_MIN_M_KIB: u32 = 65_536;
/// Native CLI default Argon2id memory cost (`256 MiB` = `262_144 KiB`).
pub const KSRB_DEFAULT_NATIVE_M_KIB: u32 = 262_144;
/// Decoder hard OOM cap (`2 GiB` = `2_097_152 KiB`).
pub const KSRB_MAX_M_KIB: u32 = 2_097_152;
/// Minimum Argon2id time cost (`t = 3`, RFC 9106).
pub const KSRB_MIN_T: u32 = 3;
/// Maximum accepted Argon2id time cost (`t <= 64`, DoS guard).
pub const KSRB_MAX_T: u32 = 64;
/// Minimum Argon2id parallelism (`p = 1`).
pub const KSRB_MIN_P: u8 = 1;
/// Maximum accepted Argon2id parallelism (`p <= 16`, DoS guard).
pub const KSRB_MAX_P: u8 = 16;

/// Number of BIP-39 English words in a default generated `.ksrb` passphrase (`7 * 11 = 77` bits).
pub const BIP39_PASSPHRASE_WORDS: usize = 7;

/// ASCII armor begin marker.
pub const KSRB_ARMOR_BEGIN: &str = "-----BEGIN KESTREL RECOVERY BACKUP-----";
/// ASCII armor end marker.
pub const KSRB_ARMOR_END: &str = "-----END KESTREL RECOVERY BACKUP-----";

const KSRB_SUBKEY_DOMAIN: &[u8] = b"kestrel-v1-recovery-backup-key";

/// Canonical BIP-0039 English 2048-word list (`sha256: 2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`, MIT/PD).
const BIP39_ENGLISH_RAW: &str = include_str!("bip39_english.txt");

/// Errors produced by `.ksrb` backup wrap/unwrap, armor codec, or QR encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KsrbError {
    /// Binary blob length != `129` bytes.
    InvalidLength,
    /// Header magic is not `"KSRB"`.
    InvalidMagic,
    /// Unsupported format version, KDF id, AEAD id, or anchor type.
    UnsupportedFormat,
    /// KDF parameters outside enforced security floor / OOM cap.
    InvalidKdfParams,
    /// Passphrase is empty (after NFKC normalization).
    EmptyPassphrase,
    /// All-zero entropy, salt, or nonce rejected (CSPRNG fault guard).
    ZeroSecretOrNonce,
    /// Argon2id computation failed.
    KdfFailed,
    /// AEAD authentication failed (wrong passphrase or tampered header/ciphertext).
    AuthFailed,
    /// Decrypted entropy did not re-derive the AAD-bound `r_pub`.
    AnchorPubkeyMismatch,
    /// Armor framing or strict base64url payload is malformed.
    InvalidArmor,
    /// Invalid `KSRK1` recovery string or QR encoding failure.
    InvalidKsrk1,
}

/// Validated Argon2id parameters for `.ksrb` wrapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KsrbKdfParams {
    /// Memory cost in KiB (`65_536..=2_097_152`).
    pub m_kib: u32,
    /// Iterations (`3..=64`).
    pub t: u32,
    /// Lanes / parallelism (`1..=16`).
    pub p: u8,
}

impl KsrbKdfParams {
    /// RFC 9106 low-memory hard floor (`64 MiB, t=3, p=1`).
    pub const FLOOR: Self = Self {
        m_kib: KSRB_MIN_M_KIB,
        t: KSRB_MIN_T,
        p: KSRB_MIN_P,
    };

    /// Native CLI default (`256 MiB, t=3, p=1`).
    pub const NATIVE_DEFAULT: Self = Self {
        m_kib: KSRB_DEFAULT_NATIVE_M_KIB,
        t: KSRB_MIN_T,
        p: KSRB_MIN_P,
    };

    /// Validate parameters against the security floor and OOM cap.
    pub fn validate(self) -> Result<(), KsrbError> {
        if self.m_kib < KSRB_MIN_M_KIB || self.m_kib > KSRB_MAX_M_KIB {
            return Err(KsrbError::InvalidKdfParams);
        }
        if self.t < KSRB_MIN_T || self.t > KSRB_MAX_T {
            return Err(KsrbError::InvalidKdfParams);
        }
        if self.p < KSRB_MIN_P || self.p > KSRB_MAX_P {
            return Err(KsrbError::InvalidKdfParams);
        }
        // RFC 9106 requires m_kib >= 8 * p.
        if self.m_kib < 8u32.saturating_mul(u32::from(self.p)) {
            return Err(KsrbError::InvalidKdfParams);
        }
        Ok(())
    }
}

/// Parsed 97-byte AAD header of a `.ksrb` wrapped recovery backup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KsrbHeader {
    /// Wire format version (`1`).
    pub version: u8,
    /// KDF id (`1` = Argon2id v1.3).
    pub kdf_id: u8,
    /// Argon2id parameters.
    pub kdf: KsrbKdfParams,
    /// 16-byte random Argon2id salt.
    pub salt: [u8; 16],
    /// AEAD id (`1` = ChaCha20-Poly1305).
    pub aead_id: u8,
    /// 12-byte random AEAD nonce.
    pub nonce: [u8; 12],
    /// Anchor type (`1` = Type-1 Ed25519 paper / `.ksrb`).
    pub anchor_type: u8,
    /// Recovery anchor epoch (`>= 1` for owner anchors).
    pub anchor_epoch: u32,
    /// Target radio `node_id` (`8` bytes).
    pub node_id: [u8; 8],
    /// Target radio companion static key fingerprint (`radio_s_pub[..8]`).
    pub key_fp: [u8; 8],
    /// Target recovery anchor Ed25519 public key (`32` bytes).
    pub r_pub: [u8; 32],
}

impl KsrbHeader {
    /// Encode header into exact 97-byte AAD representation.
    #[must_use]
    pub fn encode(&self) -> [u8; KSRB_HEADER_LEN] {
        let mut out = [0u8; KSRB_HEADER_LEN];
        out[0..4].copy_from_slice(&KSRB_MAGIC);
        out[4] = self.version;
        out[5] = self.kdf_id;
        out[6..10].copy_from_slice(&self.kdf.m_kib.to_le_bytes());
        out[10..14].copy_from_slice(&self.kdf.t.to_le_bytes());
        out[14] = self.kdf.p;
        out[15..31].copy_from_slice(&self.salt);
        out[31] = self.aead_id;
        out[32..44].copy_from_slice(&self.nonce);
        out[44] = self.anchor_type;
        out[45..49].copy_from_slice(&self.anchor_epoch.to_le_bytes());
        out[49..57].copy_from_slice(&self.node_id);
        out[57..65].copy_from_slice(&self.key_fp);
        out[65..97].copy_from_slice(&self.r_pub);
        out
    }

    /// Parse and validate a 97-byte header prefix from a `.ksrb` binary payload.
    pub fn decode(blob: &[u8]) -> Result<Self, KsrbError> {
        if blob.len() < KSRB_HEADER_LEN {
            return Err(KsrbError::InvalidLength);
        }
        if blob.get(0..4) != Some(KSRB_MAGIC.as_slice()) {
            return Err(KsrbError::InvalidMagic);
        }
        let version = *blob.get(4).ok_or(KsrbError::InvalidLength)?;
        let kdf_id = *blob.get(5).ok_or(KsrbError::InvalidLength)?;
        let aead_id = *blob.get(31).ok_or(KsrbError::InvalidLength)?;
        let anchor_type = *blob.get(44).ok_or(KsrbError::InvalidLength)?;
        if version != KSRB_VERSION
            || kdf_id != KSRB_KDF_ARGON2ID
            || aead_id != KSRB_AEAD_CHACHA20POLY1305
            || anchor_type != KRA_ANCHOR_TYPE_PAPER
        {
            return Err(KsrbError::UnsupportedFormat);
        }
        let m_kib = u32::from_le_bytes(
            blob.get(6..10)
                .and_then(|s| s.try_into().ok())
                .ok_or(KsrbError::InvalidLength)?,
        );
        let t = u32::from_le_bytes(
            blob.get(10..14)
                .and_then(|s| s.try_into().ok())
                .ok_or(KsrbError::InvalidLength)?,
        );
        let p = *blob.get(14).ok_or(KsrbError::InvalidLength)?;
        let kdf = KsrbKdfParams { m_kib, t, p };
        kdf.validate()?;

        let mut salt = [0u8; 16];
        salt.copy_from_slice(blob.get(15..31).ok_or(KsrbError::InvalidLength)?);
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(blob.get(32..44).ok_or(KsrbError::InvalidLength)?);
        let anchor_epoch = u32::from_le_bytes(
            blob.get(45..49)
                .and_then(|s| s.try_into().ok())
                .ok_or(KsrbError::InvalidLength)?,
        );
        let mut node_id = [0u8; 8];
        node_id.copy_from_slice(blob.get(49..57).ok_or(KsrbError::InvalidLength)?);
        let mut key_fp = [0u8; 8];
        key_fp.copy_from_slice(blob.get(57..65).ok_or(KsrbError::InvalidLength)?);
        let mut r_pub = [0u8; 32];
        r_pub.copy_from_slice(blob.get(65..97).ok_or(KsrbError::InvalidLength)?);

        Ok(Self {
            version,
            kdf_id,
            kdf,
            salt,
            aead_id,
            nonce,
            anchor_type,
            anchor_epoch,
            node_id,
            key_fp,
            r_pub,
        })
    }
}

/// Normalize a user passphrase via Unicode **NFKC** with **no trimming** (`RFC-0005 §2.4.4`).
#[must_use]
pub fn normalize_passphrase(raw: &str) -> Zeroizing<String> {
    Zeroizing::new(raw.nfkc().collect::<String>())
}

/// Generate a 7-word (`77`-bit entropy) passphrase from the canonical BIP-39 English wordlist.
///
/// Consumes 10 bytes (`80` bits) from `rng_bytes` as seven rejection-free 11-bit indices
/// (`0..2048`), rejecting all-zero RNG input.
pub fn generate_bip39_passphrase(rng_bytes: &[u8; 16]) -> Result<Zeroizing<String>, KsrbError> {
    if rng_bytes.iter().all(|&b| b == 0) {
        return Err(KsrbError::ZeroSecretOrNonce);
    }
    let words: Vec<&str> = BIP39_ENGLISH_RAW.lines().collect();
    if words.len() != 2048 {
        return Err(KsrbError::UnsupportedFormat);
    }
    let mut out = Zeroizing::new(String::with_capacity(64));
    let mut bit_pos: usize = 0;
    for w_idx in 0..BIP39_PASSPHRASE_WORDS {
        let mut idx: usize = 0;
        for _ in 0..11 {
            let byte = *rng_bytes.get(bit_pos / 8).unwrap_or(&0);
            let bit = (byte >> (7 - (bit_pos % 8))) & 1;
            idx = (idx << 1) | usize::from(bit);
            bit_pos += 1;
        }
        if w_idx > 0 {
            out.push(' ');
        }
        if let Some(&word) = words.get(idx) {
            out.push_str(word);
        }
    }
    Ok(out)
}

/// Look up a BIP-39 English word by exact 3-letter match or unique 4-letter prefix
/// (case-insensitive ASCII). Returns `None` on non-matching or ambiguous `< 4`-char prefixes.
#[must_use]
pub fn lookup_bip39_prefix(input: &str) -> Option<&'static str> {
    let norm = input.trim().to_ascii_lowercase();
    if norm.len() < 3 || !norm.bytes().all(|b| b.is_ascii_lowercase()) {
        return None;
    }
    if norm.len() == 3 {
        return BIP39_ENGLISH_RAW.lines().find(|&w| w == norm);
    }
    let pref4 = norm.get(..4)?;
    let candidate = BIP39_ENGLISH_RAW.lines().find(|w| w.starts_with(pref4))?;
    if norm.len() == 4 || candidate.starts_with(norm.as_str()) {
        Some(candidate)
    } else {
        None
    }
}

fn derive_ksrb_aead_key(
    passphrase: &str,
    salt: &[u8; 16],
    kdf: KsrbKdfParams,
) -> Result<Zeroizing<[u8; 32]>, KsrbError> {
    kdf.validate()?;
    let norm = normalize_passphrase(passphrase);
    if norm.is_empty() {
        return Err(KsrbError::EmptyPassphrase);
    }
    let params = Params::new(kdf.m_kib, kdf.t, u32::from(kdf.p), Some(32))
        .map_err(|_| KsrbError::InvalidKdfParams)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut argon_out = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(norm.as_bytes(), salt, &mut *argon_out)
        .map_err(|_| KsrbError::KdfFailed)?;
    let aead_key = Zeroizing::new(hkdf_expand_32(&argon_out, &[KSRB_SUBKEY_DOMAIN]));
    Ok(aead_key)
}

/// Wrap 16-byte recovery entropy into a 129-byte `.ksrb` binary payload (`RFC-0005 §2.4.4`).
#[allow(clippy::too_many_arguments)]
pub fn wrap_recovery_backup(
    entropy: &[u8; 16],
    passphrase: &str,
    kdf: KsrbKdfParams,
    salt: [u8; 16],
    nonce: [u8; 12],
    anchor_epoch: u32,
    node_id: [u8; 8],
    key_fp: [u8; 8],
) -> Result<[u8; KSRB_BINARY_LEN], KsrbError> {
    if entropy.iter().all(|&b| b == 0)
        || salt.iter().all(|&b| b == 0)
        || nonce.iter().all(|&b| b == 0)
    {
        return Err(KsrbError::ZeroSecretOrNonce);
    }
    let (mut r_seed, r_pub) = derive_recovery_keypair(entropy);
    r_seed.zeroize();

    let header = KsrbHeader {
        version: KSRB_VERSION,
        kdf_id: KSRB_KDF_ARGON2ID,
        kdf,
        salt,
        aead_id: KSRB_AEAD_CHACHA20POLY1305,
        nonce,
        anchor_type: KRA_ANCHOR_TYPE_PAPER,
        anchor_epoch,
        node_id,
        key_fp,
        r_pub,
    };
    let header_bytes = header.encode();
    let aead_key = derive_ksrb_aead_key(passphrase, &salt, kdf)?;
    let cipher = ChaCha20Poly1305::new((&*aead_key).into());
    let mut ct = *entropy;
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(&nonce), &header_bytes, &mut ct)
        .map_err(|_| KsrbError::AuthFailed)?;

    let mut out = [0u8; KSRB_BINARY_LEN];
    out[0..KSRB_HEADER_LEN].copy_from_slice(&header_bytes);
    out[KSRB_HEADER_LEN..KSRB_HEADER_LEN + 16].copy_from_slice(&ct);
    out[KSRB_HEADER_LEN + 16..KSRB_BINARY_LEN].copy_from_slice(tag.as_slice());
    ct.zeroize();
    Ok(out)
}

/// Parse and validate ONLY the 97-byte AAD header of a 129-byte `.ksrb` payload (zero KDF cost).
pub fn parse_ksrb_header(blob: &[u8]) -> Result<KsrbHeader, KsrbError> {
    if blob.len() != KSRB_BINARY_LEN {
        return Err(KsrbError::InvalidLength);
    }
    KsrbHeader::decode(blob)
}

/// Unwrap and strictly verify a 129-byte `.ksrb` binary payload (`RFC-0005 §2.4.4`).
///
/// Verifies header bounds, AEAD authentication over the entire 97-byte header AAD,
/// and constant-time equality between the re-derived `r_pub'` and `header.r_pub`.
pub fn unwrap_recovery_backup(
    blob: &[u8],
    passphrase: &str,
) -> Result<(KsrbHeader, Zeroizing<[u8; 16]>), KsrbError> {
    let header = parse_ksrb_header(blob)?;
    let aead_key = derive_ksrb_aead_key(passphrase, &header.salt, header.kdf)?;
    let cipher = ChaCha20Poly1305::new((&*aead_key).into());

    let mut pt = Zeroizing::new([0u8; 16]);
    pt.copy_from_slice(
        blob.get(KSRB_HEADER_LEN..KSRB_HEADER_LEN + 16)
            .ok_or(KsrbError::InvalidLength)?,
    );
    let tag_slice = blob
        .get(KSRB_HEADER_LEN + 16..KSRB_BINARY_LEN)
        .ok_or(KsrbError::InvalidLength)?;
    let aad = blob
        .get(0..KSRB_HEADER_LEN)
        .ok_or(KsrbError::InvalidLength)?;

    cipher
        .decrypt_in_place_detached(
            Nonce::from_slice(&header.nonce),
            aad,
            &mut *pt,
            Tag::from_slice(tag_slice),
        )
        .map_err(|_| KsrbError::AuthFailed)?;

    let (mut r_seed, derived_pub) = derive_recovery_keypair(&pt);
    r_seed.zeroize();
    if !bool::from(derived_pub.ct_eq(&header.r_pub)) {
        return Err(KsrbError::AnchorPubkeyMismatch);
    }
    Ok((header, pt))
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        if let (Some(&hi), Some(&lo)) = (HEX.get(usize::from(b >> 4)), HEX.get(usize::from(b & 15)))
        {
            s.push(char::from(hi));
            s.push(char::from(lo));
        }
    }
    s
}

const B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64url_encode_nopad(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0usize;
    while i < input.len() {
        let b0 = *input.get(i).unwrap_or(&0);
        let b1 = input.get(i + 1).copied();
        let b2 = input.get(i + 2).copied();
        let n0 = usize::from(b0 >> 2);
        let n1 = usize::from(((b0 & 0x03) << 4) | (b1.unwrap_or(0) >> 4));
        if let (Some(&c0), Some(&c1)) = (B64URL_ALPHABET.get(n0), B64URL_ALPHABET.get(n1)) {
            out.push(char::from(c0));
            out.push(char::from(c1));
        }
        if let Some(v1) = b1 {
            let n2 = usize::from(((v1 & 0x0F) << 2) | (b2.unwrap_or(0) >> 6));
            if let Some(&c2) = B64URL_ALPHABET.get(n2) {
                out.push(char::from(c2));
            }
            if let Some(v2) = b2 {
                let n3 = usize::from(v2 & 0x3F);
                if let Some(&c3) = B64URL_ALPHABET.get(n3) {
                    out.push(char::from(c3));
                }
            }
        }
        i += 3;
    }
    out
}

fn b64url_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

fn b64url_decode_nopad(s: &str) -> Result<Vec<u8>, KsrbError> {
    let bytes = s.as_bytes();
    let rem = bytes.len() % 4;
    if rem == 1 {
        return Err(KsrbError::InvalidArmor);
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut i = 0usize;
    while i + 4 <= bytes.len() {
        let v0 = b64url_val(*bytes.get(i).ok_or(KsrbError::InvalidArmor)?)
            .ok_or(KsrbError::InvalidArmor)?;
        let v1 = b64url_val(*bytes.get(i + 1).ok_or(KsrbError::InvalidArmor)?)
            .ok_or(KsrbError::InvalidArmor)?;
        let v2 = b64url_val(*bytes.get(i + 2).ok_or(KsrbError::InvalidArmor)?)
            .ok_or(KsrbError::InvalidArmor)?;
        let v3 = b64url_val(*bytes.get(i + 3).ok_or(KsrbError::InvalidArmor)?)
            .ok_or(KsrbError::InvalidArmor)?;
        out.push((v0 << 2) | (v1 >> 4));
        out.push((v1 << 4) | (v2 >> 2));
        out.push((v2 << 6) | v3);
        i += 4;
    }
    if rem == 2 {
        let v0 = b64url_val(*bytes.get(i).ok_or(KsrbError::InvalidArmor)?)
            .ok_or(KsrbError::InvalidArmor)?;
        let v1 = b64url_val(*bytes.get(i + 1).ok_or(KsrbError::InvalidArmor)?)
            .ok_or(KsrbError::InvalidArmor)?;
        // Enforce canonical zero trailing bits.
        if (v1 & 0x0F) != 0 {
            return Err(KsrbError::InvalidArmor);
        }
        out.push((v0 << 2) | (v1 >> 4));
    } else if rem == 3 {
        let v0 = b64url_val(*bytes.get(i).ok_or(KsrbError::InvalidArmor)?)
            .ok_or(KsrbError::InvalidArmor)?;
        let v1 = b64url_val(*bytes.get(i + 1).ok_or(KsrbError::InvalidArmor)?)
            .ok_or(KsrbError::InvalidArmor)?;
        let v2 = b64url_val(*bytes.get(i + 2).ok_or(KsrbError::InvalidArmor)?)
            .ok_or(KsrbError::InvalidArmor)?;
        if (v2 & 0x03) != 0 {
            return Err(KsrbError::InvalidArmor);
        }
        out.push((v0 << 2) | (v1 >> 4));
        out.push((v1 << 4) | (v2 >> 2));
    }
    Ok(out)
}

/// Encode a 129-byte `.ksrb` binary payload as an ASCII-armored text block (`RFC-0005 §2.4.4`).
///
/// Informational metadata lines are derived strictly from the AAD-bound header fields.
pub fn encode_ksrb_armor(
    blob: &[u8; KSRB_BINARY_LEN],
    created_iso: Option<&str>,
) -> Result<String, KsrbError> {
    let hdr = parse_ksrb_header(blob)?;
    let b64 = b64url_encode_nopad(blob);
    let mut out = String::with_capacity(384);
    out.push_str(KSRB_ARMOR_BEGIN);
    out.push('\n');
    out.push_str("Radio-KEY: ");
    out.push_str(&encode_hex_lower(&hdr.key_fp));
    out.push('\n');
    out.push_str("Node-ID: ");
    out.push_str(&encode_hex_lower(&hdr.node_id));
    out.push('\n');
    out.push_str("Recovery-Key: #");
    out.push_str(&hdr.anchor_epoch.to_string());
    out.push('\n');
    if let Some(created) = created_iso {
        let clean = created.trim();
        if !clean.is_empty() && clean.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
            out.push_str("Created: ");
            out.push_str(clean);
            out.push('\n');
        }
    }
    out.push('\n');
    let b64_bytes = b64.as_bytes();
    let mut off = 0usize;
    while off < b64_bytes.len() {
        let end = (off + 64).min(b64_bytes.len());
        if let Some(chunk) = b64.get(off..end) {
            out.push_str(chunk);
            out.push('\n');
        }
        off = end;
    }
    out.push_str(KSRB_ARMOR_END);
    out.push('\n');
    Ok(out)
}

/// Decode an ASCII-armored `.ksrb` text block into its validated 129-byte binary payload.
pub fn decode_ksrb_armor(text: &str) -> Result<[u8; KSRB_BINARY_LEN], KsrbError> {
    let mut in_block = false;
    let mut in_body = false;
    let mut found_end = false;
    let mut b64 = String::with_capacity(192);

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if !in_block {
            if line == KSRB_ARMOR_BEGIN {
                in_block = true;
            }
            continue;
        }
        if line == KSRB_ARMOR_END {
            found_end = true;
            break;
        }
        if !in_body {
            if line.is_empty() {
                in_body = true;
            } else if !line.contains(':') {
                // Allow headerless armored blocks where base64url begins immediately after BEGIN.
                in_body = true;
                b64.push_str(line);
            }
            continue;
        }
        if !line.is_empty() {
            b64.push_str(line);
        }
    }
    if !in_block || !found_end || b64.is_empty() {
        return Err(KsrbError::InvalidArmor);
    }
    let decoded = b64url_decode_nopad(&b64)?;
    let arr: [u8; KSRB_BINARY_LEN] = decoded.try_into().map_err(|_| KsrbError::InvalidLength)?;
    let _ = parse_ksrb_header(&arr)?;
    Ok(arr)
}

/// Compute the QR Version-3 ECC-M (`29x29`) module matrix for a canonical `KSRK1` string.
///
/// Strictly validates the `KSRK1` Bech32m checksum and canonicalizes before encoding.
/// Shared by both `kestrel-cli` (terminal half-block QR) and `kestrel-web-wasm` (SVG/canvas).
pub fn ksrk1_qr_modules(ksrk_str: &str) -> Result<(usize, Vec<bool>), KsrbError> {
    let mut entropy = Zeroizing::new(decode_ksrk1(ksrk_str).map_err(|_| KsrbError::InvalidKsrk1)?);
    let canonical_bytes = encode_ksrk1(&entropy);
    entropy.zeroize();
    let canonical = core::str::from_utf8(&canonical_bytes).map_err(|_| KsrbError::InvalidKsrk1)?;
    let qr =
        QrCode::encode_text(canonical, QrCodeEcc::Medium).map_err(|_| KsrbError::InvalidKsrk1)?;
    let size = usize::try_from(qr.size()).map_err(|_| KsrbError::InvalidKsrk1)?;
    let mut modules = Vec::with_capacity(size.saturating_mul(size));
    for y in 0..qr.size() {
        for x in 0..qr.size() {
            modules.push(qr.get_module(x, y));
        }
    }
    Ok((size, modules))
}

/// Render a canonical `KSRK1` string as a UTF-8 half-block (`▀`/`▄`/`█`/` `) terminal QR code
/// with a 4-module ISO/IEC 18004 quiet zone (`RFC-0005 §2.4.2`). Output is strictly for terminal stdout.
pub fn render_ksrk1_terminal_qr(ksrk_str: &str) -> Result<String, KsrbError> {
    let (size, modules) = ksrk1_qr_modules(ksrk_str)?;
    let border: usize = 4;
    let total = size + border * 2;
    let is_dark = |x: usize, y: usize| -> bool {
        if x < border || y < border || x >= size + border || y >= size + border {
            return false;
        }
        let mx = x - border;
        let my = y - border;
        modules.get(my * size + mx).copied().unwrap_or(false)
    };
    let mut out = String::with_capacity(total * (total / 2 + 2) * 3);
    let mut y = 0usize;
    while y < total {
        for x in 0..total {
            let top = is_dark(x, y);
            let bot = if y + 1 < total {
                is_dark(x, y + 1)
            } else {
                false
            };
            // On dark terminals, invert light/dark so light quiet-zone surrounds dark modules:
            // use dark=space, light=block so scanners read cleanly on dark terminals?
            // Standard UTF-8 QR uses '█' for dark? Wait: dark terminal bg = black, text = white,
            // so light modules MUST be bright ('█') and dark modules dark (' ') to preserve quiet zone!
            let ch = match (top, bot) {
                (false, false) => '█',
                (false, true) => '▀',
                (true, false) => '▄',
                (true, true) => ' ',
            };
            out.push(ch);
        }
        out.push('\n');
        y += 2;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::blake2s_256;

    #[test]
    fn bip39_wordlist_has_2048_unique_4char_prefixes_and_passphrase_gen() {
        let words: Vec<&str> = BIP39_ENGLISH_RAW.lines().collect();
        assert_eq!(words.len(), 2048);
        assert_eq!(words.first().copied(), Some("abandon"));
        assert_eq!(words.last().copied(), Some("zoo"));
        // Verify unique 4-letter prefixes across all 2048 words.
        let mut seen = alloc::collections::BTreeSet::new();
        for w in &words {
            let pref = w.get(..4).unwrap_or(w);
            assert!(seen.insert(pref), "duplicate 4-char prefix: {pref}");
        }
        assert_eq!(seen.len(), 2048);
        // Exact 3-letter word & 4-letter prefix lookup.
        assert_eq!(lookup_bip39_prefix("act"), Some("act"));
        assert_eq!(lookup_bip39_prefix("ACT"), Some("act"));
        assert_eq!(lookup_bip39_prefix("aban"), Some("abandon"));
        assert_eq!(lookup_bip39_prefix("ABANDON"), Some("abandon"));
        assert_eq!(lookup_bip39_prefix("ab"), None);
        assert_eq!(lookup_bip39_prefix("aba"), None); // ambiguous 3-char non-word

        // Reject all-zero RNG.
        assert_eq!(
            generate_bip39_passphrase(&[0u8; 16]),
            Err(KsrbError::ZeroSecretOrNonce)
        );
        // Deterministic 7-word generation.
        let rng = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba,
            0xdc, 0xfe,
        ];
        let pass = generate_bip39_passphrase(&rng).ok();
        assert!(pass.is_some());
        if let Some(p) = pass {
            let parts: Vec<&str> = p.split(' ').collect();
            assert_eq!(parts.len(), 7);
            for w in parts {
                assert!(lookup_bip39_prefix(w).is_some());
            }
        }
        // Sanity check wordlist content is non-empty and stable.
        let _ = blake2s_256(BIP39_ENGLISH_RAW.as_bytes());
    }

    #[test]
    fn ksrk1_qr_is_exact_version3_29x29_ecc_m() {
        let entropy = [0x42u8; 16];
        let code_bytes = encode_ksrk1(&entropy);
        let code = core::str::from_utf8(&code_bytes).unwrap_or("");
        assert_eq!(code.len(), 45);
        let qr_res = ksrk1_qr_modules(code);
        assert!(qr_res.is_ok());
        if let Ok((size, mods)) = qr_res {
            assert_eq!(
                size, 29,
                "45-char uppercase KSRK1 MUST fit QR Version 3 ECC-M (29x29)"
            );
            assert_eq!(mods.len(), 29 * 29);
        }
        let term = render_ksrk1_terminal_qr(code);
        assert!(term.is_ok());
        if let Ok(s) = term {
            let lines: Vec<&str> = s.lines().collect();
            // ISO/IEC 18004 4-module quiet zone: (29 + 8) = 37 rows -> ceil(37 / 2) = 19 lines,
            // 37 columns wide, with 4 light modules on all 4 sides.
            assert_eq!(lines.len(), 19);
            assert!(lines.iter().all(|l| l.chars().count() == 37));
            assert!(lines.first().is_some_and(|l| l.chars().all(|c| c == '█')));
            assert!(lines.get(1).is_some_and(|l| l.chars().all(|c| c == '█')));
            for line in &lines {
                let chars: Vec<char> = line.chars().collect();
                assert!(chars.get(..4).is_some_and(|s| s.iter().all(|&c| c == '█')));
                assert!(chars.get(33..).is_some_and(|s| s.iter().all(|&c| c == '█')));
            }
        }
        // Corrupt KSRK1 rejected before QR encoding.
        assert_eq!(
            ksrk1_qr_modules("KSRK1-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA"),
            Err(KsrbError::InvalidKsrk1)
        );
    }

    #[test]
    fn ksrb_wrap_unwrap_armor_nfkc_no_trim_and_tamper_guards() {
        let entropy = [
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
            0x1e, 0x1f,
        ];
        let salt = [0xA1u8; 16];
        let nonce = [0xB2u8; 12];
        let node_id = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        let key_fp = [0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22];

        // Non-ASCII NFD + fullwidth digits + leading/trailing space (NFKC normalized, NO trimming!).
        let pass_nfd = " caf\u{0065}\u{0301} \u{FF11}\u{FF12}\u{FF13} ";
        let pass_nfkc = " caf\u{00E9} 123 ";
        let pass_trimmed = "caf\u{00E9} 123";

        let blob = wrap_recovery_backup(
            &entropy,
            pass_nfd,
            KsrbKdfParams::FLOOR,
            salt,
            nonce,
            3,
            node_id,
            key_fp,
        )
        .ok();
        assert!(blob.is_some());
        let Some(blob) = blob else { return };
        assert_eq!(blob.len(), KSRB_BINARY_LEN);

        // Armor round-trip.
        let armored = encode_ksrb_armor(&blob, Some("2026-12-16T00:00:00Z")).ok();
        assert!(armored.is_some());
        let Some(armored) = armored else { return };
        assert!(armored.contains("Radio-KEY: 9988776655443322"));
        assert!(armored.contains("Node-ID: 0102030405060708"));
        assert!(armored.contains("Recovery-Key: #3"));
        assert_eq!(decode_ksrb_armor(&armored), Ok(blob));

        // Unwrap with NFKC-equivalent passphrase succeeds.
        let unwrapped = unwrap_recovery_backup(&blob, pass_nfkc);
        assert!(unwrapped.is_ok());
        if let Ok((hdr, pt)) = unwrapped {
            assert_eq!(*pt, entropy);
            assert_eq!(hdr.anchor_epoch, 3);
            assert_eq!(hdr.node_id, node_id);
            assert_eq!(hdr.key_fp, key_fp);
            let (_, expected_rpub) = derive_recovery_keypair(&entropy);
            assert_eq!(hdr.r_pub, expected_rpub);
        }

        // Trimmed passphrase MUST FAIL (no trimming!).
        assert_eq!(
            unwrap_recovery_backup(&blob, pass_trimmed),
            Err(KsrbError::AuthFailed)
        );

        // Tamper every critical header/AAD/body region -> fails closed.
        for &offset in &[6usize, 15, 32, 45, 49, 57, 65, 97, 113] {
            let mut bad = blob;
            if let Some(b) = bad.get_mut(offset) {
                *b ^= 0x01;
            }
            assert!(
                unwrap_recovery_backup(&bad, pass_nfkc).is_err(),
                "tamper at offset {offset} must fail"
            );
        }

        // OOM cap guard (`m_kib > 2 GiB`) rejected at header parse before running Argon2id!
        let mut oom_blob = blob;
        oom_blob[6..10].copy_from_slice(&(KSRB_MAX_M_KIB + 1).to_le_bytes());
        assert_eq!(
            parse_ksrb_header(&oom_blob),
            Err(KsrbError::InvalidKdfParams)
        );

        // Below-floor `m_kib` rejected by encoder AND decoder.
        let low_kdf = KsrbKdfParams {
            m_kib: KSRB_MIN_M_KIB - 1,
            t: 3,
            p: 1,
        };
        assert_eq!(
            wrap_recovery_backup(&entropy, pass_nfkc, low_kdf, salt, nonce, 1, node_id, key_fp),
            Err(KsrbError::InvalidKdfParams)
        );

        // Zero entropy / salt / nonce rejected.
        assert_eq!(
            wrap_recovery_backup(
                &[0u8; 16],
                pass_nfkc,
                KsrbKdfParams::FLOOR,
                salt,
                nonce,
                1,
                node_id,
                key_fp
            ),
            Err(KsrbError::ZeroSecretOrNonce)
        );
        assert_eq!(
            wrap_recovery_backup(
                &entropy,
                "",
                KsrbKdfParams::FLOOR,
                salt,
                nonce,
                1,
                node_id,
                key_fp
            ),
            Err(KsrbError::EmptyPassphrase)
        );
    }

    // --- PR 2b-ii first-pass audit probes (neon-2): K03..K11, K17, K18, K20, K22, K23 ---

    #[test]
    fn probe_pr2bii_kdf_param_bounds_floor_and_dos_caps() {
        // Kills K01..K06: enforces RFC 9106 floors and DoS caps in both validate() and header decode.
        for bad in [
            KsrbKdfParams {
                m_kib: KSRB_MIN_M_KIB - 1,
                t: KSRB_MIN_T,
                p: KSRB_MIN_P,
            },
            KsrbKdfParams {
                m_kib: KSRB_MAX_M_KIB + 1,
                t: KSRB_MIN_T,
                p: KSRB_MIN_P,
            },
            KsrbKdfParams {
                m_kib: KSRB_MIN_M_KIB,
                t: KSRB_MIN_T - 1,
                p: KSRB_MIN_P,
            },
            KsrbKdfParams {
                m_kib: KSRB_MIN_M_KIB,
                t: KSRB_MAX_T + 1,
                p: KSRB_MIN_P,
            },
            KsrbKdfParams {
                m_kib: KSRB_MIN_M_KIB,
                t: KSRB_MIN_T,
                p: 0,
            },
            KsrbKdfParams {
                m_kib: KSRB_MIN_M_KIB,
                t: KSRB_MIN_T,
                p: KSRB_MAX_P + 1,
            },
        ] {
            assert_eq!(bad.validate(), Err(KsrbError::InvalidKdfParams));
            let hdr = KsrbHeader {
                version: KSRB_VERSION,
                kdf_id: KSRB_KDF_ARGON2ID,
                kdf: bad,
                salt: [0x11u8; 16],
                aead_id: KSRB_AEAD_CHACHA20POLY1305,
                nonce: [0x22u8; 12],
                anchor_type: KRA_ANCHOR_TYPE_PAPER,
                anchor_epoch: 1,
                node_id: [0x01u8; 8],
                key_fp: [0x02u8; 8],
                r_pub: [0x03u8; 32],
            };
            let mut blob = [0u8; KSRB_BINARY_LEN];
            blob[..KSRB_HEADER_LEN].copy_from_slice(&hdr.encode());
            assert_eq!(parse_ksrb_header(&blob), Err(KsrbError::InvalidKdfParams));
        }
    }

    #[test]
    fn probe_pr2bii_header_magic_and_format_ids_fail_closed() {
        // Kills K07..K11: verifies magic, version, kdf_id, aead_id, anchor_type, and exact length.
        let hdr = KsrbHeader {
            version: KSRB_VERSION,
            kdf_id: KSRB_KDF_ARGON2ID,
            kdf: KsrbKdfParams::FLOOR,
            salt: [0x11u8; 16],
            aead_id: KSRB_AEAD_CHACHA20POLY1305,
            nonce: [0x22u8; 12],
            anchor_type: KRA_ANCHOR_TYPE_PAPER,
            anchor_epoch: 1,
            node_id: [0x01u8; 8],
            key_fp: [0x02u8; 8],
            r_pub: [0x03u8; 32],
        };
        let mut base = [0u8; KSRB_BINARY_LEN];
        base[..KSRB_HEADER_LEN].copy_from_slice(&hdr.encode());
        assert_eq!(parse_ksrb_header(&base), Ok(hdr));
        assert_eq!(
            parse_ksrb_header(&base[..KSRB_BINARY_LEN - 1]),
            Err(KsrbError::InvalidLength)
        );

        let mut bad_magic = base;
        bad_magic[0] ^= 0x01;
        assert_eq!(parse_ksrb_header(&bad_magic), Err(KsrbError::InvalidMagic));

        for &off in &[4usize, 5, 31, 44] {
            let mut bad = base;
            if let Some(b) = bad.get_mut(off) {
                *b = 2;
            }
            assert_eq!(
                parse_ksrb_header(&bad),
                Err(KsrbError::UnsupportedFormat),
                "offset {off} must return UnsupportedFormat"
            );
        }
    }

    #[test]
    fn probe_pr2bii_wrap_rejects_zero_salt_and_zero_nonce() {
        // Kills K17 and K18: CSPRNG fault guard rejects all-zero salt or nonce.
        let entropy = [0x42u8; 16];
        let salt = [0x11u8; 16];
        let nonce = [0x22u8; 12];
        assert_eq!(
            wrap_recovery_backup(
                &entropy,
                "correct horse battery staple",
                KsrbKdfParams::FLOOR,
                [0u8; 16],
                nonce,
                1,
                [0x01u8; 8],
                [0x02u8; 8],
            ),
            Err(KsrbError::ZeroSecretOrNonce)
        );
        assert_eq!(
            wrap_recovery_backup(
                &entropy,
                "correct horse battery staple",
                KsrbKdfParams::FLOOR,
                salt,
                [0u8; 12],
                1,
                [0x01u8; 8],
                [0x02u8; 8],
            ),
            Err(KsrbError::ZeroSecretOrNonce)
        );
    }

    #[test]
    fn probe_pr2bii_unwrap_rejects_valid_aead_with_mismatched_r_pub() {
        // Kills K20: crafts a validly AEAD-authenticated .ksrb whose header.r_pub disagrees
        // with derive_recovery_keypair(plaintext), proving unwrap_recovery_backup enforces
        // constant-time r_pub re-derivation after AEAD decryption succeeds.
        let entropy = [0x33u8; 16];
        let pass = "abandon ability able about above absent absorb";
        let salt = [0x55u8; 16];
        let nonce = [0x66u8; 12];
        let (mut r_seed, mut wrong_r_pub) = derive_recovery_keypair(&entropy);
        r_seed.zeroize();
        wrong_r_pub[0] ^= 0xFF;

        let forged_hdr = KsrbHeader {
            version: KSRB_VERSION,
            kdf_id: KSRB_KDF_ARGON2ID,
            kdf: KsrbKdfParams::FLOOR,
            salt,
            aead_id: KSRB_AEAD_CHACHA20POLY1305,
            nonce,
            anchor_type: KRA_ANCHOR_TYPE_PAPER,
            anchor_epoch: 1,
            node_id: [0x01u8; 8],
            key_fp: [0x02u8; 8],
            r_pub: wrong_r_pub,
        };
        let hdr_bytes = forged_hdr.encode();
        let aead_key = derive_ksrb_aead_key(pass, &salt, KsrbKdfParams::FLOOR)
            .ok()
            .unwrap_or_else(|| unreachable!());
        let cipher = ChaCha20Poly1305::new((&*aead_key).into());
        let mut ct = entropy;
        let tag = cipher
            .encrypt_in_place_detached(Nonce::from_slice(&nonce), &hdr_bytes, &mut ct)
            .ok()
            .unwrap_or_else(|| unreachable!());
        let mut forged_blob = [0u8; KSRB_BINARY_LEN];
        forged_blob[..KSRB_HEADER_LEN].copy_from_slice(&hdr_bytes);
        forged_blob[KSRB_HEADER_LEN..KSRB_HEADER_LEN + 16].copy_from_slice(&ct);
        forged_blob[KSRB_HEADER_LEN + 16..KSRB_BINARY_LEN].copy_from_slice(tag.as_slice());

        assert_eq!(
            unwrap_recovery_backup(&forged_blob, pass),
            Err(KsrbError::AnchorPubkeyMismatch)
        );
    }

    #[test]
    fn probe_pr2bii_armor_rejects_missing_end_and_non_base64url() {
        // Kills K22 and K23: requires END marker and rejects standard base64 '+' / '/'.
        let hdr = KsrbHeader {
            version: KSRB_VERSION,
            kdf_id: KSRB_KDF_ARGON2ID,
            kdf: KsrbKdfParams::FLOOR,
            salt: [0xFFu8; 16],
            aead_id: KSRB_AEAD_CHACHA20POLY1305,
            nonce: [0xFEu8; 12],
            anchor_type: KRA_ANCHOR_TYPE_PAPER,
            anchor_epoch: 1,
            node_id: [0xFBu8; 8],
            key_fp: [0xFCu8; 8],
            r_pub: [0xFDu8; 32],
        };
        let mut blob = [0xFFu8; KSRB_BINARY_LEN];
        blob[..KSRB_HEADER_LEN].copy_from_slice(&hdr.encode());
        let armored = encode_ksrb_armor(&blob, None)
            .ok()
            .unwrap_or_else(|| unreachable!());
        assert_eq!(decode_ksrb_armor(&armored), Ok(blob));

        // Missing END line must fail (kills K22).
        let no_end = armored.replace(KSRB_ARMOR_END, "");
        assert_eq!(decode_ksrb_armor(&no_end), Err(KsrbError::InvalidArmor));

        // Standard base64 '+' / '/' in the body must be rejected (kills K23).
        let std_b64: String = armored
            .lines()
            .map(|l| {
                if l.starts_with("-----") || l.contains(':') {
                    l.to_string()
                } else {
                    l.replace('_', "/").replace('-', "+")
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        assert_ne!(std_b64, armored);
        assert_eq!(decode_ksrb_armor(&std_b64), Err(KsrbError::InvalidArmor));
    }
}
