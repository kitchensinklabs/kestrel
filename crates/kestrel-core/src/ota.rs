// SPDX-License-Identifier: Apache-2.0 OR MIT

//! RFC-0005 §6 Ed25519-signed OTA manifest & full-image BLAKE2s-256 verifier.
//!
//! Enforces:
//! 1. Strict Deterministic CBOR manifest decoding (5 required fields).
//! 2. Strict Ed25519 signature verification against pinned release keys.
//! 3. `target_board_id` match (prevents cross-board flashing).
//! 4. Monotonic `security_version >= current_security_version` (anti-rollback).
//! 5. Full-image cryptographic `BLAKE2s-256` verification (never CRC32).

use ed25519_dalek::{Signature, VerifyingKey};
use subtle::ConstantTimeEq;

use crate::cbor::{validate_deterministic_cbor, CborReader, CborWriter};
use crate::crypto::{blake2s_256, CryptoError, NodeIdentity};

/// Domain prefix signed by release authority over Deterministic CBOR manifest bytes.
pub const OTA_SIGN_DOMAIN: &[u8] = b"kestrel-v1-ota-manifest";
/// Maximum OTA manifest CBOR size (bytes).
pub const MAX_OTA_MANIFEST_LEN: usize = 256;

/// Parsed, verified OTA manifest (`RFC-0005 §6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OtaManifest<'a> {
    /// Hardware board target identifier.
    pub target_board_id: u32,
    /// Human-readable firmware version string (valid UTF-8).
    pub firmware_version: &'a str,
    /// Monotonic security version (anti-rollback floor).
    pub security_version: u32,
    /// Expected exact firmware binary byte length.
    pub image_size: u32,
    /// Full-image `BLAKE2s-256` cryptographic digest.
    pub image_blake2s_256: [u8; 32],
}

/// Encode an [`OtaManifest`] as strict RFC-0002 §4 Deterministic CBOR (`{0..=4}`).
pub fn encode_ota_manifest(
    manifest: &OtaManifest<'_>,
    out: &mut [u8],
) -> Result<usize, CryptoError> {
    let mut w = CborWriter::new(out);
    w.write_map_header(5)
        .map_err(|_| CryptoError::FrameTooLarge)?;
    w.write_uint(0).map_err(|_| CryptoError::FrameTooLarge)?;
    w.write_uint(u64::from(manifest.target_board_id))
        .map_err(|_| CryptoError::FrameTooLarge)?;
    w.write_uint(1).map_err(|_| CryptoError::FrameTooLarge)?;
    w.write_tstr(manifest.firmware_version)
        .map_err(|_| CryptoError::FrameTooLarge)?;
    w.write_uint(2).map_err(|_| CryptoError::FrameTooLarge)?;
    w.write_uint(u64::from(manifest.security_version))
        .map_err(|_| CryptoError::FrameTooLarge)?;
    w.write_uint(3).map_err(|_| CryptoError::FrameTooLarge)?;
    w.write_uint(u64::from(manifest.image_size))
        .map_err(|_| CryptoError::FrameTooLarge)?;
    w.write_uint(4).map_err(|_| CryptoError::FrameTooLarge)?;
    w.write_bstr(&manifest.image_blake2s_256)
        .map_err(|_| CryptoError::FrameTooLarge)?;
    Ok(w.len())
}

/// Sign a Deterministic CBOR OTA manifest (`manifest_cbor || ed25519_sig(64)`).
pub fn sign_ota_manifest(
    signer: &NodeIdentity,
    manifest_cbor: &[u8],
    out: &mut [u8],
) -> Result<usize, CryptoError> {
    if manifest_cbor.is_empty() || manifest_cbor.len() > MAX_OTA_MANIFEST_LEN {
        return Err(CryptoError::FrameTooLarge);
    }
    validate_deterministic_cbor(manifest_cbor).map_err(|_| CryptoError::InvalidMetadata)?;
    let total = manifest_cbor.len() + 64;
    if total > out.len() {
        return Err(CryptoError::FrameTooLarge);
    }
    let mut msg = [0u8; 23 + MAX_OTA_MANIFEST_LEN];
    let msg_len = OTA_SIGN_DOMAIN.len() + manifest_cbor.len();
    if let Some(s) = msg.get_mut(..OTA_SIGN_DOMAIN.len()) {
        s.copy_from_slice(OTA_SIGN_DOMAIN);
    }
    if let Some(s) = msg.get_mut(OTA_SIGN_DOMAIN.len()..msg_len) {
        s.copy_from_slice(manifest_cbor);
    }
    let sig = signer.sign(msg.get(..msg_len).ok_or(CryptoError::FrameTooLarge)?);
    if let Some(s) = out.get_mut(..manifest_cbor.len()) {
        s.copy_from_slice(manifest_cbor);
    }
    if let Some(s) = out.get_mut(manifest_cbor.len()..total) {
        s.copy_from_slice(&sig);
    }
    Ok(total)
}

/// Parse a strict 5-key Deterministic CBOR OTA manifest (`{0..=4}`).
pub fn decode_ota_manifest(manifest_cbor: &[u8]) -> Result<OtaManifest<'_>, CryptoError> {
    validate_deterministic_cbor(manifest_cbor).map_err(|_| CryptoError::InvalidMetadata)?;
    // Expect exact 5-pair map (`0xA5`)
    if manifest_cbor.first() != Some(&0xA5) {
        return Err(CryptoError::InvalidMetadata);
    }
    let body = manifest_cbor.get(1..).ok_or(CryptoError::InvalidMetadata)?;
    let mut r = CborReader::new(body);

    if r.read_uint().map_err(|_| CryptoError::InvalidMetadata)? != 0 {
        return Err(CryptoError::InvalidMetadata);
    }
    let target_board_id = u32::try_from(r.read_uint().map_err(|_| CryptoError::InvalidMetadata)?)
        .map_err(|_| CryptoError::InvalidMetadata)?;

    if r.read_uint().map_err(|_| CryptoError::InvalidMetadata)? != 1 {
        return Err(CryptoError::InvalidMetadata);
    }
    let firmware_version = r.read_text().map_err(|_| CryptoError::InvalidMetadata)?;

    if r.read_uint().map_err(|_| CryptoError::InvalidMetadata)? != 2 {
        return Err(CryptoError::InvalidMetadata);
    }
    let security_version = u32::try_from(r.read_uint().map_err(|_| CryptoError::InvalidMetadata)?)
        .map_err(|_| CryptoError::InvalidMetadata)?;

    if r.read_uint().map_err(|_| CryptoError::InvalidMetadata)? != 3 {
        return Err(CryptoError::InvalidMetadata);
    }
    let image_size = u32::try_from(r.read_uint().map_err(|_| CryptoError::InvalidMetadata)?)
        .map_err(|_| CryptoError::InvalidMetadata)?;

    if r.read_uint().map_err(|_| CryptoError::InvalidMetadata)? != 4 {
        return Err(CryptoError::InvalidMetadata);
    }
    let digest_slice = r.read_bytes().map_err(|_| CryptoError::InvalidMetadata)?;
    if digest_slice.len() != 32 {
        return Err(CryptoError::InvalidMetadata);
    }
    let mut image_blake2s_256 = [0u8; 32];
    image_blake2s_256.copy_from_slice(digest_slice);
    r.finish().map_err(|_| CryptoError::InvalidMetadata)?;

    Ok(OtaManifest {
        target_board_id,
        firmware_version,
        security_version,
        image_size,
        image_blake2s_256,
    })
}

/// Verify a signed OTA envelope against pinned `trusted_pubkeys`, board ID, and anti-rollback floor.
pub fn verify_ota_manifest<'a>(
    signed_envelope: &'a [u8],
    trusted_pubkeys: &[[u8; 32]],
    local_board_id: u32,
    current_security_version: u32,
) -> Result<OtaManifest<'a>, CryptoError> {
    if trusted_pubkeys.is_empty() || signed_envelope.len() <= 64 {
        return Err(CryptoError::InvalidSignature);
    }
    let cbor_len = signed_envelope.len() - 64;
    if cbor_len > MAX_OTA_MANIFEST_LEN {
        return Err(CryptoError::FrameTooLarge);
    }
    let manifest_cbor = signed_envelope
        .get(..cbor_len)
        .ok_or(CryptoError::TruncatedFrame)?;
    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(
        signed_envelope
            .get(cbor_len..)
            .ok_or(CryptoError::TruncatedFrame)?,
    );
    let sig = Signature::from_bytes(&sig_bytes);

    let mut msg = [0u8; 23 + MAX_OTA_MANIFEST_LEN];
    let msg_len = OTA_SIGN_DOMAIN.len() + cbor_len;
    if let Some(s) = msg.get_mut(..OTA_SIGN_DOMAIN.len()) {
        s.copy_from_slice(OTA_SIGN_DOMAIN);
    }
    if let Some(s) = msg.get_mut(OTA_SIGN_DOMAIN.len()..msg_len) {
        s.copy_from_slice(manifest_cbor);
    }
    let signed_msg = msg.get(..msg_len).ok_or(CryptoError::FrameTooLarge)?;

    let mut sig_ok = false;
    for pk in trusted_pubkeys {
        if let Ok(vk) = VerifyingKey::from_bytes(pk) {
            if vk.verify_strict(signed_msg, &sig).is_ok() {
                sig_ok = true;
                break;
            }
        }
    }
    if !sig_ok {
        return Err(CryptoError::InvalidSignature);
    }

    let manifest = decode_ota_manifest(manifest_cbor)?;
    if manifest.target_board_id != local_board_id {
        return Err(CryptoError::AddressMismatch);
    }
    if manifest.security_version < current_security_version {
        return Err(CryptoError::ReplayOrMissingSkippedKey);
    }
    Ok(manifest)
}

/// Verify a staged firmware image against a verified `OtaManifest` in constant time.
pub fn verify_ota_image(manifest: &OtaManifest<'_>, image: &[u8]) -> Result<(), CryptoError> {
    if image.len() != manifest.image_size as usize {
        return Err(CryptoError::TruncatedFrame);
    }
    let computed = blake2s_256(image);
    if computed.ct_eq(&manifest.image_blake2s_256).unwrap_u8() == 0 {
        return Err(CryptoError::AuthFailed);
    }
    Ok(())
}
