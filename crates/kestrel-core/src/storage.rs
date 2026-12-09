// SPDX-License-Identifier: Apache-2.0 OR MIT

//! RFC-0005 §4 `KENC` v1 authenticated at-rest encrypted file envelope.
//!
//! - Per-file subkey: `HKDF-Expand(dek, "kestrel-v1-file" || canonical_filename, 32)`
//! - AEAD: RFC 8439 `ChaCha20-Poly1305` (full 128-bit tag, fresh 12-byte TRNG nonce)
//! - AAD: `"kestrel-v1-kenc" || version(u16 LE) || canonical_filename` (prevents cross-file swap)
//! - Wire format: `"KENC"(4) || version(2) || nonce(12) || ciphertext || tag(16)` (34 B overhead)

use zeroize::Zeroize;

use crate::crypto::{aead_decrypt, aead_encrypt_in_place, hkdf_expand_32, CryptoError};
use crate::wire::AEAD_TAG_LEN;

/// 4-byte `KENC` file envelope magic.
pub const KENC_MAGIC: [u8; 4] = *b"KENC";
/// Current `KENC` format version.
pub const KENC_VERSION: u16 = 1;
/// Header length before ciphertext (`magic(4) + version(2) + nonce(12)`).
pub const KENC_HEADER_LEN: usize = 18;
/// Total framing overhead (`KENC_HEADER_LEN + AEAD_TAG_LEN`).
pub const KENC_OVERHEAD: usize = KENC_HEADER_LEN + AEAD_TAG_LEN;
/// Maximum canonical filename byte length bound into subkey and AAD.
pub const KENC_MAX_FILENAME_LEN: usize = 64;

/// Validate canonical filename (non-empty, bounded, no `..`, no NUL, no leading `/`).
fn validate_filename(name: &str) -> Result<&[u8], CryptoError> {
    let b = name.as_bytes();
    if b.is_empty() || b.len() > KENC_MAX_FILENAME_LEN {
        return Err(CryptoError::InvalidMetadata);
    }
    if b.first() == Some(&b'/') || b.contains(&0) || name.contains("..") || b.contains(&b'\\') {
        return Err(CryptoError::InvalidMetadata);
    }
    Ok(b)
}

fn build_kenc_aad(
    version: u16,
    filename_bytes: &[u8],
    out: &mut [u8; 15 + 2 + KENC_MAX_FILENAME_LEN],
) -> Result<usize, CryptoError> {
    let total = 15 + 2 + filename_bytes.len();
    if total > out.len() {
        return Err(CryptoError::FrameTooLarge);
    }
    let ver_le = version.to_le_bytes();
    if let Some(s) = out.get_mut(0..15) {
        s.copy_from_slice(b"kestrel-v1-kenc");
    }
    if let Some(s) = out.get_mut(15..17) {
        s.copy_from_slice(&ver_le);
    }
    if let Some(s) = out.get_mut(17..total) {
        s.copy_from_slice(filename_bytes);
    }
    Ok(total)
}

/// Encrypt `plaintext` into a `KENC` v1 file envelope inside `out`.
///
/// `nonce` MUST be drawn from a fail-closed hardware TRNG (`kestrel_hal::CryptoRng`).
pub fn kenc_seal(
    dek: &[u8; 32],
    canonical_filename: &str,
    nonce: &[u8; 12],
    plaintext: &[u8],
    out: &mut [u8],
) -> Result<usize, CryptoError> {
    let fname = validate_filename(canonical_filename)?;
    let total = plaintext
        .len()
        .checked_add(KENC_OVERHEAD)
        .ok_or(CryptoError::FrameTooLarge)?;
    if total > out.len() {
        return Err(CryptoError::FrameTooLarge);
    }

    let mut file_key = hkdf_expand_32(dek, &[b"kestrel-v1-file", fname]);
    let mut aad_buf = [0u8; 15 + 2 + KENC_MAX_FILENAME_LEN];
    let aad_len = build_kenc_aad(KENC_VERSION, fname, &mut aad_buf)?;
    let aad = aad_buf.get(..aad_len).ok_or(CryptoError::FrameTooLarge)?;

    if let Some(s) = out.get_mut(0..4) {
        s.copy_from_slice(&KENC_MAGIC);
    }
    if let Some(s) = out.get_mut(4..6) {
        s.copy_from_slice(&KENC_VERSION.to_le_bytes());
    }
    if let Some(s) = out.get_mut(6..18) {
        s.copy_from_slice(nonce);
    }
    if let Some(pt_dst) = out.get_mut(KENC_HEADER_LEN..KENC_HEADER_LEN + plaintext.len()) {
        pt_dst.copy_from_slice(plaintext);
    }

    let res = aead_encrypt_in_place(
        &file_key,
        nonce,
        aad,
        out.get_mut(KENC_HEADER_LEN..)
            .ok_or(CryptoError::FrameTooLarge)?,
        plaintext.len(),
    );
    file_key.zeroize();
    let ct_len = res?;
    Ok(KENC_HEADER_LEN + ct_len)
}

/// Authenticate and decrypt a `KENC` v1 file envelope into `plaintext_out`.
///
/// Zeroes `plaintext_out` unconditionally on authentication failure.
pub fn kenc_open(
    dek: &[u8; 32],
    canonical_filename: &str,
    envelope: &[u8],
    plaintext_out: &mut [u8],
) -> Result<usize, CryptoError> {
    let res = (|| -> Result<usize, CryptoError> {
        let fname = validate_filename(canonical_filename)?;
        if envelope.len() < KENC_OVERHEAD {
            return Err(CryptoError::TruncatedFrame);
        }
        if envelope.get(0..4) != Some(KENC_MAGIC.as_slice()) {
            return Err(CryptoError::InvalidMetadata);
        }
        let ver = u16::from_le_bytes([
            *envelope.get(4).ok_or(CryptoError::TruncatedFrame)?,
            *envelope.get(5).ok_or(CryptoError::TruncatedFrame)?,
        ]);
        if ver != KENC_VERSION {
            return Err(CryptoError::InvalidMetadata);
        }
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(envelope.get(6..18).ok_or(CryptoError::TruncatedFrame)?);
        let ct_and_tag = envelope
            .get(KENC_HEADER_LEN..)
            .ok_or(CryptoError::TruncatedFrame)?;

        let mut file_key = hkdf_expand_32(dek, &[b"kestrel-v1-file", fname]);
        let mut aad_buf = [0u8; 15 + 2 + KENC_MAX_FILENAME_LEN];
        let aad_len = build_kenc_aad(ver, fname, &mut aad_buf)?;
        let aad = aad_buf.get(..aad_len).ok_or(CryptoError::FrameTooLarge)?;

        let res = aead_decrypt(&file_key, &nonce, aad, ct_and_tag, plaintext_out);
        file_key.zeroize();
        res
    })();
    if res.is_err() {
        plaintext_out.zeroize();
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kenc_round_trip_and_file_swap_rejection() {
        let dek = [0x42u8; 32];
        let nonce = [0x11u8; 12];
        let mut env = [0u8; 128];
        let n = kenc_seal(&dek, "identity.cbor", &nonce, b"secret-key-blob", &mut env).unwrap_or(0);
        assert_eq!(n, 15 + KENC_OVERHEAD);

        let mut pt = [0u8; 64];
        let env_slice = env.get(..n).unwrap_or(&[]);
        assert_eq!(kenc_open(&dek, "identity.cbor", env_slice, &mut pt), Ok(15));
        assert_eq!(pt.get(..15), Some(b"secret-key-blob".as_slice()));

        // Cross-file swap MUST fail authentication and zero output
        assert_eq!(
            kenc_open(&dek, "peers.cbor", env_slice, &mut pt),
            Err(CryptoError::AuthFailed)
        );
        assert_eq!(pt.get(..15), Some([0u8; 15].as_slice()));

        // Path traversal filenames rejected
        assert_eq!(
            kenc_seal(&dek, "../escape", &nonce, b"x", &mut env),
            Err(CryptoError::InvalidMetadata)
        );
    }
}
