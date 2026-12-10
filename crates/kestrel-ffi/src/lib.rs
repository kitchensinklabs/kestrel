// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Minimal, zero-heap C11 ABI boundary for C/C++ firmware integration (ESP-IDF / Zephyr / POSIX).
//!
//! All `unsafe` raw-pointer validation is confined strictly to this crate;
//! `kestrel-core` remains `#![forbid(unsafe_code)]`.

#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(not(feature = "std"))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}

use core::slice;
use core::str;

use kestrel_core::cbor::validate_deterministic_cbor;
use kestrel_core::crypto::{derive_node_id, verify_beacon, CryptoError, NodeIdentity};
use kestrel_core::gateway::GatewayEnvelope;
use kestrel_core::group::SenderKeyDist;
use kestrel_core::ota::{verify_ota_image, verify_ota_manifest, OtaManifest};
use kestrel_core::piconet::{PiconetInfoRecord, KS_BLE_PROTO_VERSION, PICONET_INFO_LEN};
use kestrel_core::storage::{kenc_open, kenc_seal};
use kestrel_core::wire::{FrameHeader, LORA_MAX_FRAME_LEN};
use zeroize::Zeroizing;

/// Upper bound on any FFI buffer length accepted into Rust slices (`KST-19`).
const MAX_FFI_BUF_LEN: usize = 64 * 1024 * 1024;

/// Return true if two `[ptr, ptr + len)` byte spans overlap (prevents `&[u8]` / `&mut [u8]` UB).
fn ranges_overlap(a: *const u8, a_len: usize, b: *const u8, b_len: usize) -> bool {
    if a_len == 0 || b_len == 0 {
        return false;
    }
    let a_start = a as usize;
    let b_start = b as usize;
    let a_end = a_start.saturating_add(a_len);
    let b_end = b_start.saturating_add(b_len);
    a_start < b_end && b_start < a_end
}

/// FFI status code: operation succeeded.
pub const KESTREL_OK: i32 = 0;
/// FFI status code: null pointer or invalid buffer length.
pub const KESTREL_ERR_NULL_OR_LEN: i32 = -1;
/// FFI status code: invalid wire header, CBOR, or metadata format.
pub const KESTREL_ERR_INVALID_WIRE: i32 = -2;
/// FFI status code: cryptographic signature or AEAD authentication failure.
pub const KESTREL_ERR_CRYPTO: i32 = -3;
/// FFI status code: caller-provided output buffer is too small.
pub const KESTREL_ERR_BUFFER_TOO_SMALL: i32 = -4;
/// FFI status code: OTA manifest `target_board_id` does not match local board.
pub const KESTREL_ERR_BOARD_MISMATCH: i32 = -5;
/// FFI status code: OTA manifest `security_version` rollback rejected.
pub const KESTREL_ERR_ROLLBACK: i32 = -6;

fn map_crypto_err(e: CryptoError) -> i32 {
    match e {
        CryptoError::FrameTooLarge => KESTREL_ERR_BUFFER_TOO_SMALL,
        CryptoError::AddressMismatch => KESTREL_ERR_BOARD_MISMATCH,
        CryptoError::ReplayOrMissingSkippedKey => KESTREL_ERR_ROLLBACK,
        CryptoError::InvalidMetadata | CryptoError::TruncatedFrame => KESTREL_ERR_INVALID_WIRE,
        _ => KESTREL_ERR_CRYPTO,
    }
}

/// Return `0` (`KESTREL_OK`) if `frame[0..len]` is a structurally valid Kestrel v1 LoRa header.
///
/// # Safety
/// If `frame` is non-null, it must point to a readable buffer of at least `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn kestrel_validate_header(frame: *const u8, len: usize) -> i32 {
    if frame.is_null() || len == 0 || len > LORA_MAX_FRAME_LEN {
        return KESTREL_ERR_NULL_OR_LEN;
    }
    // SAFETY: Caller guarantees `frame` is valid for `len` bytes; null/length checked above.
    let bytes = unsafe { slice::from_raw_parts(frame, len) };
    match FrameHeader::decode(bytes, LORA_MAX_FRAME_LEN) {
        Ok(_) => KESTREL_OK,
        Err(_) => KESTREL_ERR_INVALID_WIRE,
    }
}

/// Return `0` (`KESTREL_OK`) if `buf[0..len]` is valid RFC 8949 Deterministic CBOR.
///
/// # Safety
/// If `buf` is non-null, it must point to a readable buffer of at least `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn kestrel_validate_cbor(buf: *const u8, len: usize) -> i32 {
    if buf.is_null() || len == 0 || len > MAX_FFI_BUF_LEN {
        return KESTREL_ERR_NULL_OR_LEN;
    }
    // SAFETY: Caller guarantees `buf` is valid for `len` bytes; null/length checked above.
    let bytes = unsafe { slice::from_raw_parts(buf, len) };
    match validate_deterministic_cbor(bytes) {
        Ok(()) => KESTREL_OK,
        Err(_) => KESTREL_ERR_INVALID_WIRE,
    }
}

/// Derive a 64-bit self-certifying `NodeId` (`BLAKE2s-256(domain || ed_pub)[0..8]`).
///
/// # Safety
/// `ed_pub` must point to 32 readable bytes and `node_id_out` must point to 8 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn kestrel_derive_node_id(ed_pub: *const u8, node_id_out: *mut u8) -> i32 {
    if ed_pub.is_null() || node_id_out.is_null() {
        return KESTREL_ERR_NULL_OR_LEN;
    }
    // SAFETY: Caller guarantees non-null pointers of sizes 32 and 8 respectively.
    let ed_slice = unsafe { slice::from_raw_parts(ed_pub, 32) };
    let mut ed_arr = [0u8; 32];
    ed_arr.copy_from_slice(ed_slice);
    match derive_node_id(&ed_arr) {
        Ok(nid) => {
            // SAFETY: Caller guarantees `node_id_out` is writable for 8 bytes.
            let out_slice = unsafe { slice::from_raw_parts_mut(node_id_out, 8) };
            out_slice.copy_from_slice(&nid);
            KESTREL_OK
        }
        Err(e) => map_crypto_err(e),
    }
}

/// Build an Ed25519-signed `BEACON_IDENTITY` LoRa frame (`RFC-0003 §2.2`).
///
/// # Safety
/// `ed_seed` and `x_seed` must point to 32 readable bytes each; if `meta_len > 0`, `meta` must
/// point to `meta_len` readable bytes; `out` must be writable for `out_cap` bytes; `out_len` must
/// be a valid writable pointer.
#[no_mangle]
pub unsafe extern "C" fn kestrel_build_beacon(
    ed_seed: *const u8,
    x_seed: *const u8,
    epoch: u16,
    seq: u32,
    meta: *const u8,
    meta_len: usize,
    hop_start: u8,
    ok_to_bridge: u8,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if ed_seed.is_null()
        || x_seed.is_null()
        || out.is_null()
        || out_len.is_null()
        || meta_len > MAX_FFI_BUF_LEN
        || out_cap > MAX_FFI_BUF_LEN
        || (meta_len > 0 && meta.is_null())
        || ranges_overlap(ed_seed, 32, out, out_cap)
        || ranges_overlap(x_seed, 32, out, out_cap)
        || ranges_overlap(meta, meta_len, out, out_cap)
    {
        return KESTREL_ERR_NULL_OR_LEN;
    }
    // SAFETY: Pointers checked non-null, bounded, and non-overlapping above.
    let mut ed_arr = Zeroizing::new([0u8; 32]);
    ed_arr.copy_from_slice(unsafe { slice::from_raw_parts(ed_seed, 32) });
    let mut x_arr = Zeroizing::new([0u8; 32]);
    x_arr.copy_from_slice(unsafe { slice::from_raw_parts(x_seed, 32) });
    let meta_slice = if meta_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(meta, meta_len) }
    };
    let out_slice = unsafe { slice::from_raw_parts_mut(out, out_cap) };

    let Ok(identity) = NodeIdentity::from_seeds(*ed_arr, *x_arr) else {
        return KESTREL_ERR_CRYPTO;
    };
    match identity.build_beacon(
        epoch,
        seq,
        meta_slice,
        hop_start,
        ok_to_bridge != 0,
        out_slice,
    ) {
        Ok(written) => {
            // SAFETY: `out_len` checked non-null above.
            unsafe { *out_len = written };
            KESTREL_OK
        }
        Err(e) => map_crypto_err(e),
    }
}

/// Verify an incoming `BEACON_IDENTITY` frame (Ed25519 signature + self-certifying `NodeId` + CBOR).
///
/// # Safety
/// `frame` must be readable for `len` bytes; `node_id_out` (8B), `ed_pub_out` (32B), and
/// `x_pub_out` (32B) may be null if unneeded, or valid writable buffers of those sizes.
#[no_mangle]
pub unsafe extern "C" fn kestrel_verify_beacon(
    frame: *const u8,
    len: usize,
    node_id_out: *mut u8,
    ed_pub_out: *mut u8,
    x_pub_out: *mut u8,
) -> i32 {
    if frame.is_null() || len == 0 || len > LORA_MAX_FRAME_LEN {
        return KESTREL_ERR_NULL_OR_LEN;
    }
    // SAFETY: Caller guarantees `frame` is valid for `len` bytes.
    let bytes = unsafe { slice::from_raw_parts(frame, len) };
    match verify_beacon(bytes) {
        Ok(vb) => {
            if !node_id_out.is_null() {
                // SAFETY: Non-null output buffer of 8 bytes per caller contract.
                unsafe { slice::from_raw_parts_mut(node_id_out, 8) }
                    .copy_from_slice(&vb.header.src_id);
            }
            if !ed_pub_out.is_null() {
                // SAFETY: Non-null output buffer of 32 bytes per caller contract.
                unsafe { slice::from_raw_parts_mut(ed_pub_out, 32) }.copy_from_slice(&vb.ed_pub);
            }
            if !x_pub_out.is_null() {
                // SAFETY: Non-null output buffer of 32 bytes per caller contract.
                unsafe { slice::from_raw_parts_mut(x_pub_out, 32) }.copy_from_slice(&vb.x_pub);
            }
            KESTREL_OK
        }
        Err(e) => map_crypto_err(e),
    }
}

/// Seal plaintext into an RFC-0005 §4 `KENC` v1 authenticated at-rest file envelope.
///
/// # Safety
/// `dek` (32B), `filename` (`filename_len` UTF-8 bytes), `nonce` (12B), `pt` (`pt_len` bytes),
/// `out` (`out_cap` bytes), and `out_len` must be valid pointers per their respective lengths.
#[no_mangle]
pub unsafe extern "C" fn kestrel_kenc_seal(
    dek: *const u8,
    filename: *const u8,
    filename_len: usize,
    nonce: *const u8,
    pt: *const u8,
    pt_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if dek.is_null()
        || filename.is_null()
        || nonce.is_null()
        || out.is_null()
        || out_len.is_null()
        || filename_len > MAX_FFI_BUF_LEN
        || pt_len > MAX_FFI_BUF_LEN
        || out_cap > MAX_FFI_BUF_LEN
        || (pt_len > 0 && pt.is_null())
        || ranges_overlap(dek, 32, out, out_cap)
        || ranges_overlap(filename, filename_len, out, out_cap)
        || ranges_overlap(nonce, 12, out, out_cap)
        || ranges_overlap(pt, pt_len, out, out_cap)
    {
        return KESTREL_ERR_NULL_OR_LEN;
    }
    // SAFETY: All non-null pointers checked bounded and non-overlapping above.
    let mut dek_arr = Zeroizing::new([0u8; 32]);
    dek_arr.copy_from_slice(unsafe { slice::from_raw_parts(dek, 32) });
    let mut nonce_arr = [0u8; 12];
    nonce_arr.copy_from_slice(unsafe { slice::from_raw_parts(nonce, 12) });
    let fname_bytes = unsafe { slice::from_raw_parts(filename, filename_len) };
    let Ok(fname_str) = str::from_utf8(fname_bytes) else {
        return KESTREL_ERR_INVALID_WIRE;
    };
    let pt_slice = if pt_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(pt, pt_len) }
    };
    let out_slice = unsafe { slice::from_raw_parts_mut(out, out_cap) };

    match kenc_seal(&dek_arr, fname_str, &nonce_arr, pt_slice, out_slice) {
        Ok(written) => {
            // SAFETY: `out_len` checked non-null above.
            unsafe { *out_len = written };
            KESTREL_OK
        }
        Err(e) => map_crypto_err(e),
    }
}

/// Authenticate and decrypt an RFC-0005 §4 `KENC` v1 file envelope (zeroing `out` on failure).
///
/// # Safety
/// `dek` (32B), `filename` (`filename_len` UTF-8 bytes), `envelope` (`env_len` bytes),
/// `out` (`out_cap` bytes), and `out_len` must be valid pointers per their respective lengths.
#[no_mangle]
pub unsafe extern "C" fn kestrel_kenc_open(
    dek: *const u8,
    filename: *const u8,
    filename_len: usize,
    envelope: *const u8,
    env_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if dek.is_null()
        || filename.is_null()
        || envelope.is_null()
        || out.is_null()
        || out_len.is_null()
        || filename_len > MAX_FFI_BUF_LEN
        || env_len > MAX_FFI_BUF_LEN
        || out_cap > MAX_FFI_BUF_LEN
        || ranges_overlap(dek, 32, out, out_cap)
        || ranges_overlap(filename, filename_len, out, out_cap)
        || ranges_overlap(envelope, env_len, out, out_cap)
    {
        return KESTREL_ERR_NULL_OR_LEN;
    }
    // SAFETY: All non-null pointers checked bounded and non-overlapping above.
    let mut dek_arr = Zeroizing::new([0u8; 32]);
    dek_arr.copy_from_slice(unsafe { slice::from_raw_parts(dek, 32) });
    let fname_bytes = unsafe { slice::from_raw_parts(filename, filename_len) };
    let Ok(fname_str) = str::from_utf8(fname_bytes) else {
        return KESTREL_ERR_INVALID_WIRE;
    };
    let env_slice = unsafe { slice::from_raw_parts(envelope, env_len) };
    let out_slice = unsafe { slice::from_raw_parts_mut(out, out_cap) };

    match kenc_open(&dek_arr, fname_str, env_slice, out_slice) {
        Ok(written) => {
            // SAFETY: `out_len` checked non-null above.
            unsafe { *out_len = written };
            KESTREL_OK
        }
        Err(e) => map_crypto_err(e),
    }
}

/// Verify an Ed25519-signed OTA manifest envelope against a pinned release key, board ID,
/// and anti-rollback floor (`RFC-0005 §6`).
///
/// # Safety
/// `signed_env` (`env_len` bytes) and `trusted_ed_pub` (32 bytes) must be valid readable pointers.
/// `out_sec_ver`, `out_image_size`, and `out_digest_32` (32 bytes) may be null or valid writable pointers.
#[no_mangle]
pub unsafe extern "C" fn kestrel_verify_ota_manifest(
    signed_env: *const u8,
    env_len: usize,
    trusted_ed_pub: *const u8,
    local_board_id: u32,
    current_security_version: u32,
    out_sec_ver: *mut u32,
    out_image_size: *mut u32,
    out_digest_32: *mut u8,
) -> i32 {
    if signed_env.is_null() || trusted_ed_pub.is_null() || env_len == 0 {
        return KESTREL_ERR_NULL_OR_LEN;
    }
    // SAFETY: Non-null pointers verified above.
    let env_slice = unsafe { slice::from_raw_parts(signed_env, env_len) };
    let mut pk = [0u8; 32];
    pk.copy_from_slice(unsafe { slice::from_raw_parts(trusted_ed_pub, 32) });

    match verify_ota_manifest(env_slice, &[pk], local_board_id, current_security_version) {
        Ok(m) => {
            if !out_sec_ver.is_null() {
                // SAFETY: Checked non-null.
                unsafe { *out_sec_ver = m.security_version };
            }
            if !out_image_size.is_null() {
                // SAFETY: Checked non-null.
                unsafe { *out_image_size = m.image_size };
            }
            if !out_digest_32.is_null() {
                // SAFETY: Checked non-null; caller guarantees 32 writable bytes.
                unsafe { slice::from_raw_parts_mut(out_digest_32, 32) }
                    .copy_from_slice(&m.image_blake2s_256);
            }
            KESTREL_OK
        }
        Err(e) => map_crypto_err(e),
    }
}

/// Verify a staged firmware image against an expected byte length and `BLAKE2s-256` digest
/// in constant time (`RFC-0005 §6`).
///
/// # Safety
/// `image` (`image_len` bytes) and `expected_digest_32` (32 bytes) must be valid readable pointers.
#[no_mangle]
pub unsafe extern "C" fn kestrel_verify_ota_image(
    image: *const u8,
    image_len: usize,
    expected_image_size: u32,
    expected_digest_32: *const u8,
) -> i32 {
    if image.is_null() || expected_digest_32.is_null() {
        return KESTREL_ERR_NULL_OR_LEN;
    }
    // SAFETY: Non-null pointers verified above.
    let img_slice = unsafe { slice::from_raw_parts(image, image_len) };
    let mut digest = [0u8; 32];
    digest.copy_from_slice(unsafe { slice::from_raw_parts(expected_digest_32, 32) });
    let manifest = OtaManifest {
        target_board_id: 0,
        firmware_version: "",
        security_version: 0,
        image_size: expected_image_size,
        image_blake2s_256: digest,
    };
    match verify_ota_image(&manifest, img_slice) {
        Ok(()) => KESTREL_OK,
        Err(e) => map_crypto_err(e),
    }
}

/// Encode an RFC-0003 §5.1 Mode A `SenderKeyDist` (`app_port = 3`, DM-only) CBOR payload.
///
/// # Safety
/// `group_id_32` (32B), `chain_key_32` (32B), `out` (`out_cap` bytes), and `out_len` must be valid.
#[no_mangle]
pub unsafe extern "C" fn kestrel_encode_sender_key_dist(
    group_id_32: *const u8,
    sender_epoch: u16,
    chain_key_32: *const u8,
    chain_seq: u32,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if group_id_32.is_null() || chain_key_32.is_null() || out.is_null() || out_len.is_null() {
        return KESTREL_ERR_NULL_OR_LEN;
    }
    let mut group_id = [0u8; 32];
    let mut chain_key = [0u8; 32];
    // SAFETY: Non-null pointers checked above.
    group_id.copy_from_slice(unsafe { slice::from_raw_parts(group_id_32, 32) });
    chain_key.copy_from_slice(unsafe { slice::from_raw_parts(chain_key_32, 32) });
    let out_slice = unsafe { slice::from_raw_parts_mut(out, out_cap) };
    let dist = SenderKeyDist {
        group_id,
        sender_epoch,
        chain_key,
        chain_seq,
        epoch_root: None,
    };
    match dist.encode_cbor(out_slice) {
        Ok(n) => {
            // SAFETY: Non-null checked above.
            unsafe { *out_len = n };
            KESTREL_OK
        }
        Err(e) => map_crypto_err(e),
    }
}

/// Decode and validate a Deterministic CBOR `SenderKeyDist` (`app_port = 3`) payload.
///
/// # Safety
/// `cbor` (`cbor_len` bytes), `group_id_out_32` (32B), `sender_epoch_out`,
/// `chain_key_out_32` (32B), and `chain_seq_out` must be valid non-null pointers.
#[no_mangle]
pub unsafe extern "C" fn kestrel_decode_sender_key_dist(
    cbor: *const u8,
    cbor_len: usize,
    group_id_out_32: *mut u8,
    sender_epoch_out: *mut u16,
    chain_key_out_32: *mut u8,
    chain_seq_out: *mut u32,
) -> i32 {
    if cbor.is_null()
        || cbor_len == 0
        || group_id_out_32.is_null()
        || sender_epoch_out.is_null()
        || chain_key_out_32.is_null()
        || chain_seq_out.is_null()
    {
        return KESTREL_ERR_NULL_OR_LEN;
    }
    // SAFETY: All pointers verified non-null above.
    let slice_in = unsafe { slice::from_raw_parts(cbor, cbor_len) };
    match SenderKeyDist::decode_cbor(slice_in) {
        Ok(dist) => {
            unsafe {
                slice::from_raw_parts_mut(group_id_out_32, 32).copy_from_slice(&dist.group_id);
                *sender_epoch_out = dist.sender_epoch;
                slice::from_raw_parts_mut(chain_key_out_32, 32).copy_from_slice(&dist.chain_key);
                *chain_seq_out = dist.chain_seq;
            }
            KESTREL_OK
        }
        Err(e) => map_crypto_err(e),
    }
}

/// Encode an RFC-0003 §5.1 Mode A `SenderKeyDist` (`app_port = 3`, DM-only) CBOR payload
/// with optional CBOR key `5` (`next_epoch_root_32`, 32 bytes; pass NULL to omit).
///
/// # Safety
/// `group_id_32` (32B), `chain_key_32` (32B), `out` (`out_cap` bytes), and `out_len` must be valid.
/// If `next_epoch_root_32` is non-null, it must point to 32 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn kestrel_encode_sender_key_dist_v2(
    group_id_32: *const u8,
    sender_epoch: u16,
    chain_key_32: *const u8,
    chain_seq: u32,
    next_epoch_root_32: *const u8,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if group_id_32.is_null()
        || chain_key_32.is_null()
        || out.is_null()
        || out_len.is_null()
        || out_cap > MAX_FFI_BUF_LEN
        || ranges_overlap(group_id_32, 32, out, out_cap)
        || ranges_overlap(chain_key_32, 32, out, out_cap)
        || (!next_epoch_root_32.is_null() && ranges_overlap(next_epoch_root_32, 32, out, out_cap))
    {
        return KESTREL_ERR_NULL_OR_LEN;
    }
    let mut group_id = [0u8; 32];
    let mut chain_key = [0u8; 32];
    // SAFETY: Non-null, bounded, non-overlapping pointers checked above.
    group_id.copy_from_slice(unsafe { slice::from_raw_parts(group_id_32, 32) });
    chain_key.copy_from_slice(unsafe { slice::from_raw_parts(chain_key_32, 32) });
    let epoch_root = if next_epoch_root_32.is_null() {
        None
    } else {
        let mut r = [0u8; 32];
        // SAFETY: Non-null checked above.
        r.copy_from_slice(unsafe { slice::from_raw_parts(next_epoch_root_32, 32) });
        Some(r)
    };
    let out_slice = unsafe { slice::from_raw_parts_mut(out, out_cap) };
    let dist = SenderKeyDist {
        group_id,
        sender_epoch,
        chain_key,
        chain_seq,
        epoch_root,
    };
    match dist.encode_cbor(out_slice) {
        Ok(n) => {
            // SAFETY: Non-null checked above.
            unsafe { *out_len = n };
            KESTREL_OK
        }
        Err(e) => map_crypto_err(e),
    }
}

/// Decode and validate a Deterministic CBOR `SenderKeyDist` (`app_port = 3`) payload,
/// extracting optional CBOR key `5` (`next_epoch_root_out_32`, 32 bytes; may be NULL).
///
/// If `has_epoch_root_out` is non-null, writes `1` when key `5` is present and `0` otherwise.
///
/// # Safety
/// `cbor` (`cbor_len` bytes), `group_id_out_32` (32B), `sender_epoch_out`,
/// `chain_key_out_32` (32B), and `chain_seq_out` must be valid non-null pointers.
/// `next_epoch_root_out_32` (32B) and `has_epoch_root_out` may be NULL.
#[no_mangle]
pub unsafe extern "C" fn kestrel_decode_sender_key_dist_v2(
    cbor: *const u8,
    cbor_len: usize,
    group_id_out_32: *mut u8,
    sender_epoch_out: *mut u16,
    chain_key_out_32: *mut u8,
    chain_seq_out: *mut u32,
    next_epoch_root_out_32: *mut u8,
    has_epoch_root_out: *mut u8,
) -> i32 {
    if cbor.is_null()
        || cbor_len == 0
        || cbor_len > MAX_FFI_BUF_LEN
        || group_id_out_32.is_null()
        || sender_epoch_out.is_null()
        || chain_key_out_32.is_null()
        || chain_seq_out.is_null()
    {
        return KESTREL_ERR_NULL_OR_LEN;
    }
    // SAFETY: All required pointers verified non-null above.
    let slice_in = unsafe { slice::from_raw_parts(cbor, cbor_len) };
    match SenderKeyDist::decode_cbor(slice_in) {
        Ok(dist) => {
            unsafe {
                slice::from_raw_parts_mut(group_id_out_32, 32).copy_from_slice(&dist.group_id);
                *sender_epoch_out = dist.sender_epoch;
                slice::from_raw_parts_mut(chain_key_out_32, 32).copy_from_slice(&dist.chain_key);
                *chain_seq_out = dist.chain_seq;
                if let Some(root) = dist.epoch_root {
                    if !next_epoch_root_out_32.is_null() {
                        slice::from_raw_parts_mut(next_epoch_root_out_32, 32)
                            .copy_from_slice(&root);
                    }
                    if !has_epoch_root_out.is_null() {
                        *has_epoch_root_out = 1;
                    }
                } else {
                    if !next_epoch_root_out_32.is_null() {
                        slice::from_raw_parts_mut(next_epoch_root_out_32, 32).fill(0);
                    }
                    if !has_epoch_root_out.is_null() {
                        *has_epoch_root_out = 0;
                    }
                }
            }
            KESTREL_OK
        }
        Err(e) => map_crypto_err(e),
    }
}

/// Encode a 40-byte RFC-0006 §3.2 `KS_PICONET_INFO` BLE GATT discovery record.
///
/// # Safety
/// `node_id_8` (8 bytes) and `out_40` (40 bytes) must be valid non-null pointers.
#[no_mangle]
pub unsafe extern "C" fn kestrel_piconet_info_encode(
    node_id_8: *const u8,
    role_flags: u16,
    gw_family_mask: u32,
    max_frame_len: u16,
    out_40: *mut u8,
) -> i32 {
    if node_id_8.is_null() || out_40.is_null() {
        return KESTREL_ERR_NULL_OR_LEN;
    }
    let mut node_id = [0u8; 8];
    // SAFETY: Non-null pointers checked above.
    node_id.copy_from_slice(unsafe { slice::from_raw_parts(node_id_8, 8) });
    let out_slice = unsafe { slice::from_raw_parts_mut(out_40, PICONET_INFO_LEN) };
    let rec = PiconetInfoRecord {
        proto_ver: KS_BLE_PROTO_VERSION,
        node_id,
        role_flags,
        gw_family_mask,
        max_frame_len,
    };
    match rec.encode(out_slice) {
        Ok(_) => KESTREL_OK,
        Err(_) => KESTREL_ERR_INVALID_WIRE,
    }
}

/// Decode and validate a 40-byte RFC-0006 §3.2 `KS_PICONET_INFO` BLE GATT discovery record.
///
/// # Safety
/// `raw_40` (`raw_len` bytes) must be valid; any non-null output pointer must be valid writable memory.
#[no_mangle]
pub unsafe extern "C" fn kestrel_piconet_info_decode(
    raw_40: *const u8,
    raw_len: usize,
    node_id_out_8: *mut u8,
    role_flags_out: *mut u16,
    gw_family_mask_out: *mut u32,
    max_frame_len_out: *mut u16,
) -> i32 {
    if raw_40.is_null() || raw_len != PICONET_INFO_LEN {
        return KESTREL_ERR_NULL_OR_LEN;
    }
    // SAFETY: `raw_40` verified non-null and exact `PICONET_INFO_LEN`.
    let raw_slice = unsafe { slice::from_raw_parts(raw_40, raw_len) };
    let Ok(rec) = PiconetInfoRecord::decode(raw_slice) else {
        return KESTREL_ERR_INVALID_WIRE;
    };
    // SAFETY: Each optional output pointer is checked non-null before writing.
    unsafe {
        if !node_id_out_8.is_null() {
            slice::from_raw_parts_mut(node_id_out_8, 8).copy_from_slice(&rec.node_id);
        }
        if !role_flags_out.is_null() {
            *role_flags_out = rec.role_flags;
        }
        if !gw_family_mask_out.is_null() {
            *gw_family_mask_out = rec.gw_family_mask;
        }
        if !max_frame_len_out.is_null() {
            *max_frame_len_out = rec.max_frame_len;
        }
    }
    KESTREL_OK
}

/// Validate an RFC-0006 §4.3 `GatewayEnvelope` (`app_port = 6`) Deterministic CBOR payload,
/// enforcing Axiom G1 (no spoofed `trust_tier == 0`) and Axiom G4 (`bridge_hops <= 2`).
///
/// # Safety
/// `cbor` (`cbor_len` bytes) must be valid readable memory; optional output pointers may be null.
#[no_mangle]
pub unsafe extern "C" fn kestrel_gateway_envelope_validate(
    cbor: *const u8,
    cbor_len: usize,
    src_net_family_out: *mut u8,
    dst_net_family_out: *mut u8,
    trust_tier_out: *mut u8,
    bridge_hops_out: *mut u8,
    payload_kind_out: *mut u8,
    dedup_key_out_16: *mut u8,
) -> i32 {
    if cbor.is_null() || cbor_len == 0 {
        return KESTREL_ERR_NULL_OR_LEN;
    }
    // SAFETY: `cbor` verified non-null for `cbor_len` bytes above.
    let slice_in = unsafe { slice::from_raw_parts(cbor, cbor_len) };
    let Ok(env) = GatewayEnvelope::decode_cbor(slice_in) else {
        return KESTREL_ERR_INVALID_WIRE;
    };
    let dkey = env.dedup_key();
    // SAFETY: Each optional output pointer is checked non-null before writing.
    unsafe {
        if !src_net_family_out.is_null() {
            *src_net_family_out = env.src_net_family;
        }
        if !dst_net_family_out.is_null() {
            *dst_net_family_out = env.dst_net_family;
        }
        if !trust_tier_out.is_null() {
            *trust_tier_out = env.trust_tier as u8;
        }
        if !bridge_hops_out.is_null() {
            *bridge_hops_out = env.bridge_hops;
        }
        if !payload_kind_out.is_null() {
            *payload_kind_out = env.payload_kind as u8;
        }
        if !dedup_key_out_16.is_null() {
            slice::from_raw_parts_mut(dedup_key_out_16, 16).copy_from_slice(&dkey);
        }
    }
    KESTREL_OK
}
