/* SPDX-License-Identifier: Apache-2.0 OR MIT */

#ifndef KESTREL_FFI_H
#define KESTREL_FFI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Kestrel v1 C11 FFI status codes */
#define KESTREL_OK                  (0)
#define KESTREL_ERR_NULL_OR_LEN     (-1)
#define KESTREL_ERR_INVALID_WIRE    (-2)
#define KESTREL_ERR_CRYPTO          (-3)
#define KESTREL_ERR_BUFFER_TOO_SMALL (-4)
#define KESTREL_ERR_BOARD_MISMATCH  (-5)
#define KESTREL_ERR_ROLLBACK        (-6)

#define KESTREL_LORA_MAX_FRAME_LEN  (255u)
#define KESTREL_BLE_MAX_FRAME_LEN   (512u)
#define KESTREL_PICONET_INFO_LEN    (40u)
#define KESTREL_KENC_OVERHEAD       (34u)

/** Validate a Kestrel v1 LoRa frame header (RFC-0002). */
int32_t kestrel_validate_header(const uint8_t *frame, size_t len);

/** Validate RFC 8949 Deterministic CBOR encoding (RFC-0002). */
int32_t kestrel_validate_cbor(const uint8_t *buf, size_t len);

/** Derive 8-byte cryptographic NodeId from a 32-byte Ed25519 public key. */
int32_t kestrel_derive_node_id(const uint8_t *ed_pub, uint8_t *node_id_out);

/** Build an Ed25519-signed BEACON_IDENTITY LoRa frame (RFC-0003 §2.2).
 *  `ok_to_bridge`: 0 = false, non-zero = true (explicit u8 ABI for C11 soundness). */
int32_t kestrel_build_beacon(
    const uint8_t *ed_seed,
    const uint8_t *x_seed,
    uint16_t epoch,
    uint32_t seq,
    const uint8_t *meta,
    size_t meta_len,
    uint8_t hop_start,
    uint8_t ok_to_bridge,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len
);

/** Verify an incoming BEACON_IDENTITY LoRa frame. Optional outputs may be NULL. */
int32_t kestrel_verify_beacon(
    const uint8_t *frame,
    size_t len,
    uint8_t *node_id_out,
    uint8_t *ed_pub_out,
    uint8_t *x_pub_out
);

/** Seal plaintext into a KENC v1 ChaCha20-Poly1305 file envelope (RFC-0005 §4). */
int32_t kestrel_kenc_seal(
    const uint8_t *dek,
    const uint8_t *filename,
    size_t filename_len,
    const uint8_t *nonce,
    const uint8_t *pt,
    size_t pt_len,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len
);

/** Authenticate and decrypt a KENC v1 file envelope; zeroes `out` on failure. */
int32_t kestrel_kenc_open(
    const uint8_t *dek,
    const uint8_t *filename,
    size_t filename_len,
    const uint8_t *envelope,
    size_t env_len,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len
);

/** Verify an Ed25519-signed OTA manifest envelope (signature, board ID, anti-rollback). */
int32_t kestrel_verify_ota_manifest(
    const uint8_t *signed_env,
    size_t env_len,
    const uint8_t *trusted_ed_pub,
    uint32_t local_board_id,
    uint32_t current_security_version,
    uint32_t *out_sec_ver,
    uint32_t *out_image_size,
    uint8_t *out_digest_32
);

/** Verify a firmware image against an expected length and BLAKE2s-256 digest. */
int32_t kestrel_verify_ota_image(
    const uint8_t *image,
    size_t image_len,
    uint32_t expected_image_size,
    const uint8_t *expected_digest_32
);

/** Encode an RFC-0003 §5.1 Mode A SenderKeyDist (app_port=3, DM-only) CBOR payload. */
int32_t kestrel_encode_sender_key_dist(
    const uint8_t *group_id_32,
    uint16_t sender_epoch,
    const uint8_t *chain_key_32,
    uint32_t chain_seq,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len
);

/** Decode and strictly validate a Deterministic CBOR SenderKeyDist (app_port=3) payload. */
int32_t kestrel_decode_sender_key_dist(
    const uint8_t *cbor,
    size_t cbor_len,
    uint8_t *group_id_out_32,
    uint16_t *sender_epoch_out,
    uint8_t *chain_key_out_32,
    uint32_t *chain_seq_out
);

/** Encode an RFC-0003 §5.1 Mode A SenderKeyDist (app_port=3) with optional key 5 next_epoch_root.
 *  Pass `next_epoch_root_32 == NULL` to omit key 5. */
int32_t kestrel_encode_sender_key_dist_v2(
    const uint8_t *group_id_32,
    uint16_t sender_epoch,
    const uint8_t *chain_key_32,
    uint32_t chain_seq,
    const uint8_t *next_epoch_root_32,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len
);

/** Decode a Deterministic CBOR SenderKeyDist (app_port=3) including optional key 5 next_epoch_root.
 *  `next_epoch_root_out_32` and `has_epoch_root_out` (1 if present, 0 if absent) may be NULL. */
int32_t kestrel_decode_sender_key_dist_v2(
    const uint8_t *cbor,
    size_t cbor_len,
    uint8_t *group_id_out_32,
    uint16_t *sender_epoch_out,
    uint8_t *chain_key_out_32,
    uint32_t *chain_seq_out,
    uint8_t *next_epoch_root_out_32,
    uint8_t *has_epoch_root_out
);

/** Encode a 40-byte RFC-0006 §3.2 KS_PICONET_INFO BLE GATT discovery record. */
int32_t kestrel_piconet_info_encode(
    const uint8_t *node_id_8,
    uint16_t role_flags,
    uint32_t gw_family_mask,
    uint16_t max_frame_len,
    uint8_t *out_40
);

/** Decode and validate a 40-byte RFC-0006 §3.2 KS_PICONET_INFO BLE GATT discovery record. */
int32_t kestrel_piconet_info_decode(
    const uint8_t *raw_40,
    size_t raw_len,
    uint8_t *node_id_out_8,
    uint16_t *role_flags_out,
    uint32_t *gw_family_mask_out,
    uint16_t *max_frame_len_out
);

/**
 * Strictly validate an RFC-0006 §4.3 GatewayEnvelope (app_port=6) Deterministic CBOR payload,
 * enforcing Axiom G1 (external trust_tier != 0) and Axiom G4 (bridge_hops <= 2).
 * Optional output pointers may be NULL.
 */
int32_t kestrel_gateway_envelope_validate(
    const uint8_t *cbor,
    size_t cbor_len,
    uint8_t *src_net_family_out,
    uint8_t *dst_net_family_out,
    uint8_t *trust_tier_out,
    uint8_t *bridge_hops_out,
    uint8_t *payload_kind_out,
    uint8_t *dedup_key_out_16
);

#ifdef __cplusplus
}
#endif

#endif /* KESTREL_FFI_H */
