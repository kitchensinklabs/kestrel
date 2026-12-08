/* SPDX-License-Identifier: Apache-2.0 OR MIT */

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "kestrel.h"

int main(void) {
    /* 1. Null / invalid header checks fail closed */
    assert(kestrel_validate_header(NULL, 32) == KESTREL_ERR_NULL_OR_LEN);
    uint8_t junk[32] = {0};
    assert(kestrel_validate_header(junk, sizeof(junk)) == KESTREL_ERR_INVALID_WIRE);

    /* 2. Deterministic CBOR check: canonical `{0: "hi"}` vs non-canonical 2-byte uint */
    const uint8_t good_cbor[] = {0xA1, 0x00, 0x62, 'h', 'i'};
    const uint8_t bad_cbor[] = {0xA1, 0x18, 0x00, 0x62, 'h', 'i'};
    assert(kestrel_validate_cbor(good_cbor, sizeof(good_cbor)) == KESTREL_OK);
    assert(kestrel_validate_cbor(bad_cbor, sizeof(bad_cbor)) == KESTREL_ERR_INVALID_WIRE);

    /* 3. Build + verify BEACON_IDENTITY + detect 1-bit tamper */
    uint8_t ed_seed[32];
    uint8_t x_seed[32];
    memset(ed_seed, 0x2A, sizeof(ed_seed));
    memset(x_seed, 0x7B, sizeof(x_seed));

    uint8_t beacon[KESTREL_LORA_MAX_FRAME_LEN];
    size_t beacon_len = 0;
    assert(kestrel_build_beacon(
               ed_seed, x_seed, 1, 1, good_cbor, sizeof(good_cbor), 3, false,
               beacon, sizeof(beacon), &beacon_len) == KESTREL_OK);
    assert(beacon_len > 26 && beacon_len <= KESTREL_LORA_MAX_FRAME_LEN);
    assert(kestrel_validate_header(beacon, beacon_len) == KESTREL_OK);

    uint8_t node_id[8] = {0};
    uint8_t ed_pub[32] = {0};
    uint8_t x_pub[32] = {0};
    assert(kestrel_verify_beacon(beacon, beacon_len, node_id, ed_pub, x_pub) == KESTREL_OK);

    uint8_t derived_id[8] = {0};
    assert(kestrel_derive_node_id(ed_pub, derived_id) == KESTREL_OK);
    assert(memcmp(node_id, derived_id, 8) == 0);

    /* Flip 1 bit in signature -> must reject */
    beacon[beacon_len - 1] ^= 0x01;
    assert(kestrel_verify_beacon(beacon, beacon_len, NULL, NULL, NULL) == KESTREL_ERR_CRYPTO);

    /* 4. KENC v1 seal + open + cross-file swap rejection + output zeroization */
    uint8_t dek[32];
    uint8_t nonce[12];
    memset(dek, 0x42, sizeof(dek));
    memset(nonce, 0x19, sizeof(nonce));
    const char *fname = "identity.bin";
    const char *wrong_fname = "peers.bin";
    const uint8_t secret[] = "kestrel-c11-ffi-secret-payload";

    uint8_t env[128];
    size_t env_len = 0;
    assert(kestrel_kenc_seal(
               dek, (const uint8_t *)fname, strlen(fname), nonce,
               secret, sizeof(secret) - 1, env, sizeof(env), &env_len) == KESTREL_OK);
    assert(env_len == (sizeof(secret) - 1) + KESTREL_KENC_OVERHEAD);

    uint8_t pt[128];
    size_t pt_len = 0;
    assert(kestrel_kenc_open(
               dek, (const uint8_t *)fname, strlen(fname),
               env, env_len, pt, sizeof(pt), &pt_len) == KESTREL_OK);
    assert(pt_len == sizeof(secret) - 1);
    assert(memcmp(pt, secret, pt_len) == 0);

    /* Cross-file swap MUST fail and zero `pt` */
    assert(kestrel_kenc_open(
               dek, (const uint8_t *)wrong_fname, strlen(wrong_fname),
               env, env_len, pt, sizeof(pt), &pt_len) == KESTREL_ERR_CRYPTO);
    for (size_t i = 0; i < pt_len; i++) {
        assert(pt[i] == 0);
    }

    /* 5. Mode A SenderKeyDist (app_port = 3) encode + decode + fail-closed zero key */
    uint8_t gid[32];
    uint8_t ckey[32];
    memset(gid, 0x5A, sizeof(gid));
    memset(ckey, 0xA5, sizeof(ckey));
    uint8_t skd_buf[96];
    size_t skd_len = 0;
    assert(kestrel_encode_sender_key_dist(gid, 9, ckey, 42, skd_buf, sizeof(skd_buf), &skd_len) == KESTREL_OK);
    assert(skd_len > 64 && skd_len <= sizeof(skd_buf));

    uint8_t gid_out[32] = {0};
    uint8_t ckey_out[32] = {0};
    uint16_t ep_out = 0;
    uint32_t seq_out = 0;
    assert(kestrel_decode_sender_key_dist(skd_buf, skd_len, gid_out, &ep_out, ckey_out, &seq_out) == KESTREL_OK);
    assert(memcmp(gid, gid_out, 32) == 0);
    assert(memcmp(ckey, ckey_out, 32) == 0);
    assert(ep_out == 9 && seq_out == 42);

    uint8_t zero_key[32] = {0};
    assert(kestrel_encode_sender_key_dist(gid, 9, zero_key, 1, skd_buf, sizeof(skd_buf), &skd_len) == KESTREL_ERR_INVALID_WIRE);

    /* 6. Signed OTA manifest & firmware image verification + board/rollback/tamper guards */
    const uint8_t ota_pub[32] = {
        0x92, 0x73, 0x08, 0xF5, 0x3D, 0x67, 0x65, 0x50,
        0x3D, 0x2B, 0x64, 0xC1, 0x03, 0xAB, 0x5A, 0xA4,
        0x72, 0x06, 0xAB, 0x39, 0x50, 0x2C, 0xFE, 0x8F,
        0x98, 0x44, 0x2F, 0xDB, 0x54, 0x31, 0x00, 0xB7
    };
    uint8_t ota_man[119] = {
        0xA5, 0x00, 0x1A, 0x4B, 0x53, 0x50, 0x34, 0x01, 0x66, 0x30, 0x2E, 0x31,
        0x35, 0x2E, 0x30, 0x02, 0x0F, 0x03, 0x18, 0x18, 0x04, 0x58, 0x20, 0x1E,
        0x87, 0xCB, 0x89, 0x23, 0xF4, 0x1C, 0xAB, 0x11, 0xDE, 0x66, 0x4F, 0x97,
        0x36, 0x02, 0x0D, 0x33, 0xF6, 0x6B, 0x2F, 0x36, 0x22, 0x0A, 0xF2, 0xA3,
        0xCA, 0xD4, 0x2B, 0x32, 0x19, 0xE2, 0x74, 0x0A, 0x4D, 0x04, 0x10, 0x3E,
        0x25, 0xD8, 0x6A, 0x08, 0xA4, 0x39, 0x33, 0xCB, 0x20, 0x8C, 0x66, 0xF1,
        0x3B, 0xCE, 0xA9, 0x45, 0xE1, 0xCD, 0xC9, 0xA9, 0x23, 0x5E, 0x8D, 0x85,
        0x6C, 0x67, 0x36, 0xE0, 0x2A, 0x81, 0xF8, 0xF9, 0x07, 0xAB, 0x17, 0x8B,
        0x7C, 0xCF, 0xD0, 0x18, 0xD3, 0x62, 0x3E, 0xE8, 0x60, 0xD9, 0x8F, 0x9F,
        0xB7, 0xE0, 0xC9, 0x20, 0x29, 0xAE, 0x1D, 0xF1, 0x2E, 0x79, 0x0F
    };
    uint8_t ota_img[25] = "KESTREL_V1_C11_OTA_IMAGE";
    const size_t ota_img_len = 24;
    uint32_t out_sv = 0;
    uint32_t out_sz = 0;
    uint8_t out_dig[32] = {0};

    assert(kestrel_verify_ota_manifest(
               ota_man, sizeof(ota_man), ota_pub, 0x4B535034u, 15u,
               &out_sv, &out_sz, out_dig) == KESTREL_OK);
    assert(out_sv == 15u && out_sz == 24u);
    assert(kestrel_verify_ota_image(ota_img, ota_img_len, out_sz, out_dig) == KESTREL_OK);

    /* Board mismatch & rollback MUST fail closed */
    assert(kestrel_verify_ota_manifest(
               ota_man, sizeof(ota_man), ota_pub, 0x4B535333u, 15u,
               NULL, NULL, NULL) == KESTREL_ERR_BOARD_MISMATCH);
    assert(kestrel_verify_ota_manifest(
               ota_man, sizeof(ota_man), ota_pub, 0x4B535034u, 16u,
               NULL, NULL, NULL) == KESTREL_ERR_ROLLBACK);

    /* 1-bit image tamper & 1-bit signature tamper MUST fail closed */
    ota_img[0] ^= 0x01;
    assert(kestrel_verify_ota_image(ota_img, ota_img_len, out_sz, out_dig) == KESTREL_ERR_CRYPTO);
    ota_man[sizeof(ota_man) - 1] ^= 0x01;
    assert(kestrel_verify_ota_manifest(
               ota_man, sizeof(ota_man), ota_pub, 0x4B535034u, 15u,
               NULL, NULL, NULL) == KESTREL_ERR_CRYPTO);

    printf("KESTREL_C11_FFI_OK: header, cbor, beacon, node_id, kenc, skd, ota, and tamper checks passed\n");
    return 0;
}
