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

    printf("KESTREL_C11_FFI_OK: header, cbor, beacon, node_id, kenc, and tamper checks passed\n");
    return 0;
}
