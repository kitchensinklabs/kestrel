// SPDX-License-Identifier: Apache-2.0 OR MIT

#ifndef KESTREL_MESHY_BRIDGE_SHIM_H
#define KESTREL_MESHY_BRIDGE_SHIM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct MeshyMtSession MeshyMtSession;

typedef struct MeshyDecodedExtMsg {
    uint8_t  src_net_family;
    uint8_t  trust_tier;
    uint8_t  ok_to_bridge;
    uint8_t  payload_kind;
    uint8_t  origin_addr[32];
    uint8_t  origin_addr_len;
    uint8_t  origin_label[24];
    uint8_t  origin_label_len;
    uint8_t  origin_msg_id[16];
    uint8_t  origin_msg_id_len;
    uint8_t  payload[256];
    uint16_t payload_len;
} MeshyDecodedExtMsg;

// Protocol identification wrapper (`0=Unknown, 1=Meshtastic, 2=MeshCore, 3=Kestrel`).
int meshy_gw_identify(const uint8_t* raw,
                      size_t         len,
                      uint8_t        sync_word,
                      uint8_t        use_sync_word,
                      uint8_t*       out_protocol,
                      uint8_t*       out_well_formed);

// Meshtastic-compatible adapter (`net_family = 1`)
MeshyMtSession* meshy_gw_mt_new(uint32_t node_num);
void            meshy_gw_mt_free(MeshyMtSession* sess);

int meshy_gw_mt_rx_frame(MeshyMtSession*     sess,
                         const uint8_t*      raw,
                         size_t              len,
                         float               rssi_dbm,
                         float               snr_db,
                         MeshyDecodedExtMsg* out_msg);

int meshy_gw_mt_tx_text(MeshyMtSession* sess,
                        uint8_t         channel_idx,
                        uint32_t        dst_node,
                        const uint8_t*  text,
                        size_t          text_len,
                        uint8_t         ok_to_mqtt,
                        uint8_t*        out_frame,
                        size_t          out_cap,
                        size_t*         out_len);

// MeshCore-compatible adapter (`net_family = 2`)
int meshy_gw_mc_rx_channel_text(const uint8_t*      raw,
                                size_t              len,
                                const uint8_t*      psk,
                                size_t              psk_len,
                                MeshyDecodedExtMsg* out_msg);

int meshy_gw_mc_tx_channel_text(const uint8_t* psk,
                                size_t         psk_len,
                                uint32_t       timestamp,
                                const uint8_t* text,
                                size_t         text_len,
                                uint8_t*       out_frame,
                                size_t         out_cap,
                                size_t*        out_len);

// In-process Rust <-> C++ Kestrel v1 cross-verification helpers
int meshy_gw_ks_verify_beacon(const uint8_t* frame,
                              size_t         len,
                              uint8_t        out_node_id[8],
                              uint8_t        out_ed_pub[32],
                              uint8_t        out_x_pub[32]);

int meshy_gw_ks_decode_gateway_envelope(const uint8_t* cbor,
                                        size_t         len,
                                        uint8_t*       out_src_family,
                                        uint8_t*       out_trust_tier,
                                        uint8_t        out_dedup_key[16]);

#ifdef __cplusplus
}
#endif

#endif  // KESTREL_MESHY_BRIDGE_SHIM_H
