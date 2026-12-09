// SPDX-License-Identifier: Apache-2.0 OR MIT

#include "meshy_bridge_shim.h"

#include <meshy/protocols.h>

#include <cstdio>
#include <cstring>
#include <new>

struct MeshyMtSession {
    MeshSession session;
};

extern "C" {

int meshy_gw_identify(const uint8_t* raw,
                      size_t         len,
                      uint8_t        sync_word,
                      uint8_t        use_sync_word,
                      uint8_t*       out_protocol,
                      uint8_t*       out_well_formed) {
    if (out_protocol == nullptr || out_well_formed == nullptr) return -1;
    meshy::Identified id = use_sync_word
        ? meshy::identify(raw, len, sync_word)
        : meshy::identify(raw, len);
    *out_protocol    = static_cast<uint8_t>(id.protocol());
    *out_well_formed = id.well_formed() ? 1u : 0u;
    return 0;
}

MeshyMtSession* meshy_gw_mt_new(uint32_t node_num) {
    auto* ctx = new (std::nothrow) MeshyMtSession{};
    if (ctx == nullptr) return nullptr;
    ctx->session.init(REGION_US, MODEM_LONG_FAST, ROLE_CLIENT, node_num);
    ctx->session.channels.addDefaultChannel();
    return ctx;
}

void meshy_gw_mt_free(MeshyMtSession* sess) {
    delete sess;
}

int meshy_gw_mt_rx_frame(MeshyMtSession*     sess,
                         const uint8_t*      raw,
                         size_t              len,
                         float               rssi_dbm,
                         float               snr_db,
                         MeshyDecodedExtMsg* out_msg) {
    if (sess == nullptr || raw == nullptr || out_msg == nullptr) return -1;
    std::memset(out_msg, 0, sizeof *out_msg);

    meshy::MeshtasticBytes tagged = meshy::MeshtasticBytes::assume(raw, len);
    MeshRxResult rx{};
    if (!sess->session.processRx(tagged, rssi_dbm, snr_db, &rx)) return -2;
    if (!rx.decrypted) return -3;
    if (rx.data.portnum != PORT_TEXT_MESSAGE) return -4;

    out_msg->src_net_family = meshy::kestrel::net_family::kExtLoraPsk;
    out_msg->trust_tier = rx.is_pki
        ? static_cast<uint8_t>(meshy::kestrel::TrustTier::ExternalStrongSigned)
        : static_cast<uint8_t>(meshy::kestrel::TrustTier::ExternalSharedSecret);
    out_msg->ok_to_bridge = ((rx.data.bitfield & 1u) != 0u) ? 1u : 0u;
    out_msg->payload_kind = static_cast<uint8_t>(meshy::kestrel::GatewayPayloadKind::Text);

    // 4-byte LE Meshtastic sender node ID
    out_msg->origin_addr[0] = static_cast<uint8_t>(rx.packet.from & 0xFFu);
    out_msg->origin_addr[1] = static_cast<uint8_t>((rx.packet.from >> 8) & 0xFFu);
    out_msg->origin_addr[2] = static_cast<uint8_t>((rx.packet.from >> 16) & 0xFFu);
    out_msg->origin_addr[3] = static_cast<uint8_t>((rx.packet.from >> 24) & 0xFFu);
    out_msg->origin_addr_len = 4u;

    char label[24];
    int n = std::snprintf(label, sizeof label, "!%08x", rx.packet.from);
    if (n > 0) {
        size_t l = static_cast<size_t>(n);
        if (l > sizeof out_msg->origin_label) l = sizeof out_msg->origin_label;
        std::memcpy(out_msg->origin_label, label, l);
        out_msg->origin_label_len = static_cast<uint8_t>(l);
    }

    // 8-byte origin_msg_id: from(4 LE) || packet_id(4 LE)
    std::memcpy(out_msg->origin_msg_id, out_msg->origin_addr, 4);
    out_msg->origin_msg_id[4] = static_cast<uint8_t>(rx.packet.id & 0xFFu);
    out_msg->origin_msg_id[5] = static_cast<uint8_t>((rx.packet.id >> 8) & 0xFFu);
    out_msg->origin_msg_id[6] = static_cast<uint8_t>((rx.packet.id >> 16) & 0xFFu);
    out_msg->origin_msg_id[7] = static_cast<uint8_t>((rx.packet.id >> 24) & 0xFFu);
    out_msg->origin_msg_id_len = 8u;

    size_t plen = rx.data.payload_len;
    if (plen > sizeof out_msg->payload) plen = sizeof out_msg->payload;
    if (plen > 0u) std::memcpy(out_msg->payload, rx.data.payload, plen);
    out_msg->payload_len = static_cast<uint16_t>(plen);
    return 0;
}

int meshy_gw_mt_tx_text(MeshyMtSession* sess,
                        uint8_t         channel_idx,
                        uint32_t        dst_node,
                        const uint8_t*  text,
                        size_t          text_len,
                        uint8_t         ok_to_mqtt,
                        uint8_t*        out_frame,
                        size_t          out_cap,
                        size_t*         out_len) {
    if (sess == nullptr || text == nullptr || out_frame == nullptr || out_len == nullptr) return -1;
    *out_len = 0;
    if (out_cap < MESH_MAX_PAYLOAD || text_len > 220u) return -2;
    char zbuf[224];
    std::memcpy(zbuf, text, text_len);
    zbuf[text_len] = '\0';
    size_t n = sess->session.buildTextTx(channel_idx, dst_node, zbuf,
                                         /*want_ack=*/false, ok_to_mqtt != 0u, out_frame);
    if (n == 0u) return -3;
    *out_len = n;
    return 0;
}

int meshy_gw_mc_rx_channel_text(const uint8_t*      raw,
                                size_t              len,
                                const uint8_t*      psk,
                                size_t              psk_len,
                                MeshyDecodedExtMsg* out_msg) {
    if (raw == nullptr || psk == nullptr || out_msg == nullptr) return -1;
    std::memset(out_msg, 0, sizeof *out_msg);

    meshy::MeshCoreBytes tagged = meshy::MeshCoreBytes::assume(raw, len);
    meshy::meshcore::Frame frame{};
    if (meshy::meshcore::decode_frame(tagged, frame) != meshy::meshcore::Status::Ok) return -2;
    if (frame.payload_type != static_cast<uint8_t>(meshy::meshcore::PayloadType::GrpTxt)) {
        return -3;
    }

    uint8_t secret[32];
    if (meshy::meshcore::channel_secret_from_psk(
            meshy::meshcore::const_byte_span{ psk, psk_len }, secret) != meshy::meshcore::Status::Ok) {
        return -4;
    }

    uint8_t pt_buf[meshy::meshcore::kChanEncMaxCiphertext];
    size_t  pt_len = 0;
    const meshy::meshcore::Status dec = meshy::meshcore::chan_enc_decrypt(
        secret, frame.payload, meshy::meshcore::byte_span{ pt_buf, sizeof pt_buf }, &pt_len);
    meshy::kestrel::secure_zero(secret, sizeof secret);
    if (dec != meshy::meshcore::Status::Ok) return -5;

    meshy::meshcore::TxtMsgPlaintext txt{};
    if (meshy::meshcore::decode_txt_msg_plaintext(
            meshy::meshcore::const_byte_span{ pt_buf, pt_len }, txt) != meshy::meshcore::Status::Ok) {
        return -6;
    }

    uint8_t pkt_hash[8];
    if (meshy::meshcore::packet_hash(frame, pkt_hash) != meshy::meshcore::Status::Ok) {
        return -7;
    }

    out_msg->src_net_family = meshy::kestrel::net_family::kExtLoraRepeater;
    out_msg->trust_tier     = static_cast<uint8_t>(meshy::kestrel::TrustTier::ExternalSharedSecret);
    out_msg->ok_to_bridge   = 1u;
    out_msg->payload_kind   = static_cast<uint8_t>(meshy::kestrel::GatewayPayloadKind::Text);

    // Derive sender address/label from MeshCore's "Sender: message" convention when present
    const uint8_t* colon = (txt.body.size > 0u)
        ? static_cast<const uint8_t*>(std::memchr(txt.body.data, ':', txt.body.size))
        : nullptr;
    if (colon != nullptr && colon > txt.body.data) {
        size_t lbl_len = static_cast<size_t>(colon - txt.body.data);
        if (lbl_len > sizeof out_msg->origin_label) lbl_len = sizeof out_msg->origin_label;
        std::memcpy(out_msg->origin_label, txt.body.data, lbl_len);
        out_msg->origin_label_len = static_cast<uint8_t>(lbl_len);
    } else {
        static const char kFallback[] = "mc-chan";
        std::memcpy(out_msg->origin_label, kFallback, 7);
        out_msg->origin_label_len = 7u;
    }

    // Use first 4 bytes of packet hash + timestamp as stable origin_addr / 8-byte origin_msg_id
    std::memcpy(out_msg->origin_addr, pkt_hash, 4);
    out_msg->origin_addr_len = 4u;
    std::memcpy(out_msg->origin_msg_id, pkt_hash, 8);
    out_msg->origin_msg_id_len = 8u;

    size_t body_len = txt.body.size;
    if (body_len > sizeof out_msg->payload) body_len = sizeof out_msg->payload;
    if (body_len > 0u) std::memcpy(out_msg->payload, txt.body.data, body_len);
    out_msg->payload_len = static_cast<uint16_t>(body_len);
    return 0;
}

int meshy_gw_mc_tx_channel_text(const uint8_t* psk,
                                size_t         psk_len,
                                uint32_t       timestamp,
                                const uint8_t* text,
                                size_t         text_len,
                                uint8_t*       out_frame,
                                size_t         out_cap,
                                size_t*        out_len) {
    if (psk == nullptr || text == nullptr || out_frame == nullptr || out_len == nullptr) return -1;
    *out_len = 0;

    uint8_t secret[32];
    uint8_t ch_hash = 0;
    const meshy::meshcore::const_byte_span psk_span{ psk, psk_len };
    if (meshy::meshcore::channel_secret_from_psk(psk_span, secret) != meshy::meshcore::Status::Ok) {
        return -2;
    }
    if (meshy::meshcore::channel_hash_from_psk(psk_span, ch_hash) != meshy::meshcore::Status::Ok) {
        meshy::kestrel::secure_zero(secret, sizeof secret);
        return -3;
    }

    meshy::meshcore::TxtMsgPlaintext pt{};
    pt.timestamp = timestamp;
    pt.txt_type  = static_cast<uint8_t>(meshy::meshcore::TxtType::Plain);
    pt.attempt   = 0u;
    pt.body      = meshy::meshcore::const_byte_span{ text, text_len };

    uint8_t pt_wire[meshy::meshcore::kTxtMsgMaxPlaintext];
    size_t  pt_len = 0;
    if (meshy::meshcore::encode_txt_msg_plaintext(
            pt, meshy::meshcore::byte_span{ pt_wire, sizeof pt_wire }, &pt_len)
        != meshy::meshcore::Status::Ok) {
        meshy::kestrel::secure_zero(secret, sizeof secret);
        return -4;
    }

    uint8_t chan_wire[meshy::meshcore::kMaxPacketPayload];
    size_t  chan_len = 0;
    const meshy::meshcore::Status enc = meshy::meshcore::chan_enc_encrypt(
        secret, ch_hash,
        meshy::meshcore::const_byte_span{ pt_wire, pt_len },
        meshy::meshcore::byte_span{ chan_wire, sizeof chan_wire },
        &chan_len);
    meshy::kestrel::secure_zero(secret, sizeof secret);
    if (enc != meshy::meshcore::Status::Ok) return -5;

    meshy::meshcore::Frame frame{};
    frame.route_type   = static_cast<uint8_t>(meshy::meshcore::RouteType::Flood);
    frame.payload_type = static_cast<uint8_t>(meshy::meshcore::PayloadType::GrpTxt);
    frame.payload      = meshy::meshcore::const_byte_span{ chan_wire, chan_len };

    if (meshy::meshcore::encode_frame(
            frame, meshy::meshcore::byte_span{ out_frame, out_cap }, out_len)
        != meshy::meshcore::Status::Ok) {
        return -6;
    }
    return 0;
}

int meshy_gw_ks_verify_beacon(const uint8_t* frame,
                              size_t         len,
                              uint8_t        out_node_id[8],
                              uint8_t        out_ed_pub[32],
                              uint8_t        out_x_pub[32]) {
    if (frame == nullptr || out_node_id == nullptr || out_ed_pub == nullptr || out_x_pub == nullptr) {
        return -1;
    }
    meshy::kestrel::VerifiedBeacon vb{};
    if (meshy::kestrel::verify_beacon(meshy::kestrel::const_byte_span{ frame, len }, vb)
        != meshy::kestrel::Status::Ok) {
        return -2;
    }
    std::memcpy(out_node_id, vb.header.src_id, 8);
    std::memcpy(out_ed_pub,  vb.ed_pub, 32);
    std::memcpy(out_x_pub,   vb.x_pub,  32);
    return 0;
}

int meshy_gw_ks_decode_gateway_envelope(const uint8_t* cbor,
                                        size_t         len,
                                        uint8_t*       out_src_family,
                                        uint8_t*       out_trust_tier,
                                        uint8_t        out_dedup_key[16]) {
    if (cbor == nullptr || out_src_family == nullptr ||
        out_trust_tier == nullptr || out_dedup_key == nullptr) {
        return -1;
    }
    meshy::kestrel::GatewayEnvelope env{};
    if (meshy::kestrel::decode_gateway_envelope_cbor(
            meshy::kestrel::const_byte_span{ cbor, len }, env)
        != meshy::kestrel::Status::Ok) {
        return -2;
    }
    *out_src_family = env.src_net_family;
    *out_trust_tier = static_cast<uint8_t>(env.trust_tier);
    meshy::kestrel::gateway_dedup_key(env, out_dedup_key);
    return 0;
}

}  // extern "C"
