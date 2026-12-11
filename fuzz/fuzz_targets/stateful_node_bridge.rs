// SPDX-License-Identifier: Apache-2.0 OR MIT

#![no_main]

use libfuzzer_sys::fuzz_target;

use kestrel_core::crypto::NodeIdentity;
use kestrel_core::gateway::GatewayEnvelope;
use kestrel_core::group::{GroupChannel, GroupMode, SenderKeyDist, SenderKeyReq};
use kestrel_core::noise::NoiseHandshake;
use kestrel_core::piconet::BleChunkReassembler;
use kestrel_core::routing::NodeRole;
use kestrel_node::bridge::OpaqueBridge;
use kestrel_node::{KestrelNode, RxEvent};

fuzz_target!(|data: &[u8]| {
    let Ok(bob_id) = NodeIdentity::from_seeds([0x11u8; 32], [0x22u8; 32]) else {
        return;
    };
    let Ok(alice_id) = NodeIdentity::from_seeds([0x33u8; 32], [0x44u8; 32]) else {
        return;
    };
    let Ok(mut node) = KestrelNode::<8, 4, 2>::new(bob_id, NodeRole::RouterBackbone, 1, 1000)
    else {
        return;
    };

    // KA-44: Seed an established DM session AND an allowlisted Mode A group so fuzzing reaches
    // the full authenticated decrypt_dm, verify_ack_receipt, decrypt_group, and SKD surfaces.
    let _ = node.keystore_mut().restore_observed(
        *alice_id.node_id(),
        *alice_id.ed_pub(),
        *alice_id.x_pub(),
        1,
        1,
    );
    if let (Ok(mut hs_a), Ok(mut hs_b)) = (
        NoiseHandshake::new(
            &alice_id,
            *node.identity().node_id(),
            *node.identity().ed_pub(),
            *node.identity().x_pub(),
            true,
            [0x55u8; 32],
            None,
        ),
        NoiseHandshake::new(
            node.identity(),
            *alice_id.node_id(),
            *alice_id.ed_pub(),
            *alice_id.x_pub(),
            false,
            [0x66u8; 32],
            None,
        ),
    ) {
        let mut m1 = [0u8; 128];
        let mut m2 = [0u8; 128];
        let mut tmp = [0u8; 64];
        if let Ok(n1) = hs_a.write_msg1(&[], &mut m1) {
            if hs_b.read_msg1(&m1[..n1], &mut tmp).is_ok() {
                if let Ok((_, sess_b)) = hs_b.write_msg2(&[], &mut m2) {
                    let _ = node.install_dm_session(*alice_id.node_id(), sess_b);
                }
            }
        }
    }
    if let Ok(mut grp) = GroupChannel::<8>::new([0x77u8; 32], GroupMode::SignedSenderKeys, None) {
        let _ = grp.allow_member(*alice_id.node_id());
        let _ = grp.set_sender_chain(*alice_id.node_id(), [0x88u8; 32]);
        let _ = node.install_group(grp);
    }

    let mut bridge: OpaqueBridge<16> = OpaqueBridge::new(2, 64, 1_000);
    let mut ble_rx = BleChunkReassembler::new();
    let mut ble_out = [0u8; 512];
    let mut pt = [0u8; 512];
    let mut ack = [0u8; 255];
    let mut rel = [0u8; 255];
    let mut dl = [0u8; 255];

    // Feed arbitrary length-prefixed multi-frame sequences into node, bridge, CBOR, and BLE parsers.
    let mut pos = 0usize;
    let mut tick = 1_000u64;
    while pos < data.len() {
        let len = usize::from(data[pos]);
        pos += 1;
        let end = pos.saturating_add(len).min(data.len());
        let frame = &data[pos..end];
        pos = end;

        node.tick(tick);
        let rep = node.on_rx_frame(frame, 0.0, tick, &mut pt, &mut ack, &mut rel);
        // Arbitrary unauthenticated fuzz bytes must never forge an authenticated delivery or ACK.
        assert!(!matches!(rep.event, RxEvent::DmDelivered { .. }));
        assert!(!matches!(rep.event, RxEvent::AckVerified(_)));
        assert!(!matches!(rep.event, RxEvent::GroupDelivered { .. }));
        assert!(!matches!(rep.event, RxEvent::SenderKeyRequested { .. }));
        let _ = bridge.prepare_uplink(frame);
        let _ = bridge.prepare_downlink(frame, tick, &mut dl);
        let _ = GatewayEnvelope::decode_cbor(frame);
        let _ = SenderKeyDist::decode_cbor(frame);
        let _ = SenderKeyReq::decode_cbor(frame);
        let _ = ble_rx.push_chunk(frame, tick, &mut ble_out);
        tick = tick.saturating_add(25);
    }
});
