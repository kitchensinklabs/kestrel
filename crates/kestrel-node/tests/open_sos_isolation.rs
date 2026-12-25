// SPDX-License-Identifier: Apache-2.0 OR MIT

//! PR 1 SG-9 isolation regression test: `FrameType::Open` (`0x6`) MUST NEVER enter
//! `KeyStore`, `NeighborTable`, `AuthReplayTable`, `last_hop_evidence`, or opaque relay
//! on `KestrelNode` (fail-closed until PR 2 connects the dedicated verified Open/SOS pipeline).

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use kestrel_core::crypto::NodeIdentity;
use kestrel_core::open::{OpenFrameParams, OpenIdentity, OPEN_KIND_DISTRESS};
use kestrel_core::routing::NodeRole;
use kestrel_core::wire::LORA_MAX_FRAME_LEN;
use kestrel_node::{DropReason, KestrelNode, RxEvent};

#[test]
fn open_frame_is_strictly_isolated_from_keyed_tables_and_opaque_relay() {
    let relay_id = NodeIdentity::from_seeds([0xA1; 32], [0xA2; 32]).unwrap();
    let mut node: KestrelNode<16, 8, 2> =
        KestrelNode::new(relay_id, NodeRole::Client, 1, 1000).unwrap();
    node.set_bridge_uplink_enabled(true);

    let open_id = OpenIdentity::derive_from_seeds(&[0x11; 32], &[0x22; 32], 0).unwrap();
    let mut frame = [0u8; LORA_MAX_FRAME_LEN];
    let n = open_id
        .build_frame(
            &OpenFrameParams {
                epoch: 1,
                seq: 1,
                hop_start: 7,
                kind: OPEN_KIND_DISTRESS,
                incident_id: [0x5A; 8],
                secs_since_activation: 0,
                batt_pct: 85,
                battery_critical: false,
                triage: [0, 0],
                ext: &[],
                position: None,
                gps_utc: None,
                challenge_echo: None,
                text: "SOS test",
                include_dh_key: true,
            },
            LORA_MAX_FRAME_LEN,
            &mut frame,
        )
        .unwrap();

    // Simulate a 1-hop relayed copy so `hops_taken == 1` would trigger `last_hop_evidence` if unguarded.
    assert_eq!(frame[0], 7);
    frame[0] = 6; // hop_limit = 6 (< hop_start = 7, so hops_taken == 1)
    frame[4] = 0x34;
    frame[5] = 0x12; // relay_id = 0x1234

    let mut pt = [0u8; LORA_MAX_FRAME_LEN];
    let mut ack = [0u8; LORA_MAX_FRAME_LEN];
    let mut relay = [0u8; LORA_MAX_FRAME_LEN];

    let out = node.on_rx_frame(&frame[..n], 5.0, 10_000, &mut pt, &mut ack, &mut relay);

    assert_eq!(out.event, RxEvent::Dropped(DropReason::UnknownContext));
    assert_eq!(
        out.relay_len, 0,
        "PR 1 must fail-closed and never opaque-relay 0x6"
    );
    assert!(
        !out.bridge_uplink_allowed,
        "SG-8: OPEN frames must never be allowed across IP bridge uplinks"
    );
    assert_eq!(out.ack_len, 0, "OPEN broadcast must never elicit an ACK");

    // SG-8 wire guard: setting ok_to_bridge (bit 4 of imm_flags byte 7) on 0x6 must fail header validation.
    let mut bridged_open = frame;
    bridged_open[7] |= 0x10;
    let out_bridged = node.on_rx_frame(
        &bridged_open[..n],
        5.0,
        10_100,
        &mut pt,
        &mut ack,
        &mut relay,
    );
    assert_eq!(
        out_bridged.event,
        RxEvent::Dropped(DropReason::InvalidHeader)
    );
    assert!(!out_bridged.bridge_uplink_allowed);
    assert!(
        node.keystore().get(open_id.open_src_id()).is_none(),
        "OPEN identity must never enter KeyStore"
    );
    assert!(
        !node.neighbor_table().contains(open_id.open_src_id()),
        "OPEN frame must never enter NeighborTable"
    );
    let origin_tag = [
        open_id.open_src_id()[0],
        open_id.open_src_id()[1],
        open_id.open_src_id()[2],
        open_id.open_src_id()[3],
    ];
    assert!(
        !node.has_fresh_last_hop_evidence(origin_tag, 0x1234, 10_000),
        "OPEN frame must never enter D1(a) last_hop_evidence"
    );
}
