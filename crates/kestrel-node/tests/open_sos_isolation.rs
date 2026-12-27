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

#[test]
#[allow(clippy::too_many_lines)]
fn m07_m08_a01_a10_open_rescue_isolation_sos_protected_eviction_and_skd_gate() {
    use kestrel_core::group::{GroupChannel, GroupMode, SenderKeyDist, SenderKeyReq};
    use kestrel_core::noise::NoiseHandshake;
    use kestrel_node::NodeError;

    let victim_id = NodeIdentity::from_seeds([0x10; 32], [0x11; 32]).unwrap();
    let open_id = OpenIdentity::derive_from_seeds(&[0x10; 32], &[0x11; 32], 0).unwrap();
    let peer_id = NodeIdentity::from_seeds([0x20; 32], [0x21; 32]).unwrap();
    let pid = *peer_id.node_id();

    let mut victim: KestrelNode<16, 8, 2> =
        KestrelNode::new(victim_id, NodeRole::Client, 1, 1_000).unwrap();
    victim.set_open_identity(Some(*open_id.open_src_id()), 1);

    // Helper: complete a Noise_IK handshake returning `(initiator_session, responder_session)`.
    let make_pair = |seed: u8,
                     init_id: &NodeIdentity,
                     resp_id: &NodeIdentity,
                     resp_ed: [u8; 32],
                     resp_x: [u8; 32]| {
        let mut hi = NoiseHandshake::new(
            init_id,
            *resp_id.node_id(),
            resp_ed,
            resp_x,
            true,
            [seed; 32],
            None,
        )
        .unwrap();
        let mut m1 = [0u8; 128];
        let m1_len = hi.write_msg1(&[], &mut m1).unwrap();
        let mut hr = NoiseHandshake::new(
            resp_id,
            *init_id.node_id(),
            *init_id.ed_pub(),
            *init_id.x_pub(),
            false,
            [seed.wrapping_add(1); 32],
            None,
        )
        .unwrap();
        let mut pt = [0u8; 64];
        let _ = hr.read_msg1(&m1[..m1_len], &mut pt).unwrap();
        let mut m2 = [0u8; 128];
        let (m2_len, s_resp) = hr.write_msg2(&[], &mut m2).unwrap();
        let mut pt2 = [0u8; 64];
        let (_, s_init) = hi.read_msg2(&m2[..m2_len], &mut pt2).unwrap();
        (s_init, s_resp)
    };

    let make_rescue_pair =
        |seed: u8, init_id: &NodeIdentity, victim_open: &OpenIdentity, inc_id: [u8; 8]| {
            let mut hi = NoiseHandshake::new_open_rescue_initiator(
                init_id,
                *victim_open.open_src_id(),
                inc_id,
                *victim_open.open_pub(),
                *victim_open.open_x25519(),
                [seed; 32],
            )
            .unwrap();
            let imm20 = [0xAAu8; 20];
            let mut m1 = [0u8; 224];
            let m1_len = hi
                .write_open_rescue_msg1_bound(init_id, &imm20, &mut m1)
                .unwrap();
            let mut hr = NoiseHandshake::new_open_rescue_responder(
                victim_open,
                inc_id,
                *init_id.node_id(),
                [seed.wrapping_add(1); 32],
            )
            .unwrap();
            let _ = hr
                .read_open_rescue_msg1_bound(&imm20, &m1[..m1_len])
                .unwrap();
            let mut m2 = [0u8; 128];
            let (m2_len, s_resp) = hr.write_msg2(&[], &mut m2).unwrap();
            let mut pt2 = [0u8; 64];
            let (_, s_init) = hi.read_msg2(&m2[..m2_len], &mut pt2).unwrap();
            (s_init, s_resp)
        };

    // 1. M07 / M08: dual-session kind filters MUST isolate rescue vs private sessions for same peer.
    //    CRITICAL (M07): install the RESCUE session FIRST (slot 0) and the PRIVATE session SECOND
    //    (slot 1) so any unfiltered linear scan in `remove_dm_session` hits slot 0 (rescue) first!
    let (mut p_init_rescue, v_resp_rescue) = make_rescue_pair(0x40, &peer_id, &open_id, [0x99; 8]);
    victim
        .install_open_rescue_dm_session(pid, 1, v_resp_rescue, 2_000)
        .unwrap();
    let (_p_init_priv, v_resp_priv) = make_pair(
        0x30,
        &peer_id,
        victim.identity(),
        *victim.identity().ed_pub(),
        *victim.identity().x_pub(),
    );
    victim.install_dm_session(pid, v_resp_priv).unwrap();
    assert!(victim.has_dm_session(&pid));
    assert!(victim.has_open_rescue_dm_session(&pid));

    // Track BOTH a rescue reliable DM (`is_open_rescue = true`) AND a private reliable DM
    // (`is_open_rescue = false`) for `pid` so `remove_dm_session -> purge_peer_kind(pid, false)`
    // MUST purge ONLY the private pending DM and leave the rescue pending DM intact (kills M08).
    victim.set_sos_protected_peers([Some(pid), None]);
    let mut tx_tmp = [0u8; LORA_MAX_FRAME_LEN];
    let _ = victim
        .send_sos_rescue_dm(
            pid,
            b"\xa2\x00\x00\x01\x62hi",
            3,
            true,
            None,
            2_100,
            &mut tx_tmp,
        )
        .unwrap();
    let _ = victim
        .send_dm_directed(
            pid,
            b"\xa2\x00\x00\x01\x62hi",
            3,
            true,
            false,
            None,
            2_200,
            false,
            &mut tx_tmp,
        )
        .unwrap();
    assert_eq!(
        victim.pending_reliable_dm_count(),
        2,
        "both rescue and private reliable DMs must be tracked before teardown"
    );

    // Kind-scoped local-engaged, delivery-failure, and removal checks (kills M07, M08).
    assert!(victim.mark_open_rescue_session_local_engaged(&pid, 2_500));
    assert!(victim.clear_open_rescue_session_local_engaged(&pid));
    assert!(victim.mark_dm_session_local_engaged(&pid, 2_600));
    assert!(victim.clear_dm_session_local_engaged(&pid));
    assert!(!victim.note_dm_delivery_failure(&pid));
    assert!(victim.note_dm_delivery_failure(&pid)); // 2nd private failure hits KA-09 threshold

    // Removing private session MUST remove slot 1 (private), leave slot 0 (rescue) intact,
    // AND purge ONLY the private pending reliable DM (leaving pending_reliable_dm_count == 1).
    assert!(victim.remove_dm_session(&pid));
    assert!(!victim.has_dm_session(&pid));
    assert!(victim.dm_session_sas(&pid).is_none());
    assert!(
        victim.has_open_rescue_dm_session(&pid),
        "M07: remove_dm_session MUST NOT remove slot-0 open_x25519 rescue session"
    );
    assert_eq!(
        victim.pending_reliable_dm_count(),
        1,
        "M08: remove_dm_session -> purge_peer_kind(false) MUST leave rescue pending DM intact"
    );
    assert!(!victim.mark_dm_session_local_engaged(&pid, 3_000));
    assert!(!victim.clear_dm_session_local_engaged(&pid));
    assert!(!victim.note_dm_delivery_failure(&pid));
    victim.set_sos_protected_peers([None, None]);

    // 2. A10: Inbound Mode A `SenderKeyDist` AND `SenderKeyReq` delivered over an `open_x25519`
    //    rescue DM (`addressed_to_open == true`) MUST NEVER install sender keys or emit
    //    `SenderKeyInstalled` / `SenderKeyRequested`, even when sender is an allowed group member!
    let grp_id = [0x77u8; 32];
    let mut grp = GroupChannel::<16>::new(grp_id, GroupMode::SignedSenderKeys, None).unwrap();
    grp.allow_member(pid).unwrap();
    let g_idx = victim.install_group(grp).unwrap();
    victim
        .keystore_mut()
        .pin_peer(pid, *peer_id.ed_pub(), *peer_id.x_pub())
        .unwrap();

    let dist = SenderKeyDist {
        group_id: grp_id,
        sender_epoch: 1,
        chain_key: [0x55; 32],
        chain_seq: 1,
        epoch_root: Some([0x66; 32]),
    };
    let mut skd_cbor = [0u8; 160];
    let skd_len = dist.encode_cbor(&mut skd_cbor).unwrap();
    let mut dm_frame = [0u8; LORA_MAX_FRAME_LEN];
    let dm_n = p_init_rescue
        .encrypt_dm(
            1,
            1,
            &skd_cbor[..skd_len],
            3,
            false,
            false,
            None,
            &mut dm_frame,
        )
        .unwrap();
    let mut pt = [0u8; LORA_MAX_FRAME_LEN];
    let mut ack = [0u8; LORA_MAX_FRAME_LEN];
    let mut relay = [0u8; LORA_MAX_FRAME_LEN];
    let rep_skd = victim.on_rx_frame(&dm_frame[..dm_n], 5.0, 4_000, &mut pt, &mut ack, &mut relay);
    assert!(
        matches!(
            rep_skd.event,
            RxEvent::DmDelivered { .. }
        ),
        "A10: SenderKeyDist over open_x25519 rescue DM MUST NOT install group sender keys, got {:?}",
        rep_skd.event
    );
    assert!(
        !victim.group(g_idx).unwrap().has_sender_chain(pid),
        "A10: rescue-delivered SKD must leave group sender chain absent"
    );

    let req = SenderKeyReq { group_id: grp_id };
    let mut req_cbor = [0u8; 64];
    let req_len = req.encode_cbor(&mut req_cbor).unwrap();
    let req_n = p_init_rescue
        .encrypt_dm(
            1,
            2,
            &req_cbor[..req_len],
            3,
            false,
            false,
            None,
            &mut dm_frame,
        )
        .unwrap();
    let rep_req = victim.on_rx_frame(
        &dm_frame[..req_n],
        5.0,
        4_100,
        &mut pt,
        &mut ack,
        &mut relay,
    );
    assert!(
        matches!(rep_req.event, RxEvent::DmDelivered { .. }),
        "A10: SenderKeyReq over open_x25519 rescue DM MUST NOT emit SenderKeyRequested, got {:?}",
        rep_req.event
    );

    // 3. A01: Deterministic `sos_protected` eviction AND idle-reap guard kill.
    //    Fill 7 of 8 session slots with PINNED peers and 1 slot with an unpinned, `!local_engaged`
    //    `sos_protected` rescuer idle > 2 h: MUST survive both `tick()` idle reap AND full-table
    //    stranger install (`TableFull`), then evict immediately once `sos_protected` is cleared!
    let host_id = NodeIdentity::from_seeds([0x80; 32], [0x81; 32]).unwrap();
    let mut node: KestrelNode<16, 8, 2> =
        KestrelNode::new(host_id, NodeRole::Client, 1, 1_000).unwrap();
    let rescuer_id = NodeIdentity::from_seeds([0x82; 32], [0x83; 32]).unwrap();
    let rid = *rescuer_id.node_id();
    let (_, r_sess) = make_pair(
        0x84,
        &rescuer_id,
        node.identity(),
        *node.identity().ed_pub(),
        *node.identity().x_pub(),
    );
    node.install_responder_dm_session(rid, 1, r_sess, 2_000)
        .unwrap();
    node.set_sos_protected_peers([Some(rid), None]);

    for i in 0..7u8 {
        let p = NodeIdentity::from_seeds([0x90 + i; 32], [0xA0 + i; 32]).unwrap();
        let p_nid = *p.node_id();
        node.keystore_mut()
            .pin_peer(p_nid, *p.ed_pub(), *p.x_pub())
            .unwrap();
        let (_, ps) = make_pair(
            0xB0 + i,
            &p,
            node.identity(),
            *node.identity().ed_pub(),
            *node.identity().x_pub(),
        );
        node.install_responder_dm_session(p_nid, 1, ps, 2_000)
            .unwrap();
    }

    // Advance 2 hours (> IDLE_UNPINNED_SESSION_TTL_MS = 3_600_000 ms) -> `tick` MUST NOT reap `rid`!
    let t_2h = 8_000_000;
    node.tick(t_2h);
    assert!(
        node.has_dm_session(&rid),
        "A01: sos_protected session MUST survive 2h idle reap"
    );

    // Stranger install into full 8-slot table (7 pinned + 1 sos_protected) MUST fail with TableFull!
    let stranger = NodeIdentity::from_seeds([0xC0; 32], [0xC1; 32]).unwrap();
    let (_, s_sess) = make_pair(
        0xC2,
        &stranger,
        node.identity(),
        *node.identity().ed_pub(),
        *node.identity().x_pub(),
    );
    assert_eq!(
        node.install_responder_dm_session(*stranger.node_id(), 1, s_sess, t_2h),
        Err(NodeError::TableFull),
        "A01: sos_protected session MUST resist full-table eviction"
    );
    assert!(node.has_dm_session(&rid));

    // Clear `sos_protected` -> stranger now evicts `rid` cleanly!
    node.set_sos_protected_peers([None, None]);
    let (_, s_sess2) = make_pair(
        0xC4,
        &stranger,
        node.identity(),
        *node.identity().ed_pub(),
        *node.identity().x_pub(),
    );
    assert!(node
        .install_responder_dm_session(*stranger.node_id(), 1, s_sess2, t_2h + 1_000)
        .is_ok());
    assert!(
        !node.has_dm_session(&rid),
        "A01: once sos_protected is cleared, idle unpinned slot becomes evictable"
    );
}
