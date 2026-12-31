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

#[test]
fn pr53_open_id_gen_wrap_mask_preserves_both_halves() {
    use kestrel_hal::{CryptoRng, RngError, SecureStorage, StorageError};
    use kestrel_node::open_sos::{
        advance_open_id_gen_same_half, OpenSosEngine, PersistedOpenState, OPEN_CORRUPT_GEN_BASE,
        OPEN_SOS_STORAGE_KEY,
    };

    #[derive(Default)]
    struct MemStore {
        entries: std::collections::BTreeMap<String, Vec<u8>>,
    }
    impl SecureStorage for MemStore {
        fn read(&self, key: &str, out: &mut [u8]) -> Result<usize, StorageError> {
            let v = self.entries.get(key).ok_or(StorageError::NotFound)?;
            if out.len() < v.len() {
                return Err(StorageError::Io);
            }
            out[..v.len()].copy_from_slice(v);
            Ok(v.len())
        }
        fn write(&mut self, key: &str, data: &[u8]) -> Result<(), StorageError> {
            self.entries.insert(key.to_string(), data.to_vec());
            Ok(())
        }
    }
    struct ZeroRng;
    impl CryptoRng for ZeroRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
            dest.fill(0x5A);
            Ok(())
        }
    }

    assert_eq!(advance_open_id_gen_same_half(0x7FFF_FFFF), 0);
    assert_eq!(
        advance_open_id_gen_same_half(0xFFFF_FFFF),
        OPEN_CORRUPT_GEN_BASE
    );
    assert_eq!(advance_open_id_gen_same_half(0), 1);
    assert_eq!(
        advance_open_id_gen_same_half(OPEN_CORRUPT_GEN_BASE),
        OPEN_CORRUPT_GEN_BASE + 1
    );

    for &(start_gen, expected_gen, active) in &[
        (0x7FFF_FFFFu32, 0u32, true),
        (0xFFFF_FFFFu32, OPEN_CORRUPT_GEN_BASE, true),
        (0x7FFF_FFFFu32, 0u32, false),
        (0xFFFF_FFFFu32, OPEN_CORRUPT_GEN_BASE, false),
    ] {
        let mut store = MemStore::default();
        let st = PersistedOpenState {
            open_id_gen: start_gen,
            mint_cursor_gen: start_gen,
            open_epoch: u16::MAX,
            incident_active: active,
            incident_is_test: false,
            incident_id: if active { [0x11; 8] } else { [0; 8] },
            secs_since_activation: 0,
            assumed_region: None,
            assumed_source: kestrel_node::open_sos::AssumedRegionSource::None,
            rotation_lock_remaining_s: 0,
        };
        store.write(OPEN_SOS_STORAGE_KEY, &st.encode()).unwrap();
        let mut rng = ZeroRng;
        let mut eng = OpenSosEngine::boot_from_storage(&mut store, &mut rng, 1_000).unwrap();
        if !active {
            assert!(eng.ensure_tx_epoch_ready(&mut store).unwrap());
        }
        let after = eng.persisted_state();
        assert_eq!(after.open_epoch, 1);
        assert_eq!(after.open_id_gen, expected_gen);
    }

    // N4: `promote_minted_generation` MUST also preserve both halves when computing `mint_cursor_gen`
    // (0x7FFF_FFFF -> 0, NEVER crossing into 0x8000_0000; 0xFFFF_FFFF -> OPEN_CORRUPT_GEN_BASE).
    for &(start_gen, win_gen, expected_cursor) in &[
        (0x7FFF_FFFEu32, 0x7FFF_FFFFu32, 0u32),
        (0xFFFF_FFFEu32, 0xFFFF_FFFFu32, OPEN_CORRUPT_GEN_BASE),
    ] {
        let mut store = MemStore::default();
        let st = PersistedOpenState {
            open_id_gen: start_gen,
            mint_cursor_gen: start_gen,
            open_epoch: 1,
            incident_active: false,
            incident_is_test: false,
            incident_id: [0; 8],
            secs_since_activation: 0,
            assumed_region: None,
            assumed_source: kestrel_node::open_sos::AssumedRegionSource::None,
            rotation_lock_remaining_s: 0,
        };
        store.write(OPEN_SOS_STORAGE_KEY, &st.encode()).unwrap();
        let mut rng = ZeroRng;
        let mut eng = OpenSosEngine::boot_from_storage(&mut store, &mut rng, 1_000).unwrap();
        assert!(eng.promote_minted_generation(win_gen, &mut store).unwrap());
        let after = eng.persisted_state();
        assert_eq!(after.open_id_gen, win_gen);
        assert_eq!(after.mint_cursor_gen, expected_cursor);
    }
}

#[test]
#[allow(clippy::too_many_lines, clippy::similar_names)]
fn pr53_rescuer_two_fault_boots_epoch2_lt_epoch1_reanchor_and_reboot() {
    use kestrel_core::noise::NoiseHandshake;
    use kestrel_core::open::OpenIdentity;
    use kestrel_core::wire::{FrameHeader, FrameType, HEADER_LEN, LORA_MAX_FRAME_LEN};
    use kestrel_hal::{SecureStorage, StorageError};
    use kestrel_node::{DropReason, KestrelNode, NodeError, RxEvent};

    #[derive(Default)]
    struct MemStore {
        entries: std::collections::BTreeMap<String, Vec<u8>>,
    }
    impl SecureStorage for MemStore {
        fn read(&self, key: &str, out: &mut [u8]) -> Result<usize, StorageError> {
            let v = self.entries.get(key).ok_or(StorageError::NotFound)?;
            if out.len() < v.len() {
                return Err(StorageError::Io);
            }
            out[..v.len()].copy_from_slice(v);
            Ok(v.len())
        }
        fn write(&mut self, key: &str, data: &[u8]) -> Result<(), StorageError> {
            self.entries.insert(key.to_string(), data.to_vec());
            Ok(())
        }
    }

    let mk_rescuer_id = || NodeIdentity::from_seeds([0x41; 32], [0x42; 32]).unwrap();
    let mk_victim_priv = || NodeIdentity::from_seeds([0x51; 32], [0x52; 32]).unwrap();
    let rescuer_id = mk_rescuer_id();
    // Same pre-minted K_rec across both fault boots (same victim_open_src_id!).
    let k_rec = OpenIdentity::derive_from_seeds(&[0x61; 32], &[0x62; 32], 0x8000_1234).unwrap();
    let v_open_id = *k_rec.open_src_id();
    let r_nid = *rescuer_id.node_id();
    let inc = [0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22];

    let do_rescue_hs = |ep_victim: u16,
                        msg2_seq: u32,
                        e_i: [u8; 32],
                        e_r: [u8; 32]|
     -> (
        kestrel_core::noise::DmSession,
        kestrel_core::noise::DmSession,
    ) {
        let m1_hdr = FrameHeader {
            hop_limit: 3,
            transit_flags: 0,
            next_hop: 0,
            relay_id: 0,
            frame_type: FrameType::DmHandshake,
            hop_start: 3,
            want_ack: false,
            ok_to_bridge: false,
            is_broadcast: false,
            qos_class: 0,
            src_id: r_nid,
            dst_tag: [v_open_id[0], v_open_id[1], v_open_id[2], v_open_id[3]],
            epoch: 1,
            seq: msg2_seq,
        };
        let mut m1_raw = [0u8; HEADER_LEN];
        m1_hdr.encode(&mut m1_raw).unwrap();
        let m2_hdr = FrameHeader {
            hop_limit: 3,
            transit_flags: 0,
            next_hop: 0,
            relay_id: 0,
            frame_type: FrameType::DmHandshake,
            hop_start: 3,
            want_ack: false,
            ok_to_bridge: false,
            is_broadcast: false,
            qos_class: 0,
            src_id: v_open_id,
            dst_tag: [r_nid[0], r_nid[1], r_nid[2], r_nid[3]],
            epoch: ep_victim,
            seq: msg2_seq,
        };
        let mut m2_raw = [0u8; HEADER_LEN];
        m2_hdr.encode(&mut m2_raw).unwrap();

        let mut hi = NoiseHandshake::new_open_rescue_initiator(
            &rescuer_id,
            v_open_id,
            inc,
            *k_rec.open_pub(),
            *k_rec.open_x25519(),
            e_i,
        )
        .unwrap();
        let mut hr = NoiseHandshake::new_open_rescue_responder(&k_rec, inc, r_nid, e_r).unwrap();
        let mut m1 = [0u8; 255];
        let n1 = hi
            .write_open_rescue_msg1_bound(&rescuer_id, &m1_raw[6..HEADER_LEN], &mut m1)
            .unwrap();
        let _ = hr
            .read_open_rescue_msg1_bound(&m1_raw[6..HEADER_LEN], &m1[..n1])
            .unwrap();
        let mut m2 = [0u8; 160];
        let (n2, s_v) = hr
            .write_msg2_bound(&m2_raw[6..HEADER_LEN], &[], &mut m2)
            .unwrap();
        let mut pt = [0u8; 64];
        let (_, s_r) = hi
            .try_read_msg2_bound(&m2_raw[6..HEADER_LEN], &m2[..n2], &mut pt)
            .unwrap();
        (s_r, s_v)
    };

    // Exercise two distinct (epoch_1, epoch_2) fault-boot pairs with epoch_2 < epoch_1
    // (mid-range and boundary 0xFFFF -> 0x8000) so the test does not rely on a single constant pair.
    for (pair_idx, &(epoch_1, epoch_2)) in [(0xE000u16, 0x9000u16), (0xFFFFu16, 0x8000u16)]
        .iter()
        .enumerate()
    {
        assert!(epoch_2 < epoch_1);
        let salt = (pair_idx as u8).wrapping_mul(16);

        // --- Fault Boot #1: victim at epoch_1 ---
        let mut rescuer: KestrelNode<16, 8, 2> =
            KestrelNode::new(mk_rescuer_id(), NodeRole::Client, 1, 1000).unwrap();
        let mut victim1: KestrelNode<16, 8, 2> =
            KestrelNode::new(mk_victim_priv(), NodeRole::Leaf, 1, 1000).unwrap();
        victim1.set_open_identity(Some(v_open_id), epoch_1);
        let (s_r1, s_v1) = do_rescue_hs(
            epoch_1,
            10 + u32::from(salt),
            [0x71u8.wrapping_add(salt); 32],
            [0x72u8.wrapping_add(salt); 32],
        );
        rescuer
            .install_open_rescue_initiator_session_at(
                v_open_id,
                s_r1,
                epoch_1,
                10 + u32::from(salt),
                1_000,
            )
            .unwrap();
        victim1
            .install_open_rescue_dm_session(r_nid, 1, s_v1, 1_000)
            .unwrap();
        victim1.set_sos_protected_peers([Some(r_nid), None]);
        for _ in 0..(11 + usize::from(salt)) {
            let _ = victim1.alloc_open_rescue_seq().unwrap();
        }

        // Victim Boot #1 sends DM_DATA + rescuer sends DM_DATA -> victim emits ACK_RECEIPT.
        let mut dm_b1 = [0u8; LORA_MAX_FRAME_LEN];
        let dm_b1_len = victim1
            .send_sos_rescue_dm(r_nid, b"boot1-status", 3, false, None, 1_500, &mut dm_b1)
            .unwrap();
        let mut pt = [0u8; 255];
        let mut ack = [0u8; 255];
        let mut rly = [0u8; 255];
        let rep1 =
            rescuer.on_rx_frame(&dm_b1[..dm_b1_len], 6.0, 2_000, &mut pt, &mut ack, &mut rly);
        assert!(matches!(rep1.event, RxEvent::DmDelivered { src_id, .. } if src_id == v_open_id));

        // Also capture a Boot #1 ACK_RECEIPT from victim1 to rescuer and verify the verified ACK
        // clears the `OpenRescueInitiator` reliable-DM retry slot (kills kind-mismatch ACK mutant).
        let mut r_dm = [0u8; LORA_MAX_FRAME_LEN];
        let r_dm_len = rescuer
            .send_open_rescue_initiator_dm(v_open_id, b"hold-on", 3, true, None, 2_500, &mut r_dm)
            .unwrap();
        assert!(
            rescuer.has_pending_reliable_dm_for_kind(
                &v_open_id,
                kestrel_node::DmSessionKind::OpenRescueInitiator
            ),
            "reliable Initiator DM must be tracked under DmSessionKind::OpenRescueInitiator"
        );
        let v_rep1 =
            victim1.on_rx_frame(&r_dm[..r_dm_len], 6.0, 2_600, &mut pt, &mut ack, &mut rly);
        assert!(v_rep1.ack_len > 0);
        let ack_b1 = ack[..v_rep1.ack_len].to_vec();
        let r_ack1 = rescuer.on_rx_frame(&ack_b1, 6.0, 2_700, &mut pt, &mut ack, &mut rly);
        assert!(matches!(r_ack1.event, RxEvent::AckVerified(_)));
        assert!(
            !rescuer.has_pending_reliable_dm_for_kind(
                &v_open_id,
                kestrel_node::DmSessionKind::OpenRescueInitiator
            ),
            "verified ACK must clear the matching OpenRescueInitiator reliable-DM retry slot"
        );

        // Persist rescuer replay table & simulate a rescuer reboot between Boot #1 and Boot #2!
        let mut rescuer_store = MemStore::default();
        assert!(rescuer.replay_needs_persist());
        rescuer.save_replay_table(&mut rescuer_store).unwrap();
        let mut rescuer_rebooted: KestrelNode<16, 8, 2> =
            KestrelNode::new(mk_rescuer_id(), NodeRole::Client, 2, 1000).unwrap();
        assert_eq!(
            rescuer_rebooted
                .load_replay_table(&mut rescuer_store)
                .unwrap(),
            1
        );

        // --- Fault Boot #2: victim under SAME K_rec at epoch_2 (< epoch_1) ---
        let mut victim2: KestrelNode<16, 8, 2> =
            KestrelNode::new(mk_victim_priv(), NodeRole::Leaf, 1, 1000).unwrap();
        victim2.set_open_identity(Some(v_open_id), epoch_2);
        let (s_r2_no_reanchor, s_v2_no_reanchor) = do_rescue_hs(
            epoch_2,
            20 + u32::from(salt),
            [0x81u8.wrapping_add(salt); 32],
            [0x82u8.wrapping_add(salt); 32],
        );
        // Control proof: WITHOUT re-anchor (plain `install_dm_session_at`), Boot #2 DM_DATA at
        // epoch_2 < epoch_1 is dropped as `DropReason::Replay` on the rebooted rescuer!
        let mut rescuer_without_fix: KestrelNode<16, 8, 2> =
            KestrelNode::new(mk_rescuer_id(), NodeRole::Client, 2, 1000).unwrap();
        rescuer_without_fix
            .load_replay_table(&mut rescuer_store)
            .unwrap();
        rescuer_without_fix
            .install_dm_session_at(v_open_id, s_r2_no_reanchor, 10_000)
            .unwrap();
        victim2
            .install_open_rescue_dm_session(r_nid, 2, s_v2_no_reanchor, 10_000)
            .unwrap();
        victim2.set_sos_protected_peers([Some(r_nid), None]);
        let mut dm_b2_ctrl = [0u8; LORA_MAX_FRAME_LEN];
        let dm_b2_ctrl_len = victim2
            .send_sos_rescue_dm(
                r_nid,
                b"boot2-dropped",
                3,
                false,
                None,
                10_500,
                &mut dm_b2_ctrl,
            )
            .unwrap();
        let rep_ctrl = rescuer_without_fix.on_rx_frame(
            &dm_b2_ctrl[..dm_b2_ctrl_len],
            6.0,
            10_600,
            &mut pt,
            &mut ack,
            &mut rly,
        );
        assert_eq!(rep_ctrl.event, RxEvent::Dropped(DropReason::Replay));

        // Now test WITH `install_open_rescue_initiator_session_at` on BOTH in-RAM rescuer AND
        // rebooted rescuer!
        for (idx, r_node) in [&mut rescuer, &mut rescuer_rebooted]
            .into_iter()
            .enumerate()
        {
            let mut v2: KestrelNode<16, 8, 2> =
                KestrelNode::new(mk_victim_priv(), NodeRole::Leaf, 1, 1000).unwrap();
            v2.set_open_identity(Some(v_open_id), epoch_2);
            let (s_r2, s_v2) = do_rescue_hs(
                epoch_2,
                30 + u32::from(salt) + idx as u32,
                [0x91u8.wrapping_add(salt).wrapping_add(idx as u8); 32],
                [0x95u8.wrapping_add(salt).wrapping_add(idx as u8); 32],
            );
            r_node.clear_replay_dirty();
            r_node
                .install_open_rescue_initiator_session_at(
                    v_open_id,
                    s_r2,
                    epoch_2,
                    30 + u32::from(salt) + idx as u32,
                    20_000,
                )
                .unwrap();
            assert!(
                r_node.replay_needs_persist(),
                "re-anchor must mark replay_dirty for flash persistence"
            );
            v2.install_open_rescue_dm_session(r_nid, 2, s_v2, 20_000)
                .unwrap();
            v2.set_sos_protected_peers([Some(r_nid), None]);

            // Boot #2 DM_DATA at epoch_2 < epoch_1 MUST succeed!
            for _ in 0..(31 + usize::from(salt) + idx) {
                let _ = v2.alloc_open_rescue_seq().unwrap();
            }
            let mut dm_b2 = [0u8; LORA_MAX_FRAME_LEN];
            let dm_b2_len = v2
                .send_sos_rescue_dm(r_nid, b"boot2-alive", 3, false, None, 20_500, &mut dm_b2)
                .unwrap();
            let rep2 = r_node.on_rx_frame(
                &dm_b2[..dm_b2_len],
                6.0,
                20_600,
                &mut pt,
                &mut ack,
                &mut rly,
            );
            assert!(
                matches!(rep2.event, RxEvent::DmDelivered { src_id, .. } if src_id == v_open_id),
                "Boot #2 DM_DATA at epoch_2 < epoch_1 must succeed after re-anchor (pair {pair_idx} case {idx})"
            );

            // Boot #2 ACK_RECEIPT at epoch_2 < epoch_1 MUST succeed!
            let mut r_dm2 = [0u8; LORA_MAX_FRAME_LEN];
            let r_dm2_len = r_node
                .send_open_rescue_initiator_dm(
                    v_open_id,
                    b"copy-boot2",
                    3,
                    true,
                    None,
                    20_700,
                    &mut r_dm2,
                )
                .unwrap();
            let v_rep2 = v2.on_rx_frame(
                &r_dm2[..r_dm2_len],
                6.0,
                20_800,
                &mut pt,
                &mut ack,
                &mut rly,
            );
            assert!(v_rep2.ack_len > 0);
            let ack_b2 = ack[..v_rep2.ack_len].to_vec();
            let r_ack2 = r_node.on_rx_frame(&ack_b2, 6.0, 20_900, &mut pt, &mut ack, &mut rly);
            assert!(
                matches!(r_ack2.event, RxEvent::AckVerified(_)),
                "Boot #2 ACK_RECEIPT at epoch_2 < epoch_1 must succeed after re-anchor (pair {pair_idx} case {idx})"
            );

            // Safety property (2): captured Boot #1 DM_DATA and ACK_RECEIPT at epoch_1 > epoch_2
            // MUST fail AuthFailed (zero Boot #1 keys survived) and MUST NOT pollute the re-anchored
            // ReplayWindow!
            let replay_dm1 = r_node.on_rx_frame(
                &dm_b1[..dm_b1_len],
                6.0,
                21_000,
                &mut pt,
                &mut ack,
                &mut rly,
            );
            assert_eq!(replay_dm1.event, RxEvent::Dropped(DropReason::AuthFailed));
            let replay_ack1 = r_node.on_rx_frame(&ack_b1, 6.0, 21_100, &mut pt, &mut ack, &mut rly);
            assert_eq!(replay_ack1.event, RxEvent::Dropped(DropReason::AuthFailed));

            // Subsequent Boot #2 DM_DATA at epoch_2 STILL succeeds (window was NOT polluted to epoch_1)!
            let mut dm_b2_next = [0u8; LORA_MAX_FRAME_LEN];
            let dm_b2_next_len = v2
                .send_sos_rescue_dm(
                    r_nid,
                    b"boot2-still-ok",
                    3,
                    false,
                    None,
                    21_200,
                    &mut dm_b2_next,
                )
                .unwrap();
            let rep2_next = r_node.on_rx_frame(
                &dm_b2_next[..dm_b2_next_len],
                6.0,
                21_300,
                &mut pt,
                &mut ack,
                &mut rly,
            );
            assert!(matches!(
                rep2_next.event,
                RxEvent::DmDelivered { src_id, .. } if src_id == v_open_id
            ));
        }
    }

    let mut rescuer: KestrelNode<16, 8, 2> =
        KestrelNode::new(mk_rescuer_id(), NodeRole::Client, 1, 1000).unwrap();
    let epoch_2: u16 = 0x9000;

    // Fail-closed preconditions on `install_open_rescue_initiator_session_at`:
    // 1. Non-rescue normal initiator session rejected!
    let normal_peer = NodeIdentity::from_seeds([0xA1; 32], [0xA2; 32]).unwrap();
    let mut nh_i = NoiseHandshake::new(
        &rescuer_id,
        *normal_peer.node_id(),
        *normal_peer.ed_pub(),
        *normal_peer.x_pub(),
        true,
        [0xA5; 32],
        None,
    )
    .unwrap();
    let mut nh_r = NoiseHandshake::new(
        &normal_peer,
        *rescuer_id.node_id(),
        *rescuer_id.ed_pub(),
        *rescuer_id.x_pub(),
        false,
        [0xA6; 32],
        None,
    )
    .unwrap();
    let mut nm1 = [0u8; 160];
    let nn1 = nh_i.write_msg1(&[], &mut nm1).unwrap();
    let mut npt = [0u8; 64];
    nh_r.read_msg1(&nm1[..nn1], &mut npt).unwrap();
    let mut nm2 = [0u8; 160];
    let (nn2, _) = nh_r.write_msg2(&[], &mut nm2).unwrap();
    let (_, norm_i) = nh_i.read_msg2(&nm2[..nn2], &mut npt).unwrap();
    assert_eq!(
        rescuer.install_open_rescue_initiator_session_at(
            *normal_peer.node_id(),
            norm_i,
            1,
            1,
            30_000
        ),
        Err(NodeError::InvalidInput),
        "normal non-rescue session must NEVER re-anchor replay window"
    );
    // 2. Responder rescue session (`!is_initiator()`) rejected!
    let (_, s_v_only) = do_rescue_hs(epoch_2, 99, [0xB1; 32], [0xB2; 32]);
    assert_eq!(
        rescuer.install_open_rescue_initiator_session_at(v_open_id, s_v_only, epoch_2, 99, 30_000),
        Err(NodeError::InvalidInput)
    );
    // 3. Zero epoch or zero seq rejected!
    let (s_r_z1, _) = do_rescue_hs(epoch_2, 100, [0xB3; 32], [0xB4; 32]);
    assert_eq!(
        rescuer.install_open_rescue_initiator_session_at(v_open_id, s_r_z1, 0, 100, 30_000),
        Err(NodeError::InvalidInput)
    );
    let (s_r_z2, _) = do_rescue_hs(epoch_2, 101, [0xB5; 32], [0xB6; 32]);
    assert_eq!(
        rescuer.install_open_rescue_initiator_session_at(v_open_id, s_r_z2, epoch_2, 0, 30_000),
        Err(NodeError::InvalidInput)
    );
    // 4. Pinned private peer rejected!
    let mut rescuer_pinned: KestrelNode<16, 8, 2> =
        KestrelNode::new(mk_rescuer_id(), NodeRole::Client, 1, 1000).unwrap();
    rescuer_pinned
        .keystore_mut()
        .pin_peer(
            *normal_peer.node_id(),
            *normal_peer.ed_pub(),
            *normal_peer.x_pub(),
        )
        .unwrap();
    let (s_r_pin, _) = do_rescue_hs(epoch_2, 102, [0xB7; 32], [0xB8; 32]);
    assert_eq!(
        rescuer_pinned.install_open_rescue_initiator_session_at(
            *normal_peer.node_id(),
            s_r_pin,
            epoch_2,
            102,
            30_000
        ),
        Err(NodeError::InvalidInput),
        "pinned private peer must NEVER be re-anchored via open-rescue API"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn de01_pra_open_rescue_initiator_isolation_and_owner_protection() {
    use kestrel_core::group::{GroupChannel, GroupMode, SenderKeyDist, SenderKeyReq};
    use kestrel_core::noise::NoiseHandshake;
    use kestrel_core::wire::{FrameHeader, FrameType, HEADER_LEN};
    use kestrel_node::{DmSessionKind, NodeError};

    let rescuer_id = NodeIdentity::from_seeds([0x41; 32], [0x42; 32]).unwrap();
    let rescuer_id_copy = NodeIdentity::from_seeds([0x41; 32], [0x42; 32]).unwrap();
    let r_nid = *rescuer_id.node_id();
    let mut rescuer: KestrelNode<16, 8, 2> =
        KestrelNode::new(rescuer_id, NodeRole::Client, 1, 1_000).unwrap();

    // Install a Mode A group so we can prove inbound SKD/SKR on `OpenRescueInitiator` are dropped
    // and counted even if a group exists.
    let grp_id = [0xD1; 32];
    let mut grp: GroupChannel<16> =
        GroupChannel::new(grp_id, GroupMode::SignedSenderKeys, None).unwrap();
    let victim_open = OpenIdentity::derive_from_seeds(&[0x43; 32], &[0x44; 32], 0).unwrap();
    let v_open_id = *victim_open.open_src_id();
    let incident_id = [0xDE, 0x01, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
    // Even if `v_open_id` were somehow allow-listed, `OpenRescueInitiator` MUST reject SKD/SKR!
    grp.allow_member(v_open_id).unwrap();
    let g_idx = rescuer.install_group(grp).unwrap();

    // Helper to build a genuine open-rescue (initiator, responder) Noise_IK session pair.
    let make_rescue_pair = |seed: u8| {
        let mut m1_raw = [0u8; HEADER_LEN];
        FrameHeader {
            hop_limit: 3,
            transit_flags: 0,
            next_hop: 0,
            relay_id: 0,
            frame_type: FrameType::DmHandshake,
            hop_start: 3,
            want_ack: false,
            ok_to_bridge: false,
            is_broadcast: false,
            qos_class: 0,
            src_id: r_nid,
            dst_tag: [v_open_id[0], v_open_id[1], v_open_id[2], v_open_id[3]],
            epoch: 1,
            seq: 7,
        }
        .encode(&mut m1_raw)
        .unwrap();
        let mut m2_raw = [0u8; HEADER_LEN];
        FrameHeader {
            hop_limit: 3,
            transit_flags: 0,
            next_hop: 0,
            relay_id: 0,
            frame_type: FrameType::DmHandshake,
            hop_start: 3,
            want_ack: false,
            ok_to_bridge: false,
            is_broadcast: false,
            qos_class: 0,
            src_id: v_open_id,
            dst_tag: [r_nid[0], r_nid[1], r_nid[2], r_nid[3]],
            epoch: 3,
            seq: 7,
        }
        .encode(&mut m2_raw)
        .unwrap();

        let mut hi = NoiseHandshake::new_open_rescue_initiator(
            &rescuer_id_copy,
            v_open_id,
            incident_id,
            *victim_open.open_pub(),
            *victim_open.open_x25519(),
            [seed; 32],
        )
        .unwrap();
        let mut hr = NoiseHandshake::new_open_rescue_responder(
            &victim_open,
            incident_id,
            r_nid,
            [seed.wrapping_add(1); 32],
        )
        .unwrap();
        let mut m1 = [0u8; 255];
        let m1_len = hi
            .write_open_rescue_msg1_bound(&rescuer_id_copy, &m1_raw[6..HEADER_LEN], &mut m1)
            .unwrap();
        let _ = hr
            .read_open_rescue_msg1_bound(&m1_raw[6..HEADER_LEN], &m1[..m1_len])
            .unwrap();
        let mut m2 = [0u8; 255];
        let (m2_len, s_v) = hr
            .write_msg2_bound(&m2_raw[6..HEADER_LEN], &[], &mut m2)
            .unwrap();
        let mut pt = [0u8; 64];
        let (_, s_r) = hi
            .try_read_msg2_bound(&m2_raw[6..HEADER_LEN], &m2[..m2_len], &mut pt)
            .unwrap();
        (s_r, s_v)
    };

    // 1. Fill all `unpinned_cap` (= 6 of 8) slots with active owner-initiated private sessions.
    let mut owner_peers = Vec::new();
    for i in 0u8..6 {
        let peer = NodeIdentity::from_seeds([0x50 + i; 32], [0x60 + i; 32]).unwrap();
        let mut hi = NoiseHandshake::new(
            rescuer.identity(),
            *peer.node_id(),
            *peer.ed_pub(),
            *peer.x_pub(),
            true,
            [0x70 + i; 32],
            None,
        )
        .unwrap();
        let mut hr = NoiseHandshake::new(
            &peer,
            r_nid,
            *rescuer.identity().ed_pub(),
            *rescuer.identity().x_pub(),
            false,
            [0x80 + i; 32],
            None,
        )
        .unwrap();
        let mut m1 = [0u8; 255];
        let m1_len = hi.write_msg1(&[], &mut m1).unwrap();
        let mut pt = [0u8; 64];
        let _ = hr.read_msg1(&m1[..m1_len], &mut pt).unwrap();
        let mut m2 = [0u8; 255];
        let (m2_len, _) = hr.write_msg2(&[], &mut m2).unwrap();
        let (_, s_owner) = hi.read_msg2(&m2[..m2_len], &mut pt).unwrap();
        rescuer
            .install_dm_session_at(*peer.node_id(), s_owner, 5_000)
            .unwrap();
        owner_peers.push(*peer.node_id());
    }

    // With 6 recently-active owner sessions occupying `unpinned_cap`, `OpenRescueInitiator`
    // pre-flight check MUST return `false` and install MUST return `TableFull` WITHOUT evicting
    // any owner chat (kills mutant `allow_owner_evict = true` at N 2464).
    assert!(
        !rescuer.can_install_open_rescue_initiator_session(&v_open_id, 6_000),
        "DE-01 §2.5: pre-flight check must report table full when unpinned_cap is filled with recent owner chats"
    );
    let tf_before = rescuer.security_counters().table_full_drops;
    let (s_r_blocked, _) = make_rescue_pair(0x90);
    assert_eq!(
        rescuer.install_open_rescue_initiator_session_at(v_open_id, s_r_blocked, 3, 7, 6_000),
        Err(NodeError::TableFull),
        "DE-01 §2.5: OpenRescueInitiator MUST NOT evict recently-active owner chats"
    );
    assert_eq!(rescuer.security_counters().table_full_drops, tf_before + 1);
    for pid in &owner_peers {
        assert!(
            rescuer.has_dm_session(pid),
            "every owner private session must survive rescue TableFull"
        );
    }
    assert!(!rescuer.has_open_rescue_initiator_session(&v_open_id));

    // 2. Free one owner slot -> `can_install_open_rescue_initiator_session` becomes true and
    //    install succeeds strictly as `OpenRescueInitiator` (NOT `Private`, NOT `OpenRescueResponder`,
    //    ZERO `KeyStore` insert).
    assert!(rescuer.remove_dm_session(&owner_peers[5]));
    assert!(rescuer.can_install_open_rescue_initiator_session(&v_open_id, 6_100));
    let (s_r, mut s_v) = make_rescue_pair(0x94);
    rescuer
        .install_open_rescue_initiator_session_at(v_open_id, s_r, 3, 7, 6_100)
        .unwrap();
    assert!(rescuer.has_open_rescue_initiator_session(&v_open_id));
    assert!(!rescuer.has_dm_session(&v_open_id));
    assert!(!rescuer.has_open_rescue_dm_session(&v_open_id));
    assert!(
        rescuer.keystore().get(&v_open_id).is_none(),
        "DE-01 §2.5: OpenRescueInitiator install MUST NOT insert victim into KeyStore"
    );

    // 3. Inbound SenderKeyDist and SenderKeyReq on `OpenRescueInitiator` MUST be dropped,
    //    zeroized, and counted (`unauthorized_members`), never installing keys or requesting SKD.
    let unauth_before = rescuer.security_counters().unauthorized_members;
    let dist = SenderKeyDist {
        group_id: grp_id,
        sender_epoch: 1,
        chain_key: [0xAB; 32],
        chain_seq: 1,
        epoch_root: Some([0xCD; 32]),
    };
    let mut skd_cbor = [0u8; 160];
    let skd_len = dist.encode_cbor(&mut skd_cbor).unwrap();
    let mut frame = [0u8; LORA_MAX_FRAME_LEN];
    let f_len = s_v
        .encrypt_dm(
            3,
            8,
            &skd_cbor[..skd_len],
            3,
            false,
            false,
            None,
            &mut frame,
        )
        .unwrap();
    let mut pt = [0xFFu8; LORA_MAX_FRAME_LEN];
    let mut ack = [0u8; LORA_MAX_FRAME_LEN];
    let mut rly = [0u8; LORA_MAX_FRAME_LEN];
    let rep_skd = rescuer.on_rx_frame(&frame[..f_len], 6.0, 6_200, &mut pt, &mut ack, &mut rly);
    assert_eq!(
        rep_skd.event,
        RxEvent::Dropped(DropReason::UnauthorizedMember),
        "DE-01 §2.5: SenderKeyDist on OpenRescueInitiator MUST be dropped"
    );
    assert_eq!(
        rescuer.security_counters().unauthorized_members,
        unauth_before + 1
    );
    assert!(
        pt[..skd_len].iter().all(|&b| b == 0),
        "DE-01 §2.5: dropped SKD plaintext buffer must be zeroized"
    );
    assert!(!rescuer.group(g_idx).unwrap().has_sender_chain(v_open_id));

    let req = SenderKeyReq { group_id: grp_id };
    let mut req_cbor = [0u8; 64];
    let req_len = req.encode_cbor(&mut req_cbor).unwrap();
    let f_req_len = s_v
        .encrypt_dm(
            3,
            9,
            &req_cbor[..req_len],
            3,
            false,
            false,
            None,
            &mut frame,
        )
        .unwrap();
    pt.fill(0xFF);
    let rep_req = rescuer.on_rx_frame(&frame[..f_req_len], 6.0, 6_300, &mut pt, &mut ack, &mut rly);
    assert_eq!(
        rep_req.event,
        RxEvent::Dropped(DropReason::UnauthorizedMember),
        "DE-01 §2.5: SenderKeyReq on OpenRescueInitiator MUST be dropped"
    );
    assert_eq!(
        rescuer.security_counters().unauthorized_members,
        unauth_before + 2
    );
    assert!(
        pt[..req_len].iter().all(|&b| b == 0),
        "DE-01 §2.5: dropped SKR plaintext buffer must be zeroized"
    );

    // 4. Kind-scoped teardown: reliable DMs on Private (`owner_peers[0]`) and
    //    `OpenRescueInitiator` (`v_open_id`) are strictly isolated. Even when both share a
    //    queue, `remove_open_rescue_initiator_session` purges ONLY `OpenRescueInitiator`!
    let mut dm_priv = [0u8; LORA_MAX_FRAME_LEN];
    let _ = rescuer
        .send_dm_directed(
            owner_peers[0],
            b"private-dm",
            3,
            true,
            false,
            None,
            6_400,
            false,
            &mut dm_priv,
        )
        .unwrap();
    let mut dm_rescue = [0u8; LORA_MAX_FRAME_LEN];
    let _ = rescuer
        .send_open_rescue_initiator_dm(
            v_open_id,
            b"rescue-dm",
            3,
            true,
            None,
            6_450,
            &mut dm_rescue,
        )
        .unwrap();
    assert!(rescuer.has_pending_reliable_dm_for_kind(&owner_peers[0], DmSessionKind::Private));
    assert!(
        rescuer.has_pending_reliable_dm_for_kind(&v_open_id, DmSessionKind::OpenRescueInitiator)
    );
    assert!(!rescuer.has_pending_reliable_dm_for_kind(&v_open_id, DmSessionKind::Private));

    // Removing private session for `v_open_id` (none exists) MUST NOT touch `OpenRescueInitiator`.
    assert!(!rescuer.remove_dm_session(&v_open_id));
    assert!(rescuer.has_open_rescue_initiator_session(&v_open_id));
    assert!(
        rescuer.has_pending_reliable_dm_for_kind(&v_open_id, DmSessionKind::OpenRescueInitiator)
    );

    // Removing `OpenRescueInitiator` purges ONLY `v_open_id`'s rescue session & reliable DM.
    assert!(rescuer.remove_open_rescue_initiator_session(&v_open_id));
    assert!(!rescuer.has_open_rescue_initiator_session(&v_open_id));
    assert!(
        !rescuer.has_pending_reliable_dm_for_kind(&v_open_id, DmSessionKind::OpenRescueInitiator)
    );
    assert!(rescuer.has_dm_session(&owner_peers[0]));
    assert!(rescuer.has_pending_reliable_dm_for_kind(&owner_peers[0], DmSessionKind::Private));
}

#[test]
#[allow(clippy::too_many_lines)]
fn de01_pra_msg2_last_rx_hops_seeded_and_late_dm_commits_nothing() {
    use kestrel_core::noise::NoiseHandshake;
    use kestrel_core::wire::{FrameHeader, FrameType, HEADER_LEN};
    use kestrel_node::open_sos::{OpenSosEngine, POST_SOS_PENDING_HS_TTL_MS};
    use kestrel_node::DmSessionKind;

    let victim_open = OpenIdentity::derive_from_seeds(&[0x31; 32], &[0x32; 32], 0).unwrap();
    let v_open_id = *victim_open.open_src_id();
    let incident_id = [0x33; 8];

    let build_rescuer_with_hops = |hops_opt: Option<u8>, seed: u8| {
        let rescuer_ident =
            NodeIdentity::from_seeds([seed; 32], [seed.wrapping_add(1); 32]).unwrap();
        let rescuer_nid = *rescuer_ident.node_id();
        let mut rescuer: KestrelNode<16, 8, 2> =
            KestrelNode::new(rescuer_ident, NodeRole::Client, 1, 1_000).unwrap();
        let mut m1_raw = [0u8; HEADER_LEN];
        FrameHeader {
            hop_limit: 3,
            transit_flags: 0,
            next_hop: 0,
            relay_id: 0,
            frame_type: FrameType::DmHandshake,
            hop_start: 3,
            want_ack: false,
            ok_to_bridge: false,
            is_broadcast: false,
            qos_class: 0,
            src_id: rescuer_nid,
            dst_tag: [v_open_id[0], v_open_id[1], v_open_id[2], v_open_id[3]],
            epoch: 1,
            seq: 5,
        }
        .encode(&mut m1_raw)
        .unwrap();
        let mut m2_raw = [0u8; HEADER_LEN];
        FrameHeader {
            hop_limit: 3,
            transit_flags: 0,
            next_hop: 0,
            relay_id: 0,
            frame_type: FrameType::DmHandshake,
            hop_start: 3,
            want_ack: false,
            ok_to_bridge: false,
            is_broadcast: false,
            qos_class: 0,
            src_id: v_open_id,
            dst_tag: [
                rescuer_nid[0],
                rescuer_nid[1],
                rescuer_nid[2],
                rescuer_nid[3],
            ],
            epoch: 2,
            seq: 5,
        }
        .encode(&mut m2_raw)
        .unwrap();

        let mut hi = NoiseHandshake::new_open_rescue_initiator(
            rescuer.identity(),
            v_open_id,
            incident_id,
            *victim_open.open_pub(),
            *victim_open.open_x25519(),
            [seed.wrapping_add(2); 32],
        )
        .unwrap();
        let mut hr = NoiseHandshake::new_open_rescue_responder(
            &victim_open,
            incident_id,
            rescuer_nid,
            [seed.wrapping_add(3); 32],
        )
        .unwrap();
        let mut m1 = [0u8; 255];
        let m1_len = hi
            .write_open_rescue_msg1_bound(rescuer.identity(), &m1_raw[6..HEADER_LEN], &mut m1)
            .unwrap();
        let _ = hr
            .read_open_rescue_msg1_bound(&m1_raw[6..HEADER_LEN], &m1[..m1_len])
            .unwrap();
        let mut m2 = [0u8; 255];
        let (m2_len, _) = hr
            .write_msg2_bound(&m2_raw[6..HEADER_LEN], &[], &mut m2)
            .unwrap();
        let mut pt = [0u8; 64];
        let (_, s_r) = hi
            .try_read_msg2_bound(&m2_raw[6..HEADER_LEN], &m2[..m2_len], &mut pt)
            .unwrap();
        rescuer
            .install_open_rescue_initiator_session_at(v_open_id, s_r, 2, 5, 10_000)
            .unwrap();
        if let Some(hops) = hops_opt {
            rescuer.set_open_rescue_initiator_rx_hops(&v_open_id, hops);
        }
        rescuer
    };

    // Case 1: Direct Msg2 (`hops = 0`) -> first rescue DM retry fires at direct timing (~2.5-3.6 s),
    // NOT the unseeded 3-hop fallback (~15-22 s). Kills mutant "hops not seeded".
    let mut r_direct = build_rescuer_with_hops(Some(0), 0x40);
    let mut out = [0u8; LORA_MAX_FRAME_LEN];
    let _ = r_direct
        .send_open_rescue_initiator_dm(v_open_id, b"on-my-way", 3, true, None, 10_000, &mut out)
        .unwrap();
    let mut rbuf = [0u8; LORA_MAX_FRAME_LEN];
    let direct_opt = r_direct.poll_reliable_dm_retry(10_000 + 4_500, &mut rbuf);
    assert!(
        direct_opt.is_some(),
        "DE-01 v1.6 Test 3: direct Msg2 (hops=0) must schedule direct ~3s retry, not 3-hop fallback"
    );
    let direct_retry = direct_opt.unwrap();
    assert_eq!(
        direct_retry.session_kind,
        DmSessionKind::OpenRescueInitiator
    );
    assert!(direct_retry.is_open_rescue);

    // Control proof for the mutant: unseeded (`last_rx_hops == None`) falls back to `hop_start = 3`
    // and has NOT fired by +4.5 s.
    let mut r_unseeded = build_rescuer_with_hops(None, 0x50);
    let _ = r_unseeded
        .send_open_rescue_initiator_dm(v_open_id, b"on-my-way", 3, true, None, 10_000, &mut out)
        .unwrap();
    assert!(
        r_unseeded
            .poll_reliable_dm_retry(10_000 + 4_500, &mut rbuf)
            .is_none(),
        "unseeded control must remain on 3-hop fallback beyond 4.5 s"
    );

    // Case 2: Relayed Msg2 (`hops = 3`) -> retry MUST NOT fire prematurely at +5 s, and MUST fire
    // once the 3-hop RTT window elapses.
    let mut r_relayed = build_rescuer_with_hops(Some(3), 0x60);
    let _ = r_relayed
        .send_open_rescue_initiator_dm(v_open_id, b"on-my-way", 3, true, None, 10_000, &mut out)
        .unwrap();
    assert!(
        r_relayed
            .poll_reliable_dm_retry(10_000 + 5_000, &mut rbuf)
            .is_none(),
        "DE-01 v1.6 Test 3: 3-hop relayed Msg2 must NOT retry prematurely at 5 s"
    );
    let relayed_opt = r_relayed.poll_reliable_dm_retry(10_000 + 30_000, &mut rbuf);
    assert!(
        relayed_opt.is_some(),
        "DE-01 v1.6 Test 3: 3-hop relayed Msg2 retry must fire within 30 s"
    );
    let relayed_retry = relayed_opt.unwrap();
    assert_eq!(
        relayed_retry.session_kind,
        DmSessionKind::OpenRescueInitiator
    );

    // Case 3: DE-01 v1.6 §3 Test 3 victim-side invariant — after the victim's 120 s pending slot
    // (`POST_SOS_PENDING_HS_TTL_MS`) expires, a late first DM_DATA commits nothing and the victim
    // remains uncommitted (`is_open(late_ms) == true`, `established_responder() == None`).
    let mut eng = OpenSosEngine::new();
    let win = eng.dm_window_mut();
    let rescuer_peer = [0xAA; 8];
    win.on_distress_tx(1_000);
    assert!(win.try_admit_handshake(rescuer_peer, 2_000));
    let late_ms = 2_000 + POST_SOS_PENDING_HS_TTL_MS + 1;
    assert!(
        !win.on_dm_established(rescuer_peer, late_ms),
        "DE-01 v1.6 Test 3: late first DM after 120 s pending TTL MUST be rejected"
    );
    assert!(
        win.is_open(late_ms),
        "DE-01 v1.6 Test 3: victim window must remain open (uncommitted) after late DM rejection"
    );
}
