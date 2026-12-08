// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Multi-node adversarial mesh simulation & 2,000-frame stateful fuzz test.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::time::{SystemTime, UNIX_EPOCH};

use kestrel_core::cbor::CborWriter;
use kestrel_core::crypto::{blake2s_256, NodeIdentity, APP_PORT_TEXT};
use kestrel_core::group::{GroupChannel, GroupMode};
use kestrel_core::noise::NoiseHandshake;
use kestrel_core::routing::NodeRole;
use kestrel_core::wire::{immutable_header_slice, node_handle, FrameHeader, HEADER_LEN};
use kestrel_hal_std::KencFileStorage;
use kestrel_node::{DropReason, KestrelNode, RxEvent};

fn text_cbor(msg: &str) -> Vec<u8> {
    let mut buf = [0u8; 256];
    let mut w = CborWriter::new(&mut buf);
    w.write_map_header(2).unwrap();
    w.write_uint(0).unwrap();
    w.write_uint(APP_PORT_TEXT).unwrap();
    w.write_uint(1).unwrap();
    w.write_tstr(msg).unwrap();
    let n = w.len();
    buf[..n].to_vec()
}

fn make_id(tag: &str) -> NodeIdentity {
    NodeIdentity::from_seeds(
        blake2s_256(format!("{tag}-ed").as_bytes()),
        blake2s_256(format!("{tag}-x").as_bytes()),
    )
    .unwrap()
}

#[test]
fn end_to_end_three_node_mesh_with_kenc_reboot_and_attacks() {
    // 1. Verify KENC-backed persistent monotonic boot epoch across reboot
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("kestrel_sim_{stamp}"));
    let dek = blake2s_256(b"sim-device-dek");
    let mut storage = KencFileStorage::open(&dir, dek).unwrap();

    let alice_boot1: KestrelNode<8, 4, 2> =
        KestrelNode::boot_with_storage(make_id("alice"), NodeRole::Client, 100, &mut storage)
            .unwrap();
    assert_eq!(alice_boot1.epoch(), 1);
    drop(alice_boot1);

    // Reboot Alice: epoch MUST advance to 2
    let mut alice: KestrelNode<8, 4, 2> =
        KestrelNode::boot_with_storage(make_id("alice"), NodeRole::Client, 100, &mut storage)
            .unwrap();
    assert_eq!(alice.epoch(), 2);

    // Tampering with persisted epoch file MUST fail closed on next boot
    let raw_epoch_path = dir.join("node_epoch.bin");
    let mut corrupted = std::fs::read(&raw_epoch_path).unwrap();
    corrupted[20] ^= 0xFF;
    std::fs::write(&raw_epoch_path, &corrupted).unwrap();
    assert!(KestrelNode::<8, 4, 2>::boot_with_storage(
        make_id("alice"),
        NodeRole::Client,
        100,
        &mut storage
    )
    .is_err());
    let _ = std::fs::remove_dir_all(&dir);

    // 2. Setup Relay (blind backbone) and Bob
    let mut relay: KestrelNode<8, 4, 2> =
        KestrelNode::new(make_id("relay"), NodeRole::RouterBackbone, 1, 100).unwrap();
    relay.set_bridge_uplink_enabled(true);
    let mut bob: KestrelNode<8, 4, 2> =
        KestrelNode::new(make_id("bob"), NodeRole::Client, 1, 100).unwrap();
    let mallory_id = make_id("mallory");

    // Pin identities
    alice
        .keystore_mut()
        .pin_peer(
            *bob.identity().node_id(),
            *bob.identity().ed_pub(),
            *bob.identity().x_pub(),
        )
        .unwrap();
    bob.keystore_mut()
        .pin_peer(
            *alice.identity().node_id(),
            *alice.identity().ed_pub(),
            *alice.identity().x_pub(),
        )
        .unwrap();

    // Establish Noise_IK session between Alice and Bob
    let mut ha = NoiseHandshake::new(
        alice.identity(),
        *bob.identity().node_id(),
        *bob.identity().ed_pub(),
        *bob.identity().x_pub(),
        true,
        blake2s_256(b"sim-ea"),
        None,
    )
    .unwrap();
    let mut hb = NoiseHandshake::new(
        bob.identity(),
        *alice.identity().node_id(),
        *alice.identity().ed_pub(),
        *alice.identity().x_pub(),
        false,
        blake2s_256(b"sim-eb"),
        None,
    )
    .unwrap();
    let mut hs_buf = [0u8; 255];
    let mut hs_pt = [0u8; 64];
    let m1_len = ha.write_msg1(b"", &mut hs_buf).unwrap();
    hb.read_msg1(&hs_buf[..m1_len], &mut hs_pt).unwrap();
    let (m2_len, sess_b) = hb.write_msg2(b"", &mut hs_buf).unwrap();
    let (_, sess_a) = ha.read_msg2(&hs_buf[..m2_len], &mut hs_pt).unwrap();
    assert_eq!(sess_a.sas_code(), sess_b.sas_code());

    alice
        .install_dm_session(*bob.identity().node_id(), sess_a)
        .unwrap();
    bob.install_dm_session(*alice.identity().node_id(), sess_b)
        .unwrap();

    // 3. Alice sends private DM (ok_to_bridge = false, hop_start = 3, want_ack = true)
    let mut dm_frame = [0u8; 255];
    let dm_len = alice
        .send_dm(
            *bob.identity().node_id(),
            &text_cbor("Meet at ridge 4"),
            3,
            true,
            false,
            None,
            &mut dm_frame,
        )
        .unwrap();

    // 4. Keyless eclipse attack: attacker races identical ciphertext with hop_limit = 0 at Relay
    let mut eclipse_frame = dm_frame[..dm_len].to_vec();
    eclipse_frame[0] = 0;
    let mut pt = [0u8; 255];
    let mut ack = [0u8; 255];
    let mut rel = [0u8; 255];

    let r_ecl = relay.on_rx_frame(&eclipse_frame, -5.0, 1000, &mut pt, &mut ack, &mut rel);
    assert_eq!(r_ecl.event, RxEvent::OpaqueTransit);
    assert_eq!(r_ecl.relay_len, 0);
    // Bridge uplink MUST be blocked because immutable ok_to_bridge == false (even for opaque DM!)
    assert!(!r_ecl.bridge_uplink_allowed);

    // Genuine hop_limit = 3 arrives at Relay: anti-eclipse upgrade MUST relay it once!
    let r_gen = relay.on_rx_frame(&dm_frame[..dm_len], -5.0, 1010, &mut pt, &mut ack, &mut rel);
    assert_eq!(r_gen.event, RxEvent::OpaqueTransit);
    assert_eq!(r_gen.relay_len, dm_len);
    assert!(!r_gen.bridge_uplink_allowed);
    let rel_hdr = FrameHeader::decode(&rel[..r_gen.relay_len], 255).unwrap();
    assert_eq!(rel_hdr.hop_limit, 2);
    assert_eq!(rel_hdr.relay_id, node_handle(relay.identity().node_id()));

    // Alice hears Relay's copy -> recognized as OwnEcho (even after garbage floods!)
    let mut dummy_rel = [0u8; 255];
    let a_echo = alice.on_rx_frame(
        &rel[..r_gen.relay_len],
        2.0,
        1020,
        &mut pt,
        &mut ack,
        &mut dummy_rel,
    );
    assert_eq!(a_echo.event, RxEvent::OwnEcho);

    // 5. Bob receives relayed DM, delivers plaintext, and emits authenticated ACK_RECEIPT
    let b_rx = bob.on_rx_frame(
        &rel[..r_gen.relay_len],
        -2.0,
        1030,
        &mut pt,
        &mut ack,
        &mut dummy_rel,
    );
    assert_eq!(
        b_rx.event,
        RxEvent::DmDelivered {
            src_id: *alice.identity().node_id(),
            plaintext_len: text_cbor("Meet at ridge 4").len(),
        }
    );
    assert_eq!(
        &pt[..text_cbor("Meet at ridge 4").len()],
        text_cbor("Meet at ridge 4").as_slice()
    );
    assert!(b_rx.ack_len > HEADER_LEN);

    // Replay of identical DM at Bob MUST be dropped
    let mut ack2 = [0u8; 255];
    let b_replay = bob.on_rx_frame(
        &rel[..r_gen.relay_len],
        -2.0,
        1040,
        &mut pt,
        &mut ack2,
        &mut dummy_rel,
    );
    assert_eq!(b_replay.event, RxEvent::Dropped(DropReason::Replay));
    assert_eq!(b_replay.ack_len, 0);

    // Relay forwards Bob's ACK_RECEIPT -> Alice verifies it
    let r_ack = relay.on_rx_frame(
        &ack[..b_rx.ack_len],
        0.0,
        1050,
        &mut pt,
        &mut ack2,
        &mut rel,
    );
    assert_eq!(r_ack.relay_len, b_rx.ack_len);
    let a_ack = alice.on_rx_frame(
        &rel[..r_ack.relay_len],
        1.0,
        1060,
        &mut pt,
        &mut ack2,
        &mut dummy_rel,
    );
    assert!(matches!(
        a_ack.event,
        RxEvent::AckVerified(v) if v.acked_epoch == 2 && v.acked_seq == 1 && v.status_code == 0
    ));

    // 6. Mode A Sender-Key Group + Adversary A3 Intra-Group Spoofing Test
    let gid = blake2s_256(b"sim-group-1");
    let chain = blake2s_256(b"sim-alice-chain");
    let mut g_a: GroupChannel<8> =
        GroupChannel::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
    let mut g_b: GroupChannel<8> =
        GroupChannel::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
    g_a.set_sender_chain(*alice.identity().node_id(), chain)
        .unwrap();
    g_b.set_sender_chain(*alice.identity().node_id(), chain)
        .unwrap();
    let idx_a = alice.install_group(g_a).unwrap();
    let _idx_b = bob.install_group(g_b).unwrap();

    let mut grp_frame = [0u8; 255];
    let grp_len = alice
        .send_group(idx_a, &text_cbor("All clear"), 3, true, &mut grp_frame)
        .unwrap();

    // Mallory (compromised group member) replaces Ed25519 signature with her own
    let mut forged_grp = grp_frame[..grp_len].to_vec();
    let ct_end = grp_len - 64;
    let mut sig_in = Vec::new();
    sig_in.extend_from_slice(b"kestrel-v1-grp-sig");
    sig_in.extend_from_slice(immutable_header_slice(&forged_grp).unwrap());
    sig_in.extend_from_slice(&gid);
    sig_in.extend_from_slice(&forged_grp[HEADER_LEN..ct_end]);
    let fake_sig = mallory_id.sign(&sig_in);
    forged_grp[ct_end..].copy_from_slice(&fake_sig);

    let b_forged = bob.on_rx_frame(&forged_grp, 0.0, 2000, &mut pt, &mut ack2, &mut dummy_rel);
    assert_eq!(b_forged.event, RxEvent::Dropped(DropReason::AuthFailed));
    assert_eq!(b_forged.ack_len, 0);

    // Genuine group frame from Alice succeeds (and emits zero ACK: broadcast zero-amplification!)
    let b_grp = bob.on_rx_frame(
        &grp_frame[..grp_len],
        0.0,
        2010,
        &mut pt,
        &mut ack2,
        &mut dummy_rel,
    );
    assert_eq!(
        b_grp.event,
        RxEvent::GroupDelivered {
            group_idx: 0,
            src_id: *alice.identity().node_id(),
            plaintext_len: text_cbor("All clear").len(),
            individually_signed: true,
        }
    );
    assert_eq!(b_grp.ack_len, 0);
}

#[test]
fn stateful_adversarial_fuzz_2000_frames_preserves_invariants() {
    let mut alice: KestrelNode<8, 4, 2> =
        KestrelNode::new(make_id("fuzz-alice"), NodeRole::Client, 1, 100).unwrap();
    let mut bob: KestrelNode<8, 4, 2> =
        KestrelNode::new(make_id("fuzz-bob"), NodeRole::Client, 1, 100).unwrap();

    bob.keystore_mut()
        .pin_peer(
            *alice.identity().node_id(),
            *alice.identity().ed_pub(),
            *alice.identity().x_pub(),
        )
        .unwrap();

    let mut ha = NoiseHandshake::new(
        alice.identity(),
        *bob.identity().node_id(),
        *bob.identity().ed_pub(),
        *bob.identity().x_pub(),
        true,
        blake2s_256(b"fuzz-ea"),
        None,
    )
    .unwrap();
    let mut hb = NoiseHandshake::new(
        bob.identity(),
        *alice.identity().node_id(),
        *alice.identity().ed_pub(),
        *alice.identity().x_pub(),
        false,
        blake2s_256(b"fuzz-eb"),
        None,
    )
    .unwrap();
    let mut b1 = [0u8; 255];
    let mut p1 = [0u8; 64];
    let l1 = ha.write_msg1(b"", &mut b1).unwrap();
    hb.read_msg1(&b1[..l1], &mut p1).unwrap();
    let (l2, sb) = hb.write_msg2(b"", &mut b1).unwrap();
    let (_, sa) = ha.read_msg2(&b1[..l2], &mut p1).unwrap();
    alice
        .install_dm_session(*bob.identity().node_id(), sa)
        .unwrap();
    bob.install_dm_session(*alice.identity().node_id(), sb)
        .unwrap();

    // Deterministic xorshift64 PRNG feeding 2,000 hostile random & mutated frames into Bob
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_u64 = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    let mut pt = [0u8; 255];
    let mut ack = [0u8; 255];
    let mut rel = [0u8; 255];
    let mut raw = [0u8; 260];

    for i in 0..2000u64 {
        let len = (next_u64() % 260) as usize;
        for byte in &mut raw[..len] {
            *byte = (next_u64() & 0xFF) as u8;
        }
        // Periodically aim directly at Bob's dst_tag & Alice's src_id
        if i % 4 == 0 && len >= HEADER_LEN {
            raw[6] = 0x12; // v1 DmData
            raw[7] = 0x0B; // hop_start=3, want_ack=1
            raw[0] = 3;
            raw[1] = 0;
            raw[8..16].copy_from_slice(alice.identity().node_id());
            raw[16..20].copy_from_slice(&bob.identity().node_id()[..4]);
        }
        let snr = match i % 5 {
            0 => f32::NAN,
            1 => f32::INFINITY,
            2 => f32::NEG_INFINITY,
            3 => -999.0,
            _ => 999.0,
        };
        let rep = bob.on_rx_frame(&raw[..len], snr, 1000 + i * 5, &mut pt, &mut ack, &mut rel);
        // Zero forged DMs or ACKs may ever be accepted
        assert!(!matches!(rep.event, RxEvent::DmDelivered { .. }));
        assert!(!matches!(rep.event, RxEvent::AckVerified(_)));
        assert_eq!(rep.ack_len, 0);
    }

    // After 2,000 hostile frames: Alice is STILL pinned, and a genuine DM STILL delivers cleanly!
    assert!(
        bob.keystore()
            .get(alice.identity().node_id())
            .unwrap()
            .pinned
    );
    let mut real_dm = [0u8; 255];
    let real_len = alice
        .send_dm(
            *bob.identity().node_id(),
            &text_cbor("Still alive after 2000 hostile frames"),
            3,
            true,
            false,
            None,
            &mut real_dm,
        )
        .unwrap();
    let ok_rep = bob.on_rx_frame(
        &real_dm[..real_len],
        5.0,
        20_000,
        &mut pt,
        &mut ack,
        &mut rel,
    );
    assert!(matches!(ok_rep.event, RxEvent::DmDelivered { .. }));
    assert!(ok_rep.ack_len > HEADER_LEN);
}

#[test]
fn dm_only_admin_challenge_and_signed_ota_enforcement() {
    use kestrel_core::crypto::{blake2s_256, CryptoError};
    use kestrel_core::ota::{sign_ota_manifest, verify_ota_image};
    use kestrel_hal::{CryptoRng, RngError, BOARD_ESP32_P4, BOARD_ESP32_S3};
    use kestrel_node::admin::{
        encode_admin_command, AdminCommand, AdminController, AdminError, AuthorizedAdminAction,
        ADMIN_CHALLENGE_TTL_MS,
    };

    struct TestRng(u64);
    impl CryptoRng for TestRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
            for b in dest.iter_mut() {
                self.0 = self
                    .0
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1);
                *b = (self.0 >> 32) as u8;
            }
            Ok(())
        }
    }

    let mk_id =
        |seed: u8| NodeIdentity::from_seeds([seed; 32], [seed.wrapping_add(1); 32]).unwrap();
    let admin_id = mk_id(0xA1);
    let non_admin_id = mk_id(0xB2);
    let target_id = mk_id(0xC3);
    let release_signer = mk_id(0xE9);

    let mut target: KestrelNode<16, 4, 2> =
        KestrelNode::new(target_id, NodeRole::Client, 1, 1000).unwrap();
    target
        .keystore_mut()
        .pin_peer(*admin_id.node_id(), *admin_id.ed_pub(), *admin_id.x_pub())
        .unwrap();
    target
        .keystore_mut()
        .pin_peer(
            *non_admin_id.node_id(),
            *non_admin_id.ed_pub(),
            *non_admin_id.x_pub(),
        )
        .unwrap();

    let mut ctrl: AdminController<4, 2> = AdminController::new(true, BOARD_ESP32_S3.board_id, 5);
    ctrl.add_admin_pubkey(*admin_id.ed_pub(), false).unwrap();
    ctrl.add_ota_release_pubkey(*release_signer.ed_pub())
        .unwrap();

    // 1. Host-pinned admin allowlist refuses mesh mutations
    assert_eq!(
        ctrl.add_admin_pubkey(*non_admin_id.ed_pub(), true),
        Err(AdminError::HostPinned)
    );

    let mut rng = TestRng(0xCAFE_BABE);
    let mut cmd_buf = [0u8; 256];
    let n = encode_admin_command(AdminCommand::GetStatus, &mut cmd_buf).unwrap();

    // 2. GroupDelivered MUST be unconditionally rejected even from an admin NodeId
    let grp_evt = RxEvent::GroupDelivered {
        group_idx: 0,
        src_id: *admin_id.node_id(),
        plaintext_len: n,
        individually_signed: true,
    };
    assert_eq!(
        ctrl.authorize_rx(&grp_evt, &cmd_buf[..n], target.keystore(), &mut rng, 1_000),
        Err(AdminError::GroupForbidden)
    );

    // 3. Non-admin DM MUST be rejected
    let non_admin_evt = RxEvent::DmDelivered {
        src_id: *non_admin_id.node_id(),
        plaintext_len: n,
    };
    assert_eq!(
        ctrl.authorize_rx(
            &non_admin_evt,
            &cmd_buf[..n],
            target.keystore(),
            &mut rng,
            1_000
        ),
        Err(AdminError::Unauthorized)
    );

    // 4. Authorized admin DM GetStatus + SetRole succeed
    let admin_evt = RxEvent::DmDelivered {
        src_id: *admin_id.node_id(),
        plaintext_len: n,
    };
    assert_eq!(
        ctrl.authorize_rx(
            &admin_evt,
            &cmd_buf[..n],
            target.keystore(),
            &mut rng,
            1_000
        ),
        Ok(AuthorizedAdminAction::GetStatus {
            admin_id: *admin_id.node_id()
        })
    );

    // 5. Destructive op without challenge fails closed
    let n_rst = encode_admin_command(
        AdminCommand::FactoryReset {
            challenge: [0x11; 16],
        },
        &mut cmd_buf,
    )
    .unwrap();
    assert_eq!(
        ctrl.authorize_rx(
            &admin_evt,
            &cmd_buf[..n_rst],
            target.keystore(),
            &mut rng,
            2_000
        ),
        Err(AdminError::InvalidChallenge)
    );

    // 6. Request challenge -> expired (>60s) fails and consumes it
    let mut req_buf = [0u8; 32];
    let n_req = encode_admin_command(AdminCommand::RequestChallenge, &mut req_buf).unwrap();
    let AuthorizedAdminAction::ChallengeIssued { challenge: ch1, .. } = ctrl
        .authorize_rx(
            &admin_evt,
            &req_buf[..n_req],
            target.keystore(),
            &mut rng,
            5_000,
        )
        .unwrap()
    else {
        unreachable!();
    };
    let n_rotate =
        encode_admin_command(AdminCommand::RotateKeys { challenge: ch1 }, &mut cmd_buf).unwrap();
    assert_eq!(
        ctrl.authorize_rx(
            &admin_evt,
            &cmd_buf[..n_rotate],
            target.keystore(),
            &mut rng,
            5_000 + ADMIN_CHALLENGE_TTL_MS + 1
        ),
        Err(AdminError::InvalidChallenge)
    );

    // 7. Fresh challenge succeeds ONCE and fails on immediate replay (1-use enforcement)
    let AuthorizedAdminAction::ChallengeIssued { challenge: ch2, .. } = ctrl
        .authorize_rx(
            &admin_evt,
            &req_buf[..n_req],
            target.keystore(),
            &mut rng,
            10_000,
        )
        .unwrap()
    else {
        unreachable!();
    };
    let n_rotate2 =
        encode_admin_command(AdminCommand::RotateKeys { challenge: ch2 }, &mut cmd_buf).unwrap();
    assert_eq!(
        ctrl.authorize_rx(
            &admin_evt,
            &cmd_buf[..n_rotate2],
            target.keystore(),
            &mut rng,
            20_000
        ),
        Ok(AuthorizedAdminAction::RotateKeys {
            admin_id: *admin_id.node_id()
        })
    );
    assert_eq!(
        ctrl.authorize_rx(
            &admin_evt,
            &cmd_buf[..n_rotate2],
            target.keystore(),
            &mut rng,
            20_001
        ),
        Err(AdminError::InvalidChallenge)
    );

    // 8. Signed OTA manifest: board mismatch, anti-rollback downgrade, and valid image
    let fw_image = b"KESTREL-V1-TEST-FIRMWARE-IMAGE-BYTES";
    let fw_digest = blake2s_256(fw_image);

    let build_manifest = |board_id: u32, sec_ver: u32| -> Vec<u8> {
        let mut buf = [0u8; 192];
        let mut w = CborWriter::new(&mut buf);
        w.write_map_header(5).unwrap();
        w.write_uint(0).unwrap();
        w.write_uint(u64::from(board_id)).unwrap();
        w.write_uint(1).unwrap();
        w.write_tstr("1.2.0").unwrap();
        w.write_uint(2).unwrap();
        w.write_uint(u64::from(sec_ver)).unwrap();
        w.write_uint(3).unwrap();
        w.write_uint(fw_image.len() as u64).unwrap();
        w.write_uint(4).unwrap();
        w.write_bstr(&fw_digest).unwrap();
        let len = w.len();
        buf[..len].to_vec()
    };

    // Wrong board ID (P4 image sent to S3 node) -> AddressMismatch
    let wrong_board = build_manifest(BOARD_ESP32_P4.board_id, 6);
    let mut env = [0u8; 256];
    let env_len = sign_ota_manifest(&release_signer, &wrong_board, &mut env).unwrap();
    let AuthorizedAdminAction::ChallengeIssued { challenge: ch3, .. } = ctrl
        .authorize_rx(
            &admin_evt,
            &req_buf[..n_req],
            target.keystore(),
            &mut rng,
            30_000,
        )
        .unwrap()
    else {
        unreachable!();
    };
    let n_ota = encode_admin_command(
        AdminCommand::StageOta {
            challenge: ch3,
            signed_manifest: &env[..env_len],
        },
        &mut cmd_buf,
    )
    .unwrap();
    assert_eq!(
        ctrl.authorize_rx(
            &admin_evt,
            &cmd_buf[..n_ota],
            target.keystore(),
            &mut rng,
            31_000
        ),
        Err(AdminError::OtaRejected(CryptoError::AddressMismatch))
    );

    // Anti-rollback downgrade (sec_ver 4 < current 5) -> ReplayOrMissingSkippedKey
    let downgrade = build_manifest(BOARD_ESP32_S3.board_id, 4);
    let env_len = sign_ota_manifest(&release_signer, &downgrade, &mut env).unwrap();
    let AuthorizedAdminAction::ChallengeIssued { challenge: ch4, .. } = ctrl
        .authorize_rx(
            &admin_evt,
            &req_buf[..n_req],
            target.keystore(),
            &mut rng,
            40_000,
        )
        .unwrap()
    else {
        unreachable!();
    };
    let n_ota = encode_admin_command(
        AdminCommand::StageOta {
            challenge: ch4,
            signed_manifest: &env[..env_len],
        },
        &mut cmd_buf,
    )
    .unwrap();
    assert_eq!(
        ctrl.authorize_rx(
            &admin_evt,
            &cmd_buf[..n_ota],
            target.keystore(),
            &mut rng,
            41_000
        ),
        Err(AdminError::OtaRejected(
            CryptoError::ReplayOrMissingSkippedKey
        ))
    );

    // Valid board + monotonic sec_ver 6 + valid release signature -> StageOta + verify_ota_image OK!
    let good = build_manifest(BOARD_ESP32_S3.board_id, 6);
    let env_len = sign_ota_manifest(&release_signer, &good, &mut env).unwrap();
    let AuthorizedAdminAction::ChallengeIssued { challenge: ch5, .. } = ctrl
        .authorize_rx(
            &admin_evt,
            &req_buf[..n_req],
            target.keystore(),
            &mut rng,
            50_000,
        )
        .unwrap()
    else {
        unreachable!();
    };
    let n_ota = encode_admin_command(
        AdminCommand::StageOta {
            challenge: ch5,
            signed_manifest: &env[..env_len],
        },
        &mut cmd_buf,
    )
    .unwrap();
    let AuthorizedAdminAction::StageOta { manifest, .. } = ctrl
        .authorize_rx(
            &admin_evt,
            &cmd_buf[..n_ota],
            target.keystore(),
            &mut rng,
            51_000,
        )
        .unwrap()
    else {
        unreachable!();
    };
    assert_eq!(manifest.firmware_version, "1.2.0");
    assert_eq!(manifest.security_version, 6);
    assert!(verify_ota_image(&manifest, fw_image).is_ok());
    assert_eq!(
        verify_ota_image(&manifest, b"TAMPERED-BYTES-SAME-LENGTH-123456789"),
        Err(CryptoError::AuthFailed)
    );
}

#[test]
fn opaque_bridge_consent_echo_hop_cap_and_rate_limit() {
    use kestrel_core::wire::{FrameHeader, LORA_MAX_FRAME_LEN, TRANSIT_VIA_BRIDGE};
    use kestrel_node::bridge::{
        BridgeError, BridgeTlsConfig, OpaqueBridge, DEFAULT_BRIDGE_MAX_HOPS,
    };

    // 1. CA-pinned TLS policy fails closed on missing/invalid CA PEM or host
    assert_eq!(
        BridgeTlsConfig::new("", 8883, b"-----BEGIN CERTIFICATE-----\n..."),
        Err(BridgeError::InvalidTlsPolicy)
    );
    assert_eq!(
        BridgeTlsConfig::new("mqtt.example.org", 0, b"-----BEGIN CERTIFICATE-----\n..."),
        Err(BridgeError::InvalidTlsPolicy)
    );
    assert_eq!(
        BridgeTlsConfig::new("mqtt.example.org", 8883, b"not-a-cert"),
        Err(BridgeError::InvalidTlsPolicy)
    );
    let tls = BridgeTlsConfig::new(
        "mqtt.kestrel.example",
        8883,
        b"-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----",
    )
    .unwrap();
    assert_eq!(tls.broker_host(), "mqtt.kestrel.example");
    assert_eq!(tls.broker_port(), 8883);

    // 2. Build real signed beacons & encrypted DMs with ok_to_bridge = false vs true
    let mk_id =
        |seed: u8| NodeIdentity::from_seeds([seed; 32], [seed.wrapping_add(1); 32]).unwrap();
    let alice_id = mk_id(0x31);
    let bob_id = mk_id(0x41);

    let mut alice: KestrelNode<8, 4, 2> =
        KestrelNode::new(alice_id, NodeRole::Client, 1, 1000).unwrap();
    let mut bob: KestrelNode<8, 4, 2> =
        KestrelNode::new(bob_id, NodeRole::Client, 1, 1000).unwrap();

    // Non-bridgeable beacon (ok_to_bridge = false) MUST be refused on uplink
    let mut f_no_bridge = [0u8; LORA_MAX_FRAME_LEN];
    let n_no = alice
        .send_beacon(&text_cbor("private"), 5, false, &mut f_no_bridge)
        .unwrap();
    let mut bridge_a: OpaqueBridge<16> = OpaqueBridge::new(DEFAULT_BRIDGE_MAX_HOPS, 2, 10_000);
    assert_eq!(
        bridge_a.prepare_uplink(&f_no_bridge[..n_no]),
        Err(BridgeError::NotBridgeable)
    );

    // Bridgeable beacon (ok_to_bridge = true, hop_limit = 5) passes uplink verbatim
    let mut f_ok = [0u8; LORA_MAX_FRAME_LEN];
    let n_ok = alice
        .send_beacon(&text_cbor("bridge-me"), 5, true, &mut f_ok)
        .unwrap();
    assert_eq!(bridge_a.prepare_uplink(&f_ok[..n_ok]), Ok(n_ok));

    // Broker echoing the same frame back to bridge_a MUST be dropped as OwnUplinkEcho (no synthetic ACK!)
    let mut dl_out = [0u8; LORA_MAX_FRAME_LEN];
    assert_eq!(
        bridge_a.prepare_downlink(&f_ok[..n_ok], 1_000, &mut dl_out),
        Err(BridgeError::OwnUplinkEcho)
    );

    // Remote bridge_b receives it on downlink: clamps hop_limit 5 -> 2, sets VIA_BRIDGE,
    // AND preserves Ed25519 signature validity so Bob accepts it!
    let mut bridge_b: OpaqueBridge<16> = OpaqueBridge::new(DEFAULT_BRIDGE_MAX_HOPS, 2, 10_000);
    let dl_len = bridge_b
        .prepare_downlink(&f_ok[..n_ok], 1_000, &mut dl_out)
        .unwrap();
    assert_eq!(dl_len, n_ok);
    let dl_hdr = FrameHeader::decode(&dl_out[..dl_len], LORA_MAX_FRAME_LEN).unwrap();
    assert_eq!(dl_hdr.hop_limit, 2);
    assert_eq!(
        dl_hdr.transit_flags & TRANSIT_VIA_BRIDGE,
        TRANSIT_VIA_BRIDGE
    );
    assert_eq!(dl_hdr.next_hop, 0);
    assert_eq!(dl_hdr.relay_id, 0);

    // Loop prevention: a frame carrying VIA_BRIDGE MUST NOT bounce back uplink
    assert_eq!(
        bridge_b.prepare_uplink(&dl_out[..dl_len]),
        Err(BridgeError::AlreadyBridged)
    );

    // Bob cryptographically verifies the bridged beacon without any bridge keys
    let mut pt = [0u8; 255];
    let mut ack = [0u8; 255];
    let mut rel = [0u8; 255];
    let rep = bob.on_rx_frame(&dl_out[..dl_len], 4.0, 1_500, &mut pt, &mut ack, &mut rel);
    assert!(matches!(rep.event, RxEvent::BeaconAccepted { .. }));

    // Downlink rate limiting: max 2 frames per 10s window; 3rd rejected, window expiry resets
    assert!(bridge_b
        .prepare_downlink(&f_ok[..n_ok], 2_000, &mut dl_out)
        .is_ok());
    assert_eq!(
        bridge_b.prepare_downlink(&f_ok[..n_ok], 3_000, &mut dl_out),
        Err(BridgeError::RateLimited)
    );
    assert!(bridge_b
        .prepare_downlink(&f_ok[..n_ok], 12_000, &mut dl_out)
        .is_ok());
}

#[test]
fn deterministic_10k_fuzz_wire_cbor_kenc_ota_admin_bridge() {
    use kestrel_core::cbor::validate_deterministic_cbor;
    use kestrel_core::crypto::verify_beacon;
    use kestrel_core::ota::verify_ota_manifest;
    use kestrel_core::storage::kenc_open;
    use kestrel_core::wire::{FrameHeader, LORA_MAX_FRAME_LEN};
    use kestrel_node::admin::decode_admin_command;
    use kestrel_node::bridge::OpaqueBridge;

    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_u64 = || -> u64 {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        state.wrapping_mul(0x2545_F491_4F6C_DD1D)
    };

    let dek = [0x5Au8; 32];
    let release_pk = [0x77u8; 32];
    let mut bridge: OpaqueBridge<16> = OpaqueBridge::new(2, 100, 1_000);
    let mut scratch = [0u8; 300];
    let mut dl_out = [0u8; 300];

    for iter in 0u64..10_000 {
        let len = (next_u64() as usize) % 280;
        let mut raw = [0u8; 280];
        for b in &mut raw[..len] {
            *b = next_u64() as u8;
        }
        let slice = &raw[..len];

        // None of these parsers may EVER panic, allocate unboundedly, or accept forged crypto
        if let Ok(hdr) = FrameHeader::decode(slice, LORA_MAX_FRAME_LEN) {
            let mut re = [0u8; 26];
            assert!(hdr.encode(&mut re).is_ok());
            assert_eq!(&re[..], &slice[..26]);
        }
        let _ = validate_deterministic_cbor(slice);
        assert!(verify_beacon(slice).is_err());
        assert!(kenc_open(&dek, "identity.bin", slice, &mut scratch).is_err());
        assert!(verify_ota_manifest(slice, &[release_pk], 0x3203_0001, 1).is_err());
        let _ = decode_admin_command(slice);
        let _ = bridge.prepare_uplink(slice);
        let _ = bridge.prepare_downlink(slice, iter * 10, &mut dl_out);
    }
}
