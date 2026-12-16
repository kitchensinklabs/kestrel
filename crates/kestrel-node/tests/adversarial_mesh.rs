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

const T0: u64 = 600_000;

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
        .send_dm_directed(
            *bob.identity().node_id(),
            &text_cbor("Meet at ridge 4"),
            3,
            true,
            false,
            None,
            1_000,
            false,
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
    g_a.allow_member(*alice.identity().node_id()).unwrap();
    g_b.allow_member(*alice.identity().node_id()).unwrap();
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
        .send_dm_directed(
            *bob.identity().node_id(),
            &text_cbor("Still alive after 2000 hostile frames"),
            3,
            true,
            false,
            None,
            20_000,
            false,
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

#[test]
#[allow(clippy::similar_names)]
fn phase10_sender_key_dist_next_hop_rate_limit_and_persisted_replay() {
    use kestrel_core::noise::DmSession;
    use kestrel_core::wire::TRANSIT_FALLBACK_FLOOD;

    fn pair_dm(
        init_id: &NodeIdentity,
        resp_id: &NodeIdentity,
        init_eph: [u8; 32],
        resp_eph: [u8; 32],
    ) -> (DmSession, DmSession) {
        let mut hs_i = NoiseHandshake::new(
            init_id,
            *resp_id.node_id(),
            *resp_id.ed_pub(),
            *resp_id.x_pub(),
            true,
            init_eph,
            None,
        )
        .unwrap();
        let mut hs_r = NoiseHandshake::new(
            resp_id,
            *init_id.node_id(),
            *init_id.ed_pub(),
            *init_id.x_pub(),
            false,
            resp_eph,
            None,
        )
        .unwrap();
        let mut m1 = [0u8; 160];
        let mut m2 = [0u8; 160];
        let mut pt = [0u8; 64];
        let m1_len = hs_i.write_msg1(&[], &mut m1).unwrap();
        hs_r.read_msg1(&m1[..m1_len], &mut pt).unwrap();
        let (m2_len, s_resp) = hs_r.write_msg2(&[], &mut m2).unwrap();
        let (_, s_init) = hs_i.read_msg2(&m2[..m2_len], &mut pt).unwrap();
        (s_init, s_resp)
    }

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let replay_dir = std::env::temp_dir().join(format!("kestrel_phase10_replay_{stamp}"));
    let _ = std::fs::remove_dir_all(&replay_dir);
    let mut store_bob = KencFileStorage::open(&replay_dir, [0x88; 32]).unwrap();

    let alice_id = NodeIdentity::from_seeds([0xA1; 32], [0xA2; 32]).unwrap();
    let bob_id = NodeIdentity::from_seeds([0xB1; 32], [0xB2; 32]).unwrap();
    let carol_id = NodeIdentity::from_seeds([0xC1; 32], [0xC2; 32]).unwrap();
    let relay_id = NodeIdentity::from_seeds([0xD1; 32], [0xD2; 32]).unwrap();
    let alt_relay_id = NodeIdentity::from_seeds([0xE1; 32], [0xE2; 32]).unwrap();

    let mut alice = KestrelNode::<16, 8, 2>::new(alice_id, NodeRole::Client, 1, 1000).unwrap();
    let mut bob =
        KestrelNode::<16, 8, 2>::boot_with_storage(bob_id, NodeRole::Client, 1000, &mut store_bob)
            .unwrap();
    let mut carol = KestrelNode::<16, 8, 2>::new(carol_id, NodeRole::Client, 1, 1000).unwrap();
    let mut relay =
        KestrelNode::<16, 8, 2>::new(relay_id, NodeRole::RouterBackbone, 1, 1000).unwrap();
    let mut alt_relay =
        KestrelNode::<16, 8, 2>::new(alt_relay_id, NodeRole::RouterBackbone, 1, 1000).unwrap();

    // Exchange beacons so Alice, Bob, and Carol trust each other's Ed25519 keys
    let mut frame = [0u8; 255];
    let mut pt = [0u8; 255];
    let mut ack = [0u8; 255];
    let mut rly = [0u8; 255];
    let nb = alice.send_beacon(&[], 3, false, &mut frame).unwrap();
    let _ = bob.on_rx_frame(&frame[..nb], 8.0, 100, &mut pt, &mut ack, &mut rly);
    let _ = carol.on_rx_frame(&frame[..nb], 8.0, 100, &mut pt, &mut ack, &mut rly);

    // Pair Alice <-> Bob and Alice <-> Carol over Noise_IK
    let (s_ab, s_ba) = pair_dm(alice.identity(), bob.identity(), [0x11; 32], [0x22; 32]);
    let (s_ac, s_ca) = pair_dm(alice.identity(), carol.identity(), [0x33; 32], [0x44; 32]);
    alice
        .install_dm_session(*bob.identity().node_id(), s_ab)
        .unwrap();
    bob.install_dm_session(*alice.identity().node_id(), s_ba)
        .unwrap();
    alice
        .install_dm_session(*carol.identity().node_id(), s_ac)
        .unwrap();
    carol
        .install_dm_session(*alice.identity().node_id(), s_ca)
        .unwrap();

    // Install Mode A group on all three nodes WITHOUT pre-sharing Alice's sender chain key
    let gid = [0x99; 32];
    let mut ga: GroupChannel<16> =
        GroupChannel::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
    ga.allow_member(*alice.identity().node_id()).unwrap();
    ga.set_sender_chain(*alice.identity().node_id(), [0x51; 32])
        .unwrap();
    alice.install_group(ga).unwrap();
    let mut gb: GroupChannel<16> =
        GroupChannel::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
    gb.allow_member(*alice.identity().node_id()).unwrap();
    bob.install_group(gb).unwrap();
    let mut gc: GroupChannel<16> =
        GroupChannel::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
    gc.allow_member(*alice.identity().node_id()).unwrap();
    carol.install_group(gc).unwrap();

    // Relay announces itself as a verified 1-hop neighbor to Alice (RFC-0004 §2.3 NeighborTable;
    // Draft 3.1 graduation requires a second hop-0 beacon >= 570 s later).
    let r_bcn_len = relay.send_beacon(&[], 0, false, &mut frame).unwrap();
    let a_rb = alice.on_rx_frame(&frame[..r_bcn_len], 6.0, 990, &mut pt, &mut ack, &mut rly);
    assert!(matches!(a_rb.event, RxEvent::BeaconAccepted { .. }));
    let r_bcn_len2 = relay.send_beacon(&[], 0, false, &mut frame).unwrap();
    let a_rb2 = alice.on_rx_frame(
        &frame[..r_bcn_len2],
        6.0,
        T0 + 990,
        &mut pt,
        &mut ack,
        &mut rly,
    );
    assert!(matches!(a_rb2.event, RxEvent::BeaconAccepted { .. }));

    // 1. Alice distributes Mode A SenderKeyDist over authenticated DM (relayed via `relay`) to Bob & Carol
    let skd_b_len = alice
        .build_sender_key_dist_dm(
            0,
            *bob.identity().node_id(),
            3,
            true,
            false,
            T0 + 1_000,
            &mut frame,
        )
        .unwrap();
    let r_rep = relay.on_rx_frame(
        &frame[..skd_b_len],
        5.0,
        T0 + 1_010,
        &mut pt,
        &mut ack,
        &mut rly,
    );
    assert!(r_rep.relay_len > 0);
    let mut rly_copy = [0u8; 255];
    rly_copy[..r_rep.relay_len].copy_from_slice(&rly[..r_rep.relay_len]);

    let b_rep = bob.on_rx_frame(
        &rly_copy[..r_rep.relay_len],
        5.0,
        T0 + 1_020,
        &mut pt,
        &mut ack,
        &mut rly,
    );
    assert_eq!(
        b_rep.event,
        RxEvent::SenderKeyInstalled {
            group_idx: 0,
            src_id: *alice.identity().node_id(),
            sender_epoch: 1,
        }
    );
    assert!(b_rep.ack_len > 0);

    // Relay forwards Bob's authenticated ACK_RECEIPT back to Alice -> Alice learns NextHopTable!
    let mut ack_copy = [0u8; 255];
    ack_copy[..b_rep.ack_len].copy_from_slice(&ack[..b_rep.ack_len]);
    let r_ack = relay.on_rx_frame(
        &ack_copy[..b_rep.ack_len],
        5.0,
        T0 + 1_030,
        &mut pt,
        &mut ack,
        &mut rly,
    );
    assert!(r_ack.relay_len > 0);
    rly_copy[..r_ack.relay_len].copy_from_slice(&rly[..r_ack.relay_len]);
    let a_ack = alice.on_rx_frame(
        &rly_copy[..r_ack.relay_len],
        5.0,
        T0 + 1_040,
        &mut pt,
        &mut ack,
        &mut rly,
    );
    assert!(matches!(a_ack.event, RxEvent::AckVerified(_)));
    let relay_handle = node_handle(relay.identity().node_id());
    assert_eq!(
        alice.next_hop_for(*bob.identity().node_id(), T0 + 1_050),
        Some(relay_handle)
    );

    // Also distribute initial sender key to Carol
    let skd_c_len = alice
        .build_sender_key_dist_dm(
            0,
            *carol.identity().node_id(),
            3,
            false,
            false,
            T0 + 1_060,
            &mut frame,
        )
        .unwrap();
    let c_rep = carol.on_rx_frame(
        &frame[..skd_c_len],
        5.0,
        T0 + 1_070,
        &mut pt,
        &mut ack,
        &mut rly,
    );
    assert!(matches!(c_rep.event, RxEvent::SenderKeyInstalled { .. }));

    // Both Bob and Carol decrypt Alice's Mode A GroupData
    let text1 = text_cbor("before-revoke");
    let g1_len = alice.send_group(0, &text1, 3, false, &mut frame).unwrap();
    let bg1 = bob.on_rx_frame(
        &frame[..g1_len],
        6.0,
        T0 + 1_100,
        &mut pt,
        &mut ack,
        &mut rly,
    );
    assert!(matches!(
        bg1.event,
        RxEvent::GroupDelivered {
            individually_signed: true,
            ..
        }
    ));
    let cg1 = carol.on_rx_frame(
        &frame[..g1_len],
        6.0,
        T0 + 1_100,
        &mut pt,
        &mut ack,
        &mut rly,
    );
    assert!(matches!(
        cg1.event,
        RxEvent::GroupDelivered {
            individually_signed: true,
            ..
        }
    ));

    // 2. Member revocation: Alice rotates sender chain key & distributes ONLY to Bob (NOT Carol)
    alice.rotate_own_sender_key(0, [0x77; 32]).unwrap();
    let skd_b2 = alice
        .build_sender_key_dist_dm(
            0,
            *bob.identity().node_id(),
            3,
            false,
            false,
            T0 + 1_200,
            &mut frame,
        )
        .unwrap();
    // Verify Alice's DM used the ACK-learned directed next_hop!
    let skd_hdr = FrameHeader::decode(&frame[..skd_b2], 255).unwrap();
    assert_eq!(skd_hdr.next_hop, relay_handle);
    // Unrelated alt_relay MUST NOT flood a frame directed to `relay_handle`!
    let r2_drop = alt_relay.on_rx_frame(
        &frame[..skd_b2],
        5.0,
        T0 + 1_205,
        &mut pt,
        &mut ack,
        &mut rly,
    );
    assert_eq!(r2_drop.relay_len, 0);

    let b_skd2 = bob.on_rx_frame(
        &frame[..skd_b2],
        6.0,
        T0 + 1_210,
        &mut pt,
        &mut ack,
        &mut rly,
    );
    assert!(matches!(b_skd2.event, RxEvent::SenderKeyInstalled { .. }));

    // Alice sends post-revocation Mode A group message -> Bob decrypts, revoked Carol FAILS!
    let text2 = text_cbor("post-revoke");
    let g2_len = alice.send_group(0, &text2, 3, false, &mut frame).unwrap();
    let bg2 = bob.on_rx_frame(
        &frame[..g2_len],
        6.0,
        T0 + 1_220,
        &mut pt,
        &mut ack,
        &mut rly,
    );
    assert!(matches!(
        bg2.event,
        RxEvent::GroupDelivered {
            individually_signed: true,
            ..
        }
    ));
    // Revoked Carol cannot decrypt (lacks post-rekey chain), and per KA-03 treats the
    // Ed25519-valid unverifiable frame as OpaqueTransit rather than black-holing relays.
    let cg2 = carol.on_rx_frame(
        &frame[..g2_len],
        6.0,
        T0 + 1_220,
        &mut pt,
        &mut ack,
        &mut rly,
    );
    assert_eq!(cg2.event, RxEvent::OpaqueTransit);

    // 3. 2-failure directed route fallback sets TRANSIT_FALLBACK_FLOOD so alt_relay forwards
    assert!(!alice.record_directed_failure(*bob.identity().node_id()));
    assert!(alice.record_directed_failure(*bob.identity().node_id()));
    assert_eq!(
        alice.next_hop_for(*bob.identity().node_id(), T0 + 1_250),
        None
    );
    let fb_len = alice
        .send_dm_directed(
            *bob.identity().node_id(),
            &text_cbor("fallback-flood"),
            3,
            false,
            false,
            None,
            T0 + 1_260,
            true,
            &mut frame,
        )
        .unwrap();
    let fb_hdr = FrameHeader::decode(&frame[..fb_len], 255).unwrap();
    assert_eq!(fb_hdr.next_hop, 0);
    assert_ne!(fb_hdr.transit_flags & TRANSIT_FALLBACK_FLOOD, 0);
    let r2_fwd = alt_relay.on_rx_frame(
        &frame[..fb_len],
        5.0,
        T0 + 1_270,
        &mut pt,
        &mut ack,
        &mut rly,
    );
    assert!(r2_fwd.relay_len > 0);

    // 4. Opaque relay per-source rate limit caps flooding source at 4 frames / 10s
    let mut flood_ok = 0usize;
    for s in 1u32..=6 {
        let m = text_cbor("flood");
        let n = alice.send_group(0, &m, 3, false, &mut frame).unwrap();
        let rep = alt_relay.on_rx_frame(
            &frame[..n],
            5.0,
            T0 + 2_000 + u64::from(s) * 10,
            &mut pt,
            &mut ack,
            &mut rly,
        );
        if rep.relay_len > 0 {
            flood_ok += 1;
        }
    }
    // alt_relay already forwarded 1 frame from Alice at t=T0+1270, so only 3 more fit in the 10s window (4 total)
    assert_eq!(flood_ok, 3);

    // 5. Persisted AuthReplayTable in KENC v1 rejects pre-reboot replays after Bob reboots!
    bob.save_replay_table(&mut store_bob).unwrap();
    let bob_id_reboot = NodeIdentity::from_seeds([0xB1; 32], [0xB2; 32]).unwrap();
    let mut bob_rebooted = KestrelNode::<16, 8, 2>::boot_with_storage(
        bob_id_reboot,
        NodeRole::Client,
        1000,
        &mut store_bob,
    )
    .unwrap();
    assert_eq!(bob_rebooted.epoch(), 2);
    // Replaying Alice's pre-reboot beacon (epoch=1, seq=1) after Bob rebooted MUST be dropped as Replay!
    let mut old_beacon = [0u8; 255];
    let ob_len = alice
        .identity()
        .build_beacon(1, 1, &[], 3, false, &mut old_beacon)
        .unwrap();
    let b_old = bob_rebooted.on_rx_frame(
        &old_beacon[..ob_len],
        6.0,
        5_010,
        &mut pt,
        &mut ack,
        &mut rly,
    );
    assert_eq!(b_old.event, RxEvent::Dropped(DropReason::Replay));

    let _ = std::fs::remove_dir_all(&replay_dir);
}

#[test]
fn phase11_reliable_dm_queue_duplicate_relay_cancel_and_link_probe() {
    use kestrel_core::routing::RelaySeenRing;
    use kestrel_core::wire::TRANSIT_FALLBACK_FLOOD;

    let alice_id = make_id("p11-alice");
    let bob_id = make_id("p11-bob");
    let leaf_id = make_id("p11-leaf");
    let mut alice = KestrelNode::<16, 8, 2>::new(alice_id, NodeRole::Client, 1, 1000).unwrap();
    let mut bob = KestrelNode::<16, 8, 2>::new(bob_id, NodeRole::RouterBackbone, 1, 1000).unwrap();
    let mut leaf = KestrelNode::<16, 8, 2>::new(leaf_id, NodeRole::Leaf, 1, 1000).unwrap();

    let mut frame = [0u8; 255];
    let mut pt = [0u8; 255];
    let mut ack = [0u8; 255];
    let mut rly = [0u8; 255];

    // Exchange beacons so Alice knows Bob and Leaf
    let nb = bob.send_beacon(&[], 3, false, &mut frame).unwrap();
    let _ = alice.on_rx_frame(&frame[..nb], 8.0, 100, &mut pt, &mut ack, &mut rly);
    let nl = leaf.send_beacon(&[], 3, false, &mut frame).unwrap();
    let _ = alice.on_rx_frame(&frame[..nl], 8.0, 110, &mut pt, &mut ack, &mut rly);

    // 1. Authenticated 1-hop LINK_CONTROL probe from RouterBackbone Bob -> accepted, never relayed, learns NextHop
    let lp_b = bob.send_link_probe(&mut frame).unwrap();
    assert_eq!(lp_b, 91);
    let rep_b = alice.on_rx_frame(&frame[..lp_b], 9.0, 200, &mut pt, &mut ack, &mut rly);
    assert_eq!(rep_b.relay_len, 0);
    assert_eq!(
        rep_b.event,
        RxEvent::LinkProbeAccepted {
            src_id: *bob.identity().node_id(),
            peer_handle: node_handle(bob.identity().node_id()),
            peer_role_byte: 2,
        }
    );
    assert_eq!(
        alice.next_hop_for(*bob.identity().node_id(), 210),
        Some(node_handle(bob.identity().node_id()))
    );
    // Replay of exact same LINK_CONTROL probe rejected
    let rep_dup = alice.on_rx_frame(&frame[..lp_b], 9.0, 220, &mut pt, &mut ack, &mut rly);
    assert_eq!(rep_dup.event, RxEvent::Dropped(DropReason::Replay));

    // Leaf LINK_CONTROL probe is authenticated & accepted, but MUST NOT populate NextHopTable
    let lp_l = leaf.send_link_probe(&mut frame).unwrap();
    let rep_l = alice.on_rx_frame(&frame[..lp_l], 9.0, 230, &mut pt, &mut ack, &mut rly);
    assert!(matches!(
        rep_l.event,
        RxEvent::LinkProbeAccepted {
            peer_role_byte: 0,
            ..
        }
    ));
    assert_eq!(alice.next_hop_for(*leaf.identity().node_id(), 240), None);

    // 2. Reliable DM queue: 2 directed retries -> fallback flood on attempt 3; cancelled ONLY by verified ACK
    let mut hs_i = NoiseHandshake::new(
        alice.identity(),
        *bob.identity().node_id(),
        *bob.identity().ed_pub(),
        *bob.identity().x_pub(),
        true,
        [0x31; 32],
        None,
    )
    .unwrap();
    let mut hs_r = NoiseHandshake::new(
        bob.identity(),
        *alice.identity().node_id(),
        *alice.identity().ed_pub(),
        *alice.identity().x_pub(),
        false,
        [0x32; 32],
        None,
    )
    .unwrap();
    let mut m1 = [0u8; 160];
    let mut m2 = [0u8; 160];
    let m1_len = hs_i.write_msg1(&[], &mut m1).unwrap();
    hs_r.read_msg1(&m1[..m1_len], &mut pt).unwrap();
    let (m2_len, s_resp) = hs_r.write_msg2(&[], &mut m2).unwrap();
    let (_, s_init) = hs_i.read_msg2(&m2[..m2_len], &mut pt).unwrap();
    alice
        .install_dm_session(*bob.identity().node_id(), s_init)
        .unwrap();
    bob.install_dm_session(*alice.identity().node_id(), s_resp)
        .unwrap();

    let dm_len = alice
        .send_dm_directed(
            *bob.identity().node_id(),
            &text_cbor("reliable-check"),
            3,
            true,
            false,
            None,
            1_000,
            false,
            &mut frame,
        )
        .unwrap();
    assert_eq!(alice.pending_reliable_dm_count(), 1);
    let mut retry_out = [0u8; 255];
    // Hop-scaled retry timer for hop_start=3 is ~18_000..18_600 ms (no premature retry at 15_000 ms).
    assert!(alice
        .poll_reliable_dm_retry(15_000, &mut retry_out)
        .is_none());
    // Retry #2 (still directed, 1st failure)
    let r2 = alice
        .poll_reliable_dm_retry(21_000, &mut retry_out)
        .unwrap();
    assert_eq!(r2.attempt, 2);
    assert!(!r2.is_fallback_flood);
    // Retry #3 (2nd failure after 1.5x backoff clears NextHopTable and forces TRANSIT_FALLBACK_FLOOD!)
    let r3 = alice
        .poll_reliable_dm_retry(50_000, &mut retry_out)
        .unwrap();
    assert_eq!(r3.attempt, 3);
    assert!(r3.is_fallback_flood);
    let r3_hdr = FrameHeader::decode(&retry_out[..r3.frame_len], 255).unwrap();
    assert_eq!(r3_hdr.next_hop, 0);
    assert_ne!(r3_hdr.transit_flags & TRANSIT_FALLBACK_FLOOD, 0);
    assert_eq!(alice.pending_reliable_dm_count(), 0);
    assert_eq!(alice.next_hop_for(*bob.identity().node_id(), 50_010), None);

    // Verified ACK cancels a new reliable DM immediately
    let ack_dm_len = alice
        .send_dm_directed(
            *bob.identity().node_id(),
            &text_cbor("ack-cancels"),
            3,
            true,
            false,
            None,
            23_000,
            false,
            &mut frame,
        )
        .unwrap();
    assert_eq!(alice.pending_reliable_dm_count(), 1);
    let b_dm2 = bob.on_rx_frame(
        &frame[..ack_dm_len],
        8.0,
        10_010,
        &mut pt,
        &mut ack,
        &mut rly,
    );
    assert!(b_dm2.ack_len > 0);
    let a_ack = alice.on_rx_frame(
        &ack[..b_dm2.ack_len],
        8.0,
        10_020,
        &mut pt,
        &mut rly,
        &mut frame,
    );
    assert!(matches!(a_ack.event, RxEvent::AckVerified(_)));
    assert_eq!(alice.pending_reliable_dm_count(), 0);

    // 3. RFC-0004 §3.1 Duplicate Relay Cancellation (Client cancels on distinct relay_id; Backbone does not)
    let _ = dm_len;
    let b_len = bob.send_beacon(&[], 3, false, &mut frame).unwrap();
    let mut queued = [0u8; 255];
    let mut overheard = [0u8; 255];
    queued[..b_len].copy_from_slice(&frame[..b_len]);
    overheard[..b_len].copy_from_slice(&frame[..b_len]);
    queued[0] = 2; // hop_limit = 2
    queued[4..6].copy_from_slice(&0x1111u16.to_le_bytes());
    overheard[0] = 2; // hop_limit <= queued
    overheard[4..6].copy_from_slice(&0x2222u16.to_le_bytes()); // distinct relay_id
    assert!(RelaySeenRing::<1>::should_cancel_queued_relay(
        &queued[..b_len],
        &overheard[..b_len],
        NodeRole::Client
    ));
    assert!(!RelaySeenRing::<1>::should_cancel_queued_relay(
        &queued[..b_len],
        &overheard[..b_len],
        NodeRole::RouterBackbone
    ));
}

#[test]
fn phase12_kenc_persisted_keystore_zero_wait_reboot() {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("kestrel_p12_peers_{stamp}"));
    let _ = std::fs::remove_dir_all(&dir);
    let mut store = KencFileStorage::open(&dir, [0x4C; 32]).unwrap();

    let alice_id = make_id("p12-alice");
    let bob_id = make_id("p12-bob");
    let mut alice = KestrelNode::<16, 8, 2>::new(alice_id, NodeRole::Client, 1, 1000).unwrap();
    let mut bob =
        KestrelNode::<16, 8, 2>::boot_with_storage(bob_id, NodeRole::Client, 1000, &mut store)
            .unwrap();

    // Alice sends beacon -> Bob verifies and persists KeyStore into KENC v1 `peers.bin`
    let mut frame = [0u8; 255];
    let mut pt = [0u8; 255];
    let mut ack = [0u8; 255];
    let mut rly = [0u8; 255];
    let nb = alice.send_beacon(&[], 3, false, &mut frame).unwrap();
    let rep = bob.on_rx_frame(&frame[..nb], 9.0, 100, &mut pt, &mut ack, &mut rly);
    assert!(matches!(rep.event, RxEvent::BeaconAccepted { .. }));
    bob.save_keystore(&mut store).unwrap();
    drop(bob);

    // Bob reboots from KENC storage -> MUST know Alice's Ed25519 key immediately at t=0ms!
    let mut bob2 = KestrelNode::<16, 8, 2>::boot_with_storage(
        make_id("p12-bob"),
        NodeRole::Client,
        1000,
        &mut store,
    )
    .unwrap();
    assert_eq!(bob2.epoch(), 2);
    let rec = bob2
        .keystore()
        .get(alice.identity().node_id())
        .expect("Alice MUST be restored from KENC peers.bin on boot");
    assert_eq!(rec.ed_pub, *alice.identity().ed_pub());
    assert_eq!(rec.x_pub, *alice.identity().x_pub());
    assert_eq!(rec.last_beacon_epoch, 1);

    // Alice sends a 1-hop LINK_CONTROL probe WITHOUT re-beaconing -> rebooted Bob verifies immediately!
    let lp_len = alice.send_link_probe(&mut frame).unwrap();
    let rep2 = bob2.on_rx_frame(&frame[..lp_len], 9.0, 200, &mut pt, &mut ack, &mut rly);
    assert!(matches!(rep2.event, RxEvent::LinkProbeAccepted { .. }));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[allow(clippy::similar_names)]
fn phase13_kenc_persisted_rekeyed_group_survives_reboot() {
    use kestrel_core::noise::DmSession;

    fn pair_dm(
        init_id: &NodeIdentity,
        resp_id: &NodeIdentity,
        init_eph: [u8; 32],
        resp_eph: [u8; 32],
    ) -> (DmSession, DmSession) {
        let mut hs_i = NoiseHandshake::new(
            init_id,
            *resp_id.node_id(),
            *resp_id.ed_pub(),
            *resp_id.x_pub(),
            true,
            init_eph,
            None,
        )
        .unwrap();
        let mut hs_r = NoiseHandshake::new(
            resp_id,
            *init_id.node_id(),
            *init_id.ed_pub(),
            *init_id.x_pub(),
            false,
            resp_eph,
            None,
        )
        .unwrap();
        let mut m1 = [0u8; 160];
        let mut m2 = [0u8; 160];
        let mut pt = [0u8; 64];
        let m1_len = hs_i.write_msg1(&[], &mut m1).unwrap();
        hs_r.read_msg1(&m1[..m1_len], &mut pt).unwrap();
        let (m2_len, s_resp) = hs_r.write_msg2(&[], &mut m2).unwrap();
        let (_, s_init) = hs_i.read_msg2(&m2[..m2_len], &mut pt).unwrap();
        (s_init, s_resp)
    }

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir_a = std::env::temp_dir().join(format!("kestrel_p13_alice_{stamp}"));
    let dir_b = std::env::temp_dir().join(format!("kestrel_p13_bob_{stamp}"));
    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
    let mut store_a = KencFileStorage::open(&dir_a, [0xA1; 32]).unwrap();
    let mut store_b = KencFileStorage::open(&dir_b, [0xB2; 32]).unwrap();

    let alice_id = make_id("p13-alice");
    let bob_id = make_id("p13-bob");
    let charlie_id = make_id("p13-charlie");

    let mut alice =
        KestrelNode::<16, 8, 2>::boot_with_storage(alice_id, NodeRole::Client, 1000, &mut store_a)
            .unwrap();
    let mut bob =
        KestrelNode::<16, 8, 2>::boot_with_storage(bob_id, NodeRole::Client, 1000, &mut store_b)
            .unwrap();
    let mut charlie = KestrelNode::<16, 8, 2>::new(charlie_id, NodeRole::Client, 1, 1000).unwrap();

    // Exchange beacons so everyone verifies everyone's Ed25519 keys.
    let mut frame = [0u8; 255];
    let mut pt = [0u8; 255];
    let mut ack = [0u8; 255];
    let mut rly = [0u8; 255];
    let na = alice.send_beacon(&[], 3, false, &mut frame).unwrap();
    assert!(matches!(
        bob.on_rx_frame(&frame[..na], 9.0, 100, &mut pt, &mut ack, &mut rly)
            .event,
        RxEvent::BeaconAccepted { .. }
    ));
    assert!(matches!(
        charlie
            .on_rx_frame(&frame[..na], 9.0, 100, &mut pt, &mut ack, &mut rly)
            .event,
        RxEvent::BeaconAccepted { .. }
    ));
    let nb = bob.send_beacon(&[], 3, false, &mut frame).unwrap();
    assert!(matches!(
        alice
            .on_rx_frame(&frame[..nb], 9.0, 110, &mut pt, &mut ack, &mut rly)
            .event,
        RxEvent::BeaconAccepted { .. }
    ));

    // Install initial Mode A group on all 3 nodes with original chain key 0x11.
    let gid = [0x67u8; 32];
    let orig_key = [0x11u8; 32];
    let aid = *alice.identity().node_id();
    for node in [&mut alice, &mut bob, &mut charlie] {
        let mut g = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
        g.allow_member(aid).unwrap();
        g.set_sender_chain(aid, orig_key).unwrap();
        node.install_group(g).unwrap();
    }

    // Establish DM Alice <-> Bob, rotate Alice's Mode A chain key to 0x99, distribute ONLY to Bob!
    let (s_ab, s_ba) = pair_dm(alice.identity(), bob.identity(), [0x51; 32], [0x62; 32]);
    alice
        .install_dm_session(*bob.identity().node_id(), s_ab)
        .unwrap();
    bob.install_dm_session(aid, s_ba).unwrap();
    assert!(alice.has_dm_session(bob.identity().node_id()));
    assert_eq!(
        alice.dm_session_sas(bob.identity().node_id()),
        bob.dm_session_sas(&aid)
    );

    let rotated_key = [0x99u8; 32];
    alice.rotate_own_sender_key(0, rotated_key).unwrap();
    let skd_len = alice
        .build_sender_key_dist_dm(
            0,
            *bob.identity().node_id(),
            3,
            true,
            false,
            200,
            &mut frame,
        )
        .unwrap();
    let skd_rep = bob.on_rx_frame(&frame[..skd_len], 9.0, 210, &mut pt, &mut ack, &mut rly);
    assert!(matches!(
        skd_rep.event,
        RxEvent::SenderKeyInstalled {
            group_idx: 0,
            sender_epoch: 1,
            ..
        }
    ));

    // Persist both Alice and Bob (`peers.bin` + `groups.bin`), then COLD REBOOT BOTH!
    alice.save_keystore(&mut store_a).unwrap();
    alice.save_groups(&mut store_a).unwrap();
    bob.save_keystore(&mut store_b).unwrap();
    bob.save_groups(&mut store_b).unwrap();
    drop(alice);
    drop(bob);

    let mut alice2 = KestrelNode::<16, 8, 2>::boot_with_storage(
        make_id("p13-alice"),
        NodeRole::Client,
        1000,
        &mut store_a,
    )
    .unwrap();
    let mut bob2 = KestrelNode::<16, 8, 2>::boot_with_storage(
        make_id("p13-bob"),
        NodeRole::Client,
        1000,
        &mut store_b,
    )
    .unwrap();
    assert_eq!(alice2.epoch(), 2);
    assert_eq!(bob2.epoch(), 2);
    // KC-05: Rebooted Alice eagerly one-way advances her own chain to epoch 2 (never keeping
    // the stale epoch-1 key under epoch 2), while Bob retains epoch-1 state until receiving Alice's frame.
    assert_ne!(
        alice2.group(0).and_then(|g| g.sender_chain(&aid)),
        Some(rotated_key)
    );
    assert_eq!(
        alice2
            .group(0)
            .and_then(|g| g.sender_chain_full(&aid))
            .map(|(ep, _, _)| ep),
        Some(2)
    );
    assert_eq!(
        bob2.group(0).and_then(|g| g.sender_chain(&aid)),
        Some(rotated_key)
    );

    // Immediately after cold reboot (ZERO re-beacon, ZERO re-SKD!), Alice broadcasts Mode A group!
    let cbor = text_cbor("post-reboot-rekey!");
    let g_len = alice2.send_group(0, &cbor, 3, false, &mut frame).unwrap();

    // Rebooted Bob decrypts & Ed25519-verifies immediately; revoked Charlie MUST fail!
    let bob_rep = bob2.on_rx_frame(&frame[..g_len], 9.0, 300, &mut pt, &mut ack, &mut rly);
    assert!(matches!(
        bob_rep.event,
        RxEvent::GroupDelivered {
            individually_signed: true,
            ..
        }
    ));
    // Revoked Charlie cannot decrypt (lacks post-rekey chain) and per KA-03 treats the
    // Ed25519-valid unverifiable frame as OpaqueTransit rather than black-holing relays.
    let charlie_rep = charlie.on_rx_frame(&frame[..g_len], 9.0, 300, &mut pt, &mut ack, &mut rly);
    assert_eq!(charlie_rep.event, RxEvent::OpaqueTransit);

    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
}

#[test]
fn phase14_pin_upgrade_preserves_epoch_and_survives_kenc_reboot() {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("kestrel_p14_pin_{stamp}"));
    let _ = std::fs::remove_dir_all(&dir);
    let mut store = KencFileStorage::open(&dir, [0x5E; 32]).unwrap();

    let alice_id = make_id("p14-alice");
    let bob_id = make_id("p14-bob");
    let mut alice = KestrelNode::<16, 8, 2>::new(alice_id, NodeRole::Client, 7, 1000).unwrap();
    let mut bob =
        KestrelNode::<16, 8, 2>::boot_with_storage(bob_id, NodeRole::Client, 1000, &mut store)
            .unwrap();

    let mut frame = [0u8; 255];
    let mut pt = [0u8; 255];
    let mut ack = [0u8; 255];
    let mut rly = [0u8; 255];
    let nb = alice.send_beacon(&[], 3, false, &mut frame).unwrap();
    assert!(matches!(
        bob.on_rx_frame(&frame[..nb], 9.0, 100, &mut pt, &mut ack, &mut rly)
            .event,
        RxEvent::BeaconAccepted { .. }
    ));

    // Promote observed Alice -> Pinned; verify pinned=true AND epoch=7 preserved!
    assert_eq!(
        bob.keystore_mut()
            .promote_to_pinned(*alice.identity().node_id()),
        Ok(true)
    );
    let pinned_rec = bob.keystore().get(alice.identity().node_id()).unwrap();
    assert!(pinned_rec.pinned);
    assert_eq!(pinned_rec.last_beacon_epoch, 7);
    bob.save_keystore(&mut store).unwrap();
    drop(bob);

    // Cold reboot Bob -> Alice MUST still be pinned with epoch=7 intact!
    let bob2 = KestrelNode::<16, 8, 2>::boot_with_storage(
        make_id("p14-bob"),
        NodeRole::Client,
        1000,
        &mut store,
    )
    .unwrap();
    let restored = bob2.keystore().get(alice.identity().node_id()).unwrap();
    assert!(restored.pinned);
    assert_eq!(restored.last_beacon_epoch, 7);
    assert_eq!(bob2.keystore().pinned_iter().count(), 1);
    assert_eq!(bob2.keystore().observed_iter().count(), 0);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn phase15_kenc_persisted_admin_allowlist_and_monotonic_ota_floor() {
    use kestrel_node::admin::AdminController;

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("kestrel_p15_admin_{stamp}"));
    let _ = std::fs::remove_dir_all(&dir);
    let mut store = KencFileStorage::open(&dir, [0x6D; 32]).unwrap();

    let admin_id = make_id("p15-admin");
    let mut gate1 = AdminController::<4, 2>::new(true, 0x4B53_5034, 13);
    gate1.add_admin_pubkey(*admin_id.ed_pub(), false).unwrap();
    assert!(gate1.advance_security_version(15));
    assert!(!gate1.advance_security_version(14)); // monotonic: never downgrades!
    gate1.save_state(&mut store).unwrap();

    // Cold reboot with a lower compiled floor (13) -> MUST restore admin key AND ratchet floor to 15!
    let mut gate2 = AdminController::<4, 2>::new(true, 0x4B53_5034, 13);
    let restored = gate2.load_state(&store).unwrap();
    assert_eq!(restored, 1);
    assert!(gate2.is_admin_pubkey(admin_id.ed_pub()));
    assert_eq!(gate2.current_security_version(), 15);

    // Cold reboot with a higher compiled floor (20) -> MUST keep 20, never downgrade to stored 15!
    let mut gate3 = AdminController::<4, 2>::new(true, 0x4B53_5034, 20);
    assert_eq!(gate3.load_state(&store).unwrap(), 1);
    assert_eq!(gate3.current_security_version(), 20);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn adversarial_audit_security_regressions() {
    use kestrel_core::crypto::{KeyStore, KeyStoreError};
    use kestrel_core::gateway::{
        net_family, GatewayDir, GatewayEnvelope, GatewayError, GatewayPayloadKind, TrustTier,
        MAX_GATEWAY_PAYLOAD_LEN, MAX_NET_TAG_LEN, MAX_ORIGIN_ADDR_LEN, MAX_ORIGIN_LABEL_LEN,
        MAX_ORIGIN_MSG_ID_LEN,
    };
    use kestrel_core::routing::{HandshakeRateLimiter, NodeRole};
    use kestrel_core::wire::{FrameHeader, FrameType};
    use kestrel_node::bridge::{BridgeError, OpaqueBridge};
    use kestrel_node::{DropReason, KestrelNode, RxEvent};

    // KST-01: Gateway net tags reject HTML/XSS metacharacters while accepting [A-Za-z0-9._-]
    let mut bad_tag = [0u8; MAX_NET_TAG_LEN];
    bad_tag[..11].copy_from_slice(b"<img/src=x>");
    let mut good_tag = [0u8; MAX_NET_TAG_LEN];
    good_tag[..12].copy_from_slice(b"LORA-PSK_0.1");
    let mut env = GatewayEnvelope {
        dir: GatewayDir::InboundFromExternal,
        src_net_family: net_family::EXT_LORA_PSK,
        src_net_tag: bad_tag,
        src_net_tag_len: 11,
        dst_net_family: net_family::KESTREL,
        dst_net_tag: good_tag,
        dst_net_tag_len: 12,
        trust_tier: TrustTier::ExternalSharedSecret,
        origin_addr: [1u8; MAX_ORIGIN_ADDR_LEN],
        origin_addr_len: 4,
        origin_label: [b'A'; MAX_ORIGIN_LABEL_LEN],
        origin_label_len: 4,
        origin_msg_id: [2u8; MAX_ORIGIN_MSG_ID_LEN],
        origin_msg_id_len: 4,
        payload_kind: GatewayPayloadKind::Text,
        payload: [b'h'; MAX_GATEWAY_PAYLOAD_LEN],
        payload_len: 2,
        ext_rssi_dbm: None,
        ext_snr_tenths: None,
        bridge_hops: 0,
        transit_mask: 0,
    };
    assert_eq!(env.validate(), Err(GatewayError::InvalidNetTag));
    env.src_net_tag = good_tag;
    env.src_net_tag_len = 12;
    assert!(env.validate().is_ok());

    // KST-05: Forged BEACON_IDENTITY must NOT be relayed or bridge-uplinked!
    let alice_id = make_id("audit-alice");
    let router_id = make_id("audit-router");
    let mut alice = KestrelNode::<8, 4, 2>::new(alice_id, NodeRole::Client, 1, 1000).unwrap();
    let mut router =
        KestrelNode::<8, 4, 2>::new(router_id, NodeRole::RouterBackbone, 1, 1000).unwrap();
    router.set_bridge_uplink_enabled(true);
    let mut frame = [0u8; 255];
    let n = alice.send_beacon(&[], 3, true, &mut frame).unwrap();
    frame[n - 1] ^= 0x55; // corrupt Ed25519 signature
    let mut pt = [0u8; 255];
    let mut ack = [0u8; 255];
    let mut rly = [0u8; 255];
    let rep = router.on_rx_frame(&frame[..n], 8.0, 1_000, &mut pt, &mut ack, &mut rly);
    assert_eq!(rep.event, RxEvent::Dropped(DropReason::AuthFailed));
    assert_eq!(rep.relay_len, 0);
    assert!(!rep.bridge_uplink_allowed);

    // KST-07: Spoofed x_pub in Observed cannot block victim observation or pinning;
    // full pinned partition must not drop an existing observed peer!
    let mut ks = KeyStore::<1, 4>::new();
    let victim_id = make_id("audit-victim");
    let sybil_id = make_id("audit-sybil");
    let other_id = make_id("audit-other");
    // Sybil claims victim's x_pub in Observed
    ks.restore_observed(
        *sybil_id.node_id(),
        *sybil_id.ed_pub(),
        *victim_id.x_pub(),
        1,
        1,
    )
    .unwrap();
    // Victim's real beacon MUST still be observable and pinnable!
    let mut v_node = KestrelNode::<4, 2, 1>::new(
        NodeIdentity::from_seeds(*make_id("audit-victim-copy").ed_pub(), [0x31; 32]).unwrap(),
        NodeRole::Client,
        1,
        1000,
    )
    .unwrap();
    let _ = &mut v_node;
    ks.pin_peer(
        *victim_id.node_id(),
        *victim_id.ed_pub(),
        *victim_id.x_pub(),
    )
    .unwrap();
    assert!(ks.get(victim_id.node_id()).is_some_and(|r| r.pinned));
    assert!(ks.get(sybil_id.node_id()).is_none()); // conflicting observed sybil evicted!
                                                   // Pinned partition is now full (1/1); attempting to pin `other` must fail WITHOUT dropping `other` from observed!
    ks.restore_observed(
        *other_id.node_id(),
        *other_id.ed_pub(),
        *other_id.x_pub(),
        1,
        2,
    )
    .unwrap();
    assert_eq!(
        ks.pin_peer(*other_id.node_id(), *other_id.ed_pub(), *other_id.x_pub()),
        Err(KeyStoreError::PinnedStoreFull)
    );
    assert!(ks.get(other_id.node_id()).is_some()); // still preserved in Observed!

    // KST-16: Transactional NoiseHandshake::read_msg1 and try_read_msg2 survive forged packets!
    let init_id = make_id("audit-hs-i");
    let resp_id = make_id("audit-hs-r");
    let mut hs_i = NoiseHandshake::new(
        &init_id,
        *resp_id.node_id(),
        *resp_id.ed_pub(),
        *resp_id.x_pub(),
        true,
        [0x51; 32],
        None,
    )
    .unwrap();
    let mut hs_r = NoiseHandshake::new(
        &resp_id,
        *init_id.node_id(),
        *init_id.ed_pub(),
        *init_id.x_pub(),
        false,
        [0x52; 32],
        None,
    )
    .unwrap();
    let mut m1 = [0u8; 128];
    let m1_len = hs_i.write_msg1(&[], &mut m1).unwrap();
    let mut bad_m1 = m1;
    bad_m1[m1_len - 1] ^= 0xFF;
    let mut hs_pt = [0u8; 64];
    assert!(hs_r.read_msg1(&bad_m1[..m1_len], &mut hs_pt).is_err());
    // Real Msg1 MUST still succeed after a forged Msg1!
    assert!(hs_r.read_msg1(&m1[..m1_len], &mut hs_pt).is_ok());
    let mut m2 = [0u8; 128];
    let (m2_len, _resp_sess) = hs_r.write_msg2(&[], &mut m2).unwrap();
    let mut bad_m2 = m2;
    bad_m2[m2_len - 1] ^= 0xFF;
    assert!(hs_i.try_read_msg2(&bad_m2[..m2_len], &mut hs_pt).is_err());
    // Real Msg2 MUST still succeed after a forged Msg2!
    assert!(hs_i.try_read_msg2(&m2[..m2_len], &mut hs_pt).is_ok());

    // KST-17: HandshakeRateLimiter protects known peers under unknown flood; OpaqueBridge enforces at now_ms == 0
    let mut hrl = HandshakeRateLimiter::<8>::rfc_default();
    assert!(hrl.allow([1; 8], false, 100));
    assert!(hrl.allow([2; 8], false, 100));
    // Unknowns capped at half (2/4), leaving room for known/pinned peers!
    assert!(!hrl.allow([3; 8], false, 100));
    assert!(hrl.allow([9; 8], true, 100));
    assert!(hrl.allow([10; 8], true, 100));

    let mut br = OpaqueBridge::<8>::new(2, 1, 10_000);
    let mut raw_f = [0u8; 40];
    let hdr_ok = FrameHeader {
        hop_limit: 3,
        transit_flags: 0,
        next_hop: 0,
        relay_id: 0,
        frame_type: FrameType::GroupData,
        hop_start: 3,
        want_ack: false,
        ok_to_bridge: true,
        is_broadcast: true,
        qos_class: 1,
        src_id: [0x11; 8],
        dst_tag: [0x22; 4],
        epoch: 1,
        seq: 1,
    };
    hdr_ok.encode(&mut raw_f).unwrap();
    let mut dl = [0u8; 255];
    assert!(br.prepare_downlink(&raw_f, 0, &mut dl).is_ok());
    assert_eq!(
        br.prepare_downlink(&raw_f, 0, &mut dl),
        Err(BridgeError::RateLimited)
    );
}
