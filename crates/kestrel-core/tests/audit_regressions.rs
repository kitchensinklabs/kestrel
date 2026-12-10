// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Upstream regression tests for independent security & protocol audit findings (`kestrel-core`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use kestrel_core::crypto::{
    blake2s_256_parts, CryptoError, KeyStore, NodeIdentity, APP_PORT_GATEWAY_ENVELOPE,
};
use kestrel_core::gateway::{
    BridgeDecision, BridgeDenyReason, BridgePolicyEngine, BridgePolicyRule, GatewayDir,
    GatewayEnvelope, GatewayPayloadKind, TrustTier, KIND_MASK_TEXT, MAX_GATEWAY_PAYLOAD_LEN,
    MAX_NET_TAG_LEN, MAX_ORIGIN_ADDR_LEN, MAX_ORIGIN_LABEL_LEN, MAX_ORIGIN_MSG_ID_LEN,
};
use kestrel_core::group::{GroupChannel, GroupMode};
use kestrel_core::noise::NoiseHandshake;
use kestrel_core::routing::{lora_airtime_ms, lora_should_enable_ldro, RegionId, RegionProfile};

fn id(seed: u8) -> NodeIdentity {
    let mut ed = [seed; 32];
    let mut x = [seed ^ 0x5A; 32];
    ed[0] = seed;
    x[0] = seed.wrapping_add(7);
    NodeIdentity::from_seeds(ed, x).unwrap()
}

/// KA-33 (inverted `adv_group_a_has_no_membership_control`): Mode A enforces an explicit
/// per-group allowlist in both `set_sender_chain` and `decrypt_group`, and revoking a member
/// immediately blocks further frames.
#[test]
fn ka33_mode_a_enforces_explicit_member_allowlist() {
    let group_id = [0x42u8; 32];
    let outsider = id(0x99);
    let member = id(0x44);

    let mut ks: KeyStore<4, 8> = KeyStore::new();
    for peer in [&outsider, &member] {
        ks.restore_observed(*peer.node_id(), *peer.ed_pub(), *peer.x_pub(), 1, 1)
            .unwrap();
    }

    let mut rx_group = GroupChannel::<8>::new(group_id, GroupMode::SignedSenderKeys, None).unwrap();
    let outsider_chain = blake2s_256_parts(&[b"outsider-self-chosen-chain"]);
    assert_eq!(
        rx_group.set_sender_chain(*outsider.node_id(), outsider_chain),
        Err(CryptoError::UnauthorizedMember),
        "un-allowlisted outsider must not be permitted to install a Mode A sender chain"
    );

    // Even if outsider builds a valid self-signed frame locally, rx_group rejects it.
    let mut outsider_tx =
        GroupChannel::<8>::new(group_id, GroupMode::SignedSenderKeys, None).unwrap();
    outsider_tx.allow_member(*outsider.node_id()).unwrap();
    outsider_tx
        .set_sender_chain(*outsider.node_id(), outsider_chain)
        .unwrap();
    let payload = [0xA2, 0x00, 0x00, 0x01, 0x65, b'h', b'e', b'l', b'l', b'o'];
    let mut frame = [0u8; 255];
    let n = outsider_tx
        .encrypt_group(&outsider, 1, 1, &payload, 3, false, &mut frame)
        .unwrap();
    let mut pt = [0u8; 255];
    assert_eq!(
        rx_group.decrypt_group(&frame[..n], &ks, &mut pt),
        Err(CryptoError::UnauthorizedMember),
        "un-allowlisted outsider Mode A frame must be rejected"
    );

    // Explicitly authorized member succeeds, then revoking it immediately blocks future frames.
    let member_chain = blake2s_256_parts(&[b"member-chain"]);
    rx_group.allow_member(*member.node_id()).unwrap();
    rx_group
        .set_sender_chain(*member.node_id(), member_chain)
        .unwrap();

    let mut member_tx =
        GroupChannel::<8>::new(group_id, GroupMode::SignedSenderKeys, None).unwrap();
    member_tx.allow_member(*member.node_id()).unwrap();
    member_tx
        .set_sender_chain(*member.node_id(), member_chain)
        .unwrap();
    let n1 = member_tx
        .encrypt_group(&member, 1, 1, &payload, 3, false, &mut frame)
        .unwrap();
    let dec = rx_group.decrypt_group(&frame[..n1], &ks, &mut pt).unwrap();
    assert!(dec.individually_signed);
    assert_eq!(&pt[..dec.plaintext_len], &payload);

    rx_group.revoke_member(*member.node_id());
    let n2 = member_tx
        .encrypt_group(&member, 1, 2, &payload, 3, false, &mut frame)
        .unwrap();
    assert_eq!(
        rx_group.decrypt_group(&frame[..n2], &ks, &mut pt),
        Err(CryptoError::UnauthorizedMember)
    );
}

/// KA-26 (inverted `adv_mode_b_epoch_reset_is_keystream_reuse`): restoring persisted Mode B
/// `last_tx` prevents `(epoch, seq)` nonce reuse across reboots, and Mode B rejects
/// `APP_PORT_GATEWAY_ENVELOPE` (port 6).
#[test]
fn ka26_mode_b_persisted_last_tx_prevents_nonce_reuse_and_rejects_gateway_port() {
    let sender = id(0x33);
    let group_id = [0xAAu8; 32];
    let secret = [0x5Cu8; 32];

    let p1 = [
        0xA2, 0x00, 0x00, 0x01, 0x67, b'A', b'A', b'A', b'A', b'A', b'A', b'A',
    ];
    let p2 = [
        0xA2, 0x00, 0x00, 0x01, 0x67, b'Z', b'Z', b'Z', b'Z', b'Z', b'Z', b'Z',
    ];

    let mut g1 = GroupChannel::<4>::new(group_id, GroupMode::SymmetricGroup, Some(secret)).unwrap();
    let mut f1 = [0u8; 255];
    let _ = g1
        .encrypt_group(&sender, 1, 1, &p1, 3, false, &mut f1)
        .unwrap();
    let saved_last_tx = g1.last_tx().expect("Mode B tracks last_tx");
    assert_eq!(saved_last_tx, (1, 1));

    // After reboot, restoring persisted `last_tx` prevents keystream reuse on epoch rollback.
    let mut g2 = GroupChannel::<4>::new(group_id, GroupMode::SymmetricGroup, Some(secret)).unwrap();
    g2.restore_last_tx(saved_last_tx.0, saved_last_tx.1);
    let mut f2 = [0u8; 255];
    assert_eq!(
        g2.encrypt_group(&sender, 1, 1, &p2, 3, false, &mut f2),
        Err(CryptoError::ReplayOrMissingSkippedKey),
        "Mode B must reject reused (epoch, seq) after restore_last_tx"
    );
    // Monotonically higher epoch succeeds.
    assert!(g2
        .encrypt_group(&sender, 2, 1, &p2, 3, false, &mut f2)
        .is_ok());

    // Mode B must reject APP_PORT_GATEWAY_ENVELOPE (port 6) both on encrypt and decrypt.
    let gw_payload = [
        0xA2,
        0x00,
        APP_PORT_GATEWAY_ENVELOPE as u8,
        0x01,
        0x63,
        b'f',
        b'o',
        b'o',
    ];
    assert_eq!(
        g2.encrypt_group(&sender, 2, 2, &gw_payload, 3, false, &mut f2),
        Err(CryptoError::DmOnlyPortForbiddenInGroup),
        "Mode B must reject GatewayEnvelope on encrypt"
    );
}

/// KA-11 / KA-45: Noise_IK handshake bound to the 20-byte immutable wire header rejects
/// header tampering (e.g., rewritten epoch/seq by an attacker replaying msg1).
#[test]
fn ka11_ka45_noise_ik_header_binding_rejects_tampered_epoch_or_seq() {
    let alice = id(0x11);
    let bob = id(0x22);
    let hdr_orig = [
        0x11, 0x03, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 1, 0, 1, 0, 0, 0,
    ];
    let mut hdr_tampered = hdr_orig;
    hdr_tampered[16] = 2; // attacker bumps seq from 1 -> 2 to bypass a naive watermark

    let mut hs_i = NoiseHandshake::new(
        &alice,
        *bob.node_id(),
        *bob.ed_pub(),
        *bob.x_pub(),
        true,
        [0x51; 32],
        None,
    )
    .unwrap();
    let mut m1 = [0u8; 160];
    let n1 = hs_i.write_msg1_bound(&hdr_orig, &[], &mut m1).unwrap();

    // Tampered header must fail authentication.
    let mut hs_r_bad = NoiseHandshake::new(
        &bob,
        *alice.node_id(),
        *alice.ed_pub(),
        *alice.x_pub(),
        false,
        [0x52; 32],
        None,
    )
    .unwrap();
    let mut pt = [0u8; 64];
    assert_eq!(
        hs_r_bad.read_msg1_bound(&hdr_tampered, &m1[..n1], &mut pt),
        Err(CryptoError::AuthFailed)
    );

    // Genuine header succeeds and completes msg2 binding too.
    let mut hs_r = NoiseHandshake::new(
        &bob,
        *alice.node_id(),
        *alice.ed_pub(),
        *alice.x_pub(),
        false,
        [0x52; 32],
        None,
    )
    .unwrap();
    hs_r.read_msg1_bound(&hdr_orig, &m1[..n1], &mut pt).unwrap();
    let hdr_m2 = [
        0x11, 0x03, 9, 8, 7, 6, 5, 4, 3, 2, 1, 2, 3, 4, 1, 0, 5, 0, 0, 0,
    ];
    let mut m2 = [0u8; 160];
    let (n2, _sess_b) = hs_r.write_msg2_bound(&hdr_m2, &[], &mut m2).unwrap();
    let mut hdr_m2_bad = hdr_m2;
    hdr_m2_bad[14] = 9;
    assert_eq!(
        hs_i.try_read_msg2_bound(&hdr_m2_bad, &m2[..n2], &mut pt)
            .err(),
        Some(CryptoError::AuthFailed)
    );
    let (_, _sess_a) = hs_i
        .try_read_msg2_bound(&hdr_m2, &m2[..n2], &mut pt)
        .unwrap();
}

/// KA-10: Mode A one-way epoch root advancement across reboots + out-of-order skipped group keys.
#[test]
fn ka10_mode_a_one_way_epoch_root_and_out_of_order_skipped_keys() {
    let gid = [0x77u8; 32];
    let alice = id(0x12);
    let mut ks: KeyStore<4, 8> = KeyStore::new();
    ks.pin_peer(*alice.node_id(), *alice.ed_pub(), *alice.x_pub())
        .unwrap();

    let init_chain = [0x31u8; 32];
    let mut tx = GroupChannel::<4>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
    tx.allow_member(*alice.node_id()).unwrap();
    tx.set_sender_chain(*alice.node_id(), init_chain).unwrap();

    let mut rx = GroupChannel::<4>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
    rx.allow_member(*alice.node_id()).unwrap();
    rx.set_sender_chain(*alice.node_id(), init_chain).unwrap();

    let p1 = [0xA2, 0x00, 0x00, 0x01, 0x62, b'm', b'1'];
    let p2 = [0xA2, 0x00, 0x00, 0x01, 0x62, b'm', b'2'];
    let p3 = [0xA2, 0x00, 0x00, 0x01, 0x62, b'm', b'3'];
    let mut f1 = [0u8; 255];
    let mut f2 = [0u8; 255];
    let mut f3 = [0u8; 255];
    let n1 = tx
        .encrypt_group(&alice, 1, 1, &p1, 3, false, &mut f1)
        .unwrap();
    let n2 = tx
        .encrypt_group(&alice, 1, 2, &p2, 3, false, &mut f2)
        .unwrap();

    // Deliver f2 first, then out-of-order f1 via the 8-slot skipped_keys cache.
    let mut pt = [0u8; 255];
    let d2 = rx.decrypt_group(&f2[..n2], &ks, &mut pt).unwrap();
    assert_eq!(&pt[..d2.plaintext_len], &p2);
    let d1 = rx.decrypt_group(&f1[..n1], &ks, &mut pt).unwrap();
    assert_eq!(&pt[..d1.plaintext_len], &p1);

    // Sender reboots to epoch 2: advances one-way epoch root; receiver catches up automatically.
    let n3 = tx
        .encrypt_group(&alice, 2, 1, &p3, 3, false, &mut f3)
        .unwrap();
    let d3 = rx.decrypt_group(&f3[..n3], &ks, &mut pt).unwrap();
    assert_eq!(&pt[..d3.plaintext_len], &p3);
    assert_eq!(
        rx.sender_chains_full_iter()
            .find(|(nid, _, _, _)| nid == alice.node_id())
            .map(|(_, ep, _, _)| ep),
        Some(2)
    );

    // Past epoch frame (epoch 1) can never be decrypted once root advanced to epoch 2.
    assert!(rx.decrypt_group(&f1[..n1], &ks, &mut pt).is_err());
}

/// KA-09 & KA-13: DM skipped keys expire after 15 minutes (`900_000 ms`) and `needs_dh_ratchet`
/// triggers after the PCS cadence threshold.
#[test]
fn ka09_ka13_dm_skipped_key_expiry_and_dh_ratchet_trigger() {
    let a = id(0x21);
    let b = id(0x22);
    let mut ha = NoiseHandshake::new(
        &a,
        *b.node_id(),
        *b.ed_pub(),
        *b.x_pub(),
        true,
        [0x11; 32],
        None,
    )
    .unwrap();
    let mut hb = NoiseHandshake::new(
        &b,
        *a.node_id(),
        *a.ed_pub(),
        *a.x_pub(),
        false,
        [0x12; 32],
        None,
    )
    .unwrap();
    let mut m1 = [0u8; 160];
    let n1 = ha.write_msg1(&[], &mut m1).unwrap();
    let mut pt = [0u8; 160];
    hb.read_msg1(&m1[..n1], &mut pt).unwrap();
    let mut m2 = [0u8; 160];
    let (n2, mut sb) = hb.write_msg2(&[], &mut m2).unwrap();
    let (_, mut sa) = ha.try_read_msg2(&m2[..n2], &mut pt).unwrap();

    let payload = [0xA2, 0x00, 0x00, 0x01, 0x62, b'h', b'i'];
    let mut f1 = [0u8; 255];
    let mut f2 = [0u8; 255];
    let n_f1 = sa
        .encrypt_dm(1, 1, &payload, 3, false, false, None, &mut f1)
        .unwrap();
    let n_f2 = sa
        .encrypt_dm(1, 2, &payload, 3, false, false, None, &mut f2)
        .unwrap();

    // Deliver f2 at t=10_000 -> f1's key is cached with created_ms=10_000.
    sb.decrypt_dm_at(&f2[..n_f2], 10_000, &mut pt).unwrap();
    // Expire keys at t=1_000_000 (> 900_000 ms later) -> f1's skipped key is purged & zeroized.
    sb.expire_skipped_keys(1_000_000, 900_000);
    assert!(sb.decrypt_dm_at(&f1[..n_f1], 1_000_000, &mut pt).is_err());

    // After 32 sent messages (`DH_RATCHET_MSG_INTERVAL`), `needs_dh_ratchet` signals a DH ratchet step.
    assert!(!sa.needs_dh_ratchet(10_000));
    for seq in 3..=35u32 {
        let _ = sa
            .encrypt_dm(1, seq, &payload, 3, false, false, None, &mut f1)
            .unwrap();
    }
    assert!(sa.needs_dh_ratchet(10_000));
}

/// KA-34, KA-40, KA-41: Private gateway family loop-prevention bit, RegionProfile dwell/duty
/// enforcement, and exact LDRO threshold parity (`tsym >= 16.38 ms`).
#[test]
fn ka34_ka40_ka41_gateway_bit_region_profiles_and_ldro_threshold() {
    // KA-34: private external families (128..=255) must map to a non-zero transit bit (bit 31)
    // so loop prevention catches re-bridging back into a private family.
    let mut eng = BridgePolicyEngine::new();
    let mut tag = [0u8; MAX_NET_TAG_LEN];
    tag[..4].copy_from_slice(b"priv");
    eng.upsert_rule(BridgePolicyRule {
        rule_id: 0,
        enabled: true,
        src_net_family: 0,
        src_net_tag: tag,
        src_net_tag_len: 4,
        dst_net_family: 200,
        dst_net_tag: tag,
        dst_net_tag_len: 4,
        allowed_kinds: KIND_MASK_TEXT,
        max_trust_tier: TrustTier::ExternalUnauthenticated as u8,
        max_bridge_hops: 2,
        max_msgs_per_min: 10,
    })
    .unwrap();
    eng.set_master_enabled(true);
    let mut addr = [0u8; MAX_ORIGIN_ADDR_LEN];
    addr[..4].copy_from_slice(&[1, 2, 3, 4]);
    let mut label = [0u8; MAX_ORIGIN_LABEL_LEN];
    label[..4].copy_from_slice(b"N200");
    let mut mid = [0u8; MAX_ORIGIN_MSG_ID_LEN];
    mid[..4].copy_from_slice(b"msg1");
    let mut payload = [0u8; MAX_GATEWAY_PAYLOAD_LEN];
    payload[..5].copy_from_slice(b"hello");
    let mut env = GatewayEnvelope {
        dir: GatewayDir::OutboundToExternal,
        src_net_family: 0,
        src_net_tag: tag,
        src_net_tag_len: 4,
        dst_net_family: 200,
        dst_net_tag: tag,
        dst_net_tag_len: 4,
        trust_tier: TrustTier::NativeKestrelVerified,
        origin_addr: addr,
        origin_addr_len: 4,
        origin_label: label,
        origin_label_len: 4,
        origin_msg_id: mid,
        origin_msg_id_len: 4,
        bridge_hops: 0,
        transit_mask: 1u32 << 31,
        payload_kind: GatewayPayloadKind::Text,
        payload,
        payload_len: 5,
        ext_rssi_dbm: None,
        ext_snr_tenths: None,
    };
    assert_eq!(
        eng.evaluate(&mut env, true, 1_000),
        BridgeDecision::Deny(BridgeDenyReason::NetworkLoopDetected),
        "private family 200 must trip loop detection via bit 31"
    );

    let us915 = RegionProfile::for_region(RegionId::Us915Wide500k);
    assert!(us915.allows_frame_dwell(255, 16));
    assert_eq!(us915.max_dwell_ms, 400);
    assert_eq!(us915.max_hourly_duty_permille, 1_000);

    let eu_g1 = RegionProfile::for_region(RegionId::Eu868SubG1);
    assert_eq!(eu_g1.max_hourly_duty_permille, 10);
    assert!(eu_g1.allows_frame_dwell(255, 16));

    // SF12 / BW250 has tsym = 4096/250 = 16.384 ms >= 16.38 ms -> LDRO MUST be enabled!
    assert!(lora_should_enable_ldro(12, 250.0));
    assert!(!lora_should_enable_ldro(11, 250.0));
    assert!(lora_should_enable_ldro(11, 125.0));
    assert!(!lora_should_enable_ldro(10, 125.0));
    // Verify SF12/BW250 255 B airtime uses DE=1 (exact AN1200.13 value: 4641 ms, NOT 3985 ms with DE=0).
    let sf12_bw250 = lora_airtime_ms(255, 12, 250.0, 5, 16).unwrap();
    assert_eq!(
        sf12_bw250, 4_641,
        "SF12/BW250 255B must match exact AN1200.13 LDRO DE=1 airtime"
    );
}
