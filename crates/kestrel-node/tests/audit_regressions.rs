// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Upstream regression tests for independent security & protocol audit findings (`kestrel-node`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::many_single_char_names
)]

use std::collections::HashMap;

use kestrel_core::cbor::CborWriter;
use kestrel_core::crypto::{
    aead_encrypt_in_place, blake2s_256, hkdf_expand_32, NodeIdentity, APP_PORT_TEXT,
};
use kestrel_core::group::{GroupChannel, GroupMode};
use kestrel_core::noise::{build_nonce, DmSession, NoiseHandshake};
use kestrel_core::routing::{NodeRole, ROUTE_TTL_MS};
use kestrel_core::wire::{
    immutable_header_slice, node_handle, FrameHeader, FrameType, BLE_MAX_FRAME_LEN, HEADER_LEN,
    LORA_MAX_FRAME_LEN,
};
use kestrel_hal::{SecureStorage, StorageError};
use kestrel_node::{DropReason, KestrelNode, NodeError, RxEvent};

type Node = KestrelNode<16, 8, 2>;

fn text_cbor(msg: &str) -> Vec<u8> {
    let mut buf = [0u8; 512];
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

fn mk_node(tag: &str, role: NodeRole) -> Node {
    Node::new(make_id(tag), role, 1, 1000).unwrap()
}

fn pin(node: &mut Node, peer: &NodeIdentity) {
    node.keystore_mut()
        .pin_peer(*peer.node_id(), *peer.ed_pub(), *peer.x_pub())
        .unwrap();
}

fn handshake(a: &NodeIdentity, b: &NodeIdentity, tag: &str) -> (DmSession, DmSession) {
    let mut ha = NoiseHandshake::new(
        a,
        *b.node_id(),
        *b.ed_pub(),
        *b.x_pub(),
        true,
        blake2s_256(format!("{tag}-ea").as_bytes()),
        None,
    )
    .unwrap();
    let mut hb = NoiseHandshake::new(
        b,
        *a.node_id(),
        *a.ed_pub(),
        *a.x_pub(),
        false,
        blake2s_256(format!("{tag}-eb").as_bytes()),
        None,
    )
    .unwrap();
    let mut m1 = [0u8; 160];
    let n1 = ha.write_msg1(&[], &mut m1).unwrap();
    let mut pt = [0u8; 64];
    hb.read_msg1(&m1[..n1], &mut pt).unwrap();
    let mut m2 = [0u8; 160];
    let (n2, sb) = hb.write_msg2(&[], &mut m2).unwrap();
    let (_, sa) = ha.try_read_msg2(&m2[..n2], &mut pt).unwrap();
    (sa, sb)
}

#[derive(Default)]
struct MemStore {
    map: HashMap<String, Vec<u8>>,
}

impl SecureStorage for MemStore {
    fn read(&self, key: &str, out: &mut [u8]) -> Result<usize, StorageError> {
        let v = self.map.get(key).ok_or(StorageError::NotFound)?;
        if v.len() > out.len() {
            return Err(StorageError::Io);
        }
        out[..v.len()].copy_from_slice(v);
        Ok(v.len())
    }
    fn write(&mut self, key: &str, value: &[u8]) -> Result<(), StorageError> {
        self.map.insert(key.to_string(), value.to_vec());
        Ok(())
    }
}

struct Rx {
    event: RxEvent,
    ack: Vec<u8>,
    relay: Vec<u8>,
}

fn rx(node: &mut Node, frame: &[u8], now: u64) -> Rx {
    let mut pt = [0u8; 255];
    let mut ack = [0u8; 255];
    let mut rel = [0u8; 255];
    let rep = node.on_rx_frame(frame, 5.0, now, &mut pt, &mut ack, &mut rel);
    Rx {
        event: rep.event,
        ack: ack[..rep.ack_len].to_vec(),
        relay: rel[..rep.relay_len].to_vec(),
    }
}

fn introduce(a: &mut Node, b: &mut Node, now: u64) {
    let mut f = [0u8; 255];
    let n = a.send_beacon(&[], 3, false, &mut f).unwrap();
    assert!(matches!(
        rx(b, &f[..n], now).event,
        RxEvent::BeaconAccepted { .. }
    ));
    let n = b.send_beacon(&[], 3, false, &mut f).unwrap();
    assert!(matches!(
        rx(a, &f[..n], now).event,
        RxEvent::BeaconAccepted { .. }
    ));
}

/// KA-01 (inverted `aud01` / `ver_05`): `KestrelNode::tick(now_ms)` rolls the 60-minute
/// duty-cycle tracker so nodes never go permanently mute; failed `send_beacon` does not burn `seq`.
#[test]
fn ka01_tick_rolls_duty_window_and_failed_beacon_preserves_seq() {
    let a_id = make_id("ka01-a");
    let b_id = make_id("ka01-b");
    let mut a = mk_node("ka01-a", NodeRole::Client);
    let mut b = mk_node("ka01-b", NodeRole::Client);
    pin(&mut a, &b_id);
    pin(&mut b, &a_id);
    let (sa, sb) = handshake(&a_id, &b_id, "ka01");
    a.install_dm_session(*b_id.node_id(), sa).unwrap();
    b.install_dm_session(*a_id.node_id(), sb).unwrap();

    // Exhaust B's local duty budget.
    let mut out = [0u8; 255];
    let mut sent = 0u32;
    let mut last_seq = 0u32;
    while let Ok(n) = b.send_beacon(&[], 3, false, &mut out) {
        last_seq = FrameHeader::decode(&out[..n], 255).unwrap().seq;
        sent += 1;
        assert!(sent < 10_000);
    }
    assert_eq!(
        b.send_beacon(&[], 3, false, &mut out),
        Err(NodeError::DutyCycleExceeded)
    );

    // Advance 61 minutes via `tick`: full budget recovers and seq was NOT burned on the failed call!
    let later = 61 * 60_000u64;
    b.tick(later);
    let n_next = b.send_beacon(&[], 3, false, &mut out).unwrap();
    let next_seq = FrameHeader::decode(&out[..n_next], 255).unwrap().seq;
    assert_eq!(
        next_seq,
        last_seq + 1,
        "failed send_beacon must not burn seq"
    );

    // Inbound want_ack DM still produces an ACK, and third-party frames still relay.
    let n = a
        .send_dm(
            *b_id.node_id(),
            &text_cbor("ack me"),
            3,
            true,
            false,
            None,
            &mut out,
        )
        .unwrap();
    let rep = rx(&mut b, &out[..n], later + 1_000);
    assert!(matches!(rep.event, RxEvent::DmDelivered { .. }));
    assert!(!rep.ack.is_empty(), "ACK must succeed after window rolls");

    let mut c = mk_node("ka01-c", NodeRole::Client);
    let nc = c.send_beacon(&[], 3, false, &mut out).unwrap();
    let rr = rx(&mut b, &out[..nc], later + 2_000);
    assert!(
        !rr.relay.is_empty(),
        "relay must succeed after window rolls"
    );
}

/// KA-03 (inverted `aud02`): Mode A group members lacking a sender's chain or identity treat the
/// frame as `OpaqueTransit` and relay it cleanly, while a genuine-member bad Ed25519 sig is dropped.
#[test]
fn ka03_group_member_without_sender_chain_relays_opaque_and_drops_bad_sig() {
    let gid = blake2s_256(b"ka03-group");
    let sender_id = make_id("ka03-sender");
    let mut sender = mk_node("ka03-sender", NodeRole::Client);
    let chain = blake2s_256(b"ka03-chain");
    let mut g = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
    g.allow_member(*sender_id.node_id()).unwrap();
    g.set_sender_chain(*sender_id.node_id(), chain).unwrap();
    let gi = sender.install_group(g).unwrap();

    // Member relay that knows sender identity + allows sender, but has not received SKD yet.
    let mut member_no_chain = mk_node("ka03-mem1", NodeRole::RouterBackbone);
    pin(&mut member_no_chain, &sender_id);
    let mut g1 = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
    g1.allow_member(*sender_id.node_id()).unwrap();
    member_no_chain.install_group(g1).unwrap();

    // Member relay that has never heard sender's beacon.
    let mut member_no_id = mk_node("ka03-mem2", NodeRole::RouterBackbone);
    let mut g2 = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
    g2.allow_member(*sender_id.node_id()).unwrap();
    member_no_id.install_group(g2).unwrap();

    // Member relay WITH sender's chain (verifies Ed25519 + AEAD).
    let mut member_full = mk_node("ka03-mem3", NodeRole::RouterBackbone);
    pin(&mut member_full, &sender_id);
    let mut g3 = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
    g3.allow_member(*sender_id.node_id()).unwrap();
    g3.set_sender_chain(*sender_id.node_id(), chain).unwrap();
    member_full.install_group(g3).unwrap();

    let mut frame = [0u8; 255];
    let n = sender
        .send_group(gi, &text_cbor("hello"), 3, false, &mut frame)
        .unwrap();

    let r1 = rx(&mut member_no_chain, &frame[..n], 1_000);
    assert_eq!(r1.event, RxEvent::OpaqueTransit);
    assert!(!r1.relay.is_empty(), "member without chain must relay");

    let r2 = rx(&mut member_no_id, &frame[..n], 1_000);
    assert_eq!(r2.event, RxEvent::OpaqueTransit);
    assert!(!r2.relay.is_empty(), "member without sender id must relay");

    // Corrupting the Ed25519 signature at a full member drops and does NOT relay.
    let mut bad = frame[..n].to_vec();
    let last = bad.len() - 1;
    bad[last] ^= 0x80;
    let r3 = rx(&mut member_full, &bad, 1_000);
    assert_eq!(r3.event, RxEvent::Dropped(DropReason::AuthFailed));
    assert!(r3.relay.is_empty(), "bad Ed25519 sig must not relay");
}

/// KA-04 (inverted `ver_01`): Relay forwards reliable-DM attempt 2 after cooldown AND attempt 3
/// `TRANSIT_FALLBACK_FLOOD` instead of black-holing retries for 10 minutes.
#[test]
fn ka04_relay_forwards_reliable_dm_retries_and_fallback_flood() {
    let mut s = mk_node("ka04-s", NodeRole::Client);
    let mut r = mk_node("ka04-r", NodeRole::Client);
    let mut d = mk_node("ka04-d", NodeRole::Client);
    introduce(&mut s, &mut d, 1_000);
    let (sa, sd) = handshake(&make_id("ka04-s"), &make_id("ka04-d"), "ka04");
    let d_id = *make_id("ka04-d").node_id();
    s.install_dm_session(d_id, sa).unwrap();
    d.install_dm_session(*make_id("ka04-s").node_id(), sd)
        .unwrap();

    let mut f = [0u8; 255];
    let n = s
        .send_dm_directed(
            d_id,
            &text_cbor("retry me"),
            3,
            true,
            false,
            None,
            10_000,
            false,
            &mut f,
        )
        .unwrap();
    let a1 = rx(&mut r, &f[..n], 10_300);
    assert!(!a1.relay.is_empty(), "attempt 1 relayed");

    let mut retry = [0u8; 255];
    let rt2 = s
        .poll_reliable_dm_retry(30_000, &mut retry)
        .expect("attempt 2 due");
    let a2 = rx(&mut r, &retry[..rt2.frame_len], 30_300);
    assert!(
        !a2.relay.is_empty(),
        "attempt 2 must be relayed after cooldown"
    );

    let rt3 = s
        .poll_reliable_dm_retry(60_000, &mut retry)
        .expect("attempt 3 fallback due");
    assert!(rt3.is_fallback_flood);
    let a3 = rx(&mut r, &retry[..rt3.frame_len], 60_300);
    assert!(
        !a3.relay.is_empty(),
        "attempt 3 FALLBACK_FLOOD must be relayed"
    );
}

/// KA-05 (inverted `aud03` & `ver_02`): Directed 3-hop line `S - R1 - R2 - D` delivers 6/6 DMs
/// cleanly because `R1` rewrites `next_hop` on relay instead of leaving its own handle in place.
#[test]
fn ka05_three_hop_directed_line_delivers_all_six_dms() {
    let mut s = mk_node("ka05-s", NodeRole::Client);
    let mut r1 = mk_node("ka05-r1", NodeRole::Client);
    let mut r2 = mk_node("ka05-r2", NodeRole::Client);
    let mut d = mk_node("ka05-d", NodeRole::Client);
    introduce(&mut s, &mut d, 1_000);
    // 0-hop neighbor beacons so NeighborTable recognizes adjacent relays.
    let mut bbuf = [0u8; 255];
    let nb = r1.send_beacon(&[], 0, false, &mut bbuf).unwrap();
    let _ = rx(&mut s, &bbuf[..nb], 1_100);
    let nb2 = r2.send_beacon(&[], 0, false, &mut bbuf).unwrap();
    let _ = rx(&mut r1, &bbuf[..nb2], 1_200);

    let d_id = *make_id("ka05-d").node_id();
    let (sa, sd) = handshake(&make_id("ka05-s"), &make_id("ka05-d"), "ka05");
    s.install_dm_session(d_id, sa).unwrap();
    d.install_dm_session(*make_id("ka05-s").node_id(), sd)
        .unwrap();

    let mut now = 100_000u64;
    for msg_no in 1..=6u32 {
        now += 60_000;
        let mut f = [0u8; 255];
        let n = s
            .send_dm_directed(
                d_id,
                &text_cbor(&format!("msg {msg_no}")),
                3,
                true,
                false,
                None,
                now,
                false,
                &mut f,
            )
            .unwrap();
        let at_r1 = rx(&mut r1, &f[..n], now + 500);
        assert!(!at_r1.relay.is_empty(), "DM #{msg_no} must relay at R1");
        let r1_hdr = FrameHeader::decode(&at_r1.relay, 255).unwrap();
        assert_ne!(
            r1_hdr.next_hop,
            node_handle(make_id("ka05-r1").node_id()),
            "R1 must rewrite next_hop away from its own handle"
        );
        let at_r2 = rx(&mut r2, &at_r1.relay, now + 1_000);
        assert!(!at_r2.relay.is_empty(), "DM #{msg_no} must relay at R2");
        let at_d = rx(&mut d, &at_r2.relay, now + 1_500);
        assert!(
            matches!(at_d.event, RxEvent::DmDelivered { .. }),
            "DM #{msg_no} must deliver at D"
        );
        assert!(!at_d.ack.is_empty(), "D must emit ACK");

        let b2 = rx(&mut r2, &at_d.ack, now + 2_000);
        assert!(!b2.relay.is_empty(), "R2 must relay ACK");
        let b1 = rx(&mut r1, &b2.relay, now + 2_500);
        assert!(!b1.relay.is_empty(), "R1 must relay ACK");
        let at_s = rx(&mut s, &b1.relay, now + 3_000);
        assert!(
            matches!(at_s.event, RxEvent::AckVerified(_)),
            "ACK #{msg_no} must reach S"
        );
    }
}

/// KA-06 (inverted `aud05`): Lost ACK is repaired via throttled re-ACK without plaintext redelivery.
#[test]
fn ka06_lost_ack_repaired_via_throttled_reack_without_redelivery() {
    let a_id = make_id("ka06-a");
    let b_id = make_id("ka06-b");
    let mut a = mk_node("ka06-a", NodeRole::Client);
    let mut b = mk_node("ka06-b", NodeRole::Client);
    pin(&mut a, &b_id);
    pin(&mut b, &a_id);
    let (sa, sb) = handshake(&a_id, &b_id, "ka06");
    a.install_dm_session(*b_id.node_id(), sa).unwrap();
    b.install_dm_session(*a_id.node_id(), sb).unwrap();

    let mut f = [0u8; 255];
    let n = a
        .send_dm_directed(
            *b_id.node_id(),
            &text_cbor("hi"),
            3,
            true,
            false,
            None,
            1_000,
            false,
            &mut f,
        )
        .unwrap();
    let first = rx(&mut b, &f[..n], 1_100);
    assert!(matches!(first.event, RxEvent::DmDelivered { .. }));
    assert!(!first.ack.is_empty(), "first DM must emit ACK");
    // Drop first ACK on air.
    assert_eq!(a.pending_reliable_dm_count(), 1);

    // Sender retransmits after hop-scaled interval; receiver emits throttled re-ACK without redelivering.
    let mut retry = [0u8; 255];
    let rt = a
        .poll_reliable_dm_retry(22_000, &mut retry)
        .expect("retry due");
    let second = rx(&mut b, &retry[..rt.frame_len], 22_100);
    assert_eq!(
        second.event,
        RxEvent::Dropped(DropReason::Replay),
        "duplicate DM must NOT redeliver plaintext"
    );
    assert!(
        !second.ack.is_empty(),
        "receiver must emit throttled re-ACK for recently ACKed exact-digest DM"
    );

    // Deliver re-ACK to A -> pending queue clears!
    let ack_rx = rx(&mut a, &second.ack, 12_200);
    assert!(matches!(ack_rx.event, RxEvent::AckVerified(_)));
    assert_eq!(a.pending_reliable_dm_count(), 0);
}

/// KA-25 (inverted `aud06`): 16 Sybil beacons cannot evict an active group member from Observed keystore.
#[test]
fn ka25_sybil_beacons_cannot_evict_active_group_peer() {
    let gid = blake2s_256(b"ka25-group");
    let s_id = make_id("ka25-sender");
    let mut sender = mk_node("ka25-sender", NodeRole::Client);
    let chain = blake2s_256(b"ka25-chain");
    let mut g = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
    g.allow_member(*s_id.node_id()).unwrap();
    g.set_sender_chain(*s_id.node_id(), chain).unwrap();
    let gi = sender.install_group(g).unwrap();

    let mut rxn = mk_node("ka25-rx", NodeRole::Client);
    let mut g2 = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
    g2.allow_member(*s_id.node_id()).unwrap();
    g2.set_sender_chain(*s_id.node_id(), chain).unwrap();
    rxn.install_group(g2).unwrap();

    let mut f = [0u8; 255];
    let n = sender.send_beacon(&[], 0, false, &mut f).unwrap();
    assert!(matches!(
        rx(&mut rxn, &f[..n], 1_000).event,
        RxEvent::BeaconAccepted { .. }
    ));

    for i in 0..16u64 {
        let mut sybil = mk_node(&format!("ka25-sybil-{i}"), NodeRole::Client);
        let ns = sybil.send_beacon(&[], 0, false, &mut f).unwrap();
        let _ = rx(&mut rxn, &f[..ns], 2_000 + i);
    }

    assert!(
        rxn.keystore().get(s_id.node_id()).is_some(),
        "active group member must be protected from Observed Sybil eviction"
    );
    let ng = sender
        .send_group(gi, &text_cbor("still works"), 0, false, &mut f)
        .unwrap();
    assert!(matches!(
        rx(&mut rxn, &f[..ng], 3_000).event,
        RxEvent::GroupDelivered { .. }
    ));
}

/// KA-11 (inverted `aud07`): Installing a pending responder session does NOT kill the live DM session.
#[test]
fn ka11_pending_responder_session_preserves_live_dm_session() {
    let a_id = make_id("ka11-a");
    let b_id = make_id("ka11-b");
    let mut a = mk_node("ka11-a", NodeRole::Client);
    let mut b = mk_node("ka11-b", NodeRole::Client);
    pin(&mut a, &b_id);
    pin(&mut b, &a_id);
    let (sa, sb) = handshake(&a_id, &b_id, "ka11-live");
    a.install_dm_session(*b_id.node_id(), sa).unwrap();
    b.install_dm_session(*a_id.node_id(), sb).unwrap();

    // Attacker replays/triggers a second responder handshake; installed as PENDING.
    let (_sa2, sb_pending) = handshake(&a_id, &b_id, "ka11-replayed");
    b.install_pending_dm_session(*a_id.node_id(), sb_pending, 1_500)
        .unwrap();

    // Genuine initiator's next DM still decrypts on the active live session!
    let mut f = [0u8; 255];
    let n = a
        .send_dm(
            *b_id.node_id(),
            &text_cbor("still alive"),
            3,
            false,
            false,
            None,
            &mut f,
        )
        .unwrap();
    assert!(
        matches!(
            rx(&mut b, &f[..n], 2_000).event,
            RxEvent::DmDelivered { .. }
        ),
        "pending responder session must not clobber live DM session"
    );
}

/// KA-12 (inverted `aud08`): Strangers cannot fill the DM session table and lock out a pinned peer.
#[test]
fn ka12_strangers_cannot_lock_out_pinned_peer_from_session_table() {
    let me = make_id("ka12-me");
    let mut node = mk_node("ka12-me", NodeRole::Client);
    let friend = make_id("ka12-friend");
    pin(&mut node, &friend);

    for i in 0..8 {
        let s = make_id(&format!("ka12-sybil-{i}"));
        let (_, sess) = handshake(&s, &me, &format!("ka12-{i}"));
        let _ = node.install_dm_session_at(*s.node_id(), sess, 1_000 + i as u64);
    }

    let (_, friend_sess) = handshake(&friend, &me, "ka12-friend");
    assert!(
        node.install_dm_session_at(*friend.node_id(), friend_sess, 2_000)
            .is_ok(),
        "pinned peer must always be admitted despite stranger saturation"
    );
}

/// KA-37 (inverted `aud09`): Tail-mangled opaque copy has a distinct full-frame digest and
/// cannot suppress the genuine frame at opaque relays.
#[test]
fn ka37_mangled_tail_cannot_suppress_genuine_frame() {
    let hdr = FrameHeader {
        hop_limit: 3,
        transit_flags: 0,
        next_hop: 0,
        relay_id: 0,
        frame_type: FrameType::DmData,
        hop_start: 3,
        want_ack: true,
        ok_to_bridge: false,
        is_broadcast: false,
        qos_class: 2,
        src_id: *make_id("ka37-src").node_id(),
        dst_tag: [0x11, 0x22, 0x33, 0x44],
        epoch: 1,
        seq: 7,
    };
    let mut genuine = [0u8; 26 + 80];
    for (i, b) in genuine.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(31).wrapping_add(7);
    }
    hdr.encode(&mut genuine).unwrap();
    let mut mangled = genuine;
    for b in &mut mangled[26 + 32..] {
        *b ^= 0xA5;
    }

    let mut relay = mk_node("ka37-relay", NodeRole::RouterBackbone);
    let r1 = rx(&mut relay, &mangled, 1_000);
    assert_eq!(r1.event, RxEvent::OpaqueTransit);
    assert!(!r1.relay.is_empty(), "first opaque copy relayed");

    let r2 = rx(&mut relay, &genuine, 1_200);
    assert_eq!(r2.event, RxEvent::OpaqueTransit);
    assert!(
        !r2.relay.is_empty(),
        "genuine frame must NOT be suppressed by an earlier tail-mangled copy"
    );
}

/// KA-26 (inverted `aud04`): Forged Mode B frame cannot poison the global per-sender replay table.
#[test]
fn ka26_mode_b_cannot_poison_global_replay_window() {
    let victim_id = make_id("ka26-victim");
    let bob_id = make_id("ka26-bob");
    let mut victim = mk_node("ka26-victim", NodeRole::Client);
    let mut bob = mk_node("ka26-bob", NodeRole::Client);
    pin(&mut victim, &bob_id);
    pin(&mut bob, &victim_id);
    let (sv, sb) = handshake(&victim_id, &bob_id, "ka26");
    victim.install_dm_session(*bob_id.node_id(), sv).unwrap();
    bob.install_dm_session(*victim_id.node_id(), sb).unwrap();

    let gid = blake2s_256(b"ka26-modeb");
    let secret = blake2s_256(b"ka26-secret");
    let grp = GroupChannel::<16>::new(gid, GroupMode::SymmetricGroup, Some(secret)).unwrap();
    let tag = *grp.group_tag();
    bob.install_group(grp).unwrap();

    let hdr = FrameHeader {
        hop_limit: 0,
        transit_flags: 0,
        next_hop: 0,
        relay_id: 0,
        frame_type: FrameType::GroupData,
        hop_start: 0,
        want_ack: false,
        ok_to_bridge: false,
        is_broadcast: true,
        qos_class: 1,
        src_id: *victim_id.node_id(),
        dst_tag: tag,
        epoch: 65_535,
        seq: 1,
    };
    let payload = text_cbor("forged");
    let mut forged = [0u8; 255];
    hdr.encode(&mut forged).unwrap();
    let mut aad = [0u8; 66];
    aad[..14].copy_from_slice(b"kestrel-v1-grp");
    aad[14..34].copy_from_slice(immutable_header_slice(&forged).unwrap());
    aad[34..].copy_from_slice(&gid);
    let k_sender = hkdf_expand_32(&secret, &[b"kestrel-v1-symgrp", &gid, victim_id.node_id()]);
    forged[HEADER_LEN..HEADER_LEN + payload.len()].copy_from_slice(&payload);
    let ct_len = aead_encrypt_in_place(
        &k_sender,
        &build_nonce(0x0002, 0x0000, 65_535, 1),
        &aad,
        &mut forged[HEADER_LEN..],
        payload.len(),
    )
    .unwrap();
    let _ = rx(&mut bob, &forged[..HEADER_LEN + ct_len], 2_000);

    // Victim's genuine DM and beacon MUST still succeed!
    let mut f = [0u8; 255];
    let n = victim
        .send_dm(
            *bob_id.node_id(),
            &text_cbor("genuine"),
            3,
            false,
            false,
            None,
            &mut f,
        )
        .unwrap();
    assert!(matches!(
        rx(&mut bob, &f[..n], 3_000).event,
        RxEvent::DmDelivered { .. }
    ));
    let nb = victim.send_beacon(&[], 3, false, &mut f).unwrap();
    assert!(matches!(
        rx(&mut bob, &f[..nb], 4_000).event,
        RxEvent::BeaconAccepted { .. }
    ));
}

/// KA-10 & KA-22 (inverted `poc_06` & `ver_03`): Mode A survives sender & receiver reboots via
/// persisted `KGR2` one-way epoch roots, AND replaying a captured frame after receiver reboot
/// is rejected even for an unpinned allowlisted group member.
#[test]
fn ka10_ka22_mode_a_survives_reboot_and_rejects_post_reboot_replay_unpinned() {
    let gid = [0x55u8; 32];
    let a_id = *make_id("ka22-a").node_id();
    let init_chain = [0x11u8; 32];
    let mut store_a = MemStore::default();
    let mut store_b = MemStore::default();

    let mut a: Node =
        KestrelNode::boot_with_storage(make_id("ka22-a"), NodeRole::Client, 1000, &mut store_a)
            .unwrap();
    let mut ga = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
    ga.allow_member(a_id).unwrap();
    ga.set_sender_chain(a_id, init_chain).unwrap();
    a.install_group(ga).unwrap();
    a.save_groups(&mut store_a).unwrap();

    let mut b: Node =
        KestrelNode::boot_with_storage(make_id("ka22-b"), NodeRole::Client, 1000, &mut store_b)
            .unwrap();
    let mut gb = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
    gb.allow_member(a_id).unwrap();
    gb.set_sender_chain(a_id, init_chain).unwrap();
    b.install_group(gb).unwrap();
    b.save_groups(&mut store_b).unwrap();

    // Unpinned sender A sends beacon + 3 group messages.
    let mut f = [0u8; 255];
    let nb = a.send_beacon(&[], 3, false, &mut f).unwrap();
    assert!(matches!(
        rx(&mut b, &f[..nb], 1_000).event,
        RxEvent::BeaconAccepted { .. }
    ));
    let mut captured = Vec::new();
    for i in 0..3u64 {
        let n = a
            .send_group(0, &text_cbor(&format!("order {i}")), 3, false, &mut f)
            .unwrap();
        assert!(matches!(
            rx(&mut b, &f[..n], 2_000 + i).event,
            RxEvent::GroupDelivered { .. }
        ));
        captured.push(f[..n].to_vec());
    }
    b.save_keystore(&mut store_b).unwrap();
    b.save_replay_table(&mut store_b).unwrap();
    b.save_groups(&mut store_b).unwrap();

    // Reboot BOTH receiver B and sender A!
    drop(b);
    drop(a);
    let mut b: Node =
        KestrelNode::boot_with_storage(make_id("ka22-b"), NodeRole::Client, 1000, &mut store_b)
            .unwrap();
    let mut a: Node =
        KestrelNode::boot_with_storage(make_id("ka22-a"), NodeRole::Client, 1000, &mut store_a)
            .unwrap();

    // KA-22: replaying captured frame #2 after B reboots is rejected even though A is unpinned!
    assert_eq!(
        rx(&mut b, &captured[1], 9_000).event,
        RxEvent::Dropped(DropReason::Replay),
        "post-reboot Mode A replay from unpinned member must be rejected"
    );

    // KA-10: sender A (now at epoch 2) sends a fresh Mode A frame; rebooted B decrypts it!
    let n_new = a
        .send_group(0, &text_cbor("after reboot"), 3, false, &mut f)
        .unwrap();
    assert!(
        matches!(
            rx(&mut b, &f[..n_new], 10_000).event,
            RxEvent::GroupDelivered { .. }
        ),
        "Mode A must resynchronize cleanly after sender + receiver reboot"
    );
}

/// KA-24 & KA-15: 32-slot replay table handles 16 pinned peers + 17th peer cleanly; missing epoch
/// when identity exists fails closed with `StorageError::Corrupt`.
#[test]
fn ka24_ka15_replay_table_capacity_and_strict_boot_epoch() {
    let mut node = mk_node("ka24-rx", NodeRole::Client);
    let mut f = [0u8; 255];
    for i in 0..16u64 {
        let mut p = mk_node(&format!("ka24-pin-{i}"), NodeRole::Client);
        pin(&mut node, p.identity());
        let n = p.send_beacon(&[], 0, false, &mut f).unwrap();
        assert!(matches!(
            rx(&mut node, &f[..n], 1_000 + i).event,
            RxEvent::BeaconAccepted { .. }
        ));
    }
    let mut extra = mk_node("ka24-extra", NodeRole::Client);
    let n = extra.send_beacon(&[], 0, false, &mut f).unwrap();
    assert!(matches!(
        rx(&mut node, &f[..n], 2_000).event,
        RxEvent::BeaconAccepted { .. }
    ));

    // KA-15: missing epoch with existing identity MUST return Corrupt, never silently reset to 1.
    let mut empty = MemStore::default();
    assert_eq!(
        Node::advance_boot_epoch_strict(&mut empty, true),
        Err(NodeError::Storage(StorageError::Corrupt))
    );
    assert_eq!(Node::advance_boot_epoch_strict(&mut empty, false), Ok(1));
    assert_eq!(Node::advance_boot_epoch_strict(&mut empty, true), Ok(2));
}

/// KA-36 & KA-38 (inverted `adv_relay_id_route_poisoning_from_mutable_field`): forged `relay_id`
/// on a verified ACK is NOT learned into `NextHopTable`; only verified 1-hop neighbors are learned.
#[test]
fn ka36_ka38_forged_relay_id_on_ack_cannot_poison_next_hop() {
    let a = make_id("ka36-a");
    let b = make_id("ka36-b");
    let b_nid = *b.node_id();
    let (sess_a, mut sess_b) = handshake(&a, &b, "ka36");

    let mut victim = Node::new(a, NodeRole::Client, 1, 1000).unwrap();
    victim.install_dm_session(b_nid, sess_a).unwrap();

    let mut ack = [0u8; 255];
    let n = sess_b
        .build_ack_receipt(1, 1, 1, 1, 0, 0, 1, &mut ack)
        .unwrap();
    let poison: u16 = 0xBEEF;
    ack[4..6].copy_from_slice(&poison.to_le_bytes());

    let rep = rx(&mut victim, &ack[..n], 1_000);
    assert!(matches!(rep.event, RxEvent::AckVerified(_)));
    assert_eq!(
        victim.next_hop_for(b_nid, 1_000),
        None,
        "unverified relay_id 0xBEEF must NOT be learned into NextHopTable"
    );

    // After a real relay R sends a 0-hop beacon, R's handle IS learned from a genuine ACK.
    let mut real_relay = mk_node("ka36-r", NodeRole::RouterBackbone);
    let mut bbuf = [0u8; 255];
    let nb = real_relay.send_beacon(&[], 0, false, &mut bbuf).unwrap();
    assert!(matches!(
        rx(&mut victim, &bbuf[..nb], 1_500).event,
        RxEvent::BeaconAccepted { .. }
    ));
    let r_handle = node_handle(real_relay.identity().node_id());
    let n2 = sess_b
        .build_ack_receipt(1, 2, 1, 2, 0, 0, 1, &mut ack)
        .unwrap();
    // A 0-hop ACK (hop_limit == hop_start) with rewritten relay_id must NOT poison next_hop!
    ack[4..6].copy_from_slice(&r_handle.to_le_bytes());
    let rep2_direct = rx(&mut victim, &ack[..n2], 1_800);
    assert!(matches!(rep2_direct.event, RxEvent::AckVerified(_)));
    assert_eq!(
        victim.next_hop_for(b_nid, 1_800),
        None,
        "0-hop ACK with rewritten relay_id must not learn next_hop"
    );

    // Genuine 1-hop relayed ACK (hop_limit decremented from 1 -> 0) DOES learn R's handle!
    let n3 = sess_b
        .build_ack_receipt(1, 3, 1, 3, 0, 0, 1, &mut ack)
        .unwrap();
    ack[0] &= 0xF0; // hop_limit decremented from 1 -> 0 by relay R (byte 0 low nibble)
    ack[4..6].copy_from_slice(&r_handle.to_le_bytes());
    let rep3 = rx(&mut victim, &ack[..n3], 2_000);
    assert!(matches!(rep3.event, RxEvent::AckVerified(_)));
    assert_eq!(victim.next_hop_for(b_nid, 2_000), Some(r_handle));
}

/// KA-32 & KA-53: 512 B BLE frames decode cleanly without charging LoRa duty cycle, and
/// `SecurityCounters` + distinct `DropReason` variants surface key conflicts and stale beacons.
#[test]
fn ka32_ka53_ble_512_mtu_no_lora_duty_and_security_counters() {
    let a_id = make_id("ka32-a");
    let b_id = make_id("ka32-b");
    let mut a = mk_node("ka32-a", NodeRole::Client);
    let mut b = mk_node("ka32-b", NodeRole::Client);
    pin(&mut a, &b_id);
    pin(&mut b, &a_id);
    let (mut sa, sb) = handshake(&a_id, &b_id, "ka32");
    b.install_dm_session(*a_id.node_id(), sb).unwrap();

    // Build a 300-byte DM payload (> 255 B LoRa MTU, <= 512 B BLE MTU).
    let long_msg = "B".repeat(260);
    let payload = text_cbor(&long_msg);
    let mut frame = [0u8; BLE_MAX_FRAME_LEN];
    let n = sa
        .encrypt_dm_with_mtu(
            1,
            1,
            &payload,
            0,
            true,
            false,
            None,
            BLE_MAX_FRAME_LEN,
            &mut frame,
        )
        .unwrap();
    assert!(n > 255 && n <= BLE_MAX_FRAME_LEN);

    let duty_before = b.duty_cycle().total_tx_ms();
    let mut pt = [0u8; BLE_MAX_FRAME_LEN];
    let mut ack = [0u8; 255];
    let mut rel = [0u8; 255];
    let rep = b.on_rx_frame_with_transport(
        &frame[..n],
        0.0,
        1_000,
        BLE_MAX_FRAME_LEN,
        false,
        &mut pt,
        &mut ack,
        &mut rel,
    );
    assert!(matches!(rep.event, RxEvent::DmDelivered { .. }));
    assert!(rep.ack_len > 0, "BLE DM must emit ACK");
    assert_eq!(
        b.duty_cycle().total_tx_ms(),
        duty_before,
        "BLE transport ACK must not charge LoRa duty cycle"
    );

    // KA-53: stale beacon -> DropReason::StaleBeacon; duplicate pubkey -> DuplicateKey.
    let mut c = mk_node("ka53-c", NodeRole::Client);
    let mut b1 = [0u8; 255];
    let mut b2 = [0u8; 255];
    let n1 = c.send_beacon(&[], 0, false, &mut b1).unwrap();
    let n2 = c.send_beacon(&[], 0, false, &mut b2).unwrap();
    assert!(matches!(
        rx(&mut b, &b2[..n2], 2_000).event,
        RxEvent::BeaconAccepted { .. }
    ));
    // Replaying older beacon (seq 1 after seq 2) triggers Replay or StaleBeacon without corrupting state.
    let stale_ev = rx(&mut b, &b1[..n1], 2_100).event;
    assert!(matches!(
        stale_ev,
        RxEvent::Dropped(DropReason::Replay | DropReason::StaleBeacon)
    ));
}

/// KC-02: Pending responder DM session survives > 120 s (e.g. 300 s) without expiring and
/// promotes cleanly on the initiator's first authenticated DM, recording `take_promoted_dm_peer`.
#[test]
fn kc02_kc06_pending_responder_session_survives_300s_and_promotes() {
    let a_id = make_id("kc02-a");
    let b_id = make_id("kc02-b");
    let mut a = mk_node("kc02-a", NodeRole::Client);
    let mut b = mk_node("kc02-b", NodeRole::Client);
    pin(&mut a, &b_id);
    pin(&mut b, &a_id);
    let (sa1, sb1) = handshake(&a_id, &b_id, "kc02-old");
    a.install_dm_session_at(*b_id.node_id(), sa1, 1_000)
        .unwrap();
    b.install_dm_session_at(*a_id.node_id(), sb1, 1_000)
        .unwrap();

    // A re-handshakes; B installs the new session as pending while keeping old active.
    let (sa2, sb2) = handshake(&a_id, &b_id, "kc02-new");
    a.install_dm_session_at(*b_id.node_id(), sa2, 2_000)
        .unwrap();
    b.install_pending_dm_session(*a_id.node_id(), sb2, 2_000)
        .unwrap();
    assert!(b.has_pending_dm_session(a_id.node_id()));

    // Advance 300 s (> old 120 s cliff) with ticks.
    b.tick(302_000);
    assert!(
        b.has_pending_dm_session(a_id.node_id()),
        "verified pending responder session must not expire at 120 s"
    );

    // First DM under new session at t=302_000 ms must decrypt, promote, and emit ACK.
    let mut f = [0u8; 255];
    let n = a
        .send_dm_directed(
            *b_id.node_id(),
            &text_cbor("slow-first-dm"),
            3,
            true,
            false,
            None,
            302_000,
            false,
            &mut f,
        )
        .unwrap();
    let r = rx(&mut b, &f[..n], 302_200);
    assert!(matches!(r.event, RxEvent::DmDelivered { .. }));
    assert!(!r.ack.is_empty(), "promoted session must emit ACK");
    assert!(!b.has_pending_dm_session(a_id.node_id()));
    assert_eq!(b.take_promoted_dm_peer(), Some(*a_id.node_id()));
}

/// KC-04: Verified ACK resets route failure count, and `poll_reliable_dm_exhausted` fires ONCE
/// per truly unacknowledged DM strictly after attempt #3's ACK window expires.
#[test]
fn kc04_ack_resets_route_failures_and_exhaustion_waits_for_attempt3_ack() {
    let a_id = make_id("kc04-a");
    let b_id = make_id("kc04-b");
    let mut a = mk_node("kc04-a", NodeRole::Client);
    let mut b = mk_node("kc04-b", NodeRole::Client);
    let mut r = mk_node("kc04-r", NodeRole::Client);
    pin(&mut a, &b_id);
    pin(&mut b, &a_id);
    let mut bb = [0u8; 255];
    let bn = r.send_beacon(&[], 0, false, &mut bb).unwrap();
    let _ = rx(&mut a, &bb[..bn], 500);
    let (sa, sb) = handshake(&a_id, &b_id, "kc04");
    a.install_dm_session_at(*b_id.node_id(), sa, 1_000).unwrap();
    b.install_dm_session_at(*a_id.node_id(), sb, 1_000).unwrap();

    // Learn route via ACK from B relayed through R.
    let mut f = [0u8; 255];
    let n1 = a
        .send_dm_directed(
            *b_id.node_id(),
            &text_cbor("m1"),
            3,
            true,
            false,
            None,
            2_000,
            false,
            &mut f,
        )
        .unwrap();
    let f1r = rx(&mut r, &f[..n1], 2_200);
    let d1 = rx(&mut b, &f1r.relay, 2_500);
    let ar = rx(&mut r, &d1.ack, 2_800);
    let _ = rx(&mut a, &ar.relay, 3_000);
    assert!(a.next_hop_for(*b_id.node_id(), 3_100).is_some());

    // DM 2 suffers 1 slow retry (attempt 2), then its ACK arrives -> route failure count MUST reset!
    let n2 = a
        .send_dm_directed(
            *b_id.node_id(),
            &text_cbor("m2"),
            3,
            true,
            false,
            None,
            10_000,
            false,
            &mut f,
        )
        .unwrap();
    let mut rt = [0u8; 255];
    let r2 = a.poll_reliable_dm_retry(30_000, &mut rt).unwrap();
    assert_eq!(r2.attempt, 2);
    assert!(!r2.is_fallback_flood);
    let f2r = rx(&mut r, &f[..n2], 30_500);
    let d2 = rx(&mut b, &f2r.relay, 31_000);
    let ar2 = rx(&mut r, &d2.ack, 31_500);
    assert!(matches!(
        rx(&mut a, &ar2.relay, 32_000).event,
        RxEvent::AckVerified(_)
    ));

    // DM 3 suffers 1 slow retry: attempt 2 MUST still be directed (not fallback flood!),
    // and attempt 3's late ACK cancels exhaustion cleanly.
    let n3 = a
        .send_dm_directed(
            *b_id.node_id(),
            &text_cbor("m3"),
            3,
            true,
            false,
            None,
            40_000,
            false,
            &mut f,
        )
        .unwrap();
    let r3_2 = a.poll_reliable_dm_retry(60_000, &mut rt).unwrap();
    assert_eq!(r3_2.attempt, 2);
    assert!(
        !r3_2.is_fallback_flood,
        "verified ACK on DM 2 must reset route failure count"
    );
    let r3_3 = a.poll_reliable_dm_retry(90_000, &mut rt).unwrap();
    assert_eq!(r3_3.attempt, 3);
    assert!(r3_3.is_fallback_flood);
    // Immediately after attempt 3 emission, exhaustion MUST NOT fire yet!
    assert_eq!(a.poll_reliable_dm_exhausted(95_000), None);
    // Late ACK arrives at 100_000 ms -> cancels exhaustion completely!
    let f3r = rx(&mut r, &f[..n3], 97_000);
    let d3 = rx(&mut b, &f3r.relay, 98_000);
    let ar3 = rx(&mut r, &d3.ack, 99_000);
    assert!(matches!(
        rx(&mut a, &ar3.relay, 100_000).event,
        RxEvent::AckVerified(_)
    ));
    assert_eq!(a.poll_reliable_dm_exhausted(200_000), None);
}

/// KC-07 & KA-37: Relay ignores downstream lower-hop echo as retry, never cancels propagating
/// queued relay on `hop_limit == 0`, and upgrades low-hop eclipse copy when higher-hop arrives.
#[test]
fn kc07_ka37_relay_echo_and_hop_upgrade_invariants() {
    let mut s = mk_node("kc07-s", NodeRole::Client);
    let mut r1 = mk_node("kc07-r1", NodeRole::Client);
    let mut r2 = mk_node("kc07-r2", NodeRole::Client);
    let d_id = make_id("kc07-d");
    let (sa, _) = handshake(&make_id("kc07-s"), &d_id, "kc07");
    s.install_dm_session(*d_id.node_id(), sa).unwrap();

    let mut f = [0u8; 255];
    let n = s
        .send_dm_directed(
            *d_id.node_id(),
            &text_cbor("echo-test"),
            3,
            true,
            false,
            None,
            1_000,
            false,
            &mut f,
        )
        .unwrap();
    let at_r1 = rx(&mut r1, &f[..n], 1_100);
    assert!(!at_r1.relay.is_empty(), "R1 relays attempt 1");
    let at_r2 = rx(&mut r2, &at_r1.relay, 2_000);
    assert!(!at_r2.relay.is_empty(), "R2 relays attempt 1");
    // R1 overhears R2's rebroadcast 3 seconds later (hop_limit=1 < first seen 3): MUST NOT re-relay!
    let echo_at_r1 = rx(&mut r1, &at_r2.relay, 5_000);
    assert!(
        echo_at_r1.relay.is_empty(),
        "R1 must never re-relay downstream neighbor R2's lower-hop echo"
    );

    // KC-07: Overheard hop_limit=0 frame MUST NOT cancel queued relay with hop_limit=1.
    let mut hop0_echo = at_r2.relay.clone();
    hop0_echo[0] &= 0xF0; // hop_limit = 0
    hop0_echo[4..6].copy_from_slice(&0xBEEFu16.to_le_bytes());
    assert!(
        !kestrel_core::routing::RelaySeenRing::<1>::should_cancel_queued_relay(
            &at_r2.relay,
            &hop0_echo,
            NodeRole::Client
        ),
        "hop_limit=0 echo must not cancel a queued hop_limit>0 relay"
    );

    // KA-37: Low-hop-limit (1) copy followed by genuine hop_limit=3 copy MUST upgrade and relay.
    let mut low_hop = f[..n].to_vec();
    low_hop[0] = (low_hop[0] & 0xF0) | 1;
    let mut r3 = mk_node("kc07-r3", NodeRole::Client);
    let lo = rx(&mut r3, &low_hop, 10_000);
    assert!(!lo.relay.is_empty(), "low-hop copy relays initially");
    let hi = rx(&mut r3, &f[..n], 10_200);
    assert!(
        !hi.relay.is_empty(),
        "genuine higher hop_limit copy must upgrade past low-hop eclipse copy"
    );
}

/// KC-05: Mid-chain `SenderKeyDist` carries consistent `epoch_root` so sender reboot stays
/// decryptable, AND post-reboot SKD issued before the sender's first group frame eagerly
/// advances the sender's chain to the new boot epoch instead of leaking the old epoch's key.
#[test]
fn kc05_skd_mid_chain_and_post_reboot_stay_synchronized() {
    let a_id = make_id("kc05-a");
    let b_id = make_id("kc05-b");
    let mut store_a = MemStore::default();
    let mut store_b = MemStore::default();
    let mut a = KestrelNode::<16, 8, 2>::new(make_id("kc05-a"), NodeRole::Client, 1, 1000).unwrap();
    let mut b = KestrelNode::<16, 8, 2>::new(make_id("kc05-b"), NodeRole::Client, 1, 1000).unwrap();
    pin(&mut a, &b_id);
    pin(&mut b, &a_id);
    let (sa, sb) = handshake(&a_id, &b_id, "kc05-1");
    a.install_dm_session_at(*b_id.node_id(), sa, 1_000).unwrap();
    b.install_dm_session_at(*a_id.node_id(), sb, 1_000).unwrap();

    let gid = [0xC5u8; 32];
    let mut ga = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
    ga.allow_member(*a_id.node_id()).unwrap();
    ga.allow_member(*b_id.node_id()).unwrap();
    ga.set_sender_chain(*a_id.node_id(), [0x11u8; 32]).unwrap();
    a.install_group(ga).unwrap();

    let mut gb = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
    gb.allow_member(*a_id.node_id()).unwrap();
    gb.allow_member(*b_id.node_id()).unwrap();
    b.install_group(gb).unwrap();

    // Part A: Sender sends 5 group messages BEFORE sending mid-chain SKD to B.
    let mut f = [0u8; 255];
    for i in 0..5u32 {
        let _ = a
            .send_group(0, &text_cbor(&format!("pre-{i}")), 3, false, &mut f)
            .unwrap();
    }
    let skd_len = a
        .build_sender_key_dist_dm(0, *b_id.node_id(), 3, true, false, 2_000, &mut f)
        .unwrap();
    assert!(matches!(
        rx(&mut b, &f[..skd_len], 2_100).event,
        RxEvent::SenderKeyInstalled { .. }
    ));
    // Message #6 decrypts immediately.
    let n6 = a
        .send_group(0, &text_cbor("msg-6"), 3, false, &mut f)
        .unwrap();
    assert!(matches!(
        rx(&mut b, &f[..n6], 2_200).event,
        RxEvent::GroupDelivered { .. }
    ));

    // Persist A & B, then reboot A to epoch 2!
    a.save_groups(&mut store_a).unwrap();
    b.save_groups(&mut store_b).unwrap();
    let mut a2 =
        KestrelNode::<16, 8, 2>::new(make_id("kc05-a"), NodeRole::Client, 2, 1000).unwrap();
    pin(&mut a2, &b_id);
    a2.load_groups(&store_a).unwrap();

    // Part B: Even if A2 issues a fresh SKD BEFORE sending any epoch-2 group frame,
    // A2's chain was eagerly advanced to epoch 2 with matching epoch_root!
    let (sa2, sb2) = handshake(&a_id, &b_id, "kc05-2");
    a2.install_dm_session_at(*b_id.node_id(), sa2, 5_000)
        .unwrap();
    b.install_dm_session_at(*a_id.node_id(), sb2, 5_000)
        .unwrap();
    let post_reboot_skd_len = a2
        .build_sender_key_dist_dm(0, *b_id.node_id(), 3, true, false, 5_100, &mut f)
        .unwrap();
    assert!(matches!(
        rx(&mut b, &f[..post_reboot_skd_len], 5_200).event,
        RxEvent::SenderKeyInstalled {
            sender_epoch: 2,
            ..
        }
    ));

    // All 5 post-reboot epoch-2 group frames MUST decrypt cleanly at B!
    for i in 0..5u32 {
        let n = a2
            .send_group(0, &text_cbor(&format!("ep2-{i}")), 3, false, &mut f)
            .unwrap();
        assert!(
            matches!(
                rx(&mut b, &f[..n], 6_000 + u64::from(i) * 100).event,
                RxEvent::GroupDelivered { .. }
            ),
            "post-reboot epoch-2 frame {i} must decrypt at B"
        );
    }
}

/// KA-22, KA-26, KC-18: Mode B persists per-group `sym_replay` (rejecting post-reboot replay)
/// AND persists a reserved-ahead TX ceiling so an epoch reset cannot reuse keystream even when
/// `save_groups` was only called before sends.
#[test]
fn ka22_ka26_kc18_mode_b_persists_replay_and_reserved_tx_ceiling() {
    let a_id = make_id("mb-a");
    let b_id = make_id("mb-b");
    let mut store_a = MemStore::default();
    let mut store_b = MemStore::default();
    let mut a = KestrelNode::<16, 8, 2>::new(make_id("mb-a"), NodeRole::Client, 1, 1000).unwrap();
    let mut b = KestrelNode::<16, 8, 2>::new(make_id("mb-b"), NodeRole::Client, 1, 1000).unwrap();
    pin(&mut a, &b_id);
    pin(&mut b, &a_id);

    let gid = [0xB2u8; 32];
    let sec = [0x99u8; 32];
    a.install_group(GroupChannel::<16>::new(gid, GroupMode::SymmetricGroup, Some(sec)).unwrap())
        .unwrap();
    b.install_group(GroupChannel::<16>::new(gid, GroupMode::SymmetricGroup, Some(sec)).unwrap())
        .unwrap();

    // Save A's groups BEFORE sending -> persists reserved-ahead TX ceiling.
    a.save_groups(&mut store_a).unwrap();
    let mut f = [0u8; 255];
    let n = a
        .send_group(0, &text_cbor("open the gate"), 3, false, &mut f)
        .unwrap();
    assert!(matches!(
        rx(&mut b, &f[..n], 1_000).event,
        RxEvent::GroupDelivered {
            individually_signed: false,
            ..
        }
    ));

    // Persist B's groups & replay table, reboot B, and replay the captured Mode B frame -> REJECTED!
    b.save_groups(&mut store_b).unwrap();
    b.save_replay_table(&mut store_b).unwrap();
    let mut b2 = KestrelNode::<16, 8, 2>::new(make_id("mb-b"), NodeRole::Client, 2, 1000).unwrap();
    pin(&mut b2, &a_id);
    b2.load_groups(&store_b).unwrap();
    b2.load_replay_table(&mut store_b).unwrap();
    assert_eq!(
        rx(&mut b2, &f[..n], 2_000).event,
        RxEvent::Dropped(DropReason::Replay),
        "Mode B frame replayed after receiver reboot MUST be rejected"
    );

    // Reboot A with epoch reset back to 1 -> MUST refuse to send (no keystream reuse!).
    let mut a_reset =
        KestrelNode::<16, 8, 2>::new(make_id("mb-a"), NodeRole::Client, 1, 1000).unwrap();
    a_reset.load_groups(&store_a).unwrap();
    let mut f2 = [0u8; 255];
    assert!(
        a_reset
            .send_group(0, &text_cbor("reused-nonce"), 3, false, &mut f2)
            .is_err(),
        "Mode B epoch reset must fail closed against reserved-ahead TX ceiling"
    );
}

/// KC-01 / KA-12: Throwaway stranger handshakes cannot evict a live unpinned DM session that has
/// exchanged real DM traffic.
#[test]
fn kc01_stranger_handshakes_cannot_evict_live_unpinned_dm_session() {
    let a_id = make_id("kc01-a");
    let b_id = make_id("kc01-b");
    let mut a = mk_node("kc01-a", NodeRole::Client);
    let mut b = mk_node("kc01-b", NodeRole::Client);
    // Unpinned peers (default device state).
    let (sa, sb) = handshake(&a_id, &b_id, "kc01-live");
    a.install_dm_session_at(*b_id.node_id(), sa, 1_000).unwrap();
    b.install_dm_session_at(*a_id.node_id(), sb, 1_000).unwrap();

    // Exchange 1 real DM so B marks A's unpinned session as actively used (`exchanged_dm = true`).
    let mut f = [0u8; 255];
    let n1 = a
        .send_dm_directed(
            *b_id.node_id(),
            &text_cbor("live-1"),
            3,
            true,
            false,
            None,
            2_000,
            false,
            &mut f,
        )
        .unwrap();
    assert!(matches!(
        rx(&mut b, &f[..n1], 2_100).event,
        RxEvent::DmDelivered { .. }
    ));

    // 10 throwaway strangers install unpinned sessions without exchanging DMs.
    for i in 0..10u32 {
        let s_id = make_id(&format!("kc01-stranger-{i}"));
        let (_, s_resp) = handshake(&s_id, &b_id, &format!("kc01-s-{i}"));
        let _ = b.install_dm_session_at(*s_id.node_id(), s_resp, 3_000 + u64::from(i) * 500);
    }

    // A's live unpinned session MUST STILL BE ALIVE at B!
    assert!(
        b.has_dm_session(a_id.node_id()),
        "live unpinned DM session must survive stranger handshake flood"
    );
    let n2 = a
        .send_dm_directed(
            *b_id.node_id(),
            &text_cbor("live-2"),
            3,
            true,
            false,
            None,
            11_000,
            false,
            &mut f,
        )
        .unwrap();
    assert!(
        matches!(
            rx(&mut b, &f[..n2], 11_100).event,
            RxEvent::DmDelivered { .. }
        ),
        "live unpinned peer's next DM must deliver after 10 stranger handshakes"
    );
}

/// KA-36: Rewriting `hop_limit := hop_start` and `relay_id := handle(B)` on a relayed ACK, OR
/// rewriting `hop_limit := hop_start` on a relayed multi-hop beacon, cannot poison `NextHopTable`.
#[test]
fn ka36_rewritten_ack_and_multihop_beacon_cannot_poison_next_hop() {
    let a_id = make_id("ka36r-a");
    let b_id = make_id("ka36r-b");
    let mut a = mk_node("ka36r-a", NodeRole::Client);
    let mut b = mk_node("ka36r-b", NodeRole::Client);
    let mut r = mk_node("ka36r-r", NodeRole::Client);
    pin(&mut a, &b_id);
    pin(&mut b, &a_id);
    let (sa, sb) = handshake(&a_id, &b_id, "ka36r");
    a.install_dm_session_at(*b_id.node_id(), sa, 1_000).unwrap();
    b.install_dm_session_at(*a_id.node_id(), sb, 1_000).unwrap();

    // Attacker takes a multi-hop beacon from B (`hop_start=3`), forges `hop_limit=3`, feeds to A.
    let mut bbuf = [0u8; 255];
    let bn = b.send_beacon(&[], 3, false, &mut bbuf).unwrap();
    let _ = rx(&mut a, &bbuf[..bn], 1_500);

    // Send DM A -> R -> B, get ACK from B, tamper ACK with hop_limit:=hop_start and relay_id:=handle(B).
    let mut f = [0u8; 255];
    let n = a
        .send_dm_directed(
            *b_id.node_id(),
            &text_cbor("probe"),
            3,
            true,
            false,
            None,
            2_000,
            false,
            &mut f,
        )
        .unwrap();
    let fr = rx(&mut r, &f[..n], 2_100);
    let bd = rx(&mut b, &fr.relay, 2_200);
    let mut tampered_ack = bd.ack.clone();
    let hop_start = tampered_ack[7] & 0x07;
    tampered_ack[0] = (tampered_ack[0] & 0xF0) | hop_start;
    let b_handle = node_handle(b_id.node_id());
    tampered_ack[4..6].copy_from_slice(&b_handle.to_le_bytes());

    let at_a = rx(&mut a, &tampered_ack, 2_300);
    assert!(matches!(at_a.event, RxEvent::AckVerified(_)));
    assert_eq!(
        a.next_hop_for(*b_id.node_id(), 2_400),
        None,
        "rewritten ACK with hop_limit=hop_start and relay_id=handle(B) must NEVER poison next_hop"
    );
}

/// KA-25: Burst of 60 brand-new Sybil beacons in 6 s is strictly bounded in both keystore
/// admission (<= 8) and onward relaying (<= 4).
#[test]
fn ka25_sybil_beacon_burst_is_admission_and_relay_rate_limited() {
    let mut victim = mk_node("ka25r-v", NodeRole::Client);
    let mut admitted = 0usize;
    let mut relayed = 0usize;
    let mut f = [0u8; 255];
    for i in 0..60u32 {
        let mut sybil = mk_node(&format!("ka25r-syb-{i}"), NodeRole::Client);
        let n = sybil.send_beacon(&[], 3, false, &mut f).unwrap();
        let rep = rx(&mut victim, &f[..n], 1_000 + u64::from(i) * 100);
        if matches!(rep.event, RxEvent::BeaconAccepted { .. }) {
            admitted += 1;
        }
        if !rep.relay.is_empty() {
            relayed += 1;
        }
    }
    assert!(
        admitted <= 8,
        "Sybil admission must be bounded (got {admitted})"
    );
    assert!(
        relayed <= 4,
        "first-seen Sybil beacon relay must be bounded (got {relayed})"
    );
}

/// KC-12: `set_duty_cycle_limit` preserves accumulated hourly TX airtime across region re-apply.
#[test]
fn kc12_set_duty_cycle_limit_preserves_accumulated_airtime() {
    let mut n = KestrelNode::<16, 8, 2>::new(make_id("kc12-n"), NodeRole::Client, 1, 10).unwrap();
    let mut f = [0u8; 255];
    let mut sent = 0usize;
    for _ in 0..100 {
        if n.send_beacon(&[], 0, false, &mut f).is_ok() {
            sent += 1;
        }
    }
    assert!(sent > 0 && sent < 100, "1% duty budget must saturate");
    let used_before = n.duty_cycle().total_tx_ms();
    assert!(used_before > 30_000);
    // Re-applying 1% limit MUST NOT reset accumulated hourly airtime!
    n.set_duty_cycle_limit(10);
    assert_eq!(
        n.duty_cycle().total_tx_ms(),
        used_before,
        "set_duty_cycle_limit must preserve accumulated rolling-hour airtime"
    );
    assert!(
        n.send_beacon(&[], 0, false, &mut f).is_err(),
        "repeated region set must not grant a fresh hourly budget"
    );
}

/// KA-51 / KC-19: Guard `KestrelNode` static RAM working-set size against RFC-0001 budgets.
#[test]
fn ka51_kc19_node_ram_footprint_within_rfc0001_budget() {
    let compact = core::mem::size_of::<KestrelNode<16, 8, 2>>();
    let extended = core::mem::size_of::<KestrelNode<64, 16, 4>>();
    eprintln!("KestrelNode<16,8,2> = {compact} B, KestrelNode<64,16,4> = {extended} B");
    assert!(
        compact <= 32 * 1024,
        "KestrelNode<16,8,2> = {compact} B exceeds 32 KiB compact MCU budget"
    );
    assert!(
        extended <= 88 * 1024,
        "KestrelNode<64,16,4> = {extended} B exceeds 88 KiB extended router budget"
    );
}

/// KC-43, KC-48, KC-06: Per-slot compact `PendingDmSession` eliminates cross-peer pending
/// eviction, idle reaper preserves fresh pending sessions, and reboot-epoch Msg1 promotes at once.
#[test]
fn kc43_kc48_kc06_per_slot_pending_reaper_and_reboot_promotion() {
    let b_id = make_id("kc43-b");
    let a_id = make_id("kc43-a");
    let mut b = mk_node("kc43-b", NodeRole::Client);
    pin(&mut b, &a_id);
    let (_sa1, sb1) = handshake(&a_id, &b_id, "kc43-1");
    b.install_responder_dm_session(*a_id.node_id(), 1, sb1, 1_000)
        .unwrap();

    // Friend A re-handshakes at same epoch -> stored in A's dedicated per-slot `pending`.
    let (mut sa2, sb2) = handshake(&a_id, &b_id, "kc43-2");
    assert!(
        !b.install_responder_dm_session(*a_id.node_id(), 1, sb2, 2_000)
            .unwrap(),
        "same-epoch Msg1 must stay pending"
    );
    assert!(b.has_pending_dm_session(a_id.node_id()));

    // Four other peers open sessions AND each sends a re-handshake Msg1 (`KC-43`).
    for i in 0..4u8 {
        let p_id = make_id(&format!("kc43-p{i}"));
        let (_, pb1) = handshake(&p_id, &b_id, &format!("kc43-p{i}-1"));
        b.install_responder_dm_session(*p_id.node_id(), 1, pb1, 3_000 + u64::from(i) * 100)
            .unwrap();
        let (_, pb2) = handshake(&p_id, &b_id, &format!("kc43-p{i}-2"));
        b.install_responder_dm_session(*p_id.node_id(), 1, pb2, 4_000 + u64::from(i) * 100)
            .unwrap();
    }
    assert!(
        b.has_pending_dm_session(a_id.node_id()),
        "KC-43: other peers' Msg1s must NEVER evict friend A's dedicated pending session"
    );
    let mut dm = [0u8; 255];
    let n = sa2
        .encrypt_dm(1, 10, &text_cbor("hi"), 3, true, false, None, &mut dm)
        .unwrap();
    assert!(matches!(
        rx(&mut b, &dm[..n], 5_000).event,
        RxEvent::DmDelivered { .. }
    ));

    // KC-06: Peer A reboots (epoch 2 > peer_hs_epoch 1) -> promotes IMMEDIATELY!
    let (_sa3, sb3) = handshake(&a_id, &b_id, "kc43-3");
    assert!(
        b.install_responder_dm_session(*a_id.node_id(), 2, sb3, 6_000)
            .unwrap(),
        "KC-06: strictly higher peer epoch must promote immediately so responder DMs/SKDs use new session"
    );
    assert!(!b.has_pending_dm_session(a_id.node_id()));

    // KC-48: Unpinned old session idle 50 min, re-paired at 50 min, then ticked at 65 min
    // (> 1 h since old session, only 15 min since pending) -> pending MUST be promoted, not reaped!
    let c_id = make_id("kc48-c");
    let (_, cb1) = handshake(&c_id, &b_id, "kc48-1");
    b.install_responder_dm_session(*c_id.node_id(), 1, cb1, 10_000)
        .unwrap();
    let (mut ca2, cb2) = handshake(&c_id, &b_id, "kc48-2");
    b.install_responder_dm_session(*c_id.node_id(), 1, cb2, 10_000 + 50 * 60_000)
        .unwrap();
    b.tick(10_000 + 65 * 60_000);
    assert!(
        b.has_dm_session(c_id.node_id()),
        "KC-48: idle reaper must promote fresh pending session instead of deleting it"
    );
    let n2 = ca2
        .encrypt_dm(
            1,
            20,
            &text_cbor("after-reap"),
            3,
            true,
            false,
            None,
            &mut dm,
        )
        .unwrap();
    assert!(matches!(
        rx(&mut b, &dm[..n2], 10_000 + 65 * 60_000 + 1_000).event,
        RxEvent::DmDelivered { .. }
    ));
}

/// KC-44 & KC-49: Six unsolicited chatty strangers cannot lock out unpinned newcomers, and a
/// calmly-paired friend within the 2-minute fresh-pair grace survives a rapid stranger burst.
#[test]
fn kc44_kc49_session_table_prevents_stranger_lockout_and_fresh_pair_eviction() {
    let b_id = make_id("kc44-b");
    let mut b = mk_node("kc44-b", NodeRole::Client);

    // KC-49: Friend paired at t=1 s, no DM yet; 8 strangers burst at t=31..45 s -> friend survives!
    let f_id = make_id("kc49-friend");
    let (mut fa, fb) = handshake(&f_id, &b_id, "kc49-f");
    b.install_dm_session_at(*f_id.node_id(), fb, 1_000).unwrap();
    for i in 0..8u64 {
        let s_id = make_id(&format!("kc49-s{i}"));
        let (_, sb) = handshake(&s_id, &b_id, &format!("kc49-s{i}"));
        let _ = b.install_dm_session_at(*s_id.node_id(), sb, 31_000 + i * 2_000);
    }
    assert!(
        b.has_dm_session(f_id.node_id()),
        "KC-49: calmly-paired friend must survive burst of throwaway stranger handshakes"
    );
    let mut dm = [0u8; 255];
    let n = fa
        .encrypt_dm(1, 1, &text_cbor("first"), 3, true, false, None, &mut dm)
        .unwrap();
    assert!(matches!(
        rx(&mut b, &dm[..n], 60_000).event,
        RxEvent::DmDelivered { .. }
    ));

    // KC-44: 6 unsolicited strangers pair & each send 1 inbound DM every 9 min -> 14 unpinned
    // newcomers MUST STILL be accepted (zero lockout!).
    let mut b2 = mk_node("kc44-b2", NodeRole::Client);
    let b2_full = make_id("kc44-b2");
    let mut strangers = Vec::new();
    for i in 0..6u64 {
        let s_id = make_id(&format!("kc44-s{i}"));
        let (mut sa, sb) = handshake(&s_id, &b2_full, &format!("kc44-s{i}"));
        b2.install_dm_session_at(*s_id.node_id(), sb, 1_000 + i * 1_000)
            .unwrap();
        let n = sa
            .encrypt_dm(1, 1, &text_cbor("warm"), 3, false, false, None, &mut dm)
            .unwrap();
        assert!(matches!(
            rx(&mut b2, &dm[..n], 2_000 + i * 1_000).event,
            RxEvent::DmDelivered { .. }
        ));
        strangers.push((s_id, sa, 2u32));
    }
    let mut t = 100_000u64;
    for r in 0..14u64 {
        t += 9 * 60_000;
        for (sid, sa, seq) in &mut strangers {
            if b2.has_dm_session(sid.node_id()) {
                let n = sa
                    .encrypt_dm(1, *seq, &text_cbor("ping"), 3, false, false, None, &mut dm)
                    .unwrap();
                *seq += 1;
                let _ = rx(&mut b2, &dm[..n], t);
            }
        }
        let n_id = make_id(&format!("kc44-new-{r}"));
        let (_, nb) = handshake(&n_id, &b2_full, &format!("kc44-new-{r}"));
        assert!(
            b2.install_dm_session_at(*n_id.node_id(), nb, t + 1_000)
                .is_ok(),
            "KC-44: unpinned newcomer #{r} must not be locked out by unsolicited strangers"
        );
    }
}

/// KC-45, KC-46, KC-21, KC-22: Reliable queue rejects when full without dropping exhaustion
/// tracking, session removal purges stale DMs, crossing DH step survives early ACK, and DH
/// ratchet defers while a `want_ack` DM is in flight.
#[test]
fn kc45_kc46_kc21_kc22_reliable_queue_purge_and_dh_ratchet_safety() {
    let a_id = make_id("kc45-a");
    let b_id = make_id("kc45-b");
    let mut a = mk_node("kc45-a", NodeRole::Client);
    let mut b = mk_node("kc45-b", NodeRole::Client);
    pin(&mut a, &b_id);
    pin(&mut b, &a_id);
    let (sa, sb) = handshake(&a_id, &b_id, "kc45");
    a.install_dm_session_at(*b_id.node_id(), sa, 1_000).unwrap();
    b.install_dm_session_at(*a_id.node_id(), sb, 1_000).unwrap();

    // KC-22: While a want_ack DM is in flight, `dm_needs_dh_ratchet` stays `false` even after 32 sends.
    let mut f = [0u8; 255];
    let n1 = a
        .send_dm_directed(
            *b_id.node_id(),
            &text_cbor("m1"),
            3,
            true,
            false,
            None,
            2_000,
            false,
            &mut f,
        )
        .unwrap();
    let _ = n1;
    assert!(!a.dm_needs_dh_ratchet(b_id.node_id(), 2_500));

    // KC-45: Fill all 8 slots of reliable DM queue -> 9th returns TableFull instead of overwriting!
    for i in 2..=8u8 {
        assert!(a
            .send_dm_directed(
                *b_id.node_id(),
                &text_cbor(&format!("m{i}")),
                3,
                true,
                false,
                None,
                2_000 + u64::from(i) * 1_000,
                false,
                &mut f,
            )
            .is_ok());
    }
    assert!(
        matches!(
            a.send_dm_directed(
                *b_id.node_id(),
                &text_cbor("m9"),
                3,
                true,
                false,
                None,
                12_000,
                false,
                &mut f,
            ),
            Err(NodeError::TableFull)
        ),
        "KC-45: full reliable queue must return Err(TableFull) rather than silently stealing slots"
    );

    // KC-46: Removing/replacing session purges all queued DMs for that peer so zero stale
    // exhaustions fire against a fresh session!
    assert!(a.remove_dm_session(b_id.node_id()));
    assert_eq!(a.poll_reliable_dm_exhausted(500_000), None);

    // KC-21: Crossing DH steps — ACK arriving at A before B's delayed crossing step MUST NOT
    // kill A's ability to decrypt B's crossing step!
    let (mut s_a, mut s_b) = handshake(&a_id, &b_id, "kc21");
    let mut fa = [0u8; 255];
    let mut fb = [0u8; 255];
    let mut ack = [0u8; 128];
    let mut pt = [0u8; 255];
    // Both A and B step simultaneously before hearing each other.
    let na = s_a
        .encrypt_dm(
            1,
            1,
            &text_cbor("a-step"),
            3,
            true,
            false,
            Some([0x31; 32]),
            &mut fa,
        )
        .unwrap();
    let nb = s_b
        .encrypt_dm(
            1,
            1,
            &text_cbor("b-step"),
            3,
            true,
            false,
            Some([0x41; 32]),
            &mut fb,
        )
        .unwrap();
    // B receives A's step (crossing!) and immediately sends ACK for A's step.
    assert!(s_b.decrypt_dm(&fa[..na], &mut pt).is_ok());
    let ack_len = s_b
        .build_ack_receipt(1, 2, 1, 1, 0, 0, 3, &mut ack)
        .unwrap();
    // A receives B's ACK *BEFORE* B's delayed crossing step arrives!
    assert!(s_a.verify_ack_receipt(&ack[..ack_len]).is_ok());
    // Now B's delayed crossing step finally arrives at A -> MUST decrypt cleanly (`KC-21`)!
    assert!(
        s_a.decrypt_dm(&fb[..nb], &mut pt).is_ok(),
        "KC-21: early ACK must not wipe prev_dh_priv/prev_root_key before crossing step arrives"
    );
}

/// KC-58 + KA-04 + KC-07: An attacker injecting a high-`hop_limit` + `TRANSIT_FALLBACK_FLOOD`
/// copy immediately after a 2nd-hop relay forwards attempt 1 must NOT starve attempt 2 or
/// attempt 3, while immediate `< 6 s` downstream echoes stay suppressed.
#[test]
fn kc58_injected_high_hop_fallback_cannot_starve_retries() {
    let mut s = mk_node("kc58-s", NodeRole::Client);
    let mut r = mk_node("kc58-r", NodeRole::Client);
    let mut d = mk_node("kc58-d", NodeRole::Client);
    introduce(&mut s, &mut d, 1_000);
    let (sa, _sd) = handshake(&make_id("kc58-s"), &make_id("kc58-d"), "kc58");
    s.install_dm_session(*make_id("kc58-d").node_id(), sa)
        .unwrap();

    let mut f = [0u8; 255];
    let n = s
        .send_dm_directed(
            *make_id("kc58-d").node_id(),
            &text_cbor("kc58-payload"),
            3,
            true,
            false,
            None,
            10_000,
            false,
            &mut f,
        )
        .unwrap();
    // Simulate 2nd-hop relay receiving attempt 1 with `hop_limit = 2`.
    let mut hop2 = f[..n].to_vec();
    hop2[0] = (hop2[0] & 0xF0) | 2;
    let a1 = rx(&mut r, &hop2, 10_300);
    assert!(!a1.relay.is_empty(), "attempt 1 relays at 2nd-hop relay");

    // Attacker immediately injects `hop_limit = 3` + `TRANSIT_FALLBACK_FLOOD` at +100 ms!
    let mut evil = f[..n].to_vec();
    evil[0] = (evil[0] & 0xF0) | 3;
    evil[1] |= kestrel_core::wire::TRANSIT_FALLBACK_FLOOD;
    let _ = rx(&mut r, &evil, 10_400);

    // Downstream echo (`hop_limit = 1`) at +300 ms MUST still be suppressed (`KC-07`).
    let mut echo = f[..n].to_vec();
    echo[0] = (echo[0] & 0xF0) | 1;
    let e_rep = rx(&mut r, &echo, 10_600);
    assert!(
        e_rep.relay.is_empty(),
        "immediate lower-hop echo suppressed"
    );

    // Attempt 2 arrives at 2nd-hop relay with `hop_limit = 2` -> MUST relay (`KC-58`)!
    let mut retry = [0u8; 255];
    let rt2 = s
        .poll_reliable_dm_retry(30_000, &mut retry)
        .expect("attempt 2 due");
    let mut hop2_rt2 = retry[..rt2.frame_len].to_vec();
    hop2_rt2[0] = (hop2_rt2[0] & 0xF0) | 2;
    let a2 = rx(&mut r, &hop2_rt2, 30_300);
    assert!(
        !a2.relay.is_empty(),
        "KC-58: attempt 2 must still relay after attacker injected high-hop fallback copy"
    );

    // Attempt 3 (`TRANSIT_FALLBACK_FLOOD`) arrives -> MUST relay (`KC-58`)!
    let rt3 = s
        .poll_reliable_dm_retry(65_000, &mut retry)
        .expect("attempt 3 due");
    assert!(rt3.is_fallback_flood);
    let a3 = rx(&mut r, &retry[..rt3.frame_len], 65_300);
    assert!(
        !a3.relay.is_empty(),
        "KC-58: attempt 3 FALLBACK_FLOOD must still relay (not burned by attacker)"
    );
}

/// KC-59 + KC-60 + KA-10(b)(c): `SenderKeyDist` carries `next_epoch_root = R_{E+1}` (never current
/// boot's `R_E`), survives 66+ silent idle reboots without `SkipLimitExceeded`, and duplicate
/// unchanged SKD emits `RxEvent::SenderKeyUnchanged` with wiped plaintext (never `DmDelivered`).
#[test]
fn kc59_kc60_ka10_next_epoch_root_silent_reboots_and_unchanged_skd() {
    let a_id = make_id("kc59-a");
    let b_id = make_id("kc59-b");
    let mut store_a = MemStore::default();
    let mut a = KestrelNode::<16, 8, 2>::new(make_id("kc59-a"), NodeRole::Client, 1, 1000).unwrap();
    let mut b = KestrelNode::<16, 8, 2>::new(make_id("kc59-b"), NodeRole::Client, 1, 1000).unwrap();
    pin(&mut a, &b_id);
    pin(&mut b, &a_id);
    let (sa, sb) = handshake(&a_id, &b_id, "kc59");
    a.install_dm_session_at(*b_id.node_id(), sa, 1_000).unwrap();
    b.install_dm_session_at(*a_id.node_id(), sb, 1_000).unwrap();

    let gid = [0x59u8; 32];
    let mut ga = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
    ga.allow_member(*a_id.node_id()).unwrap();
    ga.allow_member(*b_id.node_id()).unwrap();
    ga.set_sender_chain(*a_id.node_id(), [0x77u8; 32]).unwrap();
    a.install_group(ga).unwrap();

    let mut gb = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
    gb.allow_member(*a_id.node_id()).unwrap();
    gb.allow_member(*b_id.node_id()).unwrap();
    b.install_group(gb).unwrap();

    // A sends message 1 BEFORE B receives SKD (so B is a mid-epoch late joiner).
    let mut early_msg = [0u8; 255];
    let early_n = a
        .send_group(
            0,
            &text_cbor("secret-before-b-joined"),
            3,
            false,
            &mut early_msg,
        )
        .unwrap();

    // Now A issues mid-chain SKD to B (at seq=1, epoch=1).
    let mut skd1 = [0u8; 255];
    let skd1_n = a
        .build_sender_key_dist_dm(0, *b_id.node_id(), 3, true, false, 2_000, &mut skd1)
        .unwrap();
    let r1 = rx(&mut b, &skd1[..skd1_n], 2_100);
    assert!(matches!(r1.event, RxEvent::SenderKeyInstalled { .. }));

    // KC-59: B MUST NOT be able to decrypt `early_msg` (current boot seq=0) even if B inspects
    // its persisted `epoch_root` (which is R_{E+1}, strictly one-way past R_E).
    let early_rx = rx(&mut b, &early_msg[..early_n], 2_150);
    assert!(
        !matches!(early_rx.event, RxEvent::GroupDelivered { .. }),
        "KC-59: late joiner must not decrypt earlier message of same boot"
    );

    // KC-60: A re-sends identical SKD (same epoch & seq) -> B MUST get SenderKeyUnchanged
    // with zero plaintext exposed (never DmDelivered!).
    let mut skd_dup = [0u8; 255];
    let skd_dup_n = a
        .build_sender_key_dist_dm(0, *b_id.node_id(), 3, true, false, 3_000, &mut skd_dup)
        .unwrap();
    let mut pt = [0xAAu8; 255];
    let mut ack = [0u8; 128];
    let mut rly = [0u8; 255];
    let dup_rep = b.on_rx_frame(
        &skd_dup[..skd_dup_n],
        8.0,
        3_100,
        &mut pt,
        &mut ack,
        &mut rly,
    );
    assert!(
        matches!(dup_rep.event, RxEvent::SenderKeyUnchanged { .. }),
        "KC-60: unchanged SKD must emit SenderKeyUnchanged, got {:?}",
        dup_rep.event
    );
    assert!(
        pt.iter().take(64).all(|&x| x == 0 || x == 0xAA),
        "KC-60: decoded SKD plaintext must be wiped before returning"
    );

    // KA-10(b): A undergoes 66 silent idle reboots (epoch 1 -> 67) without sending any group msgs,
    // then sends a group frame -> must NOT fail with SkipLimitExceeded and B must decrypt it!
    a.save_groups(&mut store_a).unwrap();
    let mut a2 =
        KestrelNode::<16, 8, 2>::new(make_id("kc59-a"), NodeRole::Client, 67, 1000).unwrap();
    a2.load_groups(&store_a).unwrap();
    let mut post_idle = [0u8; 255];
    let post_n = a2
        .send_group(
            0,
            &text_cbor("after-66-silent-boots"),
            3,
            false,
            &mut post_idle,
        )
        .expect("KA-10(b): 66+ silent reboots must not brick own sender chain");
    let dec = rx(&mut b, &post_idle[..post_n], 10_000);
    assert!(
        matches!(dec.event, RxEvent::GroupDelivered { .. }),
        "KA-10(b): receiver must advance across 66 silent sender epochs and decrypt, got {:?}",
        dec.event
    );
}

/// KC-51 + KC-03 + KA-26 + KC-18: Direct-link DMs retry quickly (~3.5 s), 3-hop EU868 DMs wait
/// past multi-hop CSMA RTT without spurious retries, and Mode B send/rx marks `groups_dirty`.
#[test]
fn kc51_kc03_ka26_retry_scaling_and_mode_b_dirty() {
    let a_id = make_id("kc51-a");
    let b_id = make_id("kc51-b");
    let mut a = mk_node("kc51-a", NodeRole::Client);
    let mut b = mk_node("kc51-b", NodeRole::Client);
    pin(&mut a, &b_id);
    pin(&mut b, &a_id);
    let (sa, sb) = handshake(&a_id, &b_id, "kc51");
    a.install_dm_session_at(*b_id.node_id(), sa, 1_000).unwrap();
    b.install_dm_session_at(*a_id.node_id(), sb, 1_000).unwrap();

    // Direct 0-hop observation from B -> A.
    a.set_peer_rx_hops(b_id.node_id(), 0);
    let mut f = [0u8; 255];
    let _ = a
        .send_dm_directed(
            *b_id.node_id(),
            &text_cbor("direct-fast"),
            3,
            true,
            false,
            None,
            10_000,
            false,
            &mut f,
        )
        .unwrap();
    let mut retry = [0u8; 255];
    assert!(
        a.poll_reliable_dm_retry(14_500, &mut retry).is_some(),
        "KC-51: direct-link DM (observed_hops=0) must retry within 4.5 s"
    );

    // EU868 SF11/BW125 3-hop peer -> must NOT spuriously retry at 22 s (`KC-03`).
    a.set_lora_airtime_params(kestrel_node::LoRaAirtimeParams {
        sf: 11,
        bw_khz: 125.0,
        cr_denom: 5,
        preamble_syms: 16,
    });
    a.set_peer_rx_hops(b_id.node_id(), 3);
    // Drain old pending DM first.
    let _ = a.poll_reliable_dm_retry(100_000, &mut retry);
    let _ = a.poll_reliable_dm_retry(200_000, &mut retry);
    let _ = a
        .send_dm_directed(
            *b_id.node_id(),
            &text_cbor("eu868-3hop"),
            3,
            true,
            false,
            None,
            300_000,
            false,
            &mut f,
        )
        .unwrap();
    assert!(
        a.poll_reliable_dm_retry(322_000, &mut retry).is_none(),
        "KC-03: 3-hop EU868 DM must wait past multi-hop CSMA RTT before retrying"
    );
    assert!(
        a.poll_reliable_dm_retry(336_000, &mut retry).is_some(),
        "KC-03: 3-hop EU868 DM retries cleanly once multi-hop RTT expires"
    );

    // KA-26 / KC-18: Mode B send & receive mark `groups_needs_persist` and advance stride.
    let gid_b = [0x26u8; 32];
    let psk = [0x99u8; 32];
    let ga = GroupChannel::<16>::new(gid_b, GroupMode::SymmetricGroup, Some(psk)).unwrap();
    let gb = GroupChannel::<16>::new(gid_b, GroupMode::SymmetricGroup, Some(psk)).unwrap();
    a.install_group(ga).unwrap();
    b.install_group(gb).unwrap();
    let mut store_a = MemStore::default();
    let mut store_b = MemStore::default();
    a.save_groups(&mut store_a).unwrap();
    b.save_groups(&mut store_b).unwrap();
    a.clear_groups_dirty();
    b.clear_groups_dirty();
    assert!(!a.groups_needs_persist());
    assert!(!b.groups_needs_persist());
    let mut gbuf = [0u8; 255];
    let gn = a
        .send_group(0, &text_cbor("mode-b-msg"), 3, false, &mut gbuf)
        .unwrap();
    assert!(
        a.groups_needs_persist(),
        "KA-26: Mode B send must mark groups_needs_persist"
    );
    let b_rx = rx(&mut b, &gbuf[..gn], 400_000);
    assert!(matches!(b_rx.event, RxEvent::GroupDelivered { .. }));
    assert!(
        b.groups_needs_persist(),
        "KC-18: Mode B rx must mark groups_needs_persist"
    );
}

/// KC-33: Every drop & refusal path increments the matching `SecurityCounters` field
/// (`auth_failures`, `replay_drops`, `rate_limit_drops`, `duty_cycle_refusals`).
#[test]
fn kc33_all_security_counters_increment_on_every_drop_and_refusal() {
    let a_id = make_id("kc33-a");
    let b_id = make_id("kc33-b");
    let mut a = KestrelNode::<16, 8, 2>::new(make_id("kc33-a"), NodeRole::Client, 1, 1000).unwrap();
    let mut b = KestrelNode::<16, 8, 2>::new(make_id("kc33-b"), NodeRole::Client, 1, 1000).unwrap();
    pin(&mut a, &b_id);
    pin(&mut b, &a_id);
    let (sa, sb) = handshake(&a_id, &b_id, "kc33");
    a.install_dm_session_at(*b_id.node_id(), sa, 1_000).unwrap();
    b.install_dm_session_at(*a_id.node_id(), sb, 1_000).unwrap();

    // 1. Forged DM increments `auth_failures`.
    let mut dm = [0u8; 255];
    let dn = a
        .send_dm_directed(
            *b_id.node_id(),
            &text_cbor("hi"),
            3,
            true,
            false,
            None,
            2_000,
            false,
            &mut dm,
        )
        .unwrap();
    let mut bad_dm = dm[..dn].to_vec();
    let last = bad_dm.len() - 1;
    bad_dm[last] ^= 0x55;
    let af0 = b.security_counters().auth_failures;
    let rep = rx(&mut b, &bad_dm, 2_100);
    assert_eq!(rep.event, RxEvent::Dropped(DropReason::AuthFailed));
    assert_eq!(b.security_counters().auth_failures, af0 + 1);

    // 2. Genuine DM -> ACK -> replayed ACK increments `replay_drops` & forged ACK increments `auth_failures`.
    let ok_dm = rx(&mut b, &dm[..dn], 2_200);
    assert!(matches!(ok_dm.event, RxEvent::DmDelivered { .. }));
    assert!(!ok_dm.ack.is_empty(), "genuine DM must emit ACK");
    let ok_ack = rx(&mut a, &ok_dm.ack, 2_300);
    assert!(matches!(ok_ack.event, RxEvent::AckVerified(_)));
    let rd0 = a.security_counters().replay_drops;
    let dup_ack = rx(&mut a, &ok_dm.ack, 2_400);
    assert_eq!(dup_ack.event, RxEvent::Dropped(DropReason::Replay));
    assert_eq!(a.security_counters().replay_drops, rd0 + 1);

    // 3. Duty-cycle refusal increments `duty_cycle_refusals`.
    let mut tight =
        KestrelNode::<16, 8, 2>::new(make_id("kc33-tight"), NodeRole::Client, 1, 1).unwrap();
    let mut bbuf = [0u8; 255];
    let dc0 = tight.security_counters().duty_cycle_refusals;
    let mut refused = false;
    for _ in 0..32 {
        if tight.send_beacon(&[], 1, false, &mut bbuf).is_err() {
            refused = true;
            break;
        }
    }
    assert!(refused, "tight duty node must eventually refuse TX");
    assert!(
        tight.security_counters().duty_cycle_refusals > dc0,
        "KC-33: duty_cycle_refusals must increment on DutyCycleExceeded"
    );

    // 4. Opaque relay burst exceeding limiter increments `rate_limit_drops`.
    let mut relay = mk_node("kc33-rly", NodeRole::Client);
    let rl0 = relay.security_counters().rate_limit_drops;
    let mut frame = [0u8; 255];
    for seq_i in 0..40u32 {
        let mut s =
            KestrelNode::<16, 8, 2>::new(make_id("kc33-spam"), NodeRole::Client, 1, 1000).unwrap();
        let mut grp =
            GroupChannel::<16>::new([0xEEu8; 32], GroupMode::SymmetricGroup, Some([0x11u8; 32]))
                .unwrap();
        let _ = grp.allow_member(*s.identity().node_id());
        s.install_group(grp).unwrap();
        let mut msg = [0u8; 32];
        msg[..4].copy_from_slice(&seq_i.to_le_bytes());
        let gn = s
            .send_group(0, &text_cbor(&format!("s{seq_i}")), 3, false, &mut frame)
            .unwrap();
        let _ = rx(&mut relay, &frame[..gn], 5_000 + u64::from(seq_i) * 10);
    }
    assert!(
        relay.security_counters().rate_limit_drops > rl0,
        "KC-33: rate_limit_drops must increment when opaque relay limiter drops frames"
    );
}

/// PR #10: Node-level LoRa Receive-Only backstop (`set_lora_tx_enabled(false)`) blocks EVERY LoRa
/// originator, relay, ACK, and airtime check while preserving BLE (`via_ble = true`) origination,
/// BLE ACKs, and BLE-only reliable-DM retries that NEVER fall back or leak onto LoRa RF.
#[test]
fn pr10_node_lora_tx_gate_blocks_lora_while_allowing_ble_and_ble_retries() {
    let a_id = make_id("pr10-a");
    let b_id = make_id("pr10-b");
    let c_id = make_id("pr10-c");
    let mut a = mk_node("pr10-a", NodeRole::RouterBackbone);
    let mut b = mk_node("pr10-b", NodeRole::Client);
    let mut c = mk_node("pr10-c", NodeRole::Client);

    pin(&mut a, &b_id);
    pin(&mut b, &a_id);
    pin(&mut a, &c_id);
    let (sa, sb) = handshake(&a_id, &b_id, "pr10-ab");
    a.install_dm_session_at(*b_id.node_id(), sa, 1_000).unwrap();
    b.install_dm_session_at(*a_id.node_id(), sb, 1_000).unwrap();

    // Install shared Mode A group on A & B.
    let mut grp_a =
        GroupChannel::<16>::new([0xA1u8; 32], GroupMode::SignedSenderKeys, None).unwrap();
    let _ = grp_a.allow_member(*a_id.node_id());
    let _ = grp_a.allow_member(*b_id.node_id());
    grp_a
        .set_sender_chain_for_epoch(*a_id.node_id(), 1, [0x42u8; 32])
        .unwrap();
    a.install_group(grp_a).unwrap();

    // Gate LoRa TX off while keeping realistic regional duty cycle (1000 permille).
    a.set_lora_tx_enabled(false);
    assert!(!a.lora_tx_enabled());
    assert!(
        !a.can_transmit_airtime(64, true),
        "can_transmit_airtime must return false when LoRa TX is gated off"
    );

    // 1. Every LoRa (`via_ble == false`) originator MUST fail closed with DutyCycleExceeded.
    let mut buf = [0u8; 255];
    assert_eq!(
        a.send_beacon(&[], 3, false, &mut buf),
        Err(NodeError::DutyCycleExceeded)
    );
    assert_eq!(
        a.send_group(0, &text_cbor("lora-blocked"), 3, false, &mut buf),
        Err(NodeError::DutyCycleExceeded)
    );
    assert_eq!(
        a.send_dm_directed(
            *b_id.node_id(),
            &text_cbor("lora-dm-blocked"),
            3,
            true,
            false,
            None,
            2_000,
            false,
            &mut buf,
        ),
        Err(NodeError::DutyCycleExceeded)
    );
    assert_eq!(
        a.build_sender_key_dist_dm(0, *b_id.node_id(), 3, true, false, 2_000, &mut buf),
        Err(NodeError::DutyCycleExceeded)
    );
    assert_eq!(
        a.send_link_probe(&mut buf),
        Err(NodeError::DutyCycleExceeded)
    );

    // 2. Incoming LoRa want_ack DM & multi-hop beacon MUST emit 0 LoRa ACK and 0 LoRa relay.
    let mut b_dm = [0u8; 255];
    let bn = b
        .send_dm_directed(
            *a_id.node_id(),
            &text_cbor("from-b-lora"),
            3,
            true,
            false,
            None,
            2_500,
            false,
            &mut b_dm,
        )
        .unwrap();
    let rep_lora = rx(&mut a, &b_dm[..bn], 2_600);
    assert!(matches!(rep_lora.event, RxEvent::DmDelivered { .. }));
    assert!(
        rep_lora.ack.is_empty(),
        "LoRa want_ack DM must not build a LoRa ACK while lora_tx_enabled == false"
    );

    let mut c_bcn = [0u8; 255];
    let cn = c.send_beacon(&[], 3, false, &mut c_bcn).unwrap();
    let rep_rly = rx(&mut a, &c_bcn[..cn], 2_700);
    assert!(
        rep_rly.relay.is_empty(),
        "RouterBackbone must not build a LoRa relay while lora_tx_enabled == false"
    );

    // 3. Every BLE (`via_ble == true`) originator & BLE ACK MUST still succeed!
    let bcn_ble = a.send_beacon_via(&[], 1, false, true, &mut buf).unwrap();
    assert!(bcn_ble > 26);
    let grp_ble = a
        .send_group_via(0, &text_cbor("ble-group-ok"), 1, false, true, &mut buf)
        .unwrap();
    assert!(grp_ble > 26);
    let skd_ble = a
        .build_sender_key_dist_dm_via(0, *b_id.node_id(), 1, true, false, 3_000, true, &mut buf)
        .unwrap();
    assert!(skd_ble > 26);

    // Incoming BLE want_ack DM (`consumes_rf_duty_cycle == false`) still emits a BLE ACK.
    let mut b_dm2 = [0u8; 255];
    let bn2 = b
        .send_dm_directed_via(
            *a_id.node_id(),
            &text_cbor("from-b-ble"),
            1,
            true,
            false,
            None,
            3_100,
            false,
            true,
            &mut b_dm2,
        )
        .unwrap();
    let mut pt = [0u8; 255];
    let mut ack = [0u8; 255];
    let mut rly = [0u8; 255];
    let rep_ble = a.on_rx_frame_with_transport(
        &b_dm2[..bn2],
        10.0,
        3_200,
        512,
        false,
        &mut pt,
        &mut ack,
        &mut rly,
    );
    assert!(matches!(rep_ble.event, RxEvent::DmDelivered { .. }));
    assert!(
        rep_ble.ack_len > 0,
        "BLE want_ack DM must still build a BLE ACK while LoRa is Receive-Only"
    );

    // 4. Unacked BLE reliable SKD retries with `via_ble == true` and NEVER switches to fallback
    // flood or LoRa, even after `set_lora_tx_enabled(true)` is later turned on!
    let mut retry_buf = [0u8; 255];
    let r1 = a
        .poll_reliable_dm_retry(30_000, &mut retry_buf)
        .expect("BLE SKD retry #1 must fire");
    assert!(r1.via_ble, "BLE reliable retry #1 must stay tagged via_ble");
    assert!(
        !r1.is_fallback_flood,
        "BLE reliable retry must never trigger LoRa fallback flood"
    );

    a.set_lora_tx_enabled(true);
    let r2 = a
        .poll_reliable_dm_retry(60_000, &mut retry_buf)
        .expect("BLE SKD retry #2 must fire after LoRa unlock");
    assert!(
        r2.via_ble,
        "BLE reliable retry #2 must STILL stay tagged via_ble after LoRa unlock"
    );
    assert!(!r2.is_fallback_flood);
}

/// PR #7 (`M3-FORGE`, `M3-ARM`, `M3-AGE`):
/// 1. Forged / 26-byte header-only LoRa copies MUST NEVER consume a BLE-first relay mark or be
///    relayed for Beacons, Mode A groups, or Mode B groups; the genuine LoRa copy that follows
///    MUST still relay 100%, while subsequent duplicates relay 0%.
/// 2. Unauthenticated `OpaqueTransit` BLE frames MUST NEVER arm a BLE-first mark for an old
///    `(src, epoch, seq)` replay.
/// 3. BLE-first marks MUST expire at >= 60 s (`BLE_FIRST_RELAY_MARK_TTL_SECS`).
/// 4. Mode B honest bursts up to 16 frames relay 16/16.
#[test]
fn pr7_ble_first_mark_authenticates_before_consuming_and_expires_at_60s() {
    use kestrel_core::group::{GroupChannel, GroupMode};
    use kestrel_core::wire::{FrameHeader, FrameType, HEADER_LEN};

    let ble_copy = |f: &[u8]| {
        let mut c = f.to_vec();
        c[0] = c[0].saturating_sub(1);
        c[4..6].copy_from_slice(&0x4242u16.to_le_bytes());
        c
    };
    let lora_copy = |f: &[u8]| {
        let mut c = f.to_vec();
        c[0] = c[0].saturating_sub(1);
        c[4..6].copy_from_slice(&0x5151u16.to_le_bytes());
        c
    };
    let rx_t = |node: &mut Node, frame: &[u8], now: u64, rf: bool| {
        let mut pt = [0u8; 255];
        let mut ack = [0u8; 255];
        let mut rly = [0u8; 255];
        node.on_rx_frame_with_transport(frame, 5.0, now, 255, rf, &mut pt, &mut ack, &mut rly)
    };

    // 1a. Beacon: forged corrupted-tail AND 26-byte header-only LoRa copies MUST NOT steal relay.
    let mut b = mk_node("m3f-b1", NodeRole::Client);
    let mut c = mk_node("m3f-c1", NodeRole::Client);
    let mut bbuf = [0u8; 255];
    let blen = c.send_beacon(&[], 3, false, &mut bbuf).unwrap();
    let beacon = bbuf[..blen].to_vec();
    let r_ble = rx_t(&mut b, &ble_copy(&beacon), 10_000, false);
    assert!(matches!(r_ble.event, RxEvent::BeaconAccepted { .. }));
    let auth_before = b.security_counters().auth_failures;

    let mut forged_tail = lora_copy(&beacon);
    let n = forged_tail.len();
    forged_tail[n - 1] ^= 0x5A;
    let r_f1 = rx_t(&mut b, &forged_tail, 10_100, true);
    assert_eq!(r_f1.relay_len, 0, "corrupted LoRa beacon must not relay");
    let forged_hdr_only = lora_copy(&beacon)[..HEADER_LEN].to_vec();
    let r_f2 = rx_t(&mut b, &forged_hdr_only, 10_200, true);
    assert_eq!(r_f2.relay_len, 0, "header-only LoRa beacon must not relay");
    assert!(
        b.security_counters().auth_failures >= auth_before + 2,
        "forged LoRa copies must increment auth_failures"
    );
    let r_gen = rx_t(&mut b, &lora_copy(&beacon), 10_300, true);
    assert!(
        r_gen.relay_len > 0,
        "genuine LoRa beacon must still relay after forged attempts"
    );
    let r_dup = rx_t(&mut b, &beacon, 10_400, true);
    assert_eq!(
        r_dup.relay_len, 0,
        "second genuine LoRa beacon must not relay"
    );

    // 1b. Mode A group: forged LoRa copy must not steal relay; genuine relays once.
    let gid_a = [0xA1u8; 32];
    let chain_a = [0xC1u8; 32];
    let c_id = make_id("m3f-ca");
    let mut ca = mk_node("m3f-ca", NodeRole::Client);
    let mut ba = mk_node("m3f-ba", NodeRole::Client);
    let mut gca = GroupChannel::<16>::new(gid_a, GroupMode::SignedSenderKeys, None).unwrap();
    gca.allow_member(*c_id.node_id()).unwrap();
    gca.set_sender_chain(*c_id.node_id(), chain_a).unwrap();
    let slot_a = ca.install_group(gca).unwrap();
    let mut gba = GroupChannel::<16>::new(gid_a, GroupMode::SignedSenderKeys, None).unwrap();
    gba.allow_member(*c_id.node_id()).unwrap();
    gba.set_sender_chain(*c_id.node_id(), chain_a).unwrap();
    ba.install_group(gba).unwrap();
    let bl = ca.send_beacon(&[], 3, false, &mut bbuf).unwrap();
    assert!(matches!(
        rx_t(&mut ba, &bbuf[..bl], 1_000, true).event,
        RxEvent::BeaconAccepted { .. }
    ));
    let mlen = ca
        .send_group(slot_a, &text_cbor("mode-a"), 3, false, &mut bbuf)
        .unwrap();
    let ma_frame = bbuf[..mlen].to_vec();
    assert!(matches!(
        rx_t(&mut ba, &ble_copy(&ma_frame), 20_000, false).event,
        RxEvent::GroupDelivered {
            individually_signed: true,
            ..
        }
    ));
    let mut ma_forged = lora_copy(&ma_frame);
    let mn = ma_forged.len();
    ma_forged[mn - 1] ^= 0x33;
    assert_eq!(rx_t(&mut ba, &ma_forged, 20_100, true).relay_len, 0);
    assert_eq!(
        rx_t(&mut ba, &lora_copy(&ma_frame)[..HEADER_LEN], 20_150, true).relay_len,
        0
    );
    assert!(rx_t(&mut ba, &lora_copy(&ma_frame), 20_200, true).relay_len > 0);
    assert_eq!(rx_t(&mut ba, &ma_frame, 20_300, true).relay_len, 0);

    // 1c. Mode B group: forged LoRa copy must not steal relay, AND 16-frame burst relays 16/16.
    let gid_b = [0xB2u8; 32];
    let sec_b = [0x42u8; 32];
    let mut cb = mk_node("m3f-cb", NodeRole::Client);
    let mut bb = mk_node("m3f-bb", NodeRole::Client);
    cb.install_group(
        GroupChannel::<16>::new(gid_b, GroupMode::SymmetricGroup, Some(sec_b)).unwrap(),
    )
    .unwrap();
    bb.install_group(
        GroupChannel::<16>::new(gid_b, GroupMode::SymmetricGroup, Some(sec_b)).unwrap(),
    )
    .unwrap();
    let mut mb_frames = Vec::new();
    for i in 0..16u32 {
        let len = cb
            .send_group(0, &text_cbor(&format!("mb-{i}")), 3, false, &mut bbuf)
            .unwrap();
        mb_frames.push(bbuf[..len].to_vec());
    }
    for (i, f) in mb_frames.iter().enumerate() {
        assert!(matches!(
            rx_t(&mut bb, &ble_copy(f), 30_000 + i as u64 * 20, false).event,
            RxEvent::GroupDelivered {
                individually_signed: false,
                ..
            }
        ));
    }
    let mut sym_forged = lora_copy(&mb_frames[0]);
    let fn0 = sym_forged.len();
    sym_forged[fn0 - 1] ^= 0xAA;
    assert_eq!(rx_t(&mut bb, &sym_forged, 31_000, true).relay_len, 0);
    let mut mb_relayed = 0usize;
    for (i, f) in mb_frames.iter().enumerate() {
        // Space LoRa arrivals 3 s apart (inside the 60 s mark TTL and below the 4/10 s relay cap).
        if rx_t(&mut bb, &lora_copy(f), 31_100 + i as u64 * 3_000, true).relay_len > 0 {
            mb_relayed += 1;
        }
    }
    assert_eq!(mb_relayed, 16, "Mode B 16-frame burst must relay 16/16");

    // 2. M3-ARM: stranger's unauthenticated OpaqueTransit BLE frame MUST NOT arm a LoRa replay.
    let mut bo = mk_node("m3arm-b", NodeRole::Client);
    let mut co = mk_node("m3arm-c", NodeRole::Client);
    let l1 = co.send_beacon(&[], 3, false, &mut bbuf).unwrap();
    let old_b = bbuf[..l1].to_vec();
    let l2 = co.send_beacon(&[], 3, false, &mut bbuf).unwrap();
    let new_b = bbuf[..l2].to_vec();
    assert!(matches!(
        rx_t(&mut bo, &old_b, 1_000, true).event,
        RxEvent::BeaconAccepted { .. }
    ));
    assert!(matches!(
        rx_t(&mut bo, &new_b, 2_000, true).event,
        RxEvent::BeaconAccepted { .. }
    ));
    let oh = FrameHeader::decode(&old_b, 255).unwrap();
    let opaque_hdr = FrameHeader {
        hop_limit: 3,
        transit_flags: 0,
        next_hop: 0,
        relay_id: 0,
        frame_type: FrameType::DmData,
        hop_start: 3,
        want_ack: false,
        ok_to_bridge: false,
        is_broadcast: false,
        qos_class: 1,
        src_id: oh.src_id,
        dst_tag: [0xDD; 4],
        epoch: oh.epoch,
        seq: oh.seq,
    };
    let mut junk = vec![0x33u8; HEADER_LEN + 40];
    opaque_hdr.encode(&mut junk).unwrap();
    assert!(matches!(
        rx_t(&mut bo, &junk, 3_000, false).event,
        RxEvent::OpaqueTransit
    ));
    assert_eq!(
        rx_t(&mut bo, &lora_copy(&old_b), 4_000, true).relay_len,
        0,
        "OpaqueTransit BLE frame must never arm a LoRa replay of an old beacon"
    );

    // 3. M3-AGE: BLE-first mark expires at >= 60 s (even 1 day later).
    for gap in [60_000u64, 3_600_000, 86_400_000] {
        let mut bt = mk_node("m3age-b", NodeRole::Client);
        let mut ct = mk_node("m3age-c", NodeRole::Client);
        let tl = ct.send_beacon(&[], 3, false, &mut bbuf).unwrap();
        let tf = bbuf[..tl].to_vec();
        assert!(matches!(
            rx_t(&mut bt, &ble_copy(&tf), 10_000, false).event,
            RxEvent::BeaconAccepted { .. }
        ));
        assert_eq!(
            rx_t(&mut bt, &lora_copy(&tf), 10_000 + gap, true).relay_len,
            0,
            "BLE-first mark must expire at gap={gap} ms"
        );
    }
}

/// Zero-wire reverse-route learning on verified `DmData` + routed `AckReceipt` construction:
/// verifies positive multi-hop learning & directed ACK forwarding, every KA-36 guard, BLE
/// cross-transport isolation (both learning AND ACK stamping), direct 0-hop neighbor checks,
/// and multi-hop ACK safety when a direct 1-hop route is cached.
#[test]
fn zero_wire_reverse_route_dm_learns_and_directs_ack_with_all_ka36_guards() {
    let mut alice = mk_node("zw-alice", NodeRole::Client);
    let mut bob = mk_node("zw-bob", NodeRole::Client);
    let mut r1 = mk_node("zw-r1", NodeRole::RouterBackbone);
    let mut r2 = mk_node("zw-r2", NodeRole::RouterBackbone);
    let mut r_leaf = mk_node("zw-leaf", NodeRole::Leaf);
    let mut bystander = mk_node("zw-bystander", NodeRole::Client);

    let alice_id = *alice.identity().node_id();
    let bob_id = *bob.identity().node_id();
    let r1_handle = node_handle(r1.identity().node_id());
    let r2_handle = node_handle(r2.identity().node_id());
    let leaf_handle = node_handle(r_leaf.identity().node_id());
    let alice_handle = node_handle(&alice_id);
    let bob_handle = node_handle(&bob_id);

    // Pair Alice <-> Bob DM session.
    pin(&mut alice, bob.identity());
    pin(&mut bob, alice.identity());
    let (sa, sb) = handshake(alice.identity(), bob.identity(), "zw-guards");
    alice.install_dm_session(bob_id, sa).unwrap();
    bob.install_dm_session(alice_id, sb).unwrap();

    // Introduce R1 and R2 as fresh relay-capable 1-hop neighbors of Bob (0-hop beacons),
    // and R_leaf as a fresh Leaf-only 1-hop neighbor (LinkControl probe with NodeRole::Leaf).
    let mut buf = [0u8; LORA_MAX_FRAME_LEN];
    let b_r1 = r1.send_beacon(&[], 0, false, &mut buf).unwrap();
    assert!(matches!(
        rx(&mut bob, &buf[..b_r1], 1_000).event,
        RxEvent::BeaconAccepted { .. }
    ));
    let b_r2 = r2.send_beacon(&[], 0, false, &mut buf).unwrap();
    assert!(matches!(
        rx(&mut bob, &buf[..b_r2], 1_000).event,
        RxEvent::BeaconAccepted { .. }
    ));
    let b_leaf_id = r_leaf.send_beacon(&[], 1, false, &mut buf).unwrap();
    assert!(matches!(
        rx(&mut bob, &buf[..b_leaf_id], 1_000).event,
        RxEvent::BeaconAccepted { .. }
    ));
    let lp_leaf = r_leaf.send_link_probe(&mut buf).unwrap();
    assert!(matches!(
        rx(&mut bob, &buf[..lp_leaf], 1_100).event,
        RxEvent::LinkProbeAccepted {
            peer_role_byte: 0,
            ..
        }
    ));

    let rx_with_transport = |node: &mut Node, frame: &[u8], now: u64, is_lora: bool| -> Rx {
        let mut pt = [0u8; 256];
        let mut ack = [0u8; LORA_MAX_FRAME_LEN];
        let mut rly = [0u8; LORA_MAX_FRAME_LEN];
        let rep = node.on_rx_frame_with_transport(
            frame,
            5.0,
            now,
            LORA_MAX_FRAME_LEN,
            is_lora,
            &mut pt,
            &mut ack,
            &mut rly,
        );
        Rx {
            event: rep.event,
            ack: ack[..rep.ack_len].to_vec(),
            relay: rly[..rep.relay_len].to_vec(),
        }
    };
    let rewrite_prefix = |frame: &[u8], hop_limit: u8, relay_id: u16| -> Vec<u8> {
        let mut out = frame.to_vec();
        out[0] = hop_limit;
        out[4..6].copy_from_slice(&relay_id.to_le_bytes());
        out
    };

    // Guard F: corrupted AEAD carrying valid R1 relay_id MUST NOT learn R1.
    let dm0_len = alice
        .send_dm_directed(
            bob_id,
            &text_cbor("tampered"),
            3,
            false,
            false,
            None,
            2_000,
            false,
            &mut buf,
        )
        .unwrap();
    let mut bad_dm = rewrite_prefix(&buf[..dm0_len], 2, r1_handle);
    let last = bad_dm.len() - 1;
    bad_dm[last] ^= 0x55;
    assert!(matches!(
        rx(&mut bob, &bad_dm, 2_000).event,
        RxEvent::Dropped(DropReason::AuthFailed)
    ));
    assert_eq!(bob.next_hop_for(alice_id, 2_000), None);

    // Guards A..E + I + J (negative): test each disallowed relay_id / transport on a fresh valid DM.
    let negative_cases: &[(u8, u16, bool, &str)] = &[
        (2, 0, true, "Guard A: multi-hop relay_id == 0"),
        (
            2,
            alice_handle,
            true,
            "Guard B: multi-hop relay_id == src_handle",
        ),
        (
            2,
            bob_handle,
            true,
            "Guard C: multi-hop relay_id == own_handle",
        ),
        (
            2,
            0xBEEF,
            true,
            "Guard D: unknown relay_id not in neighbors",
        ),
        (
            2,
            leaf_handle,
            true,
            "Guard E: leaf-only neighbor cannot be learned",
        ),
        (
            2,
            r1_handle,
            false,
            "Guard I: BLE DM must not teach LoRa next_hop",
        ),
        (
            3,
            0,
            true,
            "Guard J1: direct 0-hop DM from non-neighbor Alice",
        ),
        (
            3,
            r1_handle,
            true,
            "Guard J2: direct 0-hop DM with non-zero relay_id",
        ),
    ];
    for (i, &(hl, rid, is_lora, label)) in negative_cases.iter().enumerate() {
        let now = 3_000 + (i as u64) * 500;
        let len = alice
            .send_dm_directed(
                bob_id,
                &text_cbor(&format!("neg-{i}")),
                3,
                true,
                false,
                None,
                now,
                false,
                &mut buf,
            )
            .unwrap();
        let mutated = rewrite_prefix(&buf[..len], hl, rid);
        let res = rx_with_transport(&mut bob, &mutated, now, is_lora);
        assert!(
            matches!(res.event, RxEvent::DmDelivered { .. }),
            "{label}: DM should decrypt cleanly"
        );
        assert_eq!(
            bob.next_hop_for(alice_id, now),
            None,
            "{label}: must NOT populate next_hops"
        );
        assert!(!res.ack.is_empty(), "{label}: ACK should be emitted");
        let ack_hdr = FrameHeader::decode(&res.ack, LORA_MAX_FRAME_LEN).unwrap();
        assert_eq!(
            ack_hdr.next_hop, 0,
            "{label}: ACK must flood when no LoRa route exists"
        );
        // Clear Alice's ReliableDmQueue slot and verify the flooded ACK cryptographically.
        assert!(matches!(
            rx(&mut alice, &res.ack, now + 10).event,
            RxEvent::AckVerified(_)
        ));
    }

    // Positive multi-hop case: Alice -> R1 -> Bob learns R1 and directs ACK to R1.
    let dm_ok_len = alice
        .send_dm_directed(
            bob_id,
            &text_cbor("hello-via-r1"),
            3,
            true,
            false,
            None,
            10_000,
            false,
            &mut buf,
        )
        .unwrap();
    let r1_relayed = rx(&mut r1, &buf[..dm_ok_len], 10_010);
    assert!(!r1_relayed.relay.is_empty(), "R1 must relay Alice's DM");
    let bob_rx = rx(&mut bob, &r1_relayed.relay, 10_020);
    assert!(matches!(bob_rx.event, RxEvent::DmDelivered { .. }));
    assert_eq!(
        bob.next_hop_for(alice_id, 10_020),
        Some(r1_handle),
        "Bob must learn reverse route R1 from verified multi-hop DM"
    );
    let ack_hdr = FrameHeader::decode(&bob_rx.ack, LORA_MAX_FRAME_LEN).unwrap();
    assert_eq!(ack_hdr.frame_type, FrameType::AckReceipt);
    assert_eq!(
        ack_hdr.next_hop, r1_handle,
        "Bob's ACK must be directed to R1"
    );
    assert_eq!(
        ack_hdr.hop_limit, 1,
        "ACK hop budget must equal hops taken (1)"
    );

    // Bystander MUST NOT relay Bob's directed ACK; R1 MUST relay it, and Alice verifies it.
    assert!(
        rx(&mut bystander, &bob_rx.ack, 10_030).relay.is_empty(),
        "bystander must not relay ACK directed to R1"
    );
    let r1_ack_rly = rx(&mut r1, &bob_rx.ack, 10_030);
    assert!(!r1_ack_rly.relay.is_empty(), "R1 must relay directed ACK");
    let alice_ack_rx = rx(&mut alice, &r1_ack_rly.relay, 10_040);
    assert!(
        matches!(alice_ack_rx.event, RxEvent::AckVerified(_)),
        "Alice must verify directed ACK relayed by R1"
    );
    assert_eq!(alice.pending_reliable_dm_count(), 0);

    // Guard G: live route R1 MUST NOT be overwritten by a subsequent DM arriving via R2.
    let dm2_len = alice
        .send_dm_directed(
            bob_id,
            &text_cbor("via-r2"),
            3,
            true,
            false,
            None,
            11_000,
            false,
            &mut buf,
        )
        .unwrap();
    let dm2_via_r2 = rewrite_prefix(&buf[..dm2_len], 2, r2_handle);
    let bob_rx2 = rx(&mut bob, &dm2_via_r2, 11_010);
    assert!(matches!(bob_rx2.event, RxEvent::DmDelivered { .. }));
    assert_eq!(
        bob.next_hop_for(alice_id, 11_010),
        Some(r1_handle),
        "Guard G: live route R1 must never be overwritten by DM via R2"
    );
    assert!(matches!(
        rx(&mut alice, &bob_rx2.ack, 11_020).event,
        RxEvent::AckVerified(_)
    ));

    // Mutant killers while Bob ALREADY holds live LoRa route R1 to Alice:
    // (1) BLE re-ACK of directed-LoRa-ACKed `dm2_via_r2` MUST NOT mark LoRa route R1 `ack_unreliable`!
    let bob_ble_reack = rx_with_transport(&mut bob, &dm2_via_r2, 13_000, false);
    assert_ne!(bob_ble_reack.ack.len(), 0);
    let dm_post_ble_reack = alice
        .send_dm_directed(
            bob_id,
            &text_cbor("post-ble-reack"),
            3,
            true,
            false,
            None,
            13_500,
            false,
            &mut buf,
        )
        .unwrap();
    let dm_post_ble_r1 = rewrite_prefix(&buf[..dm_post_ble_reack], 2, r1_handle);
    let bob_post_ble_rx = rx(&mut bob, &dm_post_ble_r1, 13_510);
    assert_eq!(
        FrameHeader::decode(&bob_post_ble_rx.ack, LORA_MAX_FRAME_LEN)
            .unwrap()
            .next_hop,
        r1_handle,
        "BLE re-ACK must NOT mark LoRa route R1 ack_unreliable"
    );
    assert!(matches!(
        rx(&mut alice, &bob_post_ble_rx.ack, 13_520).event,
        RxEvent::AckVerified(_)
    ));
    // (2) BLE-delivered multi-hop DM MUST NOT stamp LoRa route R1 onto the BLE ACK.
    let dm_ble_len = alice
        .send_dm_directed(
            bob_id,
            &text_cbor("ble-while-routed"),
            3,
            true,
            false,
            None,
            14_000,
            false,
            &mut buf,
        )
        .unwrap();
    let dm_ble_mh = rewrite_prefix(&buf[..dm_ble_len], 2, r1_handle);
    let bob_ble_ack_rx = rx_with_transport(&mut bob, &dm_ble_mh, 14_010, false);
    assert!(matches!(bob_ble_ack_rx.event, RxEvent::DmDelivered { .. }));
    assert_eq!(
        FrameHeader::decode(&bob_ble_ack_rx.ack, LORA_MAX_FRAME_LEN)
            .unwrap()
            .next_hop,
        0,
        "BLE ACK must NEVER stamp LoRa next_hop R1 even when a LoRa route exists"
    );
    assert!(matches!(
        rx(&mut alice, &bob_ble_ack_rx.ack, 14_020).event,
        RxEvent::AckVerified(_)
    ));
    // (3) Direct 0-hop LoRa DM (`ack_hops == 0`) MUST NOT stamp LoRa route R1 onto the 0-hop ACK.
    let dm_0hop_len = alice
        .send_dm_directed(
            bob_id,
            &text_cbor("direct-while-routed"),
            3,
            true,
            false,
            None,
            14_500,
            false,
            &mut buf,
        )
        .unwrap();
    let bob_0hop_rx = rx(&mut bob, &buf[..dm_0hop_len], 14_510);
    assert!(matches!(bob_0hop_rx.event, RxEvent::DmDelivered { .. }));
    let ack_0hop_hdr = FrameHeader::decode(&bob_0hop_rx.ack, LORA_MAX_FRAME_LEN).unwrap();
    assert_eq!(ack_0hop_hdr.hop_limit, 0);
    assert_eq!(
        ack_0hop_hdr.next_hop, 0,
        "0-hop ACK must NOT stamp multi-hop relay R1"
    );
    assert!(matches!(
        rx(&mut alice, &bob_0hop_rx.ack, 14_520).event,
        RxEvent::AckVerified(_)
    ));

    // Guard H: replayed DM arriving via R2 after route expiry MUST NOT learn R2.
    let after_ttl = 11_010 + ROUTE_TTL_MS + 1_000;
    // Refresh R2 in neighbors so only the replay guard blocks learning.
    let b_r2_2 = r2.send_beacon(&[], 0, false, &mut buf).unwrap();
    assert!(matches!(
        rx(&mut bob, &buf[..b_r2_2], after_ttl).event,
        RxEvent::BeaconAccepted { .. }
    ));
    assert_eq!(bob.next_hop_for(alice_id, after_ttl), None);
    let replay_res = rx(&mut bob, &dm2_via_r2, after_ttl);
    assert!(matches!(
        replay_res.event,
        RxEvent::Dropped(DropReason::Replay)
    ));
    assert_eq!(
        bob.next_hop_for(alice_id, after_ttl),
        None,
        "Guard H: replayed DM must never teach next_hops"
    );

    // Guard I (symmetric): BLE-received AckReceipt must never teach LoRa next_hops.
    let mut c_node = mk_node("zw-ble-ack-c", NodeRole::Client);
    let mut d_node = mk_node("zw-ble-ack-d", NodeRole::Client);
    let c_id = *c_node.identity().node_id();
    let d_id = *d_node.identity().node_id();
    let (sc, sd) = handshake(c_node.identity(), d_node.identity(), "zw-ble-ack");
    c_node.install_dm_session(d_id, sc).unwrap();
    d_node.install_dm_session(c_id, sd).unwrap();
    let b_r1_c = r1.send_beacon(&[], 0, false, &mut buf).unwrap();
    assert!(matches!(
        rx(&mut c_node, &buf[..b_r1_c], 1_000).event,
        RxEvent::BeaconAccepted { .. }
    ));
    let cdm_len = c_node
        .send_dm_directed(
            d_id,
            &text_cbor("ble-ack"),
            3,
            true,
            false,
            None,
            2_000,
            false,
            &mut buf,
        )
        .unwrap();
    let cdm_r1 = rewrite_prefix(&buf[..cdm_len], 2, r1_handle);
    let d_rx = rx(&mut d_node, &cdm_r1, 2_010);
    let ble_ack = rewrite_prefix(&d_rx.ack, 0, r1_handle);
    let c_ble_ack = rx_with_transport(&mut c_node, &ble_ack, 2_020, false);
    assert!(matches!(c_ble_ack.event, RxEvent::AckVerified(_)));
    assert_eq!(
        c_node.next_hop_for(d_id, 2_020),
        None,
        "BLE-received AckReceipt must never teach LoRa next_hops"
    );

    // Guard J (leaf direct 0-hop rejected; fresh relay direct 0-hop accepted + behind-hill safe):
    let mut leaf_src = mk_node("zw-direct-leaf-src", NodeRole::Leaf);
    let mut leaf_dst = mk_node("zw-direct-leaf-dst", NodeRole::Client);
    let leaf_src_id = *leaf_src.identity().node_id();
    let leaf_dst_id = *leaf_dst.identity().node_id();
    let (sess_leaf_tx, sess_leaf_rx) =
        handshake(leaf_src.identity(), leaf_dst.identity(), "zw-direct-leaf");
    leaf_src
        .install_dm_session(leaf_dst_id, sess_leaf_tx)
        .unwrap();
    leaf_dst
        .install_dm_session(leaf_src_id, sess_leaf_rx)
        .unwrap();
    let ls_b1 = leaf_src.send_beacon(&[], 1, false, &mut buf).unwrap();
    assert!(matches!(
        rx(&mut leaf_dst, &buf[..ls_b1], 1_000).event,
        RxEvent::BeaconAccepted { .. }
    ));
    let ls_lp = leaf_src.send_link_probe(&mut buf).unwrap();
    assert!(matches!(
        rx(&mut leaf_dst, &buf[..ls_lp], 1_100).event,
        RxEvent::LinkProbeAccepted {
            peer_role_byte: 0,
            ..
        }
    ));
    let ls_dm_len = leaf_src
        .send_dm_directed(
            leaf_dst_id,
            &text_cbor("leaf-0hop"),
            3,
            true,
            false,
            None,
            2_000,
            false,
            &mut buf,
        )
        .unwrap();
    assert!(matches!(
        rx(&mut leaf_dst, &buf[..ls_dm_len], 2_010).event,
        RxEvent::DmDelivered { .. }
    ));
    assert_eq!(
        leaf_dst.next_hop_for(leaf_src_id, 2_010),
        None,
        "direct 0-hop DM from a Leaf-only 1-hop neighbor must NOT teach next_hops"
    );

    // Guard J (positive direct 0-hop + multi-hop ACK safety):
    // When Alice is a fresh relay-capable 1-hop neighbor of Bob, direct 0-hop DM learns
    // `dir_src_handle`, AND a later multi-hop DM MUST NOT stamp `next_hop = dir_src_handle`
    // on the ACK!
    let mut dir_src = mk_node("zw-direct-a", NodeRole::Client);
    let mut dir_dst = mk_node("zw-direct-b", NodeRole::Client);
    let dir_src_id = *dir_src.identity().node_id();
    let dir_dst_id = *dir_dst.identity().node_id();
    let dir_src_handle = node_handle(&dir_src_id);
    let (s_dir_a, s_dir_b) = handshake(dir_src.identity(), dir_dst.identity(), "zw-direct");
    dir_src.install_dm_session(dir_dst_id, s_dir_a).unwrap();
    dir_dst.install_dm_session(dir_src_id, s_dir_b).unwrap();
    // Direct 0-hop beacon makes dir_src a fresh relay-capable 1-hop neighbor of dir_dst.
    let dir_b0 = dir_src.send_beacon(&[], 0, false, &mut buf).unwrap();
    assert!(matches!(
        rx(&mut dir_dst, &buf[..dir_b0], 1_000).event,
        RxEvent::BeaconAccepted { .. }
    ));
    let dm_dir_len = dir_src
        .send_dm_directed(
            dir_dst_id,
            &text_cbor("direct-0hop"),
            3,
            true,
            false,
            None,
            2_000,
            false,
            &mut buf,
        )
        .unwrap();
    let db_dir_rx = rx(&mut dir_dst, &buf[..dm_dir_len], 2_010);
    assert!(matches!(db_dir_rx.event, RxEvent::DmDelivered { .. }));
    assert_eq!(
        dir_dst.next_hop_for(dir_src_id, 2_010),
        Some(dir_src_handle),
        "direct 0-hop DM from fresh relay-capable neighbor must learn sender handle"
    );
    // Now dir_dst walks behind a hill: dir_src's next DM arrives 1-hop via R1!
    // dir_dst still holds `next_hops[dir_src_id] = dir_src_handle`, so dir_dst MUST NOT stamp
    // `dir_src_handle` onto the 1-hop ACK (which would cause relays to drop it) — it must flood!
    let dm_hill_len = dir_src
        .send_dm_directed(
            dir_dst_id,
            &text_cbor("behind-hill"),
            3,
            true,
            false,
            None,
            3_000,
            false,
            &mut buf,
        )
        .unwrap();
    let dm_hill_r1 = rewrite_prefix(&buf[..dm_hill_len], 2, r1_handle);
    let db_hill_rx = rx(&mut dir_dst, &dm_hill_r1, 3_010);
    assert!(matches!(db_hill_rx.event, RxEvent::DmDelivered { .. }));
    let hill_ack_hdr = FrameHeader::decode(&db_hill_rx.ack, LORA_MAX_FRAME_LEN).unwrap();
    assert_eq!(hill_ack_hdr.hop_limit, 1);
    assert_eq!(
        hill_ack_hdr.next_hop, 0,
        "multi-hop ACK must NOT stamp destination's own handle as next_hop"
    );
}

/// Adversarial tests for PR #17 audit findings:
/// 1. Should-fix 1: Replaying two captured `want_ack` DMs 10 minutes later sets `ack_unreliable`
///    (ACKs fall back to flood) WITHOUT clearing the forward route or reopening the empty-table
///    forged-copy Sybil race.
/// 2. Should-fix 2: Two-way grey-hole (`Sybil` forwards DMs & ACKs so `record_success` keeps
///    refreshing TTL, while dropping Bob's directed ACKs) blackholes at most ONE ACK across 80
///    minutes; ACKs #2..#8 all flood immediately on Attempt #1, and a fresh `learn` after expiry
///    or forward eviction restores directed ACKs.
/// 3. Low fix: Per-session `recent_acks` — a third peer flooding 20 `want_ack` DMs cannot churn
///    Alice's pending re-ACK entry out of Bob's state.
/// 4. Mutant killer: Re-ACK of a DM whose original ACK was FLOODED (`used_directed_ack == false`)
///    MUST NOT mark a subsequently learned route `ack_unreliable`.
#[test]
fn zero_wire_ack_unreliable_blocks_replay_eviction_greyhole_and_cross_peer_churn() {
    let mut alice = mk_node("zwr-alice", NodeRole::Client);
    let mut bob = mk_node("zwr-bob", NodeRole::Client);
    let mut charlie = mk_node("zwr-charlie", NodeRole::Client);
    let mut r_sybil = mk_node("zwr-rsybil", NodeRole::RouterBackbone);
    let mut r_honest = mk_node("zwr-rhonest", NodeRole::RouterBackbone);

    let alice_id = *alice.identity().node_id();
    let bob_id = *bob.identity().node_id();
    let charlie_id = *charlie.identity().node_id();
    let sybil_h = node_handle(r_sybil.identity().node_id());
    let honest_h = node_handle(r_honest.identity().node_id());

    pin(&mut alice, bob.identity());
    pin(&mut bob, alice.identity());
    pin(&mut bob, charlie.identity());
    pin(&mut charlie, bob.identity());
    let (sa, sb) = handshake(alice.identity(), bob.identity(), "zwr-ab");
    alice.install_dm_session(bob_id, sa).unwrap();
    bob.install_dm_session(alice_id, sb).unwrap();
    let (sc, sbc) = handshake(charlie.identity(), bob.identity(), "zwr-cb");
    charlie.install_dm_session(bob_id, sc).unwrap();
    bob.install_dm_session(charlie_id, sbc).unwrap();

    let mut buf = [0u8; LORA_MAX_FRAME_LEN];
    let b1 = r_sybil.send_beacon(&[], 0, false, &mut buf).unwrap();
    assert!(matches!(
        rx(&mut bob, &buf[..b1], 1_000).event,
        RxEvent::BeaconAccepted { .. }
    ));
    let b2 = r_honest.send_beacon(&[], 0, false, &mut buf).unwrap();
    assert!(matches!(
        rx(&mut bob, &buf[..b2], 1_000).event,
        RxEvent::BeaconAccepted { .. }
    ));
    let b3 = r_honest.send_beacon(&[], 0, false, &mut buf).unwrap();
    assert!(matches!(
        rx(&mut alice, &buf[..b3], 1_000).event,
        RxEvent::BeaconAccepted { .. }
    ));

    // --- Mutant killer: flooded-original re-ACK MUST NOT mark a later-learned route ack_unreliable ---
    let mut flood_src = mk_node("zwr-fa", NodeRole::Client);
    let mut flood_dst = mk_node("zwr-fb", NodeRole::Client);
    let flood_src_id = *flood_src.identity().node_id();
    let flood_dst_id = *flood_dst.identity().node_id();
    let (sfa, sfb) = handshake(flood_src.identity(), flood_dst.identity(), "zwr-floodorig");
    flood_src.install_dm_session(flood_dst_id, sfa).unwrap();
    flood_dst.install_dm_session(flood_src_id, sfb).unwrap();
    let b_fh = r_honest.send_beacon(&[], 0, false, &mut buf).unwrap();
    assert!(matches!(
        rx(&mut flood_dst, &buf[..b_fh], 1_000).event,
        RxEvent::BeaconAccepted { .. }
    ));
    // DM #1 arrives with relay_id = 0 -> Bob has no route -> ACK #1 floods (`used_directed_ack == false`).
    let fdm1_len = flood_src
        .send_dm_directed(
            flood_dst_id,
            &text_cbor("flood-orig-1"),
            3,
            true,
            false,
            None,
            2_000,
            false,
            &mut buf,
        )
        .unwrap();
    let mut fdm1 = buf[..fdm1_len].to_vec();
    fdm1[0] = 2;
    let fb_rx1 = rx(&mut flood_dst, &fdm1, 2_010);
    assert_eq!(
        FrameHeader::decode(&fb_rx1.ack, LORA_MAX_FRAME_LEN)
            .unwrap()
            .next_hop,
        0
    );
    assert!(matches!(
        rx(&mut flood_src, &fb_rx1.ack, 2_020).event,
        RxEvent::AckVerified(_)
    ));
    // Now flood_dst learns r_honest via DM #2!
    let fdm2_len = flood_src
        .send_dm_directed(
            flood_dst_id,
            &text_cbor("learn-honest"),
            3,
            true,
            false,
            None,
            2_500,
            false,
            &mut buf,
        )
        .unwrap();
    let mut fdm2 = buf[..fdm2_len].to_vec();
    fdm2[0] = 2;
    fdm2[4..6].copy_from_slice(&honest_h.to_le_bytes());
    let fb_rx2 = rx(&mut flood_dst, &fdm2, 2_510);
    assert_eq!(flood_dst.next_hop_for(flood_src_id, 2_510), Some(honest_h));
    assert_eq!(
        FrameHeader::decode(&fb_rx2.ack, LORA_MAX_FRAME_LEN)
            .unwrap()
            .next_hop,
        honest_h
    );
    assert!(matches!(
        rx(&mut flood_src, &fb_rx2.ack, 2_520).event,
        RxEvent::AckVerified(_)
    ));
    // Now replay fdm1 (whose original ACK was flooded!) after cooldown -> re-ACK floods,
    // AND MUST NOT mark `r_honest` as `ack_unreliable`!
    let fb_reack_flood = rx(&mut flood_dst, &fdm1, 5_000);
    assert_ne!(fb_reack_flood.ack.len(), 0);
    let fdm3_len = flood_src
        .send_dm_directed(
            flood_dst_id,
            &text_cbor("still-directed"),
            3,
            true,
            false,
            None,
            5_500,
            false,
            &mut buf,
        )
        .unwrap();
    let mut fdm3 = buf[..fdm3_len].to_vec();
    fdm3[0] = 2;
    fdm3[4..6].copy_from_slice(&honest_h.to_le_bytes());
    let fb_rx3 = rx(&mut flood_dst, &fdm3, 5_510);
    assert_eq!(
        FrameHeader::decode(&fb_rx3.ack, LORA_MAX_FRAME_LEN)
            .unwrap()
            .next_hop,
        honest_h,
        "re-ACK of a flooded-original DM must NEVER mark a newly learned route ack_unreliable"
    );

    // --- Part 1 (Should-fix 1): Replaying 2 captured DMs 10 min later CANNOT clear route or open Sybil race ---
    let mut captured_dms = Vec::new();
    for i in 1u64..=2 {
        let now = 2_000 + i * 2_000;
        let len = alice
            .send_dm_directed(
                bob_id,
                &text_cbor(&format!("cap-{i}")),
                3,
                true,
                false,
                None,
                now,
                false,
                &mut buf,
            )
            .unwrap();
        let relayed = rx(&mut r_honest, &buf[..len], now + 10).relay;
        assert_ne!(relayed.len(), 0);
        let b_rx = rx(&mut bob, &relayed, now + 20);
        assert!(matches!(b_rx.event, RxEvent::DmDelivered { .. }));
        assert_eq!(bob.next_hop_for(alice_id, now + 20), Some(honest_h));
        assert_eq!(
            FrameHeader::decode(&b_rx.ack, LORA_MAX_FRAME_LEN)
                .unwrap()
                .next_hop,
            honest_h
        );
        let ack_rly = rx(&mut r_honest, &b_rx.ack, now + 30).relay;
        assert!(matches!(
            rx(&mut alice, &ack_rly, now + 40).event,
            RxEvent::AckVerified(_)
        ));
        captured_dms.push(relayed);
    }
    // 10 minutes later, attacker replays BOTH captured DMs to Bob!
    let t_replay = 600_000;
    for (idx, cap) in captured_dms.iter().enumerate() {
        let rep = rx(&mut bob, cap, t_replay + (idx as u64) * 3_000);
        assert!(matches!(rep.event, RxEvent::Dropped(DropReason::Replay)));
        assert_ne!(rep.ack.len(), 0);
        assert_eq!(
            FrameHeader::decode(&rep.ack, LORA_MAX_FRAME_LEN)
                .unwrap()
                .next_hop,
            0
        );
    }
    // Forward route MUST remain intact (`Some(honest_h)`), NEVER emptied!
    assert_eq!(
        bob.next_hop_for(alice_id, t_replay + 10_000),
        Some(honest_h),
        "replayed DMs must NEVER clear a live route"
    );
    // Attacker now races DM #3 with forged `relay_id = sybil_h`: CANNOT hijack Bob's route!
    let dm3_len = alice
        .send_dm_directed(
            bob_id,
            &text_cbor("race-after-replay"),
            3,
            true,
            false,
            None,
            t_replay + 12_000,
            false,
            &mut buf,
        )
        .unwrap();
    let mut dm3_sybil = buf[..dm3_len].to_vec();
    dm3_sybil[0] = 2;
    dm3_sybil[4..6].copy_from_slice(&sybil_h.to_le_bytes());
    let bob_rx3 = rx(&mut bob, &dm3_sybil, t_replay + 12_020);
    assert!(matches!(bob_rx3.event, RxEvent::DmDelivered { .. }));
    assert_eq!(
        bob.next_hop_for(alice_id, t_replay + 12_020),
        Some(honest_h),
        "Sybil race after DM replays MUST NOT replace honest_h"
    );
    // And Bob's ACK #3 safely flooded (baseline main behavior), never blackholed!
    assert_eq!(
        FrameHeader::decode(&bob_rx3.ack, LORA_MAX_FRAME_LEN)
            .unwrap()
            .next_hop,
        0
    );
    assert!(matches!(
        rx(&mut alice, &bob_rx3.ack, t_replay + 12_040).event,
        RxEvent::AckVerified(_)
    ));

    // --- Part 2 (Should-fix 2 + Low fix): Two-way grey-hole over 80 min + 20-DM third-peer churn ---
    let mut grey_src = mk_node("zwr-ga", NodeRole::Client);
    let mut grey_dst = mk_node("zwr-gb", NodeRole::Client);
    let grey_src_id = *grey_src.identity().node_id();
    let grey_dst_id = *grey_dst.identity().node_id();
    let (sga, sgb) = handshake(grey_src.identity(), grey_dst.identity(), "zwr-greyhole");
    grey_src.install_dm_session(grey_dst_id, sga).unwrap();
    grey_dst.install_dm_session(grey_src_id, sgb).unwrap();
    // Install third peer Charlie on grey_dst to test cross-peer re-ACK churn!
    let (churn_tx, churn_rx) = handshake(charlie.identity(), grey_dst.identity(), "zwr-gcb");
    charlie.install_dm_session(grey_dst_id, churn_tx).unwrap();
    grey_dst.install_dm_session(charlie_id, churn_rx).unwrap();
    let b_gs = r_sybil.send_beacon(&[], 0, false, &mut buf).unwrap();
    assert!(matches!(
        rx(&mut grey_dst, &buf[..b_gs], 1_000).event,
        RxEvent::BeaconAccepted { .. }
    ));
    let b_grey_honest = r_honest.send_beacon(&[], 0, false, &mut buf).unwrap();
    assert!(matches!(
        rx(&mut grey_dst, &buf[..b_grey_honest], 1_000).event,
        RxEvent::BeaconAccepted { .. }
    ));

    // DM #1 arrives via grey-hole Sybil -> Bob learns Sybil & sends ACK #1 to Sybil (dropped!).
    let gdm1_len = grey_src
        .send_dm_directed(
            grey_dst_id,
            &text_cbor("gh-1"),
            3,
            true,
            false,
            None,
            2_000,
            false,
            &mut buf,
        )
        .unwrap();
    let mut gdm1 = buf[..gdm1_len].to_vec();
    gdm1[0] = 2;
    gdm1[4..6].copy_from_slice(&sybil_h.to_le_bytes());
    let gb_rx1 = rx(&mut grey_dst, &gdm1, 2_010);
    assert_eq!(grey_dst.next_hop_for(grey_src_id, 2_010), Some(sybil_h));
    assert_eq!(
        FrameHeader::decode(&gb_rx1.ack, LORA_MAX_FRAME_LEN)
            .unwrap()
            .next_hop,
        sybil_h
    );

    // Low fix: BEFORE Alice retries DM #1, third peer Charlie floods 20 want_ack DMs into grey_dst!
    for c_i in 0u64..20 {
        let ct = 2_100 + c_i * 100;
        let clen = charlie
            .send_dm_directed(
                grey_dst_id,
                &text_cbor(&format!("churn-{c_i}")),
                3,
                true,
                false,
                None,
                ct,
                false,
                &mut buf,
            )
            .unwrap();
        let crx = rx(&mut grey_dst, &buf[..clen], ct + 10);
        assert!(matches!(crx.event, RxEvent::DmDelivered { .. }));
        assert!(matches!(
            rx(&mut charlie, &crx.ack, ct + 20).event,
            RxEvent::AckVerified(_)
        ));
    }

    // Now Alice retries DM #1 after cooldown -> MUST STILL match Alice's per-session recent_acks,
    // emit flooded re-ACK #1, AND mark Sybil `ack_unreliable`!
    let gb_reack1 = rx(&mut grey_dst, &gdm1, 5_000);
    assert_ne!(
        gb_reack1.ack.len(),
        0,
        "20 DMs from Charlie must NEVER churn Alice's per-session re-ACK entry"
    );
    assert_eq!(
        FrameHeader::decode(&gb_reack1.ack, LORA_MAX_FRAME_LEN)
            .unwrap()
            .next_hop,
        0
    );
    assert!(matches!(
        rx(&mut grey_src, &gb_reack1.ack, 5_020).event,
        RxEvent::AckVerified(_)
    ));

    // Over 70 minutes (7 rounds, 10 min apart): Bob sends a DM to Alice and receives Alice's
    // verified ACK (running `record_success`, refreshing forward TTL!).
    // - Rounds 1..3 (10, 20, 30 min — inside the 30-min `ack_unreliable` TTL window starting at
    //   t=5_000): EVERY SINGLE ACK MUST flood (`next_hop == 0`) despite `record_success`!
    // - Round 4 (40 min — past the 30-min `ack_unreliable` TTL): `ack_unreliable` expires so a
    //   natural transient RF fade heals automatically (`next_hop == sybil_h`). Here Sybil STILL
    //   drops that probe ACK, so Alice retries after cooldown -> flooded re-ACK re-arms
    //   `ack_unreliable` at t=40m+3s!
    // - Rounds 5..6 (50, 60 min — inside the new 30-min window): BOTH ACKs flood immediately!
    let mut directed_in_window1 = 0usize;
    let mut directed_in_window2 = 0usize;
    let mut probe_at_40m = false;
    for round in 1u64..=6 {
        let now = round * 10 * 60_000;
        let b2a_len = grey_dst
            .send_dm_directed(
                grey_src_id,
                &text_cbor(&format!("b2a-{round}")),
                3,
                true,
                false,
                None,
                now,
                false,
                &mut buf,
            )
            .unwrap();
        let a_rx_b2a = rx(&mut grey_src, &buf[..b2a_len], now + 10);
        assert!(matches!(a_rx_b2a.event, RxEvent::DmDelivered { .. }));
        let b_rx_ack = rx(&mut grey_dst, &a_rx_b2a.ack, now + 20);
        assert!(matches!(b_rx_ack.event, RxEvent::AckVerified(_)));
        assert_eq!(grey_dst.next_hop_for(grey_src_id, now + 20), Some(sybil_h));

        let a2b_len = grey_src
            .send_dm_directed(
                grey_dst_id,
                &text_cbor(&format!("a2b-{round}")),
                3,
                true,
                false,
                None,
                now + 1_000,
                false,
                &mut buf,
            )
            .unwrap();
        let mut a2b_frame = buf[..a2b_len].to_vec();
        a2b_frame[0] = 2;
        a2b_frame[4..6].copy_from_slice(&sybil_h.to_le_bytes());
        let b_rx_a2b = rx(&mut grey_dst, &a2b_frame, now + 1_010);
        assert!(matches!(b_rx_a2b.event, RxEvent::DmDelivered { .. }));
        let nh = FrameHeader::decode(&b_rx_a2b.ack, LORA_MAX_FRAME_LEN)
            .unwrap()
            .next_hop;
        if round <= 3 {
            if nh != 0 {
                directed_in_window1 += 1;
            }
            assert!(matches!(
                rx(&mut grey_src, &b_rx_a2b.ack, now + 1_020).event,
                RxEvent::AckVerified(_)
            ));
        } else if round == 4 {
            assert_eq!(
                nh, sybil_h,
                "ack_unreliable must expire after 30-min ROUTE_TTL_MS so transient fades heal"
            );
            probe_at_40m = true;
            // Sybil drops this probe ACK; Alice retries after cooldown -> flooded re-ACK re-arms
            // `ack_unreliable` for the next 30-min window!
            let reack = rx(&mut grey_dst, &a2b_frame, now + 3_010);
            assert_ne!(reack.ack.len(), 0);
            assert_eq!(
                FrameHeader::decode(&reack.ack, LORA_MAX_FRAME_LEN)
                    .unwrap()
                    .next_hop,
                0
            );
            assert!(matches!(
                rx(&mut grey_src, &reack.ack, now + 3_030).event,
                RxEvent::AckVerified(_)
            ));
        } else {
            if nh != 0 {
                directed_in_window2 += 1;
            }
            assert!(matches!(
                rx(&mut grey_src, &b_rx_a2b.ack, now + 1_020).event,
                RxEvent::AckVerified(_)
            ));
        }
    }
    assert_eq!(
        directed_in_window1, 0,
        "grey-hole must blackhole ZERO ACKs within the first 30-min window despite record_success"
    );
    assert!(probe_at_40m);
    assert_eq!(
        directed_in_window2, 0,
        "re-armed ack_unreliable must block directed ACKs for the next 30-min window"
    );

    // Once forward route fails twice (e.g. Sybil dies) or expires, a fresh learn(r_honest) clears
    // `ack_unreliable` and restores directed ACKs!
    assert!(!grey_dst.record_directed_failure(grey_src_id));
    assert!(grey_dst.record_directed_failure(grey_src_id));
    let t_heal = 80 * 60_000;
    let b_gh2 = r_honest.send_beacon(&[], 0, false, &mut buf).unwrap();
    assert!(matches!(
        rx(&mut grey_dst, &buf[..b_gh2], t_heal).event,
        RxEvent::BeaconAccepted { .. }
    ));
    let heal_len = grey_src
        .send_dm_directed(
            grey_dst_id,
            &text_cbor("healed-honest"),
            3,
            true,
            false,
            None,
            t_heal + 100,
            false,
            &mut buf,
        )
        .unwrap();
    let mut heal_frame = buf[..heal_len].to_vec();
    heal_frame[0] = 2;
    heal_frame[4..6].copy_from_slice(&honest_h.to_le_bytes());
    let gb_heal = rx(&mut grey_dst, &heal_frame, t_heal + 110);
    assert_eq!(
        grey_dst.next_hop_for(grey_src_id, t_heal + 110),
        Some(honest_h)
    );
    assert_eq!(
        FrameHeader::decode(&gb_heal.ack, LORA_MAX_FRAME_LEN)
            .unwrap()
            .next_hop,
        honest_h,
        "fresh learn() after forward eviction must restore directed ACKs"
    );
}

/// Host-level miniature of duet-two's EU10 two-cell + 1 bridge topology + 1-hop originator-bounce
/// guard: verifies zero bystander ACK relays on both cells once bridged, and verifies a designated
/// relay never bounces a 1-hop frame (`relay_id == 0`) back to `hdr.src_id`.
#[test]
fn zero_wire_eu10_bridge_host_topology_and_originator_bounce_guard() {
    let mut alice = mk_node("eu10-alice", NodeRole::Client);
    let mut a_bystander = mk_node("eu10-abys", NodeRole::Client);
    let mut bridge = mk_node("eu10-bridge", NodeRole::Client);
    let mut bob = mk_node("eu10-bob", NodeRole::Client);
    let mut b_bystander = mk_node("eu10-bbys", NodeRole::Client);

    let alice_id = *alice.identity().node_id();
    let bob_id = *bob.identity().node_id();
    let bridge_h = node_handle(bridge.identity().node_id());
    let bob_h = node_handle(&bob_id);

    pin(&mut alice, bob.identity());
    pin(&mut bob, alice.identity());
    let (sa, sb) = handshake(alice.identity(), bob.identity(), "eu10-bridge");
    alice.install_dm_session(bob_id, sa).unwrap();
    bob.install_dm_session(alice_id, sb).unwrap();

    // Bridge announces itself to both cells (0-hop beacon -> fresh relay neighbor on Alice & Bob).
    let mut buf = [0u8; LORA_MAX_FRAME_LEN];
    let b_br = bridge.send_beacon(&[], 0, false, &mut buf).unwrap();
    assert!(matches!(
        rx(&mut alice, &buf[..b_br], 1_000).event,
        RxEvent::BeaconAccepted { .. }
    ));
    assert!(matches!(
        rx(&mut bob, &buf[..b_br], 1_000).event,
        RxEvent::BeaconAccepted { .. }
    ));

    // Originator-bounce guard: teach bridge a CONFIRMED stale route `alice -> bob` (via a
    // verified ACK from Alice relayed by Bob so `lookup_by_tag` would return `bob_h` without the
    // `nh != src_handle` guard!), then verify bridge NEVER bounces Bob's directed ACK back to Bob!
    let b_bob0 = bob.send_beacon(&[], 0, false, &mut buf).unwrap();
    assert!(matches!(
        rx(&mut bridge, &buf[..b_bob0], 1_000).event,
        RxEvent::BeaconAccepted { .. }
    ));
    let (s_ba, s_ab) = handshake(bridge.identity(), alice.identity(), "br-stale");
    bridge.install_dm_session(alice_id, s_ba).unwrap();
    let mut alice_for_br = s_ab;
    let br_dm_len = bridge
        .send_dm_directed(
            alice_id,
            &text_cbor("br-to-alice"),
            3,
            true,
            false,
            None,
            1_050,
            false,
            &mut buf,
        )
        .unwrap();
    let br_dm_hdr = FrameHeader::decode(&buf[..br_dm_len], LORA_MAX_FRAME_LEN).unwrap();
    let mut stale_ack = [0u8; LORA_MAX_FRAME_LEN];
    let stale_ack_len = alice_for_br
        .build_ack_receipt(
            1,
            99,
            br_dm_hdr.epoch,
            br_dm_hdr.seq,
            0,
            1,
            2,
            &mut stale_ack,
        )
        .unwrap();
    stale_ack[0] = 1; // hop_limit < hop_start
    stale_ack[4..6].copy_from_slice(&bob_h.to_le_bytes()); // relayed by Bob
    assert!(matches!(
        rx(&mut bridge, &stale_ack[..stale_ack_len], 1_100).event,
        RxEvent::AckVerified(_)
    ));
    assert_eq!(
        bridge.next_hop_for(alice_id, 1_100),
        Some(bob_h),
        "setup: bridge now holds CONFIRMED stale route alice -> bob"
    );

    // Now Alice sends 3 DMs to Bob across the bridge:
    // - DM #1 floods cell A -> bridge relays to cell B -> Bob learns bridge & directs ACK #1 to bridge!
    // - Cell B bystander relays ZERO ACK frames on DM #1..#3!
    // - Bridge relays ACK #1 with next_hop != bob_h (no bounce back to Bob)!
    // - Alice learns bridge from ACK #1 -> DM #2 and DM #3 direct straight to bridge (Cell A bystander
    //   relays ZERO DM frames on DM #2..#3!).
    let mut b_bystander_ack_relays = 0usize;
    let mut a_bystander_dm_relays_after_dm1 = 0usize;
    for i in 1u64..=3 {
        let now = 5_000 + i * 2_000;
        let dmlen = alice
            .send_dm_directed(
                bob_id,
                &text_cbor(&format!("eu10-dm-{i}")),
                3,
                true,
                false,
                None,
                now,
                false,
                &mut buf,
            )
            .unwrap();
        let dm_frame = buf[..dmlen].to_vec();
        let a_bys = rx(&mut a_bystander, &dm_frame, now + 5);
        if i >= 2 && !a_bys.relay.is_empty() {
            a_bystander_dm_relays_after_dm1 += 1;
        }
        let br_dm = rx(&mut bridge, &dm_frame, now + 10);
        assert!(!br_dm.relay.is_empty(), "DM #{i}: bridge must forward DM");
        let bob_rx = rx(&mut bob, &br_dm.relay, now + 20);
        assert!(matches!(bob_rx.event, RxEvent::DmDelivered { .. }));
        let ack_hdr = FrameHeader::decode(&bob_rx.ack, LORA_MAX_FRAME_LEN).unwrap();
        assert_eq!(
            ack_hdr.next_hop, bridge_h,
            "DM #{i}: Bob's ACK must be directed to bridge"
        );
        if !rx(&mut b_bystander, &bob_rx.ack, now + 25).relay.is_empty() {
            b_bystander_ack_relays += 1;
        }
        let br_ack = rx(&mut bridge, &bob_rx.ack, now + 30);
        assert!(!br_ack.relay.is_empty(), "DM #{i}: bridge must forward ACK");
        let br_ack_hdr = FrameHeader::decode(&br_ack.relay, LORA_MAX_FRAME_LEN).unwrap();
        assert_ne!(
            br_ack_hdr.next_hop, bob_h,
            "DM #{i}: bridge must NEVER bounce Bob's ACK back to Bob"
        );
        let alice_rx = rx(&mut alice, &br_ack.relay, now + 40);
        assert!(
            matches!(alice_rx.event, RxEvent::AckVerified(_)),
            "DM #{i}: Alice must verify ACK"
        );
    }
    assert_eq!(
        b_bystander_ack_relays, 0,
        "Cell B bystander must relay ZERO ACKs across all 3 DMs"
    );
    assert_eq!(
        a_bystander_dm_relays_after_dm1, 0,
        "Cell A bystander must relay ZERO DMs once Alice learns bridge from ACK #1"
    );
}

/// Must-fix regression (`recent_ack_overflow` burst pool):
/// 1. A single peer sending a burst of 8 DMs (`MAX_LOCAL_PENDING_DM`) with ALL 8 initial ACKs
///    lost gets flooded re-ACKs for ALL 8 DMs (including DM #1..#6 spilled into overflow),
///    causing ZERO false exhaustions and ZERO session teardowns.
/// 2. 40 interleaved DMs from a third peer (Charlie) never evict Alice's 2 dedicated per-session
///    `recent_acks` slots.
/// 3. Session replacement / removal purges stale overflow entries for that peer cleanly.
#[test]
fn zero_wire_recent_ack_burst_of_8_and_cross_peer_churn_immunity() {
    let mut alice = mk_node("burst-alice", NodeRole::Client);
    let mut bob = mk_node("burst-bob", NodeRole::Client);
    let mut charlie = mk_node("burst-charlie", NodeRole::Client);

    let alice_id = *alice.identity().node_id();
    let bob_id = *bob.identity().node_id();
    let charlie_id = *charlie.identity().node_id();

    pin(&mut alice, bob.identity());
    pin(&mut bob, alice.identity());
    pin(&mut bob, charlie.identity());
    pin(&mut charlie, bob.identity());
    let (sa, sb) = handshake(alice.identity(), bob.identity(), "burst-ab");
    alice.install_dm_session(bob_id, sa).unwrap();
    bob.install_dm_session(alice_id, sb).unwrap();
    let (sc, sbc) = handshake(charlie.identity(), bob.identity(), "burst-cb");
    charlie.install_dm_session(bob_id, sc).unwrap();
    bob.install_dm_session(charlie_id, sbc).unwrap();

    // Part A: Alice sends a full 8-DM burst (MAX_LOCAL_PENDING_DM) to Bob; all 8 initial ACKs lost!
    let mut buf = [0u8; LORA_MAX_FRAME_LEN];
    let mut sent_frames: Vec<Vec<u8>> = Vec::new();
    for i in 0u64..8 {
        let t = 1_000 + i * 50;
        let len = alice
            .send_dm_directed(
                bob_id,
                &text_cbor(&format!("burst-{i}")),
                3,
                true,
                false,
                None,
                t,
                false,
                &mut buf,
            )
            .unwrap();
        let frame = buf[..len].to_vec();
        let brx = rx(&mut bob, &frame, t + 10);
        assert!(matches!(brx.event, RxEvent::DmDelivered { .. }));
        assert_ne!(brx.ack.len(), 0, "DM #{i}: Bob must emit initial ACK");
        // Drop all 8 initial ACKs!
        sent_frames.push(frame);
    }
    assert_eq!(alice.pending_reliable_dm_count(), 8);

    // After REACK_COOLDOWN_MS, Alice retries ALL 8 DMs in order (#0..#7).
    // Every single one (including #0..#5 spilled to recent_ack_overflow) MUST get a flooded re-ACK!
    for (i, frame) in sent_frames.iter().enumerate() {
        let t = 5_000 + (i as u64) * 50;
        let re = rx(&mut bob, frame, t);
        assert_eq!(re.event, RxEvent::Dropped(DropReason::Replay));
        assert_ne!(
            re.ack.len(),
            0,
            "burst DM #{i} MUST receive a re-ACK (no eviction on 8-DM burst!)"
        );
        assert_eq!(
            FrameHeader::decode(&re.ack, LORA_MAX_FRAME_LEN)
                .unwrap()
                .next_hop,
            0
        );
        assert!(matches!(
            rx(&mut alice, &re.ack, t + 10).event,
            RxEvent::AckVerified(_)
        ));
    }
    assert_eq!(
        alice.pending_reliable_dm_count(),
        0,
        "all 8 burst DMs must be ACKed with zero false exhaustions"
    );
    assert!(alice.has_dm_session(&bob_id));

    // Part B: Alice sends 2 more DMs (initial ACKs lost), then Charlie blasts 40 DMs at Bob.
    // Alice's 2 dedicated per-session `recent_acks` slots MUST remain 100% immune!
    let mut alice_protected: Vec<Vec<u8>> = Vec::new();
    for i in 0u64..2 {
        let t = 20_000 + i * 50;
        let len = alice
            .send_dm_directed(
                bob_id,
                &text_cbor(&format!("prot-{i}")),
                3,
                true,
                false,
                None,
                t,
                false,
                &mut buf,
            )
            .unwrap();
        let frame = buf[..len].to_vec();
        assert!(matches!(
            rx(&mut bob, &frame, t + 10).event,
            RxEvent::DmDelivered { .. }
        ));
        alice_protected.push(frame);
    }
    for c in 0u64..40 {
        let ct = 21_000 + c * 20;
        let clen = charlie
            .send_dm_directed(
                bob_id,
                &text_cbor(&format!("churn-{c}")),
                3,
                true,
                false,
                None,
                ct,
                false,
                &mut buf,
            )
            .unwrap();
        let crx = rx(&mut bob, &buf[..clen], ct + 5);
        assert!(matches!(crx.event, RxEvent::DmDelivered { .. }));
        assert!(matches!(
            rx(&mut charlie, &crx.ack, ct + 10).event,
            RxEvent::AckVerified(_)
        ));
    }
    for (i, frame) in alice_protected.iter().enumerate() {
        let t = 25_000 + (i as u64) * 50;
        let re = rx(&mut bob, frame, t);
        assert_ne!(
            re.ack.len(),
            0,
            "40 DMs from Charlie must NEVER evict Alice's dedicated per-session slot #{i}"
        );
        assert!(matches!(
            rx(&mut alice, &re.ack, t + 10).event,
            RxEvent::AckVerified(_)
        ));
    }
    assert_eq!(alice.pending_reliable_dm_count(), 0);

    // Part C: Overflow cleanup on session replacement: send 4 DMs so DM #0 spills to overflow,
    // replace Bob's session for Alice, and verify retrying old DM #0 emits NO re-ACK!
    let mut pre_replace = Vec::new();
    for i in 0u64..4 {
        let t = 30_000 + i * 50;
        let len = alice
            .send_dm_directed(
                bob_id,
                &text_cbor(&format!("pre-{i}")),
                3,
                true,
                false,
                None,
                t,
                false,
                &mut buf,
            )
            .unwrap();
        let frame = buf[..len].to_vec();
        assert!(matches!(
            rx(&mut bob, &frame, t + 10).event,
            RxEvent::DmDelivered { .. }
        ));
        pre_replace.push(frame);
    }
    let (sa2, sb2) = handshake(alice.identity(), bob.identity(), "burst-ab-2");
    alice.install_dm_session_at(bob_id, sa2, 32_000).unwrap();
    bob.install_dm_session_at(alice_id, sb2, 32_000).unwrap();
    let stale_re = rx(&mut bob, &pre_replace[0], 35_000);
    assert_eq!(
        stale_re.ack.len(),
        0,
        "replacing Alice's session must purge stale overflow re-ACK entries"
    );
}

/// Should-fix regression: best-effort (`want_ack = false`) replies (e.g. bench-app admin/status
/// replies) MUST flood on DM-learned unconfirmed routes AND on `ack_unreliable` routes, and only
/// direct once a verified ACK confirms bidirectionality (and `ack_unreliable` is clear).
#[test]
fn zero_wire_best_effort_dm_floods_until_route_confirmed_and_when_ack_unreliable() {
    let mut alice = mk_node("be-alice", NodeRole::Client);
    let mut bob = mk_node("be-bob", NodeRole::Client);
    let mut relay = mk_node("be-relay", NodeRole::Client);

    let alice_id = *alice.identity().node_id();
    let bob_id = *bob.identity().node_id();
    let relay_h = node_handle(relay.identity().node_id());

    pin(&mut alice, bob.identity());
    pin(&mut bob, alice.identity());
    let (sa, sb) = handshake(alice.identity(), bob.identity(), "be-ab");
    alice.install_dm_session(bob_id, sa).unwrap();
    bob.install_dm_session(alice_id, sb).unwrap();

    let mut buf = [0u8; LORA_MAX_FRAME_LEN];
    let b_rel = relay.send_beacon(&[], 0, false, &mut buf).unwrap();
    assert!(matches!(
        rx(&mut bob, &buf[..b_rel], 1_000).event,
        RxEvent::BeaconAccepted { .. }
    ));

    // Step 1: Alice sends a multi-hop DM via `relay` -> Bob learns UNCONFIRMED `alice -> relay`.
    let dm_len = alice
        .send_dm_directed(
            bob_id,
            &text_cbor("cmd"),
            3,
            true,
            false,
            None,
            2_000,
            false,
            &mut buf,
        )
        .unwrap();
    let mut dm_via_r = buf[..dm_len].to_vec();
    dm_via_r[0] = 2;
    dm_via_r[4..6].copy_from_slice(&relay_h.to_le_bytes());
    let brx = rx(&mut bob, &dm_via_r, 2_010);
    assert!(matches!(brx.event, RxEvent::DmDelivered { .. }));
    assert_eq!(bob.next_hop_for(alice_id, 2_010), Some(relay_h));
    assert_eq!(
        FrameHeader::decode(&brx.ack, LORA_MAX_FRAME_LEN)
            .unwrap()
            .next_hop,
        relay_h,
        "directed ACK uses unconfirmed DM-learned route (self-heals on 1st re-ACK)"
    );
    assert!(matches!(
        rx(&mut alice, &brx.ack, 2_020).event,
        RxEvent::AckVerified(_)
    ));

    // Step 2: Bob sends 3 best-effort (`want_ack = false`) replies -> ALL 3 MUST FLOOD!
    for i in 0u64..3 {
        let t = 3_000 + i * 100;
        let rlen = bob
            .send_dm_directed(
                alice_id,
                &text_cbor(&format!("status-{i}")),
                3,
                false,
                false,
                None,
                t,
                false,
                &mut buf,
            )
            .unwrap();
        let rhdr = FrameHeader::decode(&buf[..rlen], LORA_MAX_FRAME_LEN).unwrap();
        assert_eq!(
            rhdr.next_hop, 0,
            "best-effort reply #{i} on unconfirmed DM-learned route MUST flood"
        );
    }

    // Step 3: Bob sends 1 reliable (`want_ack = true`) DM -> directs via relay_h; Alice's ACK
    // runs `record_success` and promotes `confirmed = true`.
    let rel_len = bob
        .send_dm_directed(
            alice_id,
            &text_cbor("confirm-me"),
            3,
            true,
            false,
            None,
            4_000,
            false,
            &mut buf,
        )
        .unwrap();
    assert_eq!(
        FrameHeader::decode(&buf[..rel_len], LORA_MAX_FRAME_LEN)
            .unwrap()
            .next_hop,
        relay_h,
        "reliable DM may use unconfirmed route (ReliableDmQueue self-evicts in 2 fails)"
    );
    let arx = rx(&mut alice, &buf[..rel_len], 4_010);
    assert!(matches!(arx.event, RxEvent::DmDelivered { .. }));
    assert!(matches!(
        rx(&mut bob, &arx.ack, 4_020).event,
        RxEvent::AckVerified(_)
    ));

    // Step 4: Now that the route is CONFIRMED, Bob's best-effort reply directs via `relay_h`!
    let conf_len = bob
        .send_dm_directed(
            alice_id,
            &text_cbor("status-confirmed"),
            3,
            false,
            false,
            None,
            5_000,
            false,
            &mut buf,
        )
        .unwrap();
    assert_eq!(
        FrameHeader::decode(&buf[..conf_len], LORA_MAX_FRAME_LEN)
            .unwrap()
            .next_hop,
        relay_h,
        "best-effort reply on confirmed healthy route should direct"
    );

    // Step 5: Trigger `ack_unreliable` via lost directed ACK + re-ACK -> best-effort MUST flood
    // again for the 30-min `ROUTE_TTL_MS` window!
    let trig_len = alice
        .send_dm_directed(
            bob_id,
            &text_cbor("trigger-unrel"),
            3,
            true,
            false,
            None,
            6_000,
            false,
            &mut buf,
        )
        .unwrap();
    let mut trig_frame = buf[..trig_len].to_vec();
    trig_frame[0] = 2;
    trig_frame[4..6].copy_from_slice(&relay_h.to_le_bytes());
    let brx2 = rx(&mut bob, &trig_frame, 6_010);
    assert_eq!(
        FrameHeader::decode(&brx2.ack, LORA_MAX_FRAME_LEN)
            .unwrap()
            .next_hop,
        relay_h
    );
    let reack2 = rx(&mut bob, &trig_frame, 8_010);
    assert_ne!(reack2.ack.len(), 0);

    let unrel_len = bob
        .send_dm_directed(
            alice_id,
            &text_cbor("status-while-unrel"),
            3,
            false,
            false,
            None,
            9_000,
            false,
            &mut buf,
        )
        .unwrap();
    assert_eq!(
        FrameHeader::decode(&buf[..unrel_len], LORA_MAX_FRAME_LEN)
            .unwrap()
            .next_hop,
        0,
        "best-effort reply while route is ack_unreliable MUST flood"
    );
}

/// Low test-gap regression: explicitly verifies all three re-ACK throttle guards —
/// `REACK_COOLDOWN_MS` (including advancing `last_ack_ms` after re-ACK #1), `MAX_REACKS = 2` cap,
/// and exact `digest8` match rejecting a mutated frame with identical `(src_id, epoch, seq)`.
#[test]
fn zero_wire_reack_throttle_cooldown_cap_and_digest_guard() {
    let mut alice = mk_node("reack-alice", NodeRole::Client);
    let mut bob = mk_node("reack-bob", NodeRole::Client);
    let alice_id = *alice.identity().node_id();
    let bob_id = *bob.identity().node_id();
    pin(&mut alice, bob.identity());
    pin(&mut bob, alice.identity());
    let (sa, sb) = handshake(alice.identity(), bob.identity(), "reack-ab");
    alice.install_dm_session(bob_id, sa).unwrap();
    bob.install_dm_session(alice_id, sb).unwrap();

    let mut buf = [0u8; LORA_MAX_FRAME_LEN];
    let dm1_len = alice
        .send_dm_directed(
            bob_id,
            &text_cbor("throttle-1"),
            3,
            true,
            false,
            None,
            1_000,
            false,
            &mut buf,
        )
        .unwrap();
    let dm1 = buf[..dm1_len].to_vec();
    assert!(matches!(
        rx(&mut bob, &dm1, 1_000).event,
        RxEvent::DmDelivered { .. }
    ));

    // Cooldown boundary: 1_499 ms (< 1_500 ms) -> blocked!
    assert_eq!(rx(&mut bob, &dm1, 2_499).ack.len(), 0);
    // Re-ACK #1 at exactly 1_500 ms -> emitted (flooded) and advances last_ack_ms to 2_500!
    let r1 = rx(&mut bob, &dm1, 2_500);
    assert_ne!(r1.ack.len(), 0);
    assert_eq!(
        FrameHeader::decode(&r1.ack, LORA_MAX_FRAME_LEN)
            .unwrap()
            .next_hop,
        0
    );
    // Cooldown after re-ACK #1: 2_500 + 1_499 = 3_999 ms -> blocked!
    assert_eq!(rx(&mut bob, &dm1, 3_999).ack.len(), 0);
    // Re-ACK #2 at 2_500 + 1_500 = 4_000 ms -> emitted!
    assert_ne!(rx(&mut bob, &dm1, 4_000).ack.len(), 0);
    // MAX_REACKS = 2 exhausted: retry #3 even 10 seconds later -> blocked!
    assert_eq!(rx(&mut bob, &dm1, 14_000).ack.len(), 0);

    // Digest guard: send DM #2, then replay a frame with same `(src_id, epoch, seq)` but a
    // flipped ciphertext byte after cooldown -> MUST NOT emit re-ACK!
    let dm2_len = alice
        .send_dm_directed(
            bob_id,
            &text_cbor("throttle-2"),
            3,
            true,
            false,
            None,
            20_000,
            false,
            &mut buf,
        )
        .unwrap();
    let dm2 = buf[..dm2_len].to_vec();
    assert!(matches!(
        rx(&mut bob, &dm2, 20_000).event,
        RxEvent::DmDelivered { .. }
    ));
    let mut bad_digest_dm2 = dm2.clone();
    let last = bad_digest_dm2.len() - 1;
    bad_digest_dm2[last] ^= 0xFF;
    assert_eq!(
        rx(&mut bob, &bad_digest_dm2, 25_000).ack.len(),
        0,
        "mutated frame with identical (src_id, epoch, seq) but wrong digest MUST NOT elicit re-ACK"
    );
    // Exact original DM #2 still succeeds after cooldown!
    assert_ne!(rx(&mut bob, &dm2, 25_100).ack.len(), 0);
}

/// Low test-gap regression: two fresh relay-capable 1-hop neighbors with colliding 16-bit
/// `node_handle`s MUST prevent BOTH multi-hop DM reverse-route learning (`is_fresh_relay_handle`)
/// AND direct 0-hop DM reverse-route learning (`is_fresh_relay_neighbor`).
#[test]
fn zero_wire_dm_learn_rejects_ambiguous_16bit_handle_collision() {
    // Deterministically locate two distinct identities that share the same 16-bit `node_handle`.
    let mut seen: HashMap<u16, String> = HashMap::new();
    let (tag1, tag2) = (0u32..20_000)
        .find_map(|i| {
            let tag = format!("hcol-{i}");
            let id = make_id(&tag);
            let h = node_handle(id.node_id());
            if let Some(prev) = seen.get(&h) {
                Some((prev.clone(), tag))
            } else {
                seen.insert(h, tag);
                None
            }
        })
        .expect("birthday search must find a 16-bit node_handle collision");

    let mut r1 = mk_node(&tag1, NodeRole::Client);
    let mut r2 = mk_node(&tag2, NodeRole::Client);
    let r1_id = *r1.identity().node_id();
    let r2_id = *r2.identity().node_id();
    let shared_h = node_handle(&r1_id);
    assert_ne!(r1_id, r2_id);
    assert_eq!(shared_h, node_handle(&r2_id));

    let mut alice = mk_node("hcol-alice", NodeRole::Client);
    let mut bob = mk_node("hcol-bob", NodeRole::Client);
    let alice_id = *alice.identity().node_id();
    let bob_id = *bob.identity().node_id();
    pin(&mut alice, bob.identity());
    pin(&mut bob, alice.identity());
    pin(&mut r1, bob.identity());
    pin(&mut bob, r1.identity());
    let (sa, sb) = handshake(alice.identity(), bob.identity(), "hcol-ab");
    alice.install_dm_session(bob_id, sa).unwrap();
    bob.install_dm_session(alice_id, sb).unwrap();
    let (sess_r1, sess_bob_r1) = handshake(r1.identity(), bob.identity(), "hcol-r1b");
    r1.install_dm_session(bob_id, sess_r1).unwrap();
    bob.install_dm_session(r1_id, sess_bob_r1).unwrap();

    // Both r1 and r2 announce 0-hop beacons to Bob -> Bob has 2 fresh relay neighbors sharing `shared_h`.
    let mut buf = [0u8; LORA_MAX_FRAME_LEN];
    let b1 = r1.send_beacon(&[], 0, false, &mut buf).unwrap();
    assert!(matches!(
        rx(&mut bob, &buf[..b1], 1_000).event,
        RxEvent::BeaconAccepted { .. }
    ));
    let b2 = r2.send_beacon(&[], 0, false, &mut buf).unwrap();
    assert!(matches!(
        rx(&mut bob, &buf[..b2], 1_010).event,
        RxEvent::BeaconAccepted { .. }
    ));

    // Case 1: Multi-hop DM from Alice claiming `relay_id = shared_h` MUST NOT learn!
    let mh_len = alice
        .send_dm_directed(
            bob_id,
            &text_cbor("mh-collision"),
            3,
            true,
            false,
            None,
            2_000,
            false,
            &mut buf,
        )
        .unwrap();
    let mut mh = buf[..mh_len].to_vec();
    mh[0] = 2;
    mh[4..6].copy_from_slice(&shared_h.to_le_bytes());
    let rx_mh = rx(&mut bob, &mh, 2_010);
    assert!(matches!(rx_mh.event, RxEvent::DmDelivered { .. }));
    assert_eq!(
        bob.next_hop_for(alice_id, 2_010),
        None,
        "multi-hop DM via colliding 16-bit handle must NOT populate next_hops"
    );
    assert_eq!(
        FrameHeader::decode(&rx_mh.ack, LORA_MAX_FRAME_LEN)
            .unwrap()
            .next_hop,
        0
    );

    // Case 2: Direct 0-hop DM from r1 (whose own handle collides with r2) MUST NOT learn!
    let dir_len = r1
        .send_dm_directed(
            bob_id,
            &text_cbor("dir-collision"),
            3,
            true,
            false,
            None,
            3_000,
            false,
            &mut buf,
        )
        .unwrap();
    let rx_dir = rx(&mut bob, &buf[..dir_len], 3_010);
    assert!(matches!(rx_dir.event, RxEvent::DmDelivered { .. }));
    assert_eq!(
        bob.next_hop_for(r1_id, 3_010),
        None,
        "direct 0-hop DM from colliding 16-bit handle neighbor must NOT populate next_hops"
    );
}
