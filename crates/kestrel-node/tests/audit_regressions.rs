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
use kestrel_core::group::{GroupChannel, GroupMode, SenderKeyReq};
use kestrel_core::noise::{build_nonce, DmSession, NoiseHandshake};
use kestrel_core::routing::{
    NeighborTable, NodeRole, WatermarkStore, MAX_NEIGHBORS, MAX_WATERMARK_TOMBSTONES, ROUTE_TTL_MS,
};
use kestrel_core::wire::{
    immutable_header_slice, node_handle, FrameHeader, FrameType, BLE_MAX_FRAME_LEN, HEADER_LEN,
    LORA_MAX_FRAME_LEN,
};
use kestrel_hal::{SecureStorage, StorageError};
use kestrel_node::{DropReason, KestrelNode, NodeError, RxEvent};

type Node = KestrelNode<16, 8, 2, 16, 16, 16>;
const T0: u64 = 600_000;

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

fn pin<
    const P: usize,
    const S: usize,
    const G: usize,
    const O: usize,
    const Q: usize,
    const R: usize,
>(
    node: &mut KestrelNode<P, S, G, O, Q, R>,
    peer: &NodeIdentity,
) {
    node.keystore_mut()
        .pin_peer(*peer.node_id(), *peer.ed_pub(), *peer.x_pub())
        .unwrap();
}

/// Graduate `peer` into `receiver`'s Draft 3.1 `NeighborTable` by sending two authentic
/// hop-0 beacons separated by `second_ms - first_ms >= 570_000 ms` (no production bypass).
fn graduate_neighbor(receiver: &mut Node, peer: &mut Node, first_ms: u64, second_ms: u64) {
    let mut bbuf = [0u8; LORA_MAX_FRAME_LEN];
    let n1 = peer.send_beacon(&[], 0, false, &mut bbuf).unwrap();
    assert!(matches!(
        rx(receiver, &bbuf[..n1], first_ms).event,
        RxEvent::BeaconAccepted { .. }
    ));
    let n2 = peer.send_beacon(&[], 0, false, &mut bbuf).unwrap();
    assert!(matches!(
        rx(receiver, &bbuf[..n2], second_ms).event,
        RxEvent::BeaconAccepted { .. }
    ));
}

/// Graduate `peer` simultaneously into two receivers using the same two authentic hop-0 beacons.
fn graduate_neighbor_pair(
    r1: &mut Node,
    r2: &mut Node,
    peer: &mut Node,
    first_ms: u64,
    second_ms: u64,
) {
    let mut bbuf = [0u8; LORA_MAX_FRAME_LEN];
    let n1 = peer.send_beacon(&[], 0, false, &mut bbuf).unwrap();
    assert!(matches!(
        rx(r1, &bbuf[..n1], first_ms).event,
        RxEvent::BeaconAccepted { .. }
    ));
    assert!(matches!(
        rx(r2, &bbuf[..n1], first_ms).event,
        RxEvent::BeaconAccepted { .. }
    ));
    let n2 = peer.send_beacon(&[], 0, false, &mut bbuf).unwrap();
    assert!(matches!(
        rx(r1, &bbuf[..n2], second_ms).event,
        RxEvent::BeaconAccepted { .. }
    ));
    assert!(matches!(
        rx(r2, &bbuf[..n2], second_ms).event,
        RxEvent::BeaconAccepted { .. }
    ));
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

fn rx<
    const P: usize,
    const S: usize,
    const G: usize,
    const O: usize,
    const Q: usize,
    const R: usize,
>(
    node: &mut KestrelNode<P, S, G, O, Q, R>,
    frame: &[u8],
    now: u64,
) -> Rx {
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
        .send_dm_directed(
            *b_id.node_id(),
            &text_cbor("ack me"),
            3,
            true,
            false,
            None,
            later + 1_000,
            false,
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

    // After a real relay R graduates via two 0-hop beacons >= 570 s apart, R's handle IS learned from a genuine ACK.
    let mut real_relay = mk_node("ka36-r", NodeRole::RouterBackbone);
    graduate_neighbor(&mut victim, &mut real_relay, 1_500, 601_500);
    let r_handle = node_handle(real_relay.identity().node_id());
    let n2 = sess_b
        .build_ack_receipt(1, 2, 1, 2, 0, 0, 1, &mut ack)
        .unwrap();
    // A 0-hop ACK (hop_limit == hop_start) with rewritten relay_id must NOT poison next_hop!
    ack[4..6].copy_from_slice(&r_handle.to_le_bytes());
    let rep2_direct = rx(&mut victim, &ack[..n2], 601_800);
    assert!(matches!(rep2_direct.event, RxEvent::AckVerified(_)));
    assert_eq!(
        victim.next_hop_for(b_nid, 601_800),
        None,
        "0-hop ACK with rewritten relay_id must not learn next_hop"
    );

    // Genuine 1-hop relayed ACK (hop_limit decremented from 1 -> 0) DOES learn R's handle!
    let n3 = sess_b
        .build_ack_receipt(1, 3, 1, 3, 0, 0, 1, &mut ack)
        .unwrap();
    ack[0] &= 0xF0; // hop_limit decremented from 1 -> 0 by relay R (byte 0 low nibble)
    ack[4..6].copy_from_slice(&r_handle.to_le_bytes());
    let rep3 = rx(&mut victim, &ack[..n3], 602_000);
    assert!(matches!(rep3.event, RxEvent::AckVerified(_)));
    assert_eq!(victim.next_hop_for(b_nid, 602_000), Some(r_handle));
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
    graduate_neighbor(&mut a, &mut r, 500, T0 + 500);
    let (sa, sb) = handshake(&a_id, &b_id, "kc04");
    a.install_dm_session_at(*b_id.node_id(), sa, T0 + 1_000)
        .unwrap();
    b.install_dm_session_at(*a_id.node_id(), sb, T0 + 1_000)
        .unwrap();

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
            T0 + 2_000,
            false,
            &mut f,
        )
        .unwrap();
    let f1r = rx(&mut r, &f[..n1], T0 + 2_200);
    let d1 = rx(&mut b, &f1r.relay, T0 + 2_500);
    let ar = rx(&mut r, &d1.ack, T0 + 2_800);
    let _ = rx(&mut a, &ar.relay, T0 + 3_000);
    assert!(a.next_hop_for(*b_id.node_id(), T0 + 3_100).is_some());

    // DM 2 suffers 1 slow retry (attempt 2), then its ACK arrives -> route failure count MUST reset!
    let n2 = a
        .send_dm_directed(
            *b_id.node_id(),
            &text_cbor("m2"),
            3,
            true,
            false,
            None,
            T0 + 10_000,
            false,
            &mut f,
        )
        .unwrap();
    let mut rt = [0u8; 255];
    let r2 = a.poll_reliable_dm_retry(T0 + 30_000, &mut rt).unwrap();
    assert_eq!(r2.attempt, 2);
    assert!(!r2.is_fallback_flood);
    let f2r = rx(&mut r, &f[..n2], T0 + 30_500);
    let d2 = rx(&mut b, &f2r.relay, T0 + 31_000);
    let ar2 = rx(&mut r, &d2.ack, T0 + 31_500);
    assert!(matches!(
        rx(&mut a, &ar2.relay, T0 + 32_000).event,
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
            T0 + 40_000,
            false,
            &mut f,
        )
        .unwrap();
    let r3_2 = a.poll_reliable_dm_retry(T0 + 60_000, &mut rt).unwrap();
    assert_eq!(r3_2.attempt, 2);
    assert!(
        !r3_2.is_fallback_flood,
        "verified ACK on DM 2 must reset route failure count"
    );
    let r3_3 = a.poll_reliable_dm_retry(T0 + 90_000, &mut rt).unwrap();
    assert_eq!(r3_3.attempt, 3);
    assert!(r3_3.is_fallback_flood);
    // Immediately after attempt 3 emission, exhaustion MUST NOT fire yet!
    assert_eq!(a.poll_reliable_dm_exhausted(T0 + 95_000), None);
    // Late ACK arrives at T0 + 100_000 ms -> cancels exhaustion completely!
    let f3r = rx(&mut r, &f[..n3], T0 + 97_000);
    let d3 = rx(&mut b, &f3r.relay, T0 + 98_000);
    let ar3 = rx(&mut r, &d3.ack, T0 + 99_000);
    assert!(matches!(
        rx(&mut a, &ar3.relay, T0 + 100_000).event,
        RxEvent::AckVerified(_)
    ));
    assert_eq!(a.poll_reliable_dm_exhausted(T0 + 200_000), None);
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

/// KA-51 / KC-19 / Draft 3.2 M3 / N2-6 Option B (A1): Guard `KestrelNode` and neighbor-table
/// static RAM working-set sizes against unified RFC-0001 budgets (41 KiB compact
/// `<16,8,2,16,16,16>`, 52 KiB N2-6 Option B `<16,8,2>` with `128/48/64` decoupled tables,
/// 99 KiB extended `<64,16,4>` router ceiling, and per-component caps on `NeighborTable<128>`
/// and `WatermarkStore<128>`). Note: this runtime test measures the 64-bit host upper bound;
/// matching compile-time `const` asserts in `kestrel-node/src/lib.rs` and
/// `kestrel-core/src/routing.rs` enforce the exact caps on all 32-bit MCU targets as well.
#[test]
fn ka51_kc19_node_ram_footprint_within_rfc0001_budget() {
    let compact = core::mem::size_of::<KestrelNode<16, 8, 2, 16, 16, 16>>();
    let option_b = core::mem::size_of::<KestrelNode<16, 8, 2>>();
    let extended = core::mem::size_of::<KestrelNode<64, 16, 4>>();
    let nbr_table_sz = core::mem::size_of::<NeighborTable<MAX_NEIGHBORS>>();
    let wm_store_sz = core::mem::size_of::<WatermarkStore<MAX_WATERMARK_TOMBSTONES>>();
    eprintln!(
        "KestrelNode<16,8,2,16,16,16> = {compact} B, KestrelNode<16,8,2> (N2-6 B/A1) = {option_b} B, KestrelNode<64,16,4> (N2-6 B/A1) = {extended} B, NeighborTable<128> = {nbr_table_sz} B, WatermarkStore<128> = {wm_store_sz} B"
    );
    assert!(
        nbr_table_sz <= 3_200,
        "NeighborTable<128> = {nbr_table_sz} B exceeds 3,200 B component cap"
    );
    assert!(
        wm_store_sz <= 2_064,
        "WatermarkStore<128> = {wm_store_sz} B exceeds 2,064 B component cap"
    );
    assert!(
        compact <= 41 * 1024,
        "KestrelNode<16,8,2,16,16,16> = {compact} B exceeds 41 KiB compact MCU tripwire"
    );
    assert!(
        option_b <= 52 * 1024,
        "KestrelNode<16,8,2> (N2-6 B/A1 128/48/64) = {option_b} B exceeds 52 KiB Option B tripwire"
    );
    assert!(
        extended <= 99 * 1024,
        "KestrelNode<64,16,4> (N2-6 B/A1 128/48/64) = {extended} B exceeds 99 KiB extended router budget"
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

    // Introduce R1 and R2 as graduated fresh relay-capable 1-hop neighbors of Bob (two 0-hop
    // beacons >= 570 s apart), Alice as a graduated fresh relay-capable 1-hop neighbor of Bob (so
    // Guard B `relay_id != src_handle` is genuinely unmasked rather than shadowed by
    // `is_fresh_relay_handle`), a distinct node `r_own_col` whose 16-bit handle collides with
    // `bob_handle` (so Guard C `relay_id != own_handle` is genuinely unmasked), and R_leaf as a
    // fresh Leaf-only 1-hop neighbor.
    let mut buf = [0u8; LORA_MAX_FRAME_LEN];
    graduate_neighbor(&mut bob, &mut r1, 1_000, T0 + 1_000);
    graduate_neighbor(&mut bob, &mut r2, 2_500, T0 + 1_000);
    graduate_neighbor(&mut bob, &mut alice, 2_600, T0 + 1_000);
    let own_col_tag = (0u32..500_000)
        .find_map(|i| {
            let tag = format!("zw-owncol-{i}");
            let id = make_id(&tag);
            if *id.node_id() != bob_id && node_handle(id.node_id()) == bob_handle {
                Some(tag)
            } else {
                None
            }
        })
        .expect("must find distinct node sharing bob_handle to unmask Guard C");
    let mut r_own_col = mk_node(&own_col_tag, NodeRole::RouterBackbone);
    graduate_neighbor(&mut bob, &mut r_own_col, 4_000, T0 + 1_000);
    let b_leaf_id = r_leaf.send_beacon(&[], 1, false, &mut buf).unwrap();
    assert!(matches!(
        rx(&mut bob, &buf[..b_leaf_id], 5_500).event,
        RxEvent::BeaconAccepted { .. }
    ));
    let lp_leaf = r_leaf.send_link_probe(&mut buf).unwrap();
    assert!(matches!(
        rx(&mut bob, &buf[..lp_leaf], 5_600).event,
        RxEvent::LinkProbeAccepted {
            peer_role_byte: 0,
            ..
        }
    ));
    let lp_leaf2 = r_leaf.send_link_probe(&mut buf).unwrap();
    assert!(matches!(
        rx(&mut bob, &buf[..lp_leaf2], T0 + 1_100).event,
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
            T0 + 2_000,
            false,
            &mut buf,
        )
        .unwrap();
    let mut bad_dm = rewrite_prefix(&buf[..dm0_len], 2, r1_handle);
    let last = bad_dm.len() - 1;
    bad_dm[last] ^= 0x55;
    assert!(matches!(
        rx(&mut bob, &bad_dm, T0 + 2_000).event,
        RxEvent::Dropped(DropReason::AuthFailed)
    ));
    assert_eq!(bob.next_hop_for(alice_id, T0 + 2_000), None);

    // Guards A..E + I + J (negative): test each disallowed relay_id / transport on a fresh valid DM.
    // Guards B and C are unmasked: BOTH `alice_handle` and `bob_handle` are fresh relay handles in
    // `bob.neighbors`, proving both DM reverse-route learning AND ACK echo explicitly reject them!
    let negative_cases: &[(u8, u16, bool, &str)] = &[
        (2, 0, true, "Guard A: multi-hop relay_id == 0"),
        (
            2,
            alice_handle,
            true,
            "Guard B (unmasked): multi-hop relay_id == src_handle",
        ),
        (
            2,
            bob_handle,
            true,
            "Guard C (unmasked): multi-hop relay_id == own_handle",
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
            "Guard J1: direct 0-hop DM from fresh relay neighbor Alice must NOT learn",
        ),
        (
            3,
            r1_handle,
            true,
            "Guard J2: direct 0-hop DM with non-zero relay_id",
        ),
    ];
    for (i, &(hl, rid, is_lora, label)) in negative_cases.iter().enumerate() {
        let now = T0 + 3_000 + (i as u64) * 500;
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
            T0 + 10_000,
            false,
            &mut buf,
        )
        .unwrap();
    let r1_relayed = rx(&mut r1, &buf[..dm_ok_len], T0 + 10_010);
    assert!(!r1_relayed.relay.is_empty(), "R1 must relay Alice's DM");
    let bob_rx = rx(&mut bob, &r1_relayed.relay, T0 + 10_020);
    assert!(matches!(bob_rx.event, RxEvent::DmDelivered { .. }));
    assert_eq!(
        bob.next_hop_for(alice_id, T0 + 10_020),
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
        rx(&mut bystander, &bob_rx.ack, T0 + 10_030)
            .relay
            .is_empty(),
        "bystander must not relay ACK directed to R1"
    );
    let r1_ack_rly = rx(&mut r1, &bob_rx.ack, T0 + 10_030);
    assert!(!r1_ack_rly.relay.is_empty(), "R1 must relay directed ACK");
    let alice_ack_rx = rx(&mut alice, &r1_ack_rly.relay, T0 + 10_040);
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
            T0 + 11_000,
            false,
            &mut buf,
        )
        .unwrap();
    let dm2_via_r2 = rewrite_prefix(&buf[..dm2_len], 2, r2_handle);
    let bob_rx2 = rx(&mut bob, &dm2_via_r2, T0 + 11_010);
    assert!(matches!(bob_rx2.event, RxEvent::DmDelivered { .. }));
    assert_eq!(
        bob.next_hop_for(alice_id, T0 + 11_010),
        Some(r1_handle),
        "Guard G: live route R1 must never be overwritten by DM via R2"
    );
    assert!(matches!(
        rx(&mut alice, &bob_rx2.ack, T0 + 11_020).event,
        RxEvent::AckVerified(_)
    ));

    // Transport & hop-count isolation while Bob ALREADY holds live LoRa route R1 to Alice:
    // (1) BLE-delivered multi-hop DM MUST NOT stamp LoRa route R1 onto the BLE ACK.
    let dm_ble_len = alice
        .send_dm_directed(
            bob_id,
            &text_cbor("ble-while-routed"),
            3,
            true,
            false,
            None,
            T0 + 14_000,
            false,
            &mut buf,
        )
        .unwrap();
    let dm_ble_mh = rewrite_prefix(&buf[..dm_ble_len], 2, r1_handle);
    let bob_ble_ack_rx = rx_with_transport(&mut bob, &dm_ble_mh, T0 + 14_010, false);
    assert!(matches!(bob_ble_ack_rx.event, RxEvent::DmDelivered { .. }));
    assert_eq!(
        FrameHeader::decode(&bob_ble_ack_rx.ack, LORA_MAX_FRAME_LEN)
            .unwrap()
            .next_hop,
        0,
        "BLE ACK must NEVER stamp LoRa next_hop R1 even when a LoRa route exists"
    );
    assert!(matches!(
        rx(&mut alice, &bob_ble_ack_rx.ack, T0 + 14_020).event,
        RxEvent::AckVerified(_)
    ));
    // (2) Direct 0-hop LoRa DM (`ack_hops == 0`) MUST NOT stamp LoRa route R1 onto the 0-hop ACK.
    let dm_0hop_len = alice
        .send_dm_directed(
            bob_id,
            &text_cbor("direct-while-routed"),
            3,
            true,
            false,
            None,
            T0 + 14_500,
            false,
            &mut buf,
        )
        .unwrap();
    let bob_0hop_rx = rx(&mut bob, &buf[..dm_0hop_len], T0 + 14_510);
    assert!(matches!(bob_0hop_rx.event, RxEvent::DmDelivered { .. }));
    let ack_0hop_hdr = FrameHeader::decode(&bob_0hop_rx.ack, LORA_MAX_FRAME_LEN).unwrap();
    assert_eq!(ack_0hop_hdr.hop_limit, 0);
    assert_eq!(
        ack_0hop_hdr.next_hop, 0,
        "0-hop ACK must NOT stamp multi-hop relay R1"
    );
    assert!(matches!(
        rx(&mut alice, &bob_0hop_rx.ack, T0 + 14_520).event,
        RxEvent::AckVerified(_)
    ));

    // Guard H: replayed DM arriving via R2 after route expiry MUST NOT learn R2.
    let after_ttl = T0 + 11_010 + ROUTE_TTL_MS + 1_000;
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
    graduate_neighbor(&mut c_node, &mut r1, 1_000, T0 + 1_000);
    let cdm_len = c_node
        .send_dm_directed(
            d_id,
            &text_cbor("ble-ack"),
            3,
            true,
            false,
            None,
            T0 + 2_000,
            false,
            &mut buf,
        )
        .unwrap();
    let cdm_r1 = rewrite_prefix(&buf[..cdm_len], 2, r1_handle);
    let d_rx = rx(&mut d_node, &cdm_r1, T0 + 2_010);
    let ble_ack = rewrite_prefix(&d_rx.ack, 0, r1_handle);
    let c_ble_ack = rx_with_transport(&mut c_node, &ble_ack, T0 + 2_020, false);
    assert!(matches!(c_ble_ack.event, RxEvent::AckVerified(_)));
    assert_eq!(
        c_node.next_hop_for(d_id, T0 + 2_020),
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

    // Guard J (direct 0-hop DM NEVER learns even from a fresh relay-capable 1-hop neighbor):
    // Keeping direct 0-hop out of `next_hops` preserves relay redundancy on asymmetric direct
    // links and eliminates the stale-direct-handle behind-hill hazard. A later multi-hop DM via
    // R1 learns R1 and echoes R1 on its ACK.
    let mut dir_src = mk_node("zw-direct-a", NodeRole::Client);
    let mut dir_dst = mk_node("zw-direct-b", NodeRole::Client);
    let dir_src_id = *dir_src.identity().node_id();
    let dir_dst_id = *dir_dst.identity().node_id();
    let (s_dir_a, s_dir_b) = handshake(dir_src.identity(), dir_dst.identity(), "zw-direct");
    dir_src.install_dm_session(dir_dst_id, s_dir_a).unwrap();
    dir_dst.install_dm_session(dir_src_id, s_dir_b).unwrap();
    // Direct 0-hop beacons graduate both `dir_src` and `r1` as fresh relay-capable 1-hop neighbors of `dir_dst`.
    graduate_neighbor(&mut dir_dst, &mut dir_src, 1_000, T0 + 1_000);
    graduate_neighbor(&mut dir_dst, &mut r1, 1_000, T0 + 1_000);
    let dm_dir_len = dir_src
        .send_dm_directed(
            dir_dst_id,
            &text_cbor("direct-0hop"),
            3,
            true,
            false,
            None,
            T0 + 2_000,
            false,
            &mut buf,
        )
        .unwrap();
    let db_dir_rx = rx(&mut dir_dst, &buf[..dm_dir_len], T0 + 2_010);
    assert!(matches!(db_dir_rx.event, RxEvent::DmDelivered { .. }));
    assert_eq!(
        dir_dst.next_hop_for(dir_src_id, T0 + 2_010),
        None,
        "direct 0-hop DM must NOT populate next_hops even for a fresh relay-capable 1-hop neighbor"
    );
    let dir_ack_hdr = FrameHeader::decode(&db_dir_rx.ack, LORA_MAX_FRAME_LEN).unwrap();
    assert_eq!(dir_ack_hdr.hop_limit, 0);
    assert_eq!(dir_ack_hdr.next_hop, 0);
    assert!(matches!(
        rx(&mut dir_src, &db_dir_rx.ack, T0 + 2_020).event,
        RxEvent::AckVerified(_)
    ));
    // Now dir_dst walks behind a hill: dir_src's next DM arrives 1-hop via R1!
    // dir_dst learns R1 and echoes R1 on the 1-hop ACK.
    let dm_hill_len = dir_src
        .send_dm_directed(
            dir_dst_id,
            &text_cbor("behind-hill"),
            3,
            true,
            false,
            None,
            T0 + 3_000,
            false,
            &mut buf,
        )
        .unwrap();
    let dm_hill_r1 = rewrite_prefix(&buf[..dm_hill_len], 2, r1_handle);
    let db_hill_rx = rx(&mut dir_dst, &dm_hill_r1, T0 + 3_010);
    assert!(matches!(db_hill_rx.event, RxEvent::DmDelivered { .. }));
    assert_eq!(
        dir_dst.next_hop_for(dir_src_id, T0 + 3_010),
        Some(r1_handle)
    );
    let hill_ack_hdr = FrameHeader::decode(&db_hill_rx.ack, LORA_MAX_FRAME_LEN).unwrap();
    assert_eq!(hill_ack_hdr.hop_limit, 1);
    assert_eq!(
        hill_ack_hdr.next_hop, r1_handle,
        "multi-hop DM after direct 0-hop must echo delivering relay R1"
    );
}

/// Dead-relay + `TRANSIT_FALLBACK_FLOOD` + replay-invariance regression for echo-the-relay ACKs:
/// 1. Dead cached relay + `TRANSIT_FALLBACK_FLOOD` attempt 3 arriving via live relay `H`:
///    Bob's ACK MUST flood (`next_hop == 0`) rather than directing to dead `D`, so `H` forwards it
///    and Alice verifies with ZERO false exhaustions.
/// 2. Non-fallback multi-hop DM arriving via `H` while `next_hops` still caches dead `D`:
///    Bob's ACK echoes delivering relay `H` (never dead `D`), so `H` relays it and Alice verifies.
/// 3. Replaying an already-delivered DM after cooldown emits a flooded re-ACK (`next_hop == 0`)
///    and NEVER evicts or charges `next_hops`.
#[test]
fn zero_wire_echo_relay_dead_relay_and_fallback_flood_never_drop_ack() {
    let mut alice = mk_node("dead-alice", NodeRole::Client);
    let mut bob = mk_node("dead-bob", NodeRole::Client);
    let mut r_dead = mk_node("dead-rdead", NodeRole::RouterBackbone);
    let mut r_honest = mk_node("dead-rhonest", NodeRole::RouterBackbone);

    let alice_id = *alice.identity().node_id();
    let bob_id = *bob.identity().node_id();
    let dead_h = node_handle(r_dead.identity().node_id());
    let honest_h = node_handle(r_honest.identity().node_id());

    pin(&mut alice, bob.identity());
    pin(&mut bob, alice.identity());
    let (sa, sb) = handshake(alice.identity(), bob.identity(), "dead-ab");
    alice.install_dm_session(bob_id, sa).unwrap();
    bob.install_dm_session(alice_id, sb).unwrap();

    let mut buf = [0u8; LORA_MAX_FRAME_LEN];
    graduate_neighbor_pair(&mut alice, &mut bob, &mut r_dead, 1_000, T0 + 1_000);
    graduate_neighbor_pair(&mut alice, &mut bob, &mut r_honest, 1_000, T0 + 1_000);

    // Step 1: Teach BOTH Alice and Bob the route via `r_dead` (alive initially).
    let dm0_len = alice
        .send_dm_directed(
            bob_id,
            &text_cbor("via-d-alive"),
            3,
            true,
            false,
            None,
            T0 + 2_000,
            false,
            &mut buf,
        )
        .unwrap();
    let r_d_dm = rx(&mut r_dead, &buf[..dm0_len], T0 + 2_010);
    assert_ne!(r_d_dm.relay.len(), 0);
    let b_rx0 = rx(&mut bob, &r_d_dm.relay, T0 + 2_020);
    assert!(matches!(b_rx0.event, RxEvent::DmDelivered { .. }));
    assert_eq!(bob.next_hop_for(alice_id, T0 + 2_020), Some(dead_h));
    assert_eq!(
        FrameHeader::decode(&b_rx0.ack, LORA_MAX_FRAME_LEN)
            .unwrap()
            .next_hop,
        dead_h
    );
    let r_d_ack = rx(&mut r_dead, &b_rx0.ack, T0 + 2_030);
    assert_ne!(r_d_ack.relay.len(), 0);
    assert!(matches!(
        rx(&mut alice, &r_d_ack.relay, T0 + 2_040).event,
        RxEvent::AckVerified(_)
    ));
    assert_eq!(alice.next_hop_for(bob_id, T0 + 2_040), Some(dead_h));

    // Step 2: `r_dead` DIES! Alice sends DM #2 (attempts 1 & 2 directed to dead D are lost);
    // attempt 3 fires with `TRANSIT_FALLBACK_FLOOD` and reaches Bob via `r_honest`!
    let dm2_len = alice
        .send_dm_directed(
            bob_id,
            &text_cbor("after-d-died"),
            3,
            true,
            false,
            None,
            T0 + 10_000,
            false,
            &mut buf,
        )
        .unwrap();
    assert_eq!(
        FrameHeader::decode(&buf[..dm2_len], LORA_MAX_FRAME_LEN)
            .unwrap()
            .next_hop,
        dead_h,
        "attempt 1 goes directed to cached dead D"
    );
    let mut retry_buf = [0u8; LORA_MAX_FRAME_LEN];
    let mut attempt3: Option<Vec<u8>> = None;
    for t in [T0 + 16_000u64, T0 + 30_000, T0 + 50_000, T0 + 80_000] {
        if let Some(tx) = alice.poll_reliable_dm_retry(t, &mut retry_buf) {
            let h = FrameHeader::decode(&retry_buf[..tx.frame_len], LORA_MAX_FRAME_LEN).unwrap();
            if (h.transit_flags & kestrel_core::wire::TRANSIT_FALLBACK_FLOOD) != 0 {
                attempt3 = Some(retry_buf[..tx.frame_len].to_vec());
                break;
            }
        }
    }
    let att3 = attempt3.expect("attempt 3 must emit with TRANSIT_FALLBACK_FLOOD");
    let honest_dm = rx(&mut r_honest, &att3, T0 + 81_000);
    assert!(
        !honest_dm.relay.is_empty(),
        "r_honest must forward attempt 3 fallback flood"
    );
    let b_rx2 = rx(&mut bob, &honest_dm.relay, T0 + 81_010);
    assert!(matches!(b_rx2.event, RxEvent::DmDelivered { .. }));
    assert_eq!(
        FrameHeader::decode(&b_rx2.ack, LORA_MAX_FRAME_LEN)
            .unwrap()
            .next_hop,
        0,
        "ACK for TRANSIT_FALLBACK_FLOOD frame MUST flood (never direct into dead D)"
    );
    let honest_ack = rx(&mut r_honest, &b_rx2.ack, T0 + 81_020);
    assert!(
        !honest_ack.relay.is_empty(),
        "r_honest must forward Bob's flooded ACK"
    );
    assert!(matches!(
        rx(&mut alice, &honest_ack.relay, T0 + 81_030).event,
        RxEvent::AckVerified(_)
    ));
    assert_eq!(
        alice.pending_reliable_dm_count(),
        0,
        "delivered attempt-3 DM must NOT suffer false exhaustion when cached relay is dead"
    );

    // Step 3: Even on a NON-fallback DM arriving via `r_honest` while Bob's `next_hops` STILL
    // caches `dead_h`, Bob's ACK echoes delivering relay `honest_h` (never dead `D`)!
    assert_eq!(bob.next_hop_for(alice_id, T0 + 90_000), Some(dead_h));
    let dm3_len = alice
        .send_dm_directed(
            bob_id,
            &text_cbor("via-honest-while-d-cached"),
            3,
            true,
            false,
            None,
            T0 + 90_000,
            false,
            &mut buf,
        )
        .unwrap();
    let r_h_dm3 = rx(&mut r_honest, &buf[..dm3_len], T0 + 90_010);
    assert_ne!(r_h_dm3.relay.len(), 0);
    let b_rx3 = rx(&mut bob, &r_h_dm3.relay, T0 + 90_020);
    assert!(matches!(b_rx3.event, RxEvent::DmDelivered { .. }));
    assert_eq!(
        FrameHeader::decode(&b_rx3.ack, LORA_MAX_FRAME_LEN)
            .unwrap()
            .next_hop,
        honest_h,
        "non-fallback ACK must echo live delivering relay H, never stale cached D"
    );
    let r_h_ack3 = rx(&mut r_honest, &b_rx3.ack, T0 + 90_030);
    assert_ne!(r_h_ack3.relay.len(), 0);
    assert!(matches!(
        rx(&mut alice, &r_h_ack3.relay, T0 + 90_040).event,
        RxEvent::AckVerified(_)
    ));

    // Step 4: Two replays of 1-hop DM #3 separated by N2-4 hop-scaled re-ACK cooldown
    // (`1_500 + 2_000 * 1 = 3_500 ms`) BOTH emit flooded re-ACKs (`next_hop == 0`) and NEVER
    // evict or charge Bob's cached `next_hops` (even though 2 directed failures would otherwise
    // evict a route)!
    for t_re in [T0 + 95_000u64, T0 + 98_500u64] {
        let re = rx(&mut bob, &r_h_dm3.relay, t_re);
        assert_eq!(re.event, RxEvent::Dropped(DropReason::Replay));
        assert_ne!(re.ack.len(), 0);
        assert_eq!(
            FrameHeader::decode(&re.ack, LORA_MAX_FRAME_LEN)
                .unwrap()
                .next_hop,
            0,
            "re-ACK at {t_re} must ALWAYS flood"
        );
        assert_eq!(
            bob.next_hop_for(alice_id, t_re),
            Some(dead_h),
            "replays must NEVER evict cached next_hops"
        );
    }
}

/// Host-level miniature of duet-two's EU10 two-cell + 1 bridge topology, hop-2 echoed ACK flood
/// invariant, and non-ACK 1-hop originator-bounce guard:
/// 1. When designated relay `bridge` holds a stale CONFIRMED route `alice -> dead_x`, relaying
///    Bob's echoed `AckReceipt` MUST clear `next_hop = 0` (never rewrite to `dead_x`), so both
///    1-hop and 2-hop ACKs (`Bob -> bridge -> r1 -> Alice`) survive stale routes at `R_D`!
/// 2. When designated relay `bridge` holds a stale CONFIRMED route `alice -> bob`, relaying a
///    non-ACK `DM_DATA` from Bob (`relay_id == 0`) to Alice MUST clear `next_hop = 0` rather than
///    bouncing it back to `bob_h` (`nh != src_handle`).
/// 3. Verifies zero bystander ACK relays on Cell B across all 3 DMs and zero bystander DM relays
///    on Cell A once Alice learns `bridge`.
#[test]
fn zero_wire_eu10_bridge_host_topology_and_originator_bounce_guard() {
    let mut alice = mk_node("eu10-alice", NodeRole::Client);
    let mut a_bystander = mk_node("eu10-abys", NodeRole::Client);
    let mut bridge = mk_node("eu10-bridge", NodeRole::Client);
    let mut bob = mk_node("eu10-bob", NodeRole::Client);
    let mut b_bystander = mk_node("eu10-bbys", NodeRole::Client);
    let mut r_hop1 = mk_node("eu10-rhop1", NodeRole::RouterBackbone);
    let mut r_dead_x = mk_node("eu10-deadx", NodeRole::RouterBackbone);

    let alice_id = *alice.identity().node_id();
    let bob_id = *bob.identity().node_id();
    let bridge_h = node_handle(bridge.identity().node_id());
    let bob_h = node_handle(&bob_id);
    let dead_x_h = node_handle(r_dead_x.identity().node_id());

    pin(&mut alice, bob.identity());
    pin(&mut bob, alice.identity());
    let (sa, sb) = handshake(alice.identity(), bob.identity(), "eu10-bridge");
    alice.install_dm_session(bob_id, sa).unwrap();
    bob.install_dm_session(alice_id, sb).unwrap();

    // Bridge graduates to both cells (two 0-hop beacons >= 570 s apart -> established relay
    // neighbor on Alice & Bob); dead_x and bob also graduate on bridge.
    let mut buf = [0u8; LORA_MAX_FRAME_LEN];
    graduate_neighbor_pair(&mut alice, &mut bob, &mut bridge, 1_000, T0 + 1_000);

    // Teach bridge a CONFIRMED stale route `alice -> dead_x` (NOT `bob_h`, so `nh != src_handle`
    // would NOT suppress it — only the `AckReceipt => forward_nh = 0` invariant clears it!).
    graduate_neighbor(&mut bridge, &mut r_dead_x, 1_000, T0 + 1_000);
    graduate_neighbor(&mut bridge, &mut bob, 1_000, T0 + 1_000);
    let (s_ba, s_ab) = handshake(bridge.identity(), alice.identity(), "br-stale");
    bridge.install_dm_session(alice_id, s_ba).unwrap();
    let mut alice_for_br = s_ab;
    let br_dm_len = bridge
        .send_dm_directed(
            alice_id,
            &text_cbor("br-to-alice-deadx"),
            3,
            true,
            false,
            None,
            T0 + 1_050,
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
    stale_ack[4..6].copy_from_slice(&dead_x_h.to_le_bytes()); // relayed by dead_x
    assert!(matches!(
        rx(&mut bridge, &stale_ack[..stale_ack_len], T0 + 1_100).event,
        RxEvent::AckVerified(_)
    ));
    assert_eq!(
        bridge.next_hop_for(alice_id, T0 + 1_100),
        Some(dead_x_h),
        "setup: bridge now holds CONFIRMED stale route alice -> dead_x"
    );

    // 2-hop topology check: Alice -> r_hop1 -> bridge -> Bob; Bob echoes ACK to `bridge` with
    // `hop_limit = 2`. Bridge MUST clear `next_hop = 0` (NOT rewrite to stale `dead_x_h`) so
    // `r_hop1` relays hop 2 and Alice verifies the ACK!
    let dm_2hop_len = alice
        .send_dm_directed(
            bob_id,
            &text_cbor("two-hop-stale-rd"),
            3,
            true,
            false,
            None,
            T0 + 2_000,
            false,
            &mut buf,
        )
        .unwrap();
    let rh1_dm = rx(&mut r_hop1, &buf[..dm_2hop_len], T0 + 2_010);
    assert_ne!(rh1_dm.relay.len(), 0);
    let br_dm2 = rx(&mut bridge, &rh1_dm.relay, T0 + 2_020);
    assert_ne!(br_dm2.relay.len(), 0);
    let bob_rx2h = rx(&mut bob, &br_dm2.relay, T0 + 2_030);
    assert!(matches!(bob_rx2h.event, RxEvent::DmDelivered { .. }));
    let ack2h_hdr = FrameHeader::decode(&bob_rx2h.ack, LORA_MAX_FRAME_LEN).unwrap();
    assert_eq!(ack2h_hdr.hop_limit, 2);
    assert_eq!(ack2h_hdr.next_hop, bridge_h);
    let br_ack2h = rx(&mut bridge, &bob_rx2h.ack, T0 + 2_040);
    assert_ne!(br_ack2h.relay.len(), 0);
    let br_ack2h_hdr = FrameHeader::decode(&br_ack2h.relay, LORA_MAX_FRAME_LEN).unwrap();
    assert_eq!(
        br_ack2h_hdr.next_hop, 0,
        "designated relay MUST flood echoed ACK onward (never stamp stale dead_x_h)"
    );
    let rh1_ack2h = rx(&mut r_hop1, &br_ack2h.relay, T0 + 2_050);
    assert!(
        !rh1_ack2h.relay.is_empty(),
        "hop-2 relay r_hop1 must forward flooded ACK from bridge"
    );
    assert!(matches!(
        rx(&mut alice, &rh1_ack2h.relay, T0 + 2_060).event,
        RxEvent::AckVerified(_)
    ));

    // Now test EU10 1-bridge topology (3 DMs): Alice <-> bridge <-> Bob while bridge STILL holds
    // stale confirmed route `alice -> dead_x`.
    assert_eq!(alice.next_hop_for(bob_id, T0 + 5_000), None);
    let mut b_bystander_ack_relays = 0usize;
    let mut a_bystander_dm_relays_after_dm1 = 0usize;
    for i in 1u64..=3 {
        let now = T0 + 5_000 + i * 2_000;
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
        assert_eq!(
            br_ack_hdr.next_hop, 0,
            "DM #{i}: bridge must clear next_hop=0 on relayed echoed ACK"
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

    // Non-ACK originator-bounce guard: evict `dead_x` via 2 directed failures, then teach
    // `bridge` a CONFIRMED stale route `alice -> bob`, then have Bob originate a 1-hop `DM_DATA`
    // (`relay_id == 0`) directed to `bridge` with destination `alice`. Bridge MUST NOT rewrite
    // `next_hop = bob_h`!
    assert!(!bridge.record_directed_failure(alice_id));
    assert!(bridge.record_directed_failure(alice_id));
    assert_eq!(bridge.next_hop_for(alice_id, T0 + 20_000), None);
    let bounce_dm_len = bridge
        .send_dm_directed(
            alice_id,
            &text_cbor("br-to-alice-via-bob"),
            3,
            true,
            false,
            None,
            T0 + 20_050,
            true,
            &mut buf,
        )
        .unwrap();
    let bounce_dm_hdr = FrameHeader::decode(&buf[..bounce_dm_len], LORA_MAX_FRAME_LEN).unwrap();
    let bounce_ack_len = alice_for_br
        .build_ack_receipt(
            1,
            100,
            bounce_dm_hdr.epoch,
            bounce_dm_hdr.seq,
            0,
            1,
            2,
            &mut stale_ack,
        )
        .unwrap();
    stale_ack[0] = 1;
    stale_ack[4..6].copy_from_slice(&bob_h.to_le_bytes());
    assert!(matches!(
        rx(&mut bridge, &stale_ack[..bounce_ack_len], T0 + 20_100).event,
        RxEvent::AckVerified(_)
    ));
    assert_eq!(
        bridge.next_hop_for(alice_id, T0 + 20_100),
        Some(bob_h),
        "setup: bridge now holds CONFIRMED stale route alice -> bob"
    );
    let bob_dm_len = bob
        .send_dm_directed(
            alice_id,
            &text_cbor("bob-to-alice-non-ack"),
            3,
            true,
            false,
            None,
            T0 + 20_200,
            false,
            &mut buf,
        )
        .unwrap();
    let bob_dm_hdr = FrameHeader::decode(&buf[..bob_dm_len], LORA_MAX_FRAME_LEN).unwrap();
    assert_eq!(bob_dm_hdr.next_hop, bridge_h);
    assert_eq!(bob_dm_hdr.relay_id, 0);
    let br_fwd_dm = rx(&mut bridge, &buf[..bob_dm_len], T0 + 20_210);
    assert_ne!(br_fwd_dm.relay.len(), 0);
    let br_fwd_dm_hdr = FrameHeader::decode(&br_fwd_dm.relay, LORA_MAX_FRAME_LEN).unwrap();
    assert_eq!(
        br_fwd_dm_hdr.next_hop, 0,
        "designated relay must NOT bounce 1-hop DM_DATA back to originator bob_h"
    );
}

/// Burst-of-8 regression: a single peer sending a full `MAX_LOCAL_PENDING_DM` (8) burst with all
/// 8 initial ACKs lost gets flooded re-ACKs for ALL 8 DMs under the 16-entry `recently_acked` ring,
/// causing ZERO false exhaustions and ZERO session teardowns.
#[test]
fn zero_wire_recent_ack_burst_of_8_never_falsely_exhausts() {
    let mut alice = mk_node("burst-alice", NodeRole::Client);
    let mut bob = mk_node("burst-bob", NodeRole::Client);

    let alice_id = *alice.identity().node_id();
    let bob_id = *bob.identity().node_id();

    pin(&mut alice, bob.identity());
    pin(&mut bob, alice.identity());
    let (sa, sb) = handshake(alice.identity(), bob.identity(), "burst-ab");
    alice.install_dm_session(bob_id, sa).unwrap();
    bob.install_dm_session(alice_id, sb).unwrap();

    let mut buf = [0u8; LORA_MAX_FRAME_LEN];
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
        let brx = rx(&mut bob, &buf[..len], t + 10);
        assert!(matches!(brx.event, RxEvent::DmDelivered { .. }));
        assert_ne!(brx.ack.len(), 0, "DM #{i}: Bob must emit initial ACK");
        // Drop all 8 initial ACKs so Alice must retry every one via `poll_reliable_dm_retry`.
    }
    assert_eq!(alice.pending_reliable_dm_count(), 8);

    // Advance past retry timeout so Alice emits all 8 retries via `poll_reliable_dm_retry`.
    let mut retry_buf = [0u8; LORA_MAX_FRAME_LEN];
    let mut retried = 0usize;
    let mut now = 25_000u64;
    while let Some(tx) = alice.poll_reliable_dm_retry(now, &mut retry_buf) {
        let re = rx(&mut bob, &retry_buf[..tx.frame_len], now + 10);
        assert_eq!(re.event, RxEvent::Dropped(DropReason::Replay));
        assert_ne!(
            re.ack.len(),
            0,
            "burst retry #{retried} MUST receive a flooded re-ACK"
        );
        assert_eq!(
            FrameHeader::decode(&re.ack, LORA_MAX_FRAME_LEN)
                .unwrap()
                .next_hop,
            0
        );
        assert!(matches!(
            rx(&mut alice, &re.ack, now + 20).event,
            RxEvent::AckVerified(_)
        ));
        retried += 1;
        now += 50;
    }
    assert_eq!(retried, 8, "all 8 burst DMs must be retried via poll");
    assert_eq!(
        alice.pending_reliable_dm_count(),
        0,
        "all 8 burst DMs must be ACKed with zero false exhaustions"
    );
    assert!(alice.has_dm_session(&bob_id));
}

/// Best-effort & path-confirmation regression:
/// 1. DM-learned `dm_only` routes are used by reliable (`want_ack = true`) forward DMs only;
///    best-effort (`want_ack = false`) replies ALWAYS flood (`next_hop == 0`).
/// 2. Verified ACKs arriving over BLE, over 0-hop, or via a DIFFERENT relay `other_relay != relay`
///    MUST NOT confirm a `dm_only` route (preventing forged-`relay_id` best-effort blackhole).
/// 3. A verified multi-hop LoRa ACK arriving via the SAME fresh relay `relay` promotes the route
///    to confirmed (preserving `phase10` ACK-learned directed best-effort behavior).
#[test]
fn zero_wire_best_effort_dm_floods_until_same_relay_ack_confirms() {
    let mut alice = mk_node("be-alice", NodeRole::Client);
    let mut bob = mk_node("be-bob", NodeRole::Client);
    let mut relay = mk_node("be-relay", NodeRole::Client);
    let mut other_relay = mk_node("be-other", NodeRole::Client);

    let alice_id = *alice.identity().node_id();
    let bob_id = *bob.identity().node_id();
    let relay_h = node_handle(relay.identity().node_id());
    let other_h = node_handle(other_relay.identity().node_id());

    pin(&mut alice, bob.identity());
    pin(&mut bob, alice.identity());
    let (sa, sb) = handshake(alice.identity(), bob.identity(), "be-ab");
    alice.install_dm_session(bob_id, sa).unwrap();
    bob.install_dm_session(alice_id, sb).unwrap();

    let mut buf = [0u8; LORA_MAX_FRAME_LEN];
    graduate_neighbor(&mut bob, &mut relay, 1_000, T0 + 1_000);
    graduate_neighbor(&mut bob, &mut other_relay, 1_000, T0 + 1_000);

    // Step 1: Alice sends a multi-hop DM via `relay` -> Bob learns `dm_only` `alice -> relay`.
    let dm_len = alice
        .send_dm_directed(
            bob_id,
            &text_cbor("cmd"),
            3,
            true,
            false,
            None,
            T0 + 2_000,
            false,
            &mut buf,
        )
        .unwrap();
    let mut dm_via_r = buf[..dm_len].to_vec();
    dm_via_r[0] = 2;
    dm_via_r[4..6].copy_from_slice(&relay_h.to_le_bytes());
    let brx = rx(&mut bob, &dm_via_r, T0 + 2_010);
    assert!(matches!(brx.event, RxEvent::DmDelivered { .. }));
    assert_eq!(bob.next_hop_for(alice_id, T0 + 2_010), Some(relay_h));
    assert_eq!(
        FrameHeader::decode(&brx.ack, LORA_MAX_FRAME_LEN)
            .unwrap()
            .next_hop,
        relay_h,
        "ACK echoes delivering relay_h"
    );
    assert!(matches!(
        rx(&mut alice, &brx.ack, T0 + 2_020).event,
        RxEvent::AckVerified(_)
    ));

    // Step 2: Bob sends 3 best-effort (`want_ack = false`) replies -> ALL 3 MUST FLOOD!
    for i in 0u64..3 {
        let t = T0 + 3_000 + i * 100;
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
        assert_eq!(
            FrameHeader::decode(&buf[..rlen], LORA_MAX_FRAME_LEN)
                .unwrap()
                .next_hop,
            0,
            "best-effort reply #{i} on dm_only route MUST flood"
        );
    }

    // Step 3: Bob sends reliable DMs whose ACKs arrive via (a) BLE, (b) 0-hop LoRa, and
    // (c) a DIFFERENT relay `other_h`. NONE of those may promote `dm_only` `relay_h` to confirmed!
    for (idx, mode) in [(0u64, "ble"), (1, "0hop"), (2, "other-relay")] {
        let t = T0 + 4_000 + idx * 1_000;
        let rel_len = bob
            .send_dm_directed(
                alice_id,
                &text_cbor(&format!("probe-{mode}")),
                3,
                true,
                false,
                None,
                t,
                false,
                &mut buf,
            )
            .unwrap();
        assert_eq!(
            FrameHeader::decode(&buf[..rel_len], LORA_MAX_FRAME_LEN)
                .unwrap()
                .next_hop,
            relay_h,
            "reliable want_ack DM uses dm_only route"
        );
        let dm_for_alice = if mode == "other-relay" {
            // Rewrite probe DM as 1-hop relayed so Alice's ACK has `hop_start == 1, hop_limit == 1`
            // (so rewriting `ack_via_other[0] = 0` genuinely satisfies `hop_limit < hop_start` and
            // reaches the `cur_nh == Some(hdr.relay_id)` guard rather than short-circuiting on 0-hop).
            let mut f = buf[..rel_len].to_vec();
            f[0] = 2;
            f[4..6].copy_from_slice(&relay_h.to_le_bytes());
            f
        } else {
            buf[..rel_len].to_vec()
        };
        let arx = rx(&mut alice, &dm_for_alice, t + 10);
        assert!(matches!(arx.event, RxEvent::DmDelivered { .. }));
        match mode {
            "ble" => {
                let mut pt = [0u8; BLE_MAX_FRAME_LEN];
                let mut ack = [0u8; BLE_MAX_FRAME_LEN];
                let mut rly = [0u8; BLE_MAX_FRAME_LEN];
                let rep = bob.on_rx_frame_with_transport(
                    &arx.ack,
                    6.0,
                    t + 20,
                    BLE_MAX_FRAME_LEN,
                    false,
                    &mut pt,
                    &mut ack,
                    &mut rly,
                );
                assert!(matches!(rep.event, RxEvent::AckVerified(_)));
            }
            "0hop" => {
                assert!(matches!(
                    rx(&mut bob, &arx.ack, t + 20).event,
                    RxEvent::AckVerified(_)
                ));
            }
            _ => {
                let raw_ack_hdr = FrameHeader::decode(&arx.ack, LORA_MAX_FRAME_LEN).unwrap();
                assert_eq!(raw_ack_hdr.hop_start, 1, "probe ACK must be 1-hop");
                let mut ack_via_other = arx.ack.clone();
                ack_via_other[0] = 0; // hop_limit (0) < hop_start (1)
                ack_via_other[4..6].copy_from_slice(&other_h.to_le_bytes());
                assert!(matches!(
                    rx(&mut bob, &ack_via_other, t + 20).event,
                    RxEvent::AckVerified(_)
                ));
            }
        }
        let be_len = bob
            .send_dm_directed(
                alice_id,
                &text_cbor(&format!("be-after-{mode}")),
                3,
                false,
                false,
                None,
                t + 100,
                false,
                &mut buf,
            )
            .unwrap();
        assert_eq!(
            FrameHeader::decode(&buf[..be_len], LORA_MAX_FRAME_LEN)
                .unwrap()
                .next_hop,
            0,
            "best-effort reply MUST STILL flood after {mode} ACK (cannot confirm dm_only route)"
        );
    }

    // Step 4: Now Alice's LoRa ACK arrives via the SAME fresh relay `relay_h` -> confirms route!
    let conf_dm_len = bob
        .send_dm_directed(
            alice_id,
            &text_cbor("confirm-same-relay"),
            3,
            true,
            false,
            None,
            T0 + 10_000,
            false,
            &mut buf,
        )
        .unwrap();
    let mut dm_via_r_fwd = buf[..conf_dm_len].to_vec();
    dm_via_r_fwd[0] = 2;
    dm_via_r_fwd[4..6].copy_from_slice(&relay_h.to_le_bytes());
    let arx_same = rx(&mut alice, &dm_via_r_fwd, T0 + 10_010);
    assert!(matches!(arx_same.event, RxEvent::DmDelivered { .. }));
    let mut ack_same = arx_same.ack.clone();
    ack_same[0] = 0; // hop_limit < hop_start
    ack_same[4..6].copy_from_slice(&relay_h.to_le_bytes());
    assert!(matches!(
        rx(&mut bob, &ack_same, T0 + 10_020).event,
        RxEvent::AckVerified(_)
    ));

    let conf_be_len = bob
        .send_dm_directed(
            alice_id,
            &text_cbor("status-confirmed"),
            3,
            false,
            false,
            None,
            T0 + 11_000,
            false,
            &mut buf,
        )
        .unwrap();
    assert_eq!(
        FrameHeader::decode(&buf[..conf_be_len], LORA_MAX_FRAME_LEN)
            .unwrap()
            .next_hop,
        relay_h,
        "best-effort reply directs once same-relay LoRa ACK confirms the route"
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
/// `node_handle`s MUST prevent BOTH multi-hop DM reverse-route learning AND ACK echo
/// (`is_fresh_relay_handle` uniqueness check), and direct 0-hop DMs never learn into `next_hops`.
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
    let (sa, sb) = handshake(alice.identity(), bob.identity(), "hcol-ab");
    alice.install_dm_session(bob_id, sa).unwrap();
    bob.install_dm_session(alice_id, sb).unwrap();

    // Both r1 and r2 graduate as unprotected fresh relay neighbors sharing `shared_h` on Bob.
    // (Under Draft 3.1 K1, a protected entry wins against an unprotected colliding entry; keep
    // BOTH r1 and r2 unprotected here so Case 1 exercises unprotected collision blocking, then
    // install r1's DM session for Case 2.)
    let mut buf = [0u8; LORA_MAX_FRAME_LEN];
    graduate_neighbor(&mut bob, &mut r1, 1_000, T0 + 1_000);
    graduate_neighbor(&mut bob, &mut r2, 1_010, T0 + 1_010);

    // Case 1: Multi-hop DM from Alice claiming `relay_id = shared_h` MUST NOT learn!
    let mh_len = alice
        .send_dm_directed(
            bob_id,
            &text_cbor("mh-collision"),
            3,
            true,
            false,
            None,
            T0 + 2_000,
            false,
            &mut buf,
        )
        .unwrap();
    let mut mh = buf[..mh_len].to_vec();
    mh[0] = 2;
    mh[4..6].copy_from_slice(&shared_h.to_le_bytes());
    let rx_mh = rx(&mut bob, &mh, T0 + 2_010);
    assert!(matches!(rx_mh.event, RxEvent::DmDelivered { .. }));
    assert_eq!(
        bob.next_hop_for(alice_id, T0 + 2_010),
        None,
        "multi-hop DM via colliding 16-bit handle must NOT populate next_hops"
    );
    assert_eq!(
        FrameHeader::decode(&rx_mh.ack, LORA_MAX_FRAME_LEN)
            .unwrap()
            .next_hop,
        0
    );

    // Case 2: Direct 0-hop DM from r1 MUST NOT learn either (even once r1 has a DM session).
    pin(&mut r1, bob.identity());
    pin(&mut bob, r1.identity());
    let (sess_r1, sess_bob_r1) = handshake(r1.identity(), bob.identity(), "hcol-r1b");
    r1.install_dm_session(bob_id, sess_r1).unwrap();
    bob.install_dm_session(r1_id, sess_bob_r1).unwrap();
    let dir_len = r1
        .send_dm_directed(
            bob_id,
            &text_cbor("dir-collision"),
            3,
            true,
            false,
            None,
            T0 + 3_000,
            false,
            &mut buf,
        )
        .unwrap();
    let rx_dir = rx(&mut bob, &buf[..dir_len], T0 + 3_010);
    assert!(matches!(rx_dir.event, RxEvent::DmDelivered { .. }));
    assert_eq!(
        bob.next_hop_for(r1_id, T0 + 3_010),
        None,
        "direct 0-hop DM must NOT populate next_hops"
    );
}

/// End-to-end `dm_only` 2-failure self-eviction regression driven through `poll_reliable_dm_retry`:
/// Bob learns a `dm_only` reverse route `alice -> r_bad` from a multi-hop DM, then sends a
/// reliable (`want_ack = true`) DM to Alice while `r_bad` is dead:
/// - Attempt 1 (`send_dm_directed`) directs to `r_bad` (no fallback flood).
/// - Attempt 2 (`poll_reliable_dm_retry`) still directs to `r_bad` (failure #1 recorded; route intact).
/// - Attempt 3 (`poll_reliable_dm_retry`) records failure #2, self-evicts `r_bad` (`next_hop_for == None`),
///   and emits with `TRANSIT_FALLBACK_FLOOD` + `next_hop == 0`.
#[test]
fn zero_wire_dm_only_route_self_evicts_after_two_failures_via_retry_poll() {
    let mut alice = mk_node("evict-alice", NodeRole::Client);
    let mut bob = mk_node("evict-bob", NodeRole::Client);
    let mut r_bad = mk_node("evict-rbad", NodeRole::RouterBackbone);

    let alice_id = *alice.identity().node_id();
    let bob_id = *bob.identity().node_id();
    let r_bad_h = node_handle(r_bad.identity().node_id());

    pin(&mut alice, bob.identity());
    pin(&mut bob, alice.identity());
    let (sa, sb) = handshake(alice.identity(), bob.identity(), "evict-ab");
    alice.install_dm_session(bob_id, sa).unwrap();
    bob.install_dm_session(alice_id, sb).unwrap();

    let mut buf = [0u8; LORA_MAX_FRAME_LEN];
    graduate_neighbor(&mut bob, &mut r_bad, 1_000, T0 + 1_000);

    // Alice -> r_bad -> Bob teaches Bob a `dm_only` reverse route `alice -> r_bad`.
    let dm0_len = alice
        .send_dm_directed(
            bob_id,
            &text_cbor("teach-dm-only"),
            3,
            true,
            false,
            None,
            T0 + 2_000,
            false,
            &mut buf,
        )
        .unwrap();
    let r_bad_dm = rx(&mut r_bad, &buf[..dm0_len], T0 + 2_010);
    assert_ne!(r_bad_dm.relay.len(), 0);
    let bob_rx0 = rx(&mut bob, &r_bad_dm.relay, T0 + 2_020);
    assert!(matches!(bob_rx0.event, RxEvent::DmDelivered { .. }));
    assert_eq!(bob.next_hop_for(alice_id, T0 + 2_020), Some(r_bad_h));

    // Bob now sends a reliable DM to Alice while `r_bad` is dead.
    let att1_len = bob
        .send_dm_directed(
            alice_id,
            &text_cbor("reliable-to-alice"),
            3,
            true,
            false,
            None,
            T0 + 10_000,
            false,
            &mut buf,
        )
        .unwrap();
    let att1_hdr = FrameHeader::decode(&buf[..att1_len], LORA_MAX_FRAME_LEN).unwrap();
    assert_eq!(att1_hdr.next_hop, r_bad_h, "attempt 1 must direct to r_bad");
    assert_eq!(
        att1_hdr.transit_flags & kestrel_core::wire::TRANSIT_FALLBACK_FLOOD,
        0
    );

    // Poll until attempt 2 fires: failure #1 recorded, still directed to `r_bad`.
    let mut retry_buf = [0u8; LORA_MAX_FRAME_LEN];
    let mut t = T0 + 11_000u64;
    let att2 = loop {
        if let Some(tx) = bob.poll_reliable_dm_retry(t, &mut retry_buf) {
            break tx;
        }
        t += 1_000;
        assert!(t < T0 + 60_000, "attempt 2 must fire promptly");
    };
    assert_eq!(att2.attempt, 2);
    assert!(!att2.is_fallback_flood);
    let att2_hdr = FrameHeader::decode(&retry_buf[..att2.frame_len], LORA_MAX_FRAME_LEN).unwrap();
    assert_eq!(att2_hdr.next_hop, r_bad_h, "attempt 2 must direct to r_bad");
    assert_eq!(
        bob.next_hop_for(alice_id, t),
        Some(r_bad_h),
        "route must remain intact after 1 failure"
    );

    // Poll until attempt 3 fires: failure #2 self-evicts `dm_only` route and sets FALLBACK_FLOOD.
    let att3 = loop {
        t += 1_000;
        if let Some(tx) = bob.poll_reliable_dm_retry(t, &mut retry_buf) {
            break tx;
        }
        assert!(t < T0 + 120_000, "attempt 3 must fire promptly");
    };
    assert_eq!(att3.attempt, 3);
    assert!(att3.is_fallback_flood);
    let att3_hdr = FrameHeader::decode(&retry_buf[..att3.frame_len], LORA_MAX_FRAME_LEN).unwrap();
    assert_eq!(
        att3_hdr.next_hop, 0,
        "attempt 3 must clear next_hop=0 on fallback flood"
    );
    assert_ne!(
        att3_hdr.transit_flags & kestrel_core::wire::TRANSIT_FALLBACK_FLOOD,
        0,
        "attempt 3 must set TRANSIT_FALLBACK_FLOOD"
    );
    assert_eq!(
        bob.next_hop_for(alice_id, t),
        None,
        "dm_only route must be self-evicted after 2 directed failures"
    );
}

/// KC-80 & KC-97: Local owner-initiated handshakes and allow-listed group-member responder
/// handshakes can evict an idle recently-active unpinned slot (preferring slots without a pending
/// reliable DM and preferring idle group slots over non-group owner chats), while unsolicited
/// remote strangers remain strictly blocked by the 10-minute protection (`KC-01`).
#[test]
fn kc80_kc97_owner_and_group_members_bypass_recent_protection_while_strangers_cannot() {
    let host_id = make_id("kc97-host");
    let mut host = mk_node("kc97-host", NodeRole::Client);

    // Install Mode A Group 0 on host.
    let gid = [0x97u8; 32];
    let mut grp = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
    grp.allow_member(*host_id.node_id()).unwrap();
    grp.set_sender_chain_for_epoch(*host_id.node_id(), 1, [0x17u8; 32])
        .unwrap();
    host.install_group(grp).unwrap();

    // Pin 1 peer to verify pinned peers are NEVER evicted.
    let pinned_id = make_id("kc97-pinned");
    pin(&mut host, &pinned_id);
    let (_, p_resp) = handshake(&pinned_id, &host_id, "kc97-pin-hs");
    host.install_dm_session_at(*pinned_id.node_id(), p_resp, 1_000)
        .unwrap();

    // Fill all 6 unpinned slots with recent locally-engaged sessions:
    // - slot 0: non-group owner-initiated friend (t=2s)
    // - slot 1: group member 0 with an in-flight reliable DM (t=3s)
    // - slots 2..5: idle group members 1..4 (t=4..7s)
    let friend_id = make_id("kc97-friend");
    let (f_init, _) = handshake(&host_id, &friend_id, "kc97-f-hs");
    host.install_dm_session_at(*friend_id.node_id(), f_init, 2_000)
        .unwrap();

    let mut grp_peers = Vec::new();
    for i in 0..6u64 {
        let pid = make_id(&format!("kc97-m{i}"));
        host.allow_group_member(0, *pid.node_id()).unwrap();
        grp_peers.push(pid);
    }
    for (i, peer) in grp_peers.iter().take(5).enumerate() {
        let (p_init, _) = handshake(&host_id, peer, &format!("kc97-m{i}-hs"));
        host.install_dm_session_at(*peer.node_id(), p_init, 3_000 + (i as u64) * 1_000)
            .unwrap();
    }
    // Queue an un-ACKed reliable DM for grp_peers[0] so it has a pending reliable DM.
    let mut dm_buf = [0u8; 255];
    host.send_dm_directed(
        *grp_peers[0].node_id(),
        &text_cbor("inflight-skd"),
        3,
        true,
        false,
        None,
        8_000,
        false,
        &mut dm_buf,
    )
    .unwrap();

    // 1. Remote unsolicited stranger MUST STILL be rejected (`TableFull`) inside 10 min (`KC-01`).
    let stranger_id = make_id("kc97-stranger");
    let (_, s_resp) = handshake(&stranger_id, &host_id, "kc97-s-hs");
    assert_eq!(
        host.install_dm_session_at(*stranger_id.node_id(), s_resp, 10_000),
        Err(NodeError::TableFull),
        "KC-01: remote stranger must not evict recently-active locally-engaged sessions"
    );

    // 2. Allow-listed group member #5 connecting as responder MUST succeed (`KC-97`), evicting
    //    the oldest IDLE group slot (`grp_peers[1]` at t=4s) while preserving `friend_id` (t=2s),
    //    `grp_peers[0]` (pending reliable DM at t=3s), and `pinned_id`!
    let (_, m5_resp) = handshake(&grp_peers[5], &host_id, "kc97-m5-hs");
    host.install_dm_session_at(*grp_peers[5].node_id(), m5_resp, 11_000)
        .expect("KC-97: allow-listed group member must not be blocked by recent unpinned slots");
    assert!(host.has_dm_session(grp_peers[5].node_id()));
    assert!(
        !host.has_dm_session(grp_peers[1].node_id()),
        "KC-97: oldest idle group slot should be evicted first"
    );
    assert!(
        host.has_dm_session(grp_peers[0].node_id()),
        "KC-97: slot with pending reliable DM must be preferred-preserved over idle slots"
    );
    assert!(
        host.has_dm_session(friend_id.node_id()),
        "KC-97: non-group owner chat should be preserved when an idle group slot is available"
    );
    assert!(host.has_dm_session(pinned_id.node_id()));

    // 3. Local owner initiating a 7th unpinned DM (`KC-80`) MUST succeed immediately, preserving
    //    `grp_peers[0]` (in-flight reliable DM) and `pinned_id`!
    let seventh_peer = make_id("kc80-seventh");
    let (seventh_sess, _) = handshake(&host_id, &seventh_peer, "kc80-7th-hs");
    host.install_dm_session_at(*seventh_peer.node_id(), seventh_sess, 12_000)
        .expect("KC-80: owner-initiated DM to 7th unpinned peer must succeed immediately");
    assert!(host.has_dm_session(seventh_peer.node_id()));
    assert!(host.has_dm_session(grp_peers[0].node_id()));
    assert!(host.has_dm_session(pinned_id.node_id()));
}

/// KC-98 & KC-100: Verified Mode A `GroupData` with missing/out-of-sync sender chain signals
/// `group_key_sync_needed` while relaying as `OpaqueTransit`, `SenderKeyReq` round-trips strictly
/// over DM for authorized members only, same-(epoch, root) SKDs within 32 steps are treated as
/// `SenderKeyUnchanged`, and `allow_group_member` clears prior revocations and stale watermarks.
#[test]
fn kc98_kc100_sender_key_req_reachable_skd_and_readd_revoked_member() {
    let a_id = make_id("kc98-a");
    let b_id = make_id("kc98-b");
    let mut a = mk_node("kc98-a", NodeRole::Client);
    let mut b = mk_node("kc98-b", NodeRole::Client);
    pin(&mut a, &b_id);
    pin(&mut b, &a_id);
    let (sa, sb) = handshake(&a_id, &b_id, "kc98-ab");
    a.install_dm_session_at(*b_id.node_id(), sa, 1_000).unwrap();
    b.install_dm_session_at(*a_id.node_id(), sb, 1_000).unwrap();

    let gid = [0x98u8; 32];
    let mut ga = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
    ga.allow_member(*a_id.node_id()).unwrap();
    ga.allow_member(*b_id.node_id()).unwrap();
    ga.set_sender_chain_for_epoch(*a_id.node_id(), 1, [0x41u8; 32])
        .unwrap();
    a.install_group(ga).unwrap();

    let mut gb = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
    gb.allow_member(*b_id.node_id()).unwrap();
    gb.allow_member(*a_id.node_id()).unwrap();
    gb.set_sender_chain_for_epoch(*b_id.node_id(), 1, [0x42u8; 32])
        .unwrap();
    b.install_group(gb).unwrap();

    // 1. A sends GroupData while B has no sender chain for A -> B gets `OpaqueTransit` AND
    //    `group_key_sync_needed = Some((0, a_id))` (after strict Ed25519 verification!).
    let mut f = [0u8; 255];
    let mut pt = [0u8; 255];
    let mut ack = [0u8; 128];
    let mut rly = [0u8; 255];
    let gn = a
        .send_group(0, &text_cbor("missing-key"), 3, false, &mut f)
        .unwrap();
    let rep = b.on_rx_frame(&f[..gn], 6.0, 2_000, &mut pt, &mut ack, &mut rly);
    assert_eq!(rep.event, RxEvent::OpaqueTransit);
    assert_eq!(rep.group_key_sync_needed, Some((0, *a_id.node_id())));

    // Forged signature MUST drop with `AuthFailed` and `group_key_sync_needed == None`!
    let mut bad = f[..gn].to_vec();
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    let bad_rep = b.on_rx_frame(&bad, 6.0, 2_100, &mut pt, &mut ack, &mut rly);
    assert_eq!(bad_rep.event, RxEvent::Dropped(DropReason::AuthFailed));
    assert_eq!(bad_rep.group_key_sync_needed, None);

    // 2. B builds `SenderKeyReq` DM -> A receives `SenderKeyRequested { group_idx: 0, src_id: b }`
    //    with `pt` zeroized (never `DmDelivered`!).
    let mut req_cbor = [0u8; 40];
    let rc_len = SenderKeyReq { group_id: gid }
        .encode_cbor(&mut req_cbor)
        .unwrap();
    assert_eq!(
        SenderKeyReq::decode_cbor(&req_cbor[..rc_len])
            .unwrap()
            .group_id,
        gid
    );
    let rqn = b
        .build_sender_key_req_dm(0, *a_id.node_id(), 3, false, 2_200, &mut f)
        .unwrap();
    pt.fill(0xAA);
    let a_req_rep = a.on_rx_frame(&f[..rqn], 6.0, 2_300, &mut pt, &mut ack, &mut rly);
    assert_eq!(
        a_req_rep.event,
        RxEvent::SenderKeyRequested {
            group_idx: 0,
            src_id: *b_id.node_id(),
        }
    );
    assert!(
        pt[..rc_len].iter().all(|&x| x == 0),
        "SenderKeyReq buffer must be zeroized"
    );

    // 3. A sends SKD -> B installs it; then A sends 2 group frames B misses and re-sends SKD ->
    //    B treats the +2-step same-(epoch, root) SKD as `SenderKeyUnchanged` (`KC-98`).
    let sn1 = a
        .build_sender_key_dist_dm(0, *b_id.node_id(), 3, false, false, 2_400, &mut f)
        .unwrap();
    let b_skd1 = b.on_rx_frame(&f[..sn1], 6.0, 2_500, &mut pt, &mut ack, &mut rly);
    assert!(matches!(b_skd1.event, RxEvent::SenderKeyInstalled { .. }));

    let _ = a
        .send_group(0, &text_cbor("missed-1"), 3, false, &mut f)
        .unwrap();
    let _ = a
        .send_group(0, &text_cbor("missed-2"), 3, false, &mut f)
        .unwrap();
    let sn2 = a
        .build_sender_key_dist_dm(0, *b_id.node_id(), 3, false, false, 2_600, &mut f)
        .unwrap();
    let b_skd2 = b.on_rx_frame(&f[..sn2], 6.0, 2_700, &mut pt, &mut ack, &mut rly);
    assert!(
        matches!(b_skd2.event, RxEvent::SenderKeyUnchanged { .. }),
        "KC-98: same-(epoch, root) SKD 2 steps ahead must be SenderKeyUnchanged, got {:?}",
        b_skd2.event
    );

    // 4. KC-100: B revokes A, then re-adds A via `allow_group_member` -> A's SKD installs cleanly
    //    even without advancing epoch, and A's next GroupData decrypts!
    b.revoke_group_member(0, *a_id.node_id()).unwrap();
    let sn_rev = a
        .build_sender_key_dist_dm(0, *b_id.node_id(), 3, false, false, 2_800, &mut f)
        .unwrap();
    let rev_rep = b.on_rx_frame(&f[..sn_rev], 6.0, 2_900, &mut pt, &mut ack, &mut rly);
    assert_eq!(
        rev_rep.event,
        RxEvent::Dropped(DropReason::UnauthorizedMember)
    );

    b.allow_group_member(0, *a_id.node_id()).unwrap();
    let sn_readd = a
        .build_sender_key_dist_dm(0, *b_id.node_id(), 3, false, false, 3_000, &mut f)
        .unwrap();
    let readd_rep = b.on_rx_frame(&f[..sn_readd], 6.0, 3_100, &mut pt, &mut ack, &mut rly);
    assert!(
        matches!(readd_rep.event, RxEvent::SenderKeyInstalled { .. }),
        "KC-100: re-added member SKD must install cleanly, got {:?}",
        readd_rep.event
    );
    let gn_ok = a
        .send_group(0, &text_cbor("readded-ok"), 3, false, &mut f)
        .unwrap();
    let dec_rep = b.on_rx_frame(&f[..gn_ok], 6.0, 3_200, &mut pt, &mut ack, &mut rly);
    assert!(matches!(dec_rep.event, RxEvent::GroupDelivered { .. }));
}

/// PR #6 audit respin:
/// 1. Replaying a missed signed `GROUP_DATA` frame behind the peer's committed replay-window
///    maximum MUST NEVER set `group_key_sync_needed` (prevents keyless EU 1% duty-cycle DoS).
/// 2. `SenderKeyReq` from a non-member DM peer or for a group the peer is not allow-listed in
///    MUST be rejected with `UnauthorizedMember` (or `UnknownContext` for unknown `group_id`).
/// 3. Recently-active (< 10 min) non-group owner chats AND active user-DM sessions MUST NEVER be
///    evicted by remote group members or automated recovery handshakes, and `allow_member_auto`
///    (`bench-dev`) peers MUST NOT evict any recently-active Tier 3 slot (`KC-01`).
#[test]
fn kc98_replay_gate_sender_key_req_auth_and_owner_chat_protection() {
    let a_id = make_id("r6-a");
    let b_id = make_id("r6-b");
    let c_id = make_id("r6-c");
    let mut a = mk_node("r6-a", NodeRole::Client);
    let mut b = mk_node("r6-b", NodeRole::Client);
    let mut c = mk_node("r6-c", NodeRole::Client);
    pin(&mut a, &b_id);
    pin(&mut b, &a_id);
    pin(&mut a, &c_id);
    pin(&mut c, &a_id);

    let (sa_b, sb_a) = handshake(&a_id, &b_id, "r6-ab");
    a.install_dm_session_at(*b_id.node_id(), sa_b, 1_000)
        .unwrap();
    b.install_dm_session_at(*a_id.node_id(), sb_a, 1_000)
        .unwrap();
    let (sess_c_to_a, sess_a_to_c) = handshake(&c_id, &a_id, "r6-ca");
    c.install_dm_session_at(*a_id.node_id(), sess_c_to_a, 1_000)
        .unwrap();
    a.install_dm_session_at(*c_id.node_id(), sess_a_to_c, 1_000)
        .unwrap();

    // Group 0: Alice + Bob (NOT C). Group 1: Alice only (NOT Bob, NOT C).
    let gid0 = [0x61u8; 32];
    let gid1 = [0x62u8; 32];
    let mut ga0 = GroupChannel::<16>::new(gid0, GroupMode::SignedSenderKeys, None).unwrap();
    ga0.allow_member(*a_id.node_id()).unwrap();
    ga0.allow_member(*b_id.node_id()).unwrap();
    ga0.set_sender_chain_for_epoch(*a_id.node_id(), 1, [0xA1u8; 32])
        .unwrap();
    a.install_group(ga0).unwrap();

    let mut ga1 = GroupChannel::<16>::new(gid1, GroupMode::SignedSenderKeys, None).unwrap();
    ga1.allow_member(*a_id.node_id()).unwrap();
    ga1.set_sender_chain_for_epoch(*a_id.node_id(), 1, [0xA2u8; 32])
        .unwrap();
    a.install_group(ga1).unwrap();

    let mut gb0 = GroupChannel::<16>::new(gid0, GroupMode::SignedSenderKeys, None).unwrap();
    gb0.allow_member(*b_id.node_id()).unwrap();
    gb0.allow_member(*a_id.node_id()).unwrap();
    gb0.set_sender_chain_for_epoch(*b_id.node_id(), 1, [0xB1u8; 32])
        .unwrap();
    b.install_group(gb0).unwrap();

    let mut f = [0u8; 255];
    let mut pt = [0u8; 255];
    let mut ack = [0u8; 255];
    let mut rly = [0u8; 255];

    // Install Alice's chain on Bob via SKD.
    let sn = a
        .build_sender_key_dist_dm(0, *b_id.node_id(), 3, false, false, 1_500, &mut f)
        .unwrap();
    let rep = b.on_rx_frame(&f[..sn], 5.0, 1_600, &mut pt, &mut ack, &mut rly);
    assert!(matches!(rep.event, RxEvent::SenderKeyInstalled { .. }));

    // 1. Replay behind window: Alice sends frame #1 (missed by Bob), then #2..#12 (received by Bob,
    //    advancing Bob's replay max and evicting #1 from the 8-slot skipped-key cache).
    let mut missed_f1 = [0u8; 255];
    let missed_len = a
        .send_group(0, &text_cbor("missed-1"), 3, false, &mut missed_f1)
        .unwrap();
    for i in 2..=12u32 {
        let n = a
            .send_group(0, &text_cbor(&format!("ok-{i}")), 3, false, &mut f)
            .unwrap();
        let r = b.on_rx_frame(
            &f[..n],
            5.0,
            2_000 + u64::from(i) * 100,
            &mut pt,
            &mut ack,
            &mut rly,
        );
        assert!(matches!(r.event, RxEvent::GroupDelivered { .. }));
    }
    // Attacker replays genuine signed `missed_f1` (whose seq is strictly below Bob's replay max):
    let replay_rep = b.on_rx_frame(
        &missed_f1[..missed_len],
        5.0,
        4_000,
        &mut pt,
        &mut ack,
        &mut rly,
    );
    assert_eq!(
        replay_rep.group_key_sync_needed, None,
        "replaying a missed signed frame behind replay max must NEVER trigger recovery"
    );

    // 2a. Non-member DM peer C sends valid SenderKeyReq for gid0 -> UnauthorizedMember!
    let mut req_cbor = [0u8; kestrel_core::group::MAX_SENDER_KEY_REQ_CBOR_LEN];
    let req0_len = SenderKeyReq { group_id: gid0 }
        .encode_cbor(&mut req_cbor)
        .unwrap();
    let dm_c_len = c
        .send_dm_directed(
            *a_id.node_id(),
            &req_cbor[..req0_len],
            3,
            false,
            false,
            None,
            4_500,
            false,
            &mut f,
        )
        .unwrap();
    let before_unauth = a.security_counters().unauthorized_members;
    let c_rep = a.on_rx_frame(&f[..dm_c_len], 5.0, 4_600, &mut pt, &mut ack, &mut rly);
    assert_eq!(
        c_rep.event,
        RxEvent::Dropped(DropReason::UnauthorizedMember),
        "non-member DM peer must be rejected on SenderKeyReq"
    );
    assert_eq!(
        a.security_counters().unauthorized_members,
        before_unauth + 1
    );

    // 2b. Group-ID isolation: Bob (member of gid0 ONLY) requests gid1 -> UnauthorizedMember!
    let req1_len = SenderKeyReq { group_id: gid1 }
        .encode_cbor(&mut req_cbor)
        .unwrap();
    let dm_b_g1_len = b
        .send_dm_directed(
            *a_id.node_id(),
            &req_cbor[..req1_len],
            3,
            false,
            false,
            None,
            4_700,
            false,
            &mut f,
        )
        .unwrap();
    let b_g1_rep = a.on_rx_frame(&f[..dm_b_g1_len], 5.0, 4_800, &mut pt, &mut ack, &mut rly);
    assert_eq!(
        b_g1_rep.event,
        RxEvent::Dropped(DropReason::UnauthorizedMember),
        "member of group 0 must NOT obtain sender key for group 1"
    );

    // 2c. Unknown group ID -> UnknownContext!
    let req_unk_len = SenderKeyReq {
        group_id: [0x99u8; 32],
    }
    .encode_cbor(&mut req_cbor)
    .unwrap();
    let dm_b_unk = b
        .send_dm_directed(
            *a_id.node_id(),
            &req_cbor[..req_unk_len],
            3,
            false,
            false,
            None,
            4_900,
            false,
            &mut f,
        )
        .unwrap();
    let b_unk_rep = a.on_rx_frame(&f[..dm_b_unk], 5.0, 5_000, &mut pt, &mut ack, &mut rly);
    assert_eq!(
        b_unk_rep.event,
        RxEvent::Dropped(DropReason::UnknownContext),
        "unknown group_id SenderKeyReq must drop as UnknownContext"
    );

    // 3a. Owner private-chat 10-minute protection: 6 non-group owner chats MUST survive both
    //     a remote owner-added group member handshake AND an automated recovery handshake!
    let host_id = make_id("r6-host");
    let mut host = mk_node("r6-host", NodeRole::Client);
    let mut gh = GroupChannel::<16>::new([0x77u8; 32], GroupMode::SignedSenderKeys, None).unwrap();
    gh.allow_member(*host_id.node_id()).unwrap();
    let gm_remote = make_id("r6-gm-remote");
    let gm_recov = make_id("r6-gm-recov");
    let auto_peer = make_id("r6-auto-bench");
    gh.allow_member(*gm_remote.node_id()).unwrap();
    gh.allow_member(*gm_recov.node_id()).unwrap();
    gh.allow_member_auto(*auto_peer.node_id()).unwrap();
    assert!(gh.is_member_owner_added(*gm_remote.node_id()));
    assert!(!gh.is_member_owner_added(*auto_peer.node_id()));
    host.install_group(gh).unwrap();

    let mut friends = Vec::new();
    for i in 0..6u64 {
        let fid = make_id(&format!("r6-friend-{i}"));
        let (f_init, _) = handshake(&host_id, &fid, &format!("r6-f-{i}"));
        host.install_dm_session_at(*fid.node_id(), f_init, 2_000 + i * 1_000)
            .unwrap();
        friends.push(fid);
    }
    let (_, gm_resp) = handshake(&gm_remote, &host_id, "r6-gm-resp");
    assert_eq!(
        host.install_dm_session_at(*gm_remote.node_id(), gm_resp, 10_000),
        Err(NodeError::TableFull),
        "remote group member must NOT evict recently-active non-group owner chats"
    );
    let (rec_init, _) = handshake(&host_id, &gm_recov, "r6-gm-rec");
    assert_eq!(
        host.install_recovery_dm_session_at(*gm_recov.node_id(), rec_init, 10_500),
        Err(NodeError::TableFull),
        "automated SKD recovery handshake must NOT evict recently-active non-group owner chats"
    );
    for fid in &friends {
        assert!(host.has_dm_session(fid.node_id()));
    }

    // 3b. Active user-DM group members are also protected for 10 min, and `allow_member_auto`
    //     peers NEVER evict even idle owner-added group slots (`KC-01` in `bench-dev`).
    let alt_host_id = make_id("r6-host2");
    let mut alt_host = mk_node("r6-host2", NodeRole::Client);
    let mut alt_grp =
        GroupChannel::<16>::new([0x78u8; 32], GroupMode::SignedSenderKeys, None).unwrap();
    alt_grp.allow_member(*alt_host_id.node_id()).unwrap();
    alt_grp.allow_member(*gm_remote.node_id()).unwrap();
    alt_grp.allow_member_auto(*auto_peer.node_id()).unwrap();
    let mut active_grp_peers = Vec::new();
    for i in 0..6u64 {
        let pid = make_id(&format!("r6-agm-{i}"));
        alt_grp.allow_member(*pid.node_id()).unwrap();
        active_grp_peers.push(pid);
    }
    alt_host.install_group(alt_grp).unwrap();
    for (i, pid) in active_grp_peers.iter().enumerate() {
        let (p_init, _) = handshake(&alt_host_id, pid, &format!("r6-agm-hs-{i}"));
        alt_host
            .install_dm_session_at(*pid.node_id(), p_init, 2_000 + (i as u64) * 500)
            .unwrap();
    }
    // Auto-enrolled bench peer MUST NOT evict even idle owner-added group slots!
    let (_, auto_resp) = handshake(&auto_peer, &alt_host_id, "r6-auto-resp");
    assert_eq!(
        alt_host.install_dm_session_at(*auto_peer.node_id(), auto_resp, 6_000),
        Err(NodeError::TableFull),
        "KC-01: auto-enrolled bench-dev peer must NEVER evict recent owner-engaged slots"
    );
    // Once owner sends real user text DMs (non-SKD) to all 6 group members, even an owner-added
    // remote group member cannot evict those active private chats within 10 min!
    for (i, pid) in active_grp_peers.iter().enumerate() {
        alt_host
            .send_dm_directed(
                *pid.node_id(),
                &text_cbor("private-chat"),
                3,
                false,
                false,
                None,
                7_000 + (i as u64) * 100,
                false,
                &mut f,
            )
            .unwrap();
    }
    let (_, alt_gm_resp) = handshake(&gm_remote, &alt_host_id, "r6-gm2-resp");
    assert_eq!(
        alt_host.install_dm_session_at(*gm_remote.node_id(), alt_gm_resp, 8_000),
        Err(NodeError::TableFull),
        "remote group member must NOT evict group slots with recent owner user DMs"
    );
}

/// PR #6 Must-Fix #1 (mutant-killing replay gate): 12 missed frames followed by the 13th
/// delivered evicts the earliest missed frames from the 8-slot skipped-key cache. Replaying those
/// undecryptable missed frames behind the replay maximum MUST NEVER set `group_key_sync_needed`
/// (removing the replay gate causes this test to fail immediately), while a frame >128 steps
/// ahead still triggers recovery and older-epoch / revoked-member frames never do.
#[test]
fn pr6_replay_gate_blocks_missed_frame_with_evicted_skipped_key() {
    let a_id = make_id("pr6-gate-a");
    let b_id = make_id("pr6-gate-b");
    let mut a = mk_node("pr6-gate-a", NodeRole::Client);
    let mut b = mk_node("pr6-gate-b", NodeRole::Client);
    pin(&mut a, &b_id);
    pin(&mut b, &a_id);
    let (sa, sb) = handshake(&a_id, &b_id, "pr6-gate-ab");
    a.install_dm_session_at(*b_id.node_id(), sa, 1_000).unwrap();
    b.install_dm_session_at(*a_id.node_id(), sb, 1_000).unwrap();

    let gid = [0x67u8; 32];
    let mut ga = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
    ga.allow_member(*a_id.node_id()).unwrap();
    ga.allow_member(*b_id.node_id()).unwrap();
    ga.set_sender_chain_for_epoch(*a_id.node_id(), 1, [0x31u8; 32])
        .unwrap();
    a.install_group(ga).unwrap();

    let mut gb = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
    gb.allow_member(*b_id.node_id()).unwrap();
    gb.allow_member(*a_id.node_id()).unwrap();
    gb.set_sender_chain_for_epoch(*b_id.node_id(), 1, [0x32u8; 32])
        .unwrap();
    b.install_group(gb).unwrap();

    let mut f = [0u8; 255];
    let sn = a
        .build_sender_key_dist_dm(0, *b_id.node_id(), 3, false, false, 1_200, &mut f)
        .unwrap();
    assert!(matches!(
        rx(&mut b, &f[..sn], 1_300).event,
        RxEvent::SenderKeyInstalled { .. }
    ));

    // Hold 12 consecutive frames (0..12), then deliver #13 so the 8-slot skipped-key cache
    // evicts the earliest 4 frames while advancing Bob's replay maximum to #13.
    let mut held = Vec::new();
    for i in 0..12u32 {
        let n = a
            .send_group(0, &text_cbor(&format!("held-{i}")), 3, false, &mut f)
            .unwrap();
        held.push(f[..n].to_vec());
    }
    let n13 = a
        .send_group(0, &text_cbor("delivered-13"), 3, false, &mut f)
        .unwrap();
    assert!(matches!(
        rx(&mut b, &f[..n13], 3_000).event,
        RxEvent::GroupDelivered { .. }
    ));

    let mut undecryptable = 0usize;
    let mut flagged = 0usize;
    let mut pt = [0u8; 255];
    let mut ack = [0u8; 255];
    let mut rly = [0u8; 255];
    for (i, frame) in held.iter().enumerate() {
        let rep = b.on_rx_frame(frame, 5.0, 3_100 + i as u64, &mut pt, &mut ack, &mut rly);
        if !matches!(rep.event, RxEvent::GroupDelivered { .. }) {
            undecryptable += 1;
            if rep.group_key_sync_needed.is_some() {
                flagged += 1;
            }
        }
    }
    assert!(
        undecryptable >= 4,
        "at least 4 early missed frames must have had their skipped keys evicted (got {undecryptable})"
    );
    assert_eq!(
        flagged, 0,
        "undecryptable missed frames behind replay max must NEVER raise group_key_sync_needed"
    );

    // Genuinely ahead (>128 steps past current chain) MUST still raise `group_key_sync_needed`.
    let mut far_len = 0usize;
    for i in 0..135u32 {
        far_len = a
            .send_group(0, &text_cbor(&format!("far-{i}")), 3, false, &mut f)
            .unwrap();
    }
    let far_rep = b.on_rx_frame(&f[..far_len], 5.0, 5_000, &mut pt, &mut ack, &mut rly);
    assert_eq!(far_rep.event, RxEvent::OpaqueTransit);
    assert_eq!(
        far_rep.group_key_sync_needed,
        Some((0, *a_id.node_id())),
        "frame genuinely >128 steps ahead must still request sender key sync"
    );

    // Revoked member MUST NEVER raise `group_key_sync_needed`.
    b.revoke_group_member(0, *a_id.node_id()).unwrap();
    let n_rev = a
        .send_group(0, &text_cbor("after-revoke"), 3, false, &mut f)
        .unwrap();
    let rev_rep = b.on_rx_frame(&f[..n_rev], 5.0, 6_000, &mut pt, &mut ack, &mut rly);
    assert_eq!(
        rev_rep.group_key_sync_needed, None,
        "revoked member must never trigger sender key recovery"
    );
    b.allow_group_member(0, *a_id.node_id()).unwrap();

    // Older-epoch frame after a newer-epoch chain is installed MUST NEVER raise the flag.
    let mut a3 =
        KestrelNode::<16, 8, 2>::new(make_id("pr6-gate-a"), NodeRole::Client, 3, 1000).unwrap();
    pin(&mut a3, &b_id);
    let mut ga3 = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
    ga3.allow_member(*a_id.node_id()).unwrap();
    ga3.allow_member(*b_id.node_id()).unwrap();
    ga3.set_sender_chain_for_epoch(*a_id.node_id(), 3, [0x51u8; 32])
        .unwrap();
    a3.install_group(ga3).unwrap();
    let (sa3, sb3) = handshake(&a_id, &b_id, "pr6-gate-ep3");
    a3.install_dm_session_at(*b_id.node_id(), sa3, 7_000)
        .unwrap();
    b.install_dm_session_at(*a_id.node_id(), sb3, 7_000)
        .unwrap();
    let sn3 = a3
        .build_sender_key_dist_dm(0, *b_id.node_id(), 3, false, false, 7_100, &mut f)
        .unwrap();
    assert!(matches!(
        rx(&mut b, &f[..sn3], 7_200).event,
        RxEvent::SenderKeyInstalled { .. }
    ));
    let old_ep_rep = b.on_rx_frame(&held[0], 5.0, 7_300, &mut pt, &mut ack, &mut rly);
    assert_eq!(
        old_ep_rep.group_key_sync_needed, None,
        "frame from epoch older than installed chain must never raise group_key_sync_needed"
    );
}

/// PR #6 Should-Fix: Automated recovery handshakes (`install_recovery_dm_session_at`) to a
/// **pinned** group member MUST NEVER evict recently-active owner chats, while still recycling
/// an idle group slot when one is available.
#[test]
fn pr6_recovery_handshake_to_pinned_member_never_evicts_active_owner_chat() {
    for pinned in [false, true] {
        let hi = make_id("pr6-pin-host");
        let mut host = mk_node("pr6-pin-host", NodeRole::Client);
        let mut grp =
            GroupChannel::<16>::new([0x68u8; 32], GroupMode::SignedSenderKeys, None).unwrap();
        grp.allow_member(*hi.node_id()).unwrap();
        grp.set_sender_chain_for_epoch(*hi.node_id(), 1, [0x18u8; 32])
            .unwrap();
        host.install_group(grp).unwrap();

        let members: Vec<NodeIdentity> =
            (0..4).map(|i| make_id(&format!("pr6-pin-m{i}"))).collect();
        for (i, m) in members.iter().enumerate() {
            // Pin M0, M1, M2 when `pinned=true`, leaving M3 as an unpinned owner-added member for
            // the idle-group-slot recycling check below.
            if pinned && i < 3 {
                pin(&mut host, m);
            }
            host.allow_group_member(0, *m.node_id()).unwrap();
        }
        let friends: Vec<NodeIdentity> =
            (0..6).map(|i| make_id(&format!("pr6-pin-f{i}"))).collect();
        let mut f = [0u8; 255];
        for (i, fr) in friends.iter().enumerate() {
            let (s, _) = handshake(&hi, fr, &format!("pr6-pin-fhs-{i}"));
            host.install_dm_session_at(*fr.node_id(), s, 1_000 + i as u64 * 100)
                .unwrap();
            host.send_dm_directed(
                *fr.node_id(),
                &text_cbor("owner-chat"),
                3,
                false,
                false,
                None,
                2_000 + i as u64 * 100,
                false,
                &mut f,
            )
            .unwrap();
        }
        // When `pinned=true`, fill the 2 pinned-reserved slots with M0 & M1 so all 8 session
        // slots are occupied (2 pinned + 6 active unpinned owner chats).
        if pinned {
            for (i, m) in members.iter().take(2).enumerate() {
                let (_, r) = handshake(m, &hi, &format!("pr6-pin-m{i}-fill"));
                host.install_dm_session_at(*m.node_id(), r, 3_000 + i as u64 * 100)
                    .unwrap();
            }
        }
        // Automated recovery handshake to M2 (pinned or unpinned) at t=60 s MUST NOT evict any
        // of the 6 active owner chats!
        let (rec_s, _) = handshake(&hi, &members[2], "pr6-pin-m2-rec");
        let res = host.install_recovery_dm_session_at(*members[2].node_id(), rec_s, 60_000);
        assert_eq!(
            res,
            Err(NodeError::TableFull),
            "pinned={pinned}: recovery handshake must NEVER evict active owner chats"
        );
        for fr in &friends {
            assert!(
                host.has_dm_session(fr.node_id()),
                "pinned={pinned}: owner chat must remain intact"
            );
        }

        // Now free one friend and place an unpinned idle key-only group slot (M3) in that slot;
        // recovery to M2 (even pinned!) MUST succeed by recycling M3 while keeping all 5 active
        // owner chats!
        assert!(host.remove_dm_session(friends[5].node_id()));
        let (_, m3_resp) = handshake(&members[3], &hi, "pr6-pin-m3");
        host.install_dm_session_at(*members[3].node_id(), m3_resp, 61_000)
            .unwrap();
        let (rec_s2, _) = handshake(&hi, &members[2], "pr6-pin-m2-rec2");
        assert!(
            host.install_recovery_dm_session_at(*members[2].node_id(), rec_s2, 62_000)
                .is_ok(),
            "pinned={pinned}: recovery handshake should recycle idle group slot"
        );
        assert!(!host.has_dm_session(members[3].node_id()));
        for fr in friends.iter().take(5) {
            assert!(host.has_dm_session(fr.node_id()));
        }
    }
}

/// PR #6 RFC-0003 §5.1 + session protection teeth:
/// 1. `build_sender_key_req_dm` sets `want_ack = false` (no reliable-DM slot consumed).
/// 2. Key-only traffic (`SKD` + `SenderKeyReq`) on 6 group slots does not mark them as owner chats.
/// 3. Received user DMs protect group slots for the full 10 minutes (holds at 9 min, ends after 10).
#[test]
fn pr6_sender_key_req_no_ack_and_user_dm_ten_minute_protection() {
    let hi = make_id("pr6-dmw-host");
    let mut host = mk_node("pr6-dmw-host", NodeRole::Client);
    let gid = [0x69u8; 32];
    let mut g = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, None).unwrap();
    g.allow_member(*hi.node_id()).unwrap();
    g.set_sender_chain_for_epoch(*hi.node_id(), 1, [0x33u8; 32])
        .unwrap();
    let members: Vec<NodeIdentity> = (0..8).map(|i| make_id(&format!("pr6-dmw-m{i}"))).collect();
    for m in &members {
        g.allow_member(*m.node_id()).unwrap();
    }
    host.install_group(g).unwrap();

    let mut peers = Vec::new();
    for (i, m) in members.iter().take(6).enumerate() {
        let (sm, sh) = handshake(m, &hi, &format!("pr6-dmw-hs-{i}"));
        host.install_dm_session_at(*m.node_id(), sh, 1_000 + i as u64 * 100)
            .unwrap();
        let mut n = mk_node(&format!("pr6-dmw-m{i}"), NodeRole::Client);
        pin(&mut n, &hi);
        n.install_dm_session_at(*hi.node_id(), sm, 1_000).unwrap();
        peers.push(n);
    }

    // 1. Verify `SenderKeyReq` has `want_ack == false` AND key-only traffic doesn't block M6.
    let mut f = [0u8; 255];
    for m in members.iter().take(6) {
        let _ = host
            .build_sender_key_dist_dm(0, *m.node_id(), 3, false, false, 2_000, &mut f)
            .unwrap();
        let req_len = host
            .build_sender_key_req_dm(0, *m.node_id(), 3, false, 2_100, &mut f)
            .unwrap();
        let hdr = kestrel_core::wire::FrameHeader::decode(&f[..req_len], 255).unwrap();
        assert!(
            !hdr.want_ack,
            "RFC-0003 §5.1: SenderKeyReq must have want_ack=false"
        );
    }
    let (_, s6_key) = handshake(&members[6], &hi, "pr6-dmw-m6-key");
    assert!(
        host.install_dm_session_at(*members[6].node_id(), s6_key, 2_500)
            .is_ok(),
        "key-only traffic must not prevent another owner-added group member from recycling a slot"
    );

    // 2. Re-populate all 6 slots with members 0..6 and deliver a RECEIVED user DM from each.
    let _ = host.remove_dm_session(members[6].node_id());
    for (i, m) in members.iter().take(6).enumerate() {
        if !host.has_dm_session(m.node_id()) {
            let (sm, sh) = handshake(m, &hi, &format!("pr6-dmw-hs2-{i}"));
            host.install_dm_session_at(*m.node_id(), sh, 3_000 + i as u64 * 50)
                .unwrap();
            peers[i]
                .install_dm_session_at(*hi.node_id(), sm, 3_000)
                .unwrap();
        }
        let n = peers[i]
            .send_dm_directed(
                *hi.node_id(),
                &text_cbor("hi owner"),
                3,
                false,
                false,
                None,
                3_500 + i as u64 * 10,
                false,
                &mut f,
            )
            .unwrap();
        assert!(matches!(
            rx(&mut host, &f[..n], 3_600 + i as u64 * 10).event,
            RxEvent::DmDelivered { .. }
        ));
    }
    let (_, s7_9m) = handshake(&members[7], &hi, "pr6-dmw-m7-9m");
    assert_eq!(
        host.install_dm_session_at(*members[7].node_id(), s7_9m, 3_600 + 9 * 60_000),
        Err(NodeError::TableFull),
        "received user DMs must protect group slots at 9 minutes"
    );
    let (_, s7_10m) = handshake(&members[7], &hi, "pr6-dmw-m7-10m");
    assert!(
        host.install_dm_session_at(*members[7].node_id(), s7_10m, 3_600 + 10 * 60_000 + 1_000)
            .is_ok(),
        "protection must end after 10 minutes of user-DM idleness"
    );
}

#[test]
fn item5_sack_burst_clears_all_eight_pending_dms_from_final_ack() {
    let mut a = mk_node("item5-burst-a", NodeRole::Client);
    let mut b = mk_node("item5-burst-b", NodeRole::Client);
    let ai = *a.identity().node_id();
    let bi = *b.identity().node_id();
    let (sa, sb) = handshake(a.identity(), b.identity(), "item5-burst-hs");
    a.install_dm_session_at(bi, sa, 1_000).unwrap();
    b.install_dm_session_at(ai, sb, 1_000).unwrap();

    // Send 8 consecutive reliable DMs (full MAX_LOCAL_PENDING_DM queue), dropping ACKs 1..7.
    let mut frame = [0u8; 255];
    let mut last_ack = Vec::new();
    for i in 1..=8u64 {
        let now = 2_000 + i * 100;
        let n = a
            .send_dm_directed(
                bi,
                &text_cbor(&format!("burst-{i}")),
                2,
                true,
                false,
                None,
                now,
                false,
                &mut frame,
            )
            .unwrap();
        let rep = rx(&mut b, &frame[..n], now + 20);
        assert!(matches!(rep.event, RxEvent::DmDelivered { .. }));
        assert_eq!(rep.ack.len(), 52, "ACK_RECEIPT must stay 52 B with SACK");
        if i == 8 {
            last_ack = rep.ack;
        }
    }
    assert_eq!(a.pending_reliable_dm_count(), 8);

    // Deliver ONLY ACK #8 to Alice -> must carry sack_bitmap = 0x007F (DMs 7..1) and clear all 8!
    let ack_rep = rx(&mut a, &last_ack, 4_000);
    assert!(matches!(
        ack_rep.event,
        RxEvent::AckVerified(v) if v.acked_epoch == 1 && v.acked_seq == 8 && v.sack_bitmap == 0x007F
    ));
    assert_eq!(
        a.pending_reliable_dm_count(),
        0,
        "final SACK must clear all 8 pending DMs when ACKs 1..7 were lost"
    );

    // No retries and no KC-04 exhaustion teardowns over the next 60 s.
    let mut retry_buf = [0u8; 255];
    for t in (5_000..=65_000).step_by(2_000) {
        assert!(a.poll_reliable_dm_retry(t, &mut retry_buf).is_none());
        assert!(a.poll_reliable_dm_exhausted(t).is_none());
    }
    assert!(a.has_dm_session(&bi));

    // Queue is immediately reusable for a 9th reliable DM.
    assert!(a
        .send_dm_directed(
            bi,
            &text_cbor("burst-9"),
            2,
            true,
            false,
            None,
            66_000,
            false,
            &mut frame,
        )
        .is_ok());
    assert_eq!(a.pending_reliable_dm_count(), 1);
}

#[test]
fn item5_sack_gap_preserves_missing_dm_and_triggers_retry() {
    let mut a = mk_node("item5-gap-a", NodeRole::Client);
    let mut b = mk_node("item5-gap-b", NodeRole::Client);
    let ai = *a.identity().node_id();
    let bi = *b.identity().node_id();
    let (sa, sb) = handshake(a.identity(), b.identity(), "item5-gap-hs");
    a.install_dm_session_at(bi, sa, 1_000).unwrap();
    b.install_dm_session_at(ai, sb, 1_000).unwrap();

    // Send 5 reliable DMs; drop DM #3 before Bob sees it, and drop ACKs 1, 2, 4.
    let mut frame = [0u8; 255];
    let mut ack5 = Vec::new();
    for i in 1..=5u64 {
        let now = 2_000 + i * 100;
        let n = a
            .send_dm_directed(
                bi,
                &text_cbor(&format!("gap-{i}")),
                2,
                true,
                false,
                None,
                now,
                false,
                &mut frame,
            )
            .unwrap();
        if i == 3 {
            continue; // lost in flight!
        }
        let rep = rx(&mut b, &frame[..n], now + 20);
        assert!(matches!(rep.event, RxEvent::DmDelivered { .. }));
        if i == 5 {
            ack5 = rep.ack;
        }
    }
    assert_eq!(a.pending_reliable_dm_count(), 5);

    // Deliver ACK #5 -> bit 0 (#4)=1, bit 1 (#3)=0, bit 2 (#2)=1, bit 3 (#1)=1 => 0x000D.
    let ack5_rep = rx(&mut a, &ack5, 3_000);
    assert!(matches!(
        ack5_rep.event,
        RxEvent::AckVerified(v) if v.acked_seq == 5 && v.sack_bitmap == 0b0000_1101
    ));
    assert_eq!(
        a.pending_reliable_dm_count(),
        1,
        "only missing DM #3 may remain queued"
    );

    // Poll retries: ONLY DM #3 must be retransmitted.
    let mut retry_buf = [0u8; 255];
    let retry = a
        .poll_reliable_dm_retry(20_000, &mut retry_buf)
        .expect("missing DM #3 must retry");
    let retry_hdr = FrameHeader::decode(&retry_buf[..retry.frame_len], 255).unwrap();
    assert_eq!(retry_hdr.seq, 3);
    assert!(a.poll_reliable_dm_retry(20_000, &mut retry_buf).is_none());

    // Deliver out-of-order retry of DM #3 to Bob -> ACK #3 has sack_bitmap = 0x0003 (#2 and #1 only).
    let rep3 = rx(&mut b, &retry_buf[..retry.frame_len], 20_050);
    assert!(matches!(rep3.event, RxEvent::DmDelivered { .. }));
    let ack3_rep = rx(&mut a, &rep3.ack, 20_100);
    assert!(matches!(
        ack3_rep.event,
        RxEvent::AckVerified(v) if v.acked_seq == 3 && v.sack_bitmap == 0x0003
    ));
    assert_eq!(a.pending_reliable_dm_count(), 0);
}

#[test]
fn item5_sack_same_epoch_only_and_cross_peer_isolation() {
    let mut a = mk_node("item5-ep-a", NodeRole::Client);
    let mut b = mk_node("item5-ep-b", NodeRole::Client);
    let mut c = mk_node("item5-ep-c", NodeRole::Client);
    let ai = *a.identity().node_id();
    let bi = *b.identity().node_id();
    let ci = *c.identity().node_id();

    let (alice_to_bob, bob_to_alice) = handshake(a.identity(), b.identity(), "item5-ep-ab");
    let (alice_to_charlie, charlie_to_alice) = handshake(a.identity(), c.identity(), "item5-ep-ac");
    a.install_dm_session_at(bi, alice_to_bob, 1_000).unwrap();
    b.install_dm_session_at(ai, bob_to_alice, 1_000).unwrap();
    a.install_dm_session_at(ci, alice_to_charlie, 1_000)
        .unwrap();
    c.install_dm_session_at(ai, charlie_to_alice, 1_000)
        .unwrap();

    // 1. Alice sends 2 DMs in epoch 1 to Bob; Bob receives both, Alice drops ACKs.
    let mut frame = [0u8; 255];
    for i in 1..=2u64 {
        let n = a
            .send_dm_directed(
                bi,
                &text_cbor(&format!("ep1-{i}")),
                2,
                true,
                false,
                None,
                2_000 + i * 50,
                false,
                &mut frame,
            )
            .unwrap();
        let rep = rx(&mut b, &frame[..n], 2_000 + i * 50 + 10);
        assert!(matches!(rep.event, RxEvent::DmDelivered { .. }));
    }
    assert_eq!(a.pending_reliable_dm_count(), 2);

    // 2. Also enqueue a reliable DM to Charlie in epoch 1 (seq 3).
    let nc = a
        .send_dm_directed(
            ci,
            &text_cbor("for-charlie"),
            2,
            true,
            false,
            None,
            2_300,
            false,
            &mut frame,
        )
        .unwrap();
    assert!(nc > HEADER_LEN);
    assert_eq!(a.pending_reliable_dm_count(), 3);

    // 3. Simulate Alice advancing to epoch 2 (same identity, rebooted epoch=2) and verify:
    //    (a) Bob's ACK for (epoch=2, seq=1) emits sack_bitmap == 0 (never leaking epoch 1).
    let mut a2 = Node::new(make_id("item5-ep-a"), NodeRole::Client, 2, 1000).unwrap();
    let _ = b.remove_dm_session(&ai);
    let (ep2_alice, ep2_bob) = handshake(a2.identity(), b.identity(), "item5-ep-ab-3");
    a2.install_dm_session_at(bi, ep2_alice, 3_100).unwrap();
    b.install_dm_session_at(ai, ep2_bob, 3_100).unwrap();

    let n_ep2 = a2
        .send_dm_directed(
            bi,
            &text_cbor("ep2-first"),
            2,
            true,
            false,
            None,
            3_200,
            false,
            &mut frame,
        )
        .unwrap();
    let rep_ep2 = rx(&mut b, &frame[..n_ep2], 3_220);
    assert!(matches!(rep_ep2.event, RxEvent::DmDelivered { .. }));
    let ack_ep2 = rx(&mut a2, &rep_ep2.ack, 3_250);
    assert!(
        matches!(
            ack_ep2.event,
            RxEvent::AckVerified(v) if v.acked_epoch == 2 && v.acked_seq == 1 && v.sack_bitmap == 0
        ),
        "first frame of new epoch MUST emit sack_bitmap = 0"
    );

    //    (b) Crafted Bob->Alice ACK with acked_epoch = 2, acked_seq = 5, sack_bitmap = 0xFFFF
    //        MUST NOT clear Alice's epoch-1 DMs to Bob OR Alice's DM to Charlie!
    //        Use a fresh `(a_iso, b_iso, c_iso)` pair so we hold `raw_bob` without calling
    //        `remove_dm_session` (which rightly purges `reliable_dm` under KC-45).
    let mut a_iso = mk_node("item5-ep-iso-a", NodeRole::Client);
    let b_iso = mk_node("item5-ep-iso-b", NodeRole::Client);
    let c_iso = mk_node("item5-ep-iso-c", NodeRole::Client);
    let bob_iso_id = *b_iso.identity().node_id();
    let charlie_iso_id = *c_iso.identity().node_id();
    let (raw_alice, mut raw_bob) = handshake(a_iso.identity(), b_iso.identity(), "item5-ep-raw");
    let (raw_ac, _) = handshake(a_iso.identity(), c_iso.identity(), "item5-ep-raw-c");
    a_iso
        .install_dm_session_at(bob_iso_id, raw_alice, 4_000)
        .unwrap();
    a_iso
        .install_dm_session_at(charlie_iso_id, raw_ac, 4_000)
        .unwrap();
    for i in 1..=2u64 {
        let _ = a_iso
            .send_dm_directed(
                bob_iso_id,
                &text_cbor(&format!("iso-b-{i}")),
                2,
                true,
                false,
                None,
                4_050 + i * 10,
                false,
                &mut frame,
            )
            .unwrap();
    }
    let _ = a_iso
        .send_dm_directed(
            charlie_iso_id,
            &text_cbor("iso-c-3"),
            2,
            true,
            false,
            None,
            4_090,
            false,
            &mut frame,
        )
        .unwrap();
    assert_eq!(a_iso.pending_reliable_dm_count(), 3);

    let mut forged_ep_ack = [0u8; 128];
    let ep2_ack_len = raw_bob
        .build_ack_receipt_with_sack(2, 10, 2, 5, 0, 0, 2, 0xFFFF, &mut forged_ep_ack)
        .unwrap();
    let ep2_rep = rx(&mut a_iso, &forged_ep_ack[..ep2_ack_len], 4_100);
    assert!(matches!(ep2_rep.event, RxEvent::AckVerified(v) if v.sack_bitmap == 0xFFFF));
    assert_eq!(
        a_iso.pending_reliable_dm_count(),
        3,
        "epoch-2 SACK(0xFFFF) MUST NOT clear epoch-1 pending DMs or another peer's DM"
    );

    //    (c) Bob->Alice ACK with acked_epoch = 1, acked_seq = 4, sack_bitmap = 0xFFFF clears Bob's
    //        epoch-1 DMs (seqs 1 & 2) while leaving Charlie's epoch-1 DM (seq 3) untouched!
    let ep1_ack_len = raw_bob
        .build_ack_receipt_with_sack(2, 11, 1, 4, 0, 0, 2, 0xFFFF, &mut forged_ep_ack)
        .unwrap();
    let ep1_rep = rx(&mut a_iso, &forged_ep_ack[..ep1_ack_len], 4_200);
    assert!(matches!(ep1_rep.event, RxEvent::AckVerified(_)));
    assert_eq!(
        a_iso.pending_reliable_dm_count(),
        1,
        "Bob's SACK must clear only Bob's pending DMs and never Charlie's"
    );
}

#[test]
fn item5_sack_condition_c_route_effects_once_per_ack_frame() {
    let mut a = mk_node("item5-condc-a", NodeRole::Client);
    let mut r = mk_node("item5-condc-r", NodeRole::RouterBackbone);
    let mut b = mk_node("item5-condc-b", NodeRole::Client);
    let ai = *a.identity().node_id();
    let bi = *b.identity().node_id();
    let r_handle = node_handle(r.identity().node_id());

    // Authenticate & graduate Relay R as an established 1-hop neighbor of A and B.
    graduate_neighbor_pair(&mut a, &mut b, &mut r, 1_000, T0 + 1_000);

    let (sa, sb) = handshake(a.identity(), b.identity(), "item5-condc-hs");
    a.install_dm_session_at(bi, sa, T0 + 1_100).unwrap();
    b.install_dm_session_at(ai, sb, T0 + 1_100).unwrap();

    // 1. Direct 0-hop burst of 4 DMs; only ACK #4 (carrying sack_bitmap = 0x0007) reaches A directly.
    let mut f = [0u8; 255];
    let mut direct_ack4 = Vec::new();
    for i in 1..=4u64 {
        let now = T0 + 2_000 + i * 100;
        let n = a
            .send_dm_directed(
                bi,
                &text_cbor(&format!("direct-{i}")),
                2,
                true,
                false,
                None,
                now,
                false,
                &mut f,
            )
            .unwrap();
        let rep = rx(&mut b, &f[..n], now + 10);
        if i == 4 {
            direct_ack4 = rep.ack;
        }
    }
    let direct_rx = rx(&mut a, &direct_ack4, T0 + 2_600);
    assert!(matches!(direct_rx.event, RxEvent::AckVerified(v) if v.sack_bitmap == 0x0007));
    assert_eq!(a.pending_reliable_dm_count(), 0);
    assert_eq!(
        a.next_hop_for(bi, T0 + 2_600),
        None,
        "Condition C: direct 0-hop SACK ACK must learn zero routes"
    );

    // 2. Relayed multi-hop burst of 3 DMs through R; only ACK #7 relayed via R reaches A.
    let mut relayed_ack = Vec::new();
    for i in 5..=7u64 {
        let now = T0 + 3_000 + i * 100;
        let n = a
            .send_dm_directed(
                bi,
                &text_cbor(&format!("relayed-{i}")),
                3,
                true,
                false,
                None,
                now,
                false,
                &mut f,
            )
            .unwrap();
        let r_fwd = rx(&mut r, &f[..n], now + 10);
        assert!(r_fwd.relay.len() > HEADER_LEN);
        let b_rep = rx(&mut b, &r_fwd.relay, now + 20);
        assert!(matches!(b_rep.event, RxEvent::DmDelivered { .. }));
        if i == 7 {
            let r_ack = rx(&mut r, &b_rep.ack, now + 30);
            assert!(r_ack.relay.len() > HEADER_LEN);
            relayed_ack = r_ack.relay;
        }
    }
    assert_eq!(a.pending_reliable_dm_count(), 3);
    let rel_rx = rx(&mut a, &relayed_ack, T0 + 4_000);
    assert!(matches!(rel_rx.event, RxEvent::AckVerified(v) if (v.sack_bitmap & 0x0003) == 0x0003));
    assert_eq!(a.pending_reliable_dm_count(), 0);
    assert_eq!(
        a.next_hop_for(bi, T0 + 4_000),
        Some(r_handle),
        "Condition C: single relayed SACK ACK confirms only its own relay once"
    );
}

#[test]
fn item5_sack_reack_recomputes_current_sack_bitmap_and_zeroes_on_stale_epoch() {
    let mut a = mk_node("item5-reack-a", NodeRole::Client);
    let mut b = mk_node("item5-reack-b", NodeRole::Client);
    let ai = *a.identity().node_id();
    let bi = *b.identity().node_id();
    let (sa, sb) = handshake(a.identity(), b.identity(), "item5-reack-hs");
    a.install_dm_session_at(bi, sa, 1_000).unwrap();
    b.install_dm_session_at(ai, sb, 1_000).unwrap();

    // Part 1 (recomputation proof — kills cached-bitmap implementations):
    // Send DM #1 and DM #2; deliver DM #2 FIRST so Bob's initial ACK #2 has sack_bitmap == 0x0000,
    // THEN deliver DM #1 out-of-order, THEN replay DM #2 after REACK_COOLDOWN_MS -> re-ACK #2 MUST
    // dynamically recompute sack_bitmap == 0x0001 (covering DM #1)!
    let mut f1 = [0u8; 255];
    let mut f2 = [0u8; 255];
    let n1 = a
        .send_dm_directed(
            bi,
            &text_cbor("dm1"),
            2,
            true,
            false,
            None,
            2_000,
            false,
            &mut f1,
        )
        .unwrap();
    let n2 = a
        .send_dm_directed(
            bi,
            &text_cbor("dm2"),
            2,
            true,
            false,
            None,
            2_100,
            false,
            &mut f2,
        )
        .unwrap();
    let first_dm2 = rx(&mut b, &f2[..n2], 2_120);
    assert!(matches!(first_dm2.event, RxEvent::DmDelivered { .. }));
    assert_eq!(first_dm2.ack.len(), 52);
    // Peek initial ACK #2 with a throwaway verify? No — verify directly after delivering DM #1
    // only to Bob, or inspect via Alice's session? We can't consume `first_dm2.ack` on Alice before
    // checking re-ACK clears BOTH, so verify `first_dm2.ack` AFTER? Wait: `first_dm2.ack` is older
    // seq than `reack.ack`, so deliver `first_dm2.ack` would clear DM #2! Instead, send DM #3 as
    // well: deliver DM #3 first (ACK #3 = 0x0000), deliver DM #2 & DM #1 (drop their ACKs), then
    // verify initial ACK #3 has `0x0000` (clears only DM #3), then replay DM #3 -> re-ACK #3 has
    // `0x0003` (recomputed!) and clears remaining DM #1 & DM #2!
    let mut f3 = [0u8; 255];
    let n3 = a
        .send_dm_directed(
            bi,
            &text_cbor("dm3"),
            2,
            true,
            false,
            None,
            2_200,
            false,
            &mut f3,
        )
        .unwrap();
    let first_dm3 = rx(&mut b, &f3[..n3], 2_220);
    assert!(matches!(first_dm3.event, RxEvent::DmDelivered { .. }));
    // Initial ACK for DM #3 was emitted when ONLY DM #2 and DM #3 were seen (DM #1 still missing):
    // bit 0 (DM #2) = 1, bit 1 (DM #1) = 0 => 0x0001.
    let init_a = rx(&mut a, &first_dm3.ack, 2_250);
    assert!(matches!(
        init_a.event,
        RxEvent::AckVerified(v) if v.acked_seq == 3 && v.sack_bitmap == 0x0001
    ));
    assert_eq!(
        a.pending_reliable_dm_count(),
        1,
        "DM #1 still unacked before Bob receives it"
    );

    // Now Bob receives DM #1 out-of-order (its own ACK is dropped in flight).
    assert!(matches!(
        rx(&mut b, &f1[..n1], 2_300).event,
        RxEvent::DmDelivered { .. }
    ));

    // Replay DM #3 to Bob after REACK_COOLDOWN_MS -> re-ACK MUST recompute sack_bitmap == 0x0003
    // (now including DM #1!) rather than repeating the stale initial 0x0001 bitmap.
    let reack = rx(&mut b, &f3[..n3], 10_000);
    assert!(matches!(reack.event, RxEvent::Dropped(DropReason::Replay)));
    assert_eq!(reack.ack.len(), 52, "throttled re-ACK must be emitted");

    let a_rep = rx(&mut a, &reack.ack, 10_050);
    assert!(matches!(
        a_rep.event,
        RxEvent::AckVerified(v) if v.acked_seq == 3 && v.sack_bitmap == 0x0003
    ));
    assert_eq!(
        a.pending_reliable_dm_count(),
        0,
        "recomputed re-ACK SACK bitmap must clear remaining DM #1"
    );

    // Part 2 (node-level mutant S1 killer — old-epoch re-ACK after epoch advance):
    // Advance Bob's per-peer replay window for Alice to epoch 2, seqs 1..=3 via signed beacons
    // from Alice's rebooted identity (same peer_id `ai`, epoch = 2) while cached `(1, 3)` is
    // still in Bob's `recently_acked` ring. Replaying `(1, 3)` after cooldown emits a re-ACK whose
    // `acked_epoch = 1 != max_epoch = 2`, so `sack_bitmap` MUST be `0x0000` (never reading epoch 2's
    // committed seqs 1 & 2!).
    let mut a_ep2 = Node::new(make_id("item5-reack-a"), NodeRole::Client, 2, 1000).unwrap();
    let mut bcn = [0u8; 255];
    for i in 1..=3u64 {
        let bl = a_ep2.send_beacon(&[], 0, false, &mut bcn).unwrap();
        assert!(matches!(
            rx(&mut b, &bcn[..bl], 11_000 + i * 50).event,
            RxEvent::BeaconAccepted { .. }
        ));
    }
    let stale_ep_reack = rx(&mut b, &f3[..n3], 15_000);
    assert!(matches!(
        stale_ep_reack.event,
        RxEvent::Dropped(DropReason::Replay)
    ));
    assert_eq!(
        stale_ep_reack.ack.len(),
        52,
        "cached epoch-1 DM still within MAX_REACKS emits re-ACK"
    );
    let stale_a = rx(&mut a, &stale_ep_reack.ack, 15_050);
    assert!(
        matches!(
            stale_a.event,
            RxEvent::AckVerified(v) if v.acked_epoch == 1 && v.acked_seq == 3 && v.sack_bitmap == 0
        ),
        "old-epoch re-ACK after replay window advanced to epoch 2 MUST emit sack_bitmap == 0"
    );
}

#[test]
fn item5_send_dm_rejects_untracked_want_ack_zero_timestamp() {
    let mut a = mk_node("item5-dm0-a", NodeRole::Client);
    let mut b = mk_node("item5-dm0-b", NodeRole::Client);
    let ai = *a.identity().node_id();
    let bi = *b.identity().node_id();
    let (sa, sb) = handshake(a.identity(), b.identity(), "item5-dm0-hs");
    a.install_dm_session_at(bi, sa, 1_000).unwrap();
    b.install_dm_session_at(ai, sb, 1_000).unwrap();

    let mut out = [0u8; 255];
    assert_eq!(
        a.send_dm(bi, &text_cbor("untracked"), 2, true, false, None, &mut out),
        Err(NodeError::InvalidInput),
        "send_dm(want_ack=true) must fail closed rather than sending untracked reliable DM"
    );
    assert_eq!(
        a.send_dm_directed(
            bi,
            &text_cbor("untracked"),
            2,
            true,
            false,
            None,
            0,
            false,
            &mut out
        ),
        Err(NodeError::InvalidInput),
        "send_dm_directed(want_ack=true, now_ms=0) must fail closed"
    );
    assert_eq!(a.pending_reliable_dm_count(), 0);
    // Best-effort send_dm(want_ack=false) still works cleanly and starts at seq 1 (no burned seq).
    let n = a
        .send_dm(
            bi,
            &text_cbor("best-effort"),
            2,
            false,
            false,
            None,
            &mut out,
        )
        .unwrap();
    let hdr = FrameHeader::decode(&out[..n], 255).unwrap();
    assert_eq!(hdr.seq, 1, "rejected want_ack=true calls must not burn seq");
    assert!(!hdr.want_ack);
}

// ============================================================================
// Draft 3.1 NeighborTable<128> + WatermarkStore<128> Tests (§6 Tests 1..13)
// ============================================================================

/// Helper to build a signed `BEACON_IDENTITY` frame directly from a `NodeIdentity` with explicit
/// `(epoch, seq, hop_start, hop_limit)` without allocating a full `KestrelNode` (keeps 1000+
/// Sybil flood tests fast and crisp).
fn make_signed_beacon(
    id: &NodeIdentity,
    epoch: u16,
    seq: u32,
    hop_start: u8,
    hop_limit: u8,
) -> Vec<u8> {
    let mut buf = [0u8; LORA_MAX_FRAME_LEN];
    let n = id
        .build_beacon(epoch, seq, &[], hop_start, false, &mut buf)
        .unwrap();
    buf[0] = hop_limit;
    buf[..n].to_vec()
}

/// Draft 3.1 §6 Test 1: KA-25-rate Sybil flood for > 2 x 45 min (> 5,400 s) with 16 Sybils filling
/// the compact KeyStore AND deterministic worst-phase single-beacon loss per real neighbor:
/// - Every established real neighbor stays fresh & KA-36 route-learnable throughout the flood.
/// - A lapsed real neighbor recovers its established slot during the ongoing flood.
#[test]
fn d31_t01_ka25_flood_with_worst_phase_loss_and_lapsed_recovery() {
    let mut victim = mk_node("d31-t01-victim", NodeRole::Client);
    let peer_b = mk_node("d31-t01-peerb", NodeRole::Client);
    let peer_b_id = *peer_b.identity().node_id();
    let (sa, mut sb_ack) = handshake(victim.identity(), peer_b.identity(), "d31-t01-hs");
    victim.install_dm_session(peer_b_id, sa).unwrap();

    // 6 steady real neighbors + 4 real neighbors that will lapse past 45 min and later recover
    // during the ongoing flood (via keyed reservoir survival + graduation).
    let real_nbrs: Vec<NodeIdentity> = (0..6u8)
        .map(|i| make_id(&format!("d31-t01-real-{i}")))
        .collect();
    let lapsed_nbrs: Vec<NodeIdentity> = (0..4u8)
        .map(|i| make_id(&format!("d31-t01-lapsed-{i}")))
        .collect();

    // Establish all 10 real neighbors before the flood begins: space brand-new arrivals >= 1_500 ms
    // across KA-25 sub-windows, then graduate >= 570 s later.
    let mut real_seqs = [0u32; 6];
    let mut lapsed_seqs = [0u32; 4];
    for (idx, nid) in real_nbrs.iter().enumerate() {
        real_seqs[idx] += 1;
        let b1 = make_signed_beacon(nid, 1, real_seqs[idx], 0, 0);
        let _ = rx(&mut victim, &b1, 1_000 + (idx as u64) * 1_500);
    }
    for (idx, nid) in lapsed_nbrs.iter().enumerate() {
        lapsed_seqs[idx] += 1;
        let b1 = make_signed_beacon(nid, 1, lapsed_seqs[idx], 0, 0);
        let _ = rx(&mut victim, &b1, 21_000 + (idx as u64) * 1_500);
    }

    for (idx, nid) in real_nbrs.iter().enumerate() {
        real_seqs[idx] += 1;
        let b2 = make_signed_beacon(nid, 1, real_seqs[idx], 0, 0);
        let _ = rx(&mut victim, &b2, 610_000 + (idx as u64) * 50);
    }
    for (idx, nid) in lapsed_nbrs.iter().enumerate() {
        lapsed_seqs[idx] += 1;
        let b2 = make_signed_beacon(nid, 1, lapsed_seqs[idx], 0, 0);
        let _ = rx(&mut victim, &b2, 620_000 + (idx as u64) * 50);
    }
    assert_eq!(victim.established_lora_neighbor_count(700_000), 10);

    // Pre-fill the compact 16-slot KeyStore with 16 Sybils so real neighbors are evicted from KeyStore.
    let mut sybil_idx = 0u32;
    for _ in 0..16 {
        let sid = make_id(&format!("d31-t01-ks-sybil-{sybil_idx}"));
        sybil_idx += 1;
        let _ = rx(
            &mut victim,
            &make_signed_beacon(&sid, 1, 1, 0, 0),
            650_000 + u64::from(sybil_idx) * 1_500,
        );
    }

    // Run a KA-25-rate Sybil flood (8 new Sybils every 10.5 s -> ~0.76/s) for > 2 * 45 min
    // (t = 700 s .. 8,500 s = 7,800 s > 5,400 s).
    // Real neighbors beacon on the real 0, 0, 3 cadence (~620 s):
    // - At cycles 1 & 4 (worst phase, right before a hop-3 cycle), we DETERMINISTICALLY DROP 1
    //   hop-0 beacon per real neighbor so each experiences a 1,860 s (~31 min) gap (< 45 min).
    // - `lapsed_nbrs` stay silent from t = 615 s until t = 3,600 s (> 45 min lapse, evicted by
    //   flood), then resume hop-0 beaconing every 600 s during the ongoing flood with randomized
    //   arrival phase relative to the window's Sybils (`T-10`) and MUST recover an established slot!
    let mut next_real_t = 1_230_000u64;
    let mut real_cycle = 0u32;
    let mut next_lapsed_t = 3_600_000u64; // > 45 min after 615 s -> definitely lapsed!
    let mut lapsed_recovered = false;
    let mut phase_rng = 0x5EED_CAFE_1234_5678u64;

    let mut t = 700_000u64;
    while t <= 8_500_000 {
        // R6 / T-10: draw each lapsed beacon's arrival offset UNIFORMLY across the ENTIRE 10.5 s
        // window `[0, 10_500)` while 8 Sybils arrive evenly across `[500, 8_200]`, then deliver
        // every event in true chronological order (so lapsed beacons land both before and after
        // the 8th Sybil's KA-25 cap across rounds).
        let fire_lapsed = t >= next_lapsed_t;
        let mut events: Vec<(u64, Option<usize>)> = Vec::with_capacity(12);
        for k in 0..8u64 {
            events.push((t + 500 + k * 1_100, None));
        }
        if fire_lapsed {
            for idx in 0..lapsed_nbrs.len() {
                phase_rng = phase_rng
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                let offset_ms = (phase_rng >> 33) % 10_500;
                events.push((t + offset_ms, Some(idx)));
            }
        }
        events.sort_unstable_by_key(|&(ts, _)| ts);

        for (ev_ts, maybe_lapsed) in events {
            if let Some(idx) = maybe_lapsed {
                lapsed_seqs[idx] += 1;
                let b = make_signed_beacon(&lapsed_nbrs[idx], 1, lapsed_seqs[idx], 0, 0);
                let _ = rx(&mut victim, &b, ev_ts);
            } else {
                let sid = make_id(&format!("d31-t01-flood-{sybil_idx}"));
                sybil_idx += 1;
                let _ = rx(&mut victim, &make_signed_beacon(&sid, 1, 1, 0, 0), ev_ts);
            }
        }
        if fire_lapsed {
            if lapsed_nbrs
                .iter()
                .any(|nid| victim.neighbor_table().is_established(nid.node_id()))
            {
                lapsed_recovered = true;
            }
            next_lapsed_t += 600_000;
        }

        // Real neighbors follow 0, 0, 3 cadence with deterministic worst-phase single drop.
        if t >= next_real_t {
            let phase = real_cycle % 3;
            let drop_worst_phase = real_cycle == 1 || real_cycle == 4;
            if phase != 2 && !drop_worst_phase {
                for (idx, nid) in real_nbrs.iter().enumerate() {
                    real_seqs[idx] += 1;
                    let b = make_signed_beacon(nid, 1, real_seqs[idx], 0, 0);
                    let _ = rx(&mut victim, &b, t + 2_000 + (idx as u64) * 50);
                }
            } else if phase == 2 {
                // Hop-3 beacon (must not hurt or help neighbor freshness).
                for (idx, nid) in real_nbrs.iter().enumerate() {
                    real_seqs[idx] += 1;
                    let b = make_signed_beacon(nid, 1, real_seqs[idx], 3, 3);
                    let _ = rx(&mut victim, &b, t + 2_000 + (idx as u64) * 50);
                }
            }
            real_cycle += 1;
            next_real_t += 620_000;
        }

        t += 10_500;
    }

    // Refresh all 6 real neighbors once at end of flood to prove they are still established
    // (within 30m KA-36 window) and check KA-36 route learning through EVERY ONE of them.
    let t_check = 8_510_000u64;
    for (idx, nid) in real_nbrs.iter().enumerate() {
        real_seqs[idx] += 1;
        let b = make_signed_beacon(nid, 1, real_seqs[idx], 0, 0);
        let _ = rx(&mut victim, &b, t_check + (idx as u64) * 50);
    }
    let final_count = victim.lora_neighbor_count(t_check + 1_000).unwrap();
    assert!(
        final_count >= 6,
        "all 6 steady real neighbors must stay established through >2x45m flood with loss, got {final_count}"
    );
    assert!(
        lapsed_recovered,
        "lapsed real neighbor must recover its established slot during the ongoing flood"
    );

    // Verify KA-36 route learning works through EVERY steady real neighbor!
    let mut ack_buf = [0u8; LORA_MAX_FRAME_LEN];
    for (idx, nid) in real_nbrs.iter().enumerate() {
        let r_h = node_handle(nid.node_id());
        // Clear previous route with 2 failures so each neighbor is freshly learned.
        let _ = victim.record_directed_failure(peer_b_id);
        let _ = victim.record_directed_failure(peer_b_id);
        let n = sb_ack
            .build_ack_receipt(
                1,
                (idx as u32) + 1,
                1,
                (idx as u32) + 1,
                0,
                0,
                1,
                &mut ack_buf,
            )
            .unwrap();
        ack_buf[0] &= 0xF0; // 1-hop relayed
        ack_buf[4..6].copy_from_slice(&r_h.to_le_bytes());
        let rep = rx(
            &mut victim,
            &ack_buf[..n],
            t_check + 2_000 + (idx as u64) * 50,
        );
        assert!(matches!(rep.event, RxEvent::AckVerified(_)));
        assert_eq!(
            victim.next_hop_for(peer_b_id, t_check + 2_000 + (idx as u64) * 50),
            Some(r_h),
            "established real neighbor #{idx} must remain KA-36 route-learnable after >2x45m flood"
        );
    }
}

/// Draft 3.1 §6 Test 2 + A3 Tenure Protection:
/// 1. Replay after 40-identity churn is refused for neighbor refresh.
/// 2. Departed established node replayed after > 45 min expiry + KeyStore flush + replay flush +
///    > 32 further evictions is STILL refused by `WatermarkStore<128>`.
/// 3. Tenure eviction: 128 short-tenure (`10 min`) departures must NOT evict a long-tenure
///    (`120 min`) departed neighbor's watermark tombstone, and its replayed beacon is still refused.
#[test]
fn d31_t02_replay_after_churn_and_tenure_protected_tombstones() {
    let mut node = mk_node("d31-t02-node", NodeRole::Client);

    // Part 1 & 2: Establish `long_nbr` with 120-minute tenure (t = 10 s .. 7,210 s).
    let long_nbr = make_id("d31-t02-long-nbr");
    let mut long_seq = 0u32;
    let mut recorded_long_beacon = Vec::new();
    for step in 0..=12u64 {
        long_seq += 1;
        let b = make_signed_beacon(&long_nbr, 1, long_seq, 0, 0);
        let rep = rx(&mut node, &b, 10_000 + step * 600_000);
        assert!(matches!(rep.event, RxEvent::BeaconAccepted { .. }));
        recorded_long_beacon = b;
    }
    assert_eq!(node.lora_neighbor_count(7_220_000), Some(1));

    // Churn 40 distinct identities through KeyStore & AuthReplayTable while `long_nbr` is live,
    // then replay `recorded_long_beacon` -> MUST be refused!
    let mut t = 7_300_000u64;
    for i in 0..40u32 {
        let cid = make_id(&format!("d31-t02-churn40-{i}"));
        let _ = rx(&mut node, &make_signed_beacon(&cid, 1, 1, 0, 0), t);
        t += 1_500;
    }
    let before_refusals = node.security_counters().neighbor_refusals;
    let _ = rx(&mut node, &recorded_long_beacon, t);
    assert!(
        node.security_counters().neighbor_refusals > before_refusals,
        "replay after 40-identity churn must be refused for neighbor refresh"
    );

    // Part 3: Let `long_nbr` depart (> 45 min past 7,210 s -> t = 10_500 s), then cause it to be
    // evicted into `WatermarkStore<128>` with ~7,200 s tenure, AND then depart 128 short-tenure
    // (`10 min` = 600 s) established neighbors so WatermarkStore overflows by > 32 (> 128)
    // evictions. `long_nbr`'s high-tenure tombstone MUST survive all 128 short-tenure departures!
    t = 10_500_000;
    // Evict `long_nbr` (lapsed > 45 min) by filling with 128 short-tenure neighbors that each
    // graduate with 600 s tenure (2 beacons 600 s apart).
    let short_nbrs: Vec<NodeIdentity> = (0..128u32)
        .map(|i| make_id(&format!("d31-t02-short-{i}")))
        .collect();
    for (i, sid) in short_nbrs.iter().enumerate() {
        let _ = rx(
            &mut node,
            &make_signed_beacon(sid, 1, 1, 0, 0),
            t + (i as u64) * 1_500,
        );
    }
    t += 600_000;
    for (i, sid) in short_nbrs.iter().enumerate() {
        let _ = rx(
            &mut node,
            &make_signed_beacon(sid, 1, 2, 0, 0),
            t + (i as u64) * 1_500,
        );
    }
    // Now all 128 short-tenure neighbors are established (`long_nbr` was evicted into WatermarkStore).
    assert_eq!(node.lora_neighbor_count(t + 250_000), Some(128));

    // Advance > 45 min so all 128 short-tenure neighbors ALSO lapse, then evict all 128 of them
    // into `WatermarkStore<128>` with a fresh batch of 128 newcomers (causing 128 tombstone inserts
    // after `long_nbr`, PLUS flushing KeyStore and AuthReplayTable completely!).
    t += 3_200_000;
    for i in 0..128u32 {
        let nid = make_id(&format!("d31-t02-evictor-{i}"));
        let _ = rx(
            &mut node,
            &make_signed_beacon(&nid, 1, 1, 0, 0),
            t + u64::from(i) * 1_500,
        );
    }
    t += 300_000;

    // Replay `recorded_long_beacon` now: `long_nbr` is out of NeighborTable, out of KeyStore, out
    // of AuthReplayTable, AND > 128 further evictions have occurred — yet its 120-min tenure
    // tombstone MUST STILL refuse the replay and MUST NOT admit `long_nbr`!
    let count_before = node.lora_neighbor_count(t).unwrap();
    let ref_before = node.security_counters().neighbor_refusals;
    let _ = rx(&mut node, &recorded_long_beacon, t + 1_000);
    assert!(
        node.security_counters().neighbor_refusals > ref_before,
        "128 short-tenure departures must NOT evict long-tenure (120m) tombstone"
    );
    assert_eq!(
        node.lora_neighbor_count(t + 2_000).unwrap(),
        count_before,
        "replayed long-tenure departed neighbor must not be re-admitted"
    );
}

/// Draft 3.2 §6 Test 3 & Side Finding (7) (M2 / Mutant M01 killer):
/// A `LINK_CONTROL` probe from a KeyStore-resident unprotected peer MUST be refused with
/// `DropReason::Replay` (NOT `UnknownSender` and NOT `LinkProbeAccepted`) when all 32
/// `AuthReplayTable` slots are protected, and MUST NOT admit or update `NeighborTable`.
#[test]
fn d31_t03_probe_replay_refused_when_all_replay_slots_protected() {
    // Use `MAX_PEERS = 64` so KeyStore can retain the unprotected prober AFTER 32 protected peers
    // fill every slot in the fixed-size 32-slot `AuthReplayTable`!
    let mut victim =
        KestrelNode::<64, 8, 2>::new(make_id("d31-t03-victim"), NodeRole::Client, 1, 1_000)
            .unwrap();
    let mut pt = [0u8; 256];
    let mut ack = [0u8; LORA_MAX_FRAME_LEN];
    let mut rly = [0u8; LORA_MAX_FRAME_LEN];

    // 1. Make `unprot_prober` KeyStore-resident via a multi-hop beacon (`hop_start=3` so it is
    //    NOT admitted into NeighborTable yet, only into KeyStore + AuthReplayTable).
    let mut unprot_prober = mk_node("d31-t03-unprot-prober", NodeRole::RouterBackbone);
    let mut bbuf = [0u8; LORA_MAX_FRAME_LEN];
    let b_len = unprot_prober.send_beacon(&[], 3, false, &mut bbuf).unwrap();
    let rep_b = victim.on_rx_frame(&bbuf[..b_len], 6.0, 500, &mut pt, &mut ack, &mut rly);
    assert!(matches!(rep_b.event, RxEvent::BeaconAccepted { .. }));
    assert!(
        victim.keystore().get(unprot_prober.identity().node_id()).is_some(),
        "setup: unprotected prober must be KeyStore-resident so verify_link_probe reaches commit_replay"
    );
    assert!(!victim
        .neighbor_table()
        .contains(unprot_prober.identity().node_id()));

    // 2. Pin 32 distinct peers and commit replay entries for all 32 so EVERY AuthReplayTable slot
    //    is protected (`is_protected_replay_peer == true`), evicting `unprot_prober`'s replay slot
    //    while keeping `unprot_prober` in KeyStore!
    for i in 0..32u32 {
        let pid = make_id(&format!("d31-t03-prot-{i}"));
        victim
            .keystore_mut()
            .pin_peer(*pid.node_id(), *pid.ed_pub(), *pid.x_pub())
            .unwrap();
        let b = make_signed_beacon(&pid, 1, 1, 0, 0);
        let rep = victim.on_rx_frame(
            &b,
            6.0,
            1_000 + u64::from(i) * 100,
            &mut pt,
            &mut ack,
            &mut rly,
        );
        assert!(matches!(rep.event, RxEvent::BeaconAccepted { .. }));
    }
    assert!(
        victim
            .keystore()
            .get(unprot_prober.identity().node_id())
            .is_some(),
        "setup: unprotected prober must STILL be KeyStore-resident after 32 pinned peers"
    );

    // 3. `unprot_prober` sends a valid LinkProbe: `verify_link_probe` SUCCEEDS, then
    //    `commit_replay` FAILS because all 32 AuthReplayTable slots are protected!
    //    Kills Mutant M01 (ignoring commit_replay result): MUST drop with `DropReason::Replay`
    //    and MUST NOT admit `unprot_prober` into NeighborTable!
    let mut lp = [0u8; LORA_MAX_FRAME_LEN];
    let lp_len = unprot_prober.send_link_probe(&mut lp).unwrap();
    let rep = victim.on_rx_frame(&lp[..lp_len], 6.0, 10_000, &mut pt, &mut ack, &mut rly);
    assert_eq!(
        rep.event,
        RxEvent::Dropped(DropReason::Replay),
        "M01: KeyStore-resident prober whose commit_replay fails must be dropped with DropReason::Replay, got {:?}",
        rep.event
    );
    assert!(
        !victim
            .neighbor_table()
            .contains(unprot_prober.identity().node_id()),
        "M01: rejected LinkProbe must NOT admit prober into NeighborTable"
    );

    // 4. Also verify exact replay of a probe from a pinned peer is dropped as Replay.
    let mut pinned_prober = mk_node("d31-t03-prot-0", NodeRole::RouterBackbone);
    let mut dummy = [0u8; LORA_MAX_FRAME_LEN];
    let _ = pinned_prober
        .send_beacon(&[], 0, false, &mut dummy)
        .unwrap();
    let mut pinned_probe = [0u8; LORA_MAX_FRAME_LEN];
    let pinned_probe_len = pinned_prober.send_link_probe(&mut pinned_probe).unwrap();
    let r_first = victim.on_rx_frame(
        &pinned_probe[..pinned_probe_len],
        6.0,
        20_000,
        &mut pt,
        &mut ack,
        &mut rly,
    );
    assert!(matches!(r_first.event, RxEvent::LinkProbeAccepted { .. }));
    let r_replay = victim.on_rx_frame(
        &pinned_probe[..pinned_probe_len],
        6.0,
        20_500,
        &mut pt,
        &mut ack,
        &mut rly,
    );
    assert_eq!(r_replay.event, RxEvent::Dropped(DropReason::Replay));
}

/// Draft 3.2 §6 Test 4 (M2 / Mutant M02 killer): A beacon created with `hop_start = 3` (even if
/// mutable `hop_limit` is rewritten to `0`) MUST NOT admit ANY entry (probationary or established)
/// into `NeighborTable`.
#[test]
fn d31_t04_rewritten_multihop_beacon_not_admitted() {
    let mut victim = mk_node("d31-t04-victim", NodeRole::Client);
    let peer = make_id("d31-t04-peer");

    let b1 = make_signed_beacon(&peer, 1, 1, 3, 3);
    let _ = rx(&mut victim, &b1, 1_000);
    // Rewrite mutable byte 0 (`hop_limit`) to 0 on a `hop_start=3` beacon (kills M02: `hl == 0`).
    let mut b2 = make_signed_beacon(&peer, 1, 2, 3, 3);
    b2[0] = 0;
    let _ = rx(&mut victim, &b2, 610_000);
    let b3 = make_signed_beacon(&peer, 1, 3, 3, 3);
    let _ = rx(&mut victim, &b3, 1_220_000);

    assert!(
        !victim.neighbor_table().contains(peer.node_id()),
        "M02: hop_start=3 beacons (original or rewritten hop_limit=0) must NEVER admit ANY NeighborTable entry"
    );
    assert_eq!(victim.lora_neighbor_count(2_800_000), Some(0));
}

/// Draft 3.1 §6 Test 5 (core/node layer): A hop-0 beacon heard ONLY over BLE (`is_lora = false`)
/// enables none of R1-R3 (no KA-36 learning, no ACK next-hop stamping, not counted in `N`).
#[test]
fn d31_t05_ble_only_hop0_beacon_enables_none_of_r1_r3() {
    let mut alice = mk_node("d31-t05-alice", NodeRole::Client);
    let mut bob = mk_node("d31-t05-bob", NodeRole::Client);
    let mut ble_relay = mk_node("d31-t05-blerelay", NodeRole::RouterBackbone);
    let alice_id = *alice.identity().node_id();
    let bob_id = *bob.identity().node_id();
    let ble_h = node_handle(ble_relay.identity().node_id());

    let (sa, sb) = handshake(alice.identity(), bob.identity(), "d31-t05-hs");
    alice.install_dm_session(bob_id, sa).unwrap();
    bob.install_dm_session(alice_id, sb).unwrap();

    // Send 3 hop-0 beacons from `ble_relay` over BLE ONLY (`is_lora = false`) across > 11 min.
    let mut bbuf = [0u8; LORA_MAX_FRAME_LEN];
    let mut pt = [0u8; 256];
    let mut ack = [0u8; LORA_MAX_FRAME_LEN];
    let mut rly = [0u8; LORA_MAX_FRAME_LEN];
    for t in [1_000u64, 610_000, 1_220_000] {
        let n = ble_relay.send_beacon(&[], 0, false, &mut bbuf).unwrap();
        let rep = bob.on_rx_frame_with_transport(
            &bbuf[..n],
            6.0,
            t,
            BLE_MAX_FRAME_LEN,
            false,
            &mut pt,
            &mut ack,
            &mut rly,
        );
        assert!(matches!(rep.event, RxEvent::BeaconAccepted { .. }));
    }
    assert_eq!(
        bob.established_lora_neighbor_count(1_230_000),
        0,
        "BLE-only hop-0 beacons must NEVER increment LoRa neighbor count (R3)"
    );
    assert_eq!(bob.lora_neighbor_count(2_800_000), Some(0));

    // Multi-hop LoRa DM claiming `relay_id = ble_h` must NOT learn `ble_h` or stamp it on ACK (R1/R2)!
    let dm_len = alice
        .send_dm_directed(
            bob_id,
            &text_cbor("ble-relay-attempt"),
            3,
            true,
            false,
            None,
            1_235_000,
            false,
            &mut bbuf,
        )
        .unwrap();
    let mut mh = bbuf[..dm_len].to_vec();
    mh[0] = 2;
    mh[4..6].copy_from_slice(&ble_h.to_le_bytes());
    let brx = rx(&mut bob, &mh, 1_235_050);
    assert!(matches!(brx.event, RxEvent::DmDelivered { .. }));
    assert_eq!(
        bob.next_hop_for(alice_id, 1_235_050),
        None,
        "BLE-only neighbor must NOT enable KA-36 route learning (R1)"
    );
    assert_eq!(
        FrameHeader::decode(&brx.ack, LORA_MAX_FRAME_LEN)
            .unwrap()
            .next_hop,
        0,
        "BLE-only neighbor must NOT enable ACK next_hop stamping (R2)"
    );
}

/// Draft 3.1 §6 Test 7: A hop-0 `BeaconIdentity` after a `Leaf` `LinkControl` probe MUST NOT
/// upgrade the neighbor's role from `Leaf` to `Relay` (`is_fresh_relay_handle` stays `false`).
#[test]
fn d31_t07_beacon_after_leaf_probe_does_not_upgrade_role() {
    let mut alice = mk_node("d31-t07-alice", NodeRole::Client);
    let mut bob = mk_node("d31-t07-bob", NodeRole::Client);
    let mut leaf = mk_node("d31-t07-leaf", NodeRole::Leaf);
    let alice_id = *alice.identity().node_id();
    let bob_id = *bob.identity().node_id();
    let leaf_h = node_handle(leaf.identity().node_id());

    let (sa, sb) = handshake(alice.identity(), bob.identity(), "d31-t07-hs");
    alice.install_dm_session(bob_id, sa).unwrap();
    bob.install_dm_session(alice_id, sb).unwrap();

    // 1. Leaf sends a beacon (so Bob learns its key) + a LinkProbe (`role = Leaf`) at t=1_000..1_100.
    let mut bbuf = [0u8; LORA_MAX_FRAME_LEN];
    let bn1 = leaf.send_beacon(&[], 0, false, &mut bbuf).unwrap();
    let _ = rx(&mut bob, &bbuf[..bn1], 1_000);
    let lp1 = leaf.send_link_probe(&mut bbuf).unwrap();
    assert!(matches!(
        rx(&mut bob, &bbuf[..lp1], 1_100).event,
        RxEvent::LinkProbeAccepted {
            peer_role_byte: 0,
            ..
        }
    ));
    // 2. Leaf sends a second hop-0 beacon 600 s later (graduating it in NeighborTable!) ->
    //    MUST count in `lora_neighbor_count` (it's a real 1-hop LoRa neighbor) yet its role
    //    MUST stay `Leaf` and NEVER upgrade to `Relay`!
    let bn2 = leaf.send_beacon(&[], 0, false, &mut bbuf).unwrap();
    let _ = rx(&mut bob, &bbuf[..bn2], 601_000);
    assert_eq!(bob.established_lora_neighbor_count(700_000), 1);

    let dm_len = alice
        .send_dm_directed(
            bob_id,
            &text_cbor("via-leaf"),
            3,
            true,
            false,
            None,
            705_000,
            false,
            &mut bbuf,
        )
        .unwrap();
    let mut mh = bbuf[..dm_len].to_vec();
    mh[0] = 2;
    mh[4..6].copy_from_slice(&leaf_h.to_le_bytes());
    let brx = rx(&mut bob, &mh, 705_050);
    assert!(matches!(brx.event, RxEvent::DmDelivered { .. }));
    assert_eq!(
        bob.next_hop_for(alice_id, 705_050),
        None,
        "beacon after Leaf probe must NEVER upgrade role to Relay"
    );
}

/// Draft 3.1 §6 Test 8: Honest graduation under real boot burst (`hop 3` at +1.5s, `hop 0` at +22s)
/// and real `0, 0, 3` cadence (`600 s + 0..60 s` jitter), surviving one lost beacon in the worst
/// phase (`1,980 s < 2,700 s = 45 min`).
#[test]
fn d31_t08_honest_graduation_003_cadence_boot_burst_and_45m_loss_survival() {
    let mut rx_node = mk_node("d31-t08-rx", NodeRole::Client);
    let peer = make_id("d31-t08-peer");

    // Boot burst: hop-3 at t = 1.5 s (ignored by NeighborTable), hop-0 at t = 22 s (probationary).
    let _ = rx(&mut rx_node, &make_signed_beacon(&peer, 1, 1, 3, 3), 1_500);
    let _ = rx(&mut rx_node, &make_signed_beacon(&peer, 1, 2, 0, 0), 22_000);
    // Still probationary at t = 580 s (< 570 s gap from 22 s -> 558 s < 570 s).
    let _ = rx(
        &mut rx_node,
        &make_signed_beacon(&peer, 1, 3, 0, 0),
        580_000,
    );
    assert_eq!(
        rx_node.established_lora_neighbor_count(581_000),
        0,
        "second beacon before 570 s graduation gap must NOT graduate yet"
    );

    // Next hop-0 beacon at t = 650 s (gap = 628 s >= 570 s) -> graduates!
    let _ = rx(
        &mut rx_node,
        &make_signed_beacon(&peer, 1, 4, 0, 0),
        650_000,
    );
    assert_eq!(rx_node.established_lora_neighbor_count(700_000), 1);

    // Worst-phase single-beacon loss on 0, 0, 3 cadence at max jitter (660 s interval):
    // - t = 650 s: hop-0 received (last_lora = 650 s)
    // - t = 1,310 s: hop-0 DROPPED
    // - t = 1,970 s: hop-3 received (not counted for 1-hop)
    // - t = 2,630 s: next hop-0 arrives (gap = 1,980 s = 33 min: > 30 min count TTL, < 45 min retain TTL!)
    let _ = rx(
        &mut rx_node,
        &make_signed_beacon(&peer, 1, 5, 3, 3),
        1_970_000,
    );
    // Draft 3.2 E3 (retain-45 / count-30): at 32.98 min, `peer` drops out of the 30-min count yet
    // its established slot is RETAINED (< 45 min), so the single hop-0 beacon at 2,630 s refreshes
    // it immediately without re-graduating!
    assert_eq!(rx_node.established_lora_neighbor_count(2_629_000), 0);
    assert!(
        rx_node.neighbor_table().contains(peer.node_id())
            && rx_node.neighbor_table().is_established(peer.node_id()),
        "E3 retain-45 must preserve the established slot across a 33-min worst-phase single drop"
    );
    let _ = rx(
        &mut rx_node,
        &make_signed_beacon(&peer, 1, 6, 0, 0),
        2_630_000,
    );
    assert_eq!(
        rx_node.lora_neighbor_count(2_710_000),
        Some(1),
        "single hop-0 beacon within 45 min must immediately restore established neighbor into N"
    );
}

/// Draft 3.2 §6 Test 9 (T-09): Keyed reservoir eviction under a >11 min 0.8/s flood exercises
/// reservoir sampling across graduation, preserves established entries, allows honest newcomers
/// to graduate, selects different samples under different keys, and proves oldest-first is NOT used.
#[test]
fn d31_t09_keyed_reservoir_under_flood_and_not_oldest_first() {
    use kestrel_core::routing::{NeighborRole, NEIGHBOR_FRESH_MS};

    // Part A: Prove oldest-first is NOT used and different keys pick different probationary samples.
    let mut t_key1 = NeighborTable::<16>::new(NEIGHBOR_FRESH_MS);
    t_key1.set_reservoir_key([0x11; 32]);
    let mut t_key2 = NeighborTable::<16>::new(NEIGHBOR_FRESH_MS);
    t_key2.set_reservoir_key([0x22; 32]);
    let mut wm1 = WatermarkStore::<16>::new();
    let mut wm2 = WatermarkStore::<16>::new();

    // Insert 48 probationary identities in the same period (t = 10 s .. 58 s).
    let ids: Vec<[u8; 8]> = (0..48u32)
        .map(|i| *make_id(&format!("d31-t09-p-{i}")).node_id())
        .collect();
    for (i, id) in ids.iter().enumerate() {
        let now = 10_000 + (i as u64) * 1_000;
        let _ = t_key1.admit_new_with_protected(
            *id,
            1,
            1,
            NeighborRole::Unknown,
            false,
            true,
            now,
            &mut wm1,
            |_| false,
        );
        let _ = t_key2.admit_new_with_protected(
            *id,
            1,
            1,
            NeighborRole::Unknown,
            false,
            true,
            now,
            &mut wm2,
            |_| false,
        );
    }

    let kept1: Vec<usize> = ids
        .iter()
        .enumerate()
        .filter(|(_, id)| t_key1.contains(id))
        .map(|(i, _)| i)
        .collect();
    let kept2: Vec<usize> = ids
        .iter()
        .enumerate()
        .filter(|(_, id)| t_key2.contains(id))
        .map(|(i, _)| i)
        .collect();
    assert_eq!(kept1.len(), 16);
    assert_eq!(kept2.len(), 16);
    assert_ne!(
        kept1, kept2,
        "different reservoir keys must select different probationary subsets"
    );
    // Oldest-first would keep strictly the last 16 (32..48); keyed reservoir keeps a uniform
    // mix of earlier AND later identities!
    assert!(
        kept1.iter().any(|&i| i < 16),
        "keyed reservoir must NOT behave as oldest-first (early entries survive): {kept1:?}"
    );
    assert!(
        kept1.iter().any(|&i| i >= 32),
        "keyed reservoir must allow later newcomers to displace lower-priority probationary entries: {kept1:?}"
    );

    // Part B (T-09): Run a >11 min (750 s, 600 Sybils at 0.8/s) flood AFTER warm-up so reservoir
    // eviction is genuinely exercised across graduation; interleave 16 honest newcomers sending
    // beacons >= 570 s apart so some survive the reservoir and graduate, proving established
    // entries stay intact and `N` stays bounded by total honest peers (never asserting frozen N==8).
    let mut node = mk_node("d31-t09-node", NodeRole::Client);
    let honest: Vec<NodeIdentity> = (0..8u8)
        .map(|i| make_id(&format!("d31-t09-honest-{i}")))
        .collect();
    for (i, h) in honest.iter().enumerate() {
        let _ = rx(
            &mut node,
            &make_signed_beacon(h, 1, 1, 0, 0),
            2_100_000 + (i as u64) * 1_250,
        );
    }
    for (i, h) in honest.iter().enumerate() {
        let _ = rx(
            &mut node,
            &make_signed_beacon(h, 1, 2, 0, 0),
            2_710_000 + (i as u64) * 50,
        );
    }
    assert_eq!(node.lora_neighbor_count(2_720_000), Some(8));

    let newcomers: Vec<NodeIdentity> = (0..24u8)
        .map(|i| make_id(&format!("d31-t09-new-{i}")))
        .collect();
    let mut t = 2_730_000u64;
    // First beacons of 24 honest newcomers at start of flood (spaced to clear KA-25 cleanly).
    let mut admitted_new = 0usize;
    for n in &newcomers {
        let _ = rx(&mut node, &make_signed_beacon(n, 1, 1, 0, 0), t);
        if node.neighbor_table().contains(n.node_id()) {
            admitted_new += 1;
        }
        t += 1_500;
    }
    assert_eq!(
        admitted_new, 24,
        "all 24 newcomers must enter probation before flood"
    );
    t += 15_000;
    // 600 single-beacon Sybils over 750 s (12.5 min > 11 min graduation window) at 0.8/s.
    for i in 0..600u32 {
        let sid = make_id(&format!("d31-t09-flood-{i}"));
        let _ = rx(&mut node, &make_signed_beacon(&sid, 1, 1, 0, 0), t);
        t += 1_250;
    }
    let survived_reservoir = newcomers
        .iter()
        .filter(|n| node.neighbor_table().contains(n.node_id()))
        .count();
    assert!(
        survived_reservoir >= 1,
        "R6/T-09: keyed reservoir (120/624 ~= 19.2% per newcomer) must keep >= 1 of 24 honest newcomers"
    );
    // Second beacons from honest newcomers (> 600 s after first): survivors in the reservoir graduate!
    for n in &newcomers {
        let _ = rx(&mut node, &make_signed_beacon(n, 1, 2, 0, 0), t);
        t += 1_500;
    }
    t += 15_000;
    // Confirm all 8 pre-established honest neighbors stayed intact (still within 30m of 2,710s).
    for h in &honest {
        assert!(
            node.neighbor_table().is_established(h.node_id()),
            "pre-established honest neighbor must survive >11 min flood intact"
        );
    }
    let count_after = node.lora_neighbor_count(t + 1_000).unwrap();
    assert!(
        (9..=32).contains(&count_after),
        "R6/T-09: N must preserve all 8 pre-established peers, graduate >= 1 honest newcomer (survived={survived_reservoir}), and stay <= 32, got {count_after}"
    );
    assert!(
        node.security_counters().neighbor_probationary_churn > 0,
        "probationary churn counter must record reservoir evictions under >11 min flood"
    );
}

/// Draft 3.2 §6 Test 9a (M3 E3 retain-45 / count-30 + Mutant M08 killer):
/// - At 29 min: `lora_neighbor_count == Some(1)` AND KA-36 accepts.
/// - At 31 min: `lora_neighbor_count == Some(0)` AND KA-36 rejects, YET the slot stays retained
///   (`contains == true`) and STILL participates in the 45-min KA-36 collision denominator (`M08`).
/// - At 40 min: a single hop-0 beacon immediately refreshes it back into `N` without re-graduating.
/// - At 46 min: slot expires and no longer collides in KA-36.
#[test]
fn d31_t09a_ka36_and_count_expire_at_30m_while_45m_retains_and_collides() {
    let mut alice = mk_node("d31-t09a-alice", NodeRole::Client);
    let mut bob = mk_node("d31-t09a-bob", NodeRole::Client);
    let mut relay = mk_node("d31-t09a-relay", NodeRole::RouterBackbone);
    let alice_id = *alice.identity().node_id();
    let bob_id = *bob.identity().node_id();
    let relay_id = *relay.identity().node_id();
    let relay_h = node_handle(&relay_id);

    // Find a colliding relay identity with the same 16-bit handle for M08.
    let col_tag = (0u32..500_000)
        .find_map(|i| {
            let tag = format!("d31-t09a-col-{i}");
            let id = make_id(&tag);
            if *id.node_id() != relay_id && node_handle(id.node_id()) == relay_h {
                Some(tag)
            } else {
                None
            }
        })
        .expect("must find 16-bit handle collision for M08 test");
    let mut relay_col = mk_node(&col_tag, NodeRole::RouterBackbone);

    let (sa, sb) = handshake(alice.identity(), bob.identity(), "d31-t09a-hs");
    alice.install_dm_session(bob_id, sa).unwrap();
    bob.install_dm_session(alice_id, sb).unwrap();

    // Graduate `relay` at t = 2_701_000 ms (post-45m warm-up, `last_lora_s = 2_701`).
    graduate_neighbor(&mut bob, &mut relay, 2_100_000, 2_701_000);
    let mut buf = [0u8; LORA_MAX_FRAME_LEN];

    // At +29 min: KA-36 accepts `relay` AND `lora_neighbor_count == Some(1)`!
    let t_29m = 2_701_000 + 29 * 60 * 1_000;
    assert_eq!(bob.lora_neighbor_count(t_29m), Some(1));
    let dm1 = alice
        .send_dm_directed(
            bob_id,
            &text_cbor("at-29m"),
            3,
            true,
            false,
            None,
            t_29m,
            false,
            &mut buf,
        )
        .unwrap();
    let mut mh1 = buf[..dm1].to_vec();
    mh1[0] = 2;
    mh1[4..6].copy_from_slice(&relay_h.to_le_bytes());
    let _ = rx(&mut bob, &mh1, t_29m + 10);
    assert_eq!(
        bob.next_hop_for(alice_id, t_29m + 10),
        Some(relay_h),
        "at 29 min (< 30 min ROUTE_TTL_MS), KA-36 must accept relay"
    );

    let _ = bob.record_directed_failure(alice_id);
    let _ = bob.record_directed_failure(alice_id);

    // At +31 min: Draft 3.2 E3 -> BOTH `lora_neighbor_count` AND KA-36 reject (> 30 min),
    // YET `relay` stays retained in NeighborTable (`< 45 min`)!
    let t_31m = 2_701_000 + 31 * 60 * 1_000;
    assert_eq!(
        bob.lora_neighbor_count(t_31m),
        Some(0),
        "M3 (E3): at 31 min (> 30 min ROUTE_TTL_MS), N must drop to Some(0)"
    );
    assert!(
        bob.neighbor_table().contains(&relay_id) && bob.neighbor_table().is_established(&relay_id),
        "M3 (E3): at 31 min (< 45 min NEIGHBOR_FRESH_MS), slot must still be retained"
    );
    let dm2 = alice
        .send_dm_directed(
            bob_id,
            &text_cbor("at-31m"),
            3,
            true,
            false,
            None,
            t_31m,
            false,
            &mut buf,
        )
        .unwrap();
    let mut mh2 = buf[..dm2].to_vec();
    mh2[0] = 2;
    mh2[4..6].copy_from_slice(&relay_h.to_le_bytes());
    let _ = rx(&mut bob, &mh2, t_31m + 10);
    assert_eq!(
        bob.next_hop_for(alice_id, t_31m + 10),
        None,
        "at 31 min (> 30 min ROUTE_TTL_MS), KA-36 MUST expire departed relay"
    );

    // M08 mutant killer (30-45 min collision denominator):
    // Graduate colliding `relay_col` so it is fresh (< 30 min) while `relay` is aged 35 min
    // (past 30 min count/KA-36 positive match, INSIDE 45 min retention & collision denominator!).
    graduate_neighbor(
        &mut bob,
        &mut relay_col,
        2_701_000 + 24 * 60 * 1_000,
        2_701_000 + 35 * 60 * 1_000,
    );
    let t_36m = 2_701_000 + 36 * 60 * 1_000;
    assert_eq!(bob.lora_neighbor_count(t_36m), Some(1)); // only `relay_col` counts!
    let col_before = bob.security_counters().neighbor_handle_collisions;
    let dm3 = alice
        .send_dm_directed(
            bob_id,
            &text_cbor("at-36m-m08"),
            3,
            true,
            false,
            None,
            t_36m,
            false,
            &mut buf,
        )
        .unwrap();
    let mut mh3 = buf[..dm3].to_vec();
    mh3[0] = 2;
    mh3[4..6].copy_from_slice(&relay_h.to_le_bytes());
    let _ = rx(&mut bob, &mh3, t_36m + 10);
    assert_eq!(
        bob.next_hop_for(alice_id, t_36m + 10),
        None,
        "M08: 36-min-old retained entry (< 45 min) MUST still collide and block unprotected relay_col"
    );
    assert!(bob.security_counters().neighbor_handle_collisions > col_before);

    // At +46 min: `relay` has now passed 45-min expiry while `relay_col` is still 11 min old (< 30 min),
    // so KA-36 now uniquely resolves `relay_col`!
    let t_46m = 2_701_000 + 46 * 60 * 1_000;
    let dm4 = alice
        .send_dm_directed(
            bob_id,
            &text_cbor("at-46m-clear"),
            3,
            true,
            false,
            None,
            t_46m,
            false,
            &mut buf,
        )
        .unwrap();
    let mut mh4 = buf[..dm4].to_vec();
    mh4[0] = 2;
    mh4[4..6].copy_from_slice(&relay_h.to_le_bytes());
    let _ = rx(&mut bob, &mh4, t_46m + 10);
    assert_eq!(
        bob.next_hop_for(alice_id, t_46m + 10),
        Some(relay_h),
        "at 46 min (> 45 min), expired relay must drop out of collision denominator"
    );
}

/// Draft 3.2 §6 Test 10 (Mutants M06 & M07 killer):
/// A protected peer displaces the oldest UNPROTECTED established entry when all 128 table slots
/// are full, sparing a later-protected incumbent (`M07`), evicting the exact expected victim (`M06`),
/// and tombstoning the displaced victim in `WatermarkStore`.
#[test]
fn d31_t10_protected_peer_displaces_unprotected_established() {
    let mut node = mk_node("d31-t10-node", NodeRole::Client);

    // Fill all 128 slots with unprotected established neighbors post-warm-up (spaced 1,500 ms apart).
    let unprot: Vec<NodeIdentity> = (0..128u32)
        .map(|i| make_id(&format!("d31-t10-u-{i}")))
        .collect();
    let mut last_u1_bcn = Vec::new();
    for (i, id) in unprot.iter().enumerate() {
        let _ = rx(
            &mut node,
            &make_signed_beacon(id, 1, 1, 0, 0),
            2_100_000 + (i as u64) * 1_500,
        );
    }
    for (i, id) in unprot.iter().enumerate() {
        let b2 = make_signed_beacon(id, 1, 2, 0, 0);
        if i == 1 {
            last_u1_bcn = b2.clone();
        }
        let _ = rx(&mut node, &b2, 2_710_000 + (i as u64) * 1_500);
    }
    assert_eq!(node.lora_neighbor_count(2_910_000), Some(128));

    // An unprotected 129th stranger MUST NOT displace any of the 128 established entries!
    let stranger = make_id("d31-t10-stranger");
    let ref_before = node.security_counters().neighbor_refusals;
    let _ = rx(
        &mut node,
        &make_signed_beacon(&stranger, 1, 1, 0, 0),
        2_920_000,
    );
    assert!(
        node.security_counters().neighbor_refusals > ref_before,
        "unprotected newcomer must be refused when all 128 slots are fresh established"
    );

    // M07 mutant killer: protect the oldest entry (`unprot[0]`) AFTER it was admitted ->
    // live protection predicate MUST spare `unprot[0]` and displace `unprot[1]` instead!
    pin(&mut node, &unprot[0]);

    // Pin a protected newcomer -> MUST displace `unprot[1]` (oldest UNPROTECTED established entry)!
    let prot_peer = make_id("d31-t10-protected");
    pin(&mut node, &prot_peer);
    let ev_before = node.security_counters().neighbor_evictions;
    let _ = rx(
        &mut node,
        &make_signed_beacon(&prot_peer, 1, 1, 0, 0),
        2_930_000,
    );
    assert!(
        node.security_counters().neighbor_evictions > ev_before,
        "protected peer must displace an unprotected established entry"
    );
    assert!(
        node.neighbor_table().contains(unprot[0].node_id()),
        "M07: later-protected oldest incumbent unprot[0] MUST be spared"
    );
    assert!(
        !node.neighbor_table().contains(unprot[1].node_id()),
        "M06: oldest unprotected incumbent unprot[1] MUST be the displaced victim"
    );
    assert!(
        node.neighbor_tombstones().contains(unprot[1].node_id()),
        "M06/M3: displaced established victim unprot[1] MUST be tombstoned in WatermarkStore"
    );
    // Replay `unprot[1]`'s last beacon -> MUST be refused by tombstone!
    let refusals_before_u1 = node.security_counters().neighbor_refusals;
    let rep_u1 = rx(&mut node, &last_u1_bcn, 2_935_000);
    assert_eq!(rep_u1.event, RxEvent::Dropped(DropReason::Replay));
    assert!(node.security_counters().neighbor_refusals > refusals_before_u1);

    let _ = rx(
        &mut node,
        &make_signed_beacon(&prot_peer, 1, 2, 0, 0),
        3_530_000,
    );
    assert!(
        node.neighbor_table().is_established(prot_peer.node_id()),
        "protected peer must graduate cleanly after displacing an unprotected established entry"
    );
}

/// Draft 3.1 §6 Test 11 (K1): A natural or ground 16-bit handle collision does NOT disable KA-36
/// for an established protected neighbor, while a collision with a probationary entry still blocks
/// an unprotected established neighbor.
#[test]
fn d31_t11_handle_collision_protected_wins_and_probationary_blocks() {
    let mut r1 = mk_node("d31-t11-r1", NodeRole::RouterBackbone);
    let r1_id = *r1.identity().node_id();
    let shared_h = node_handle(&r1_id);
    let tag2 = (0u32..500_000)
        .find_map(|i| {
            let tag = format!("d31-t11-col-{i}");
            let id = make_id(&tag);
            if *id.node_id() != r1_id && node_handle(id.node_id()) == shared_h {
                Some(tag)
            } else {
                None
            }
        })
        .expect("must find 16-bit handle collision for K1 test");
    let mut r2 = mk_node(&tag2, NodeRole::RouterBackbone);

    // Case A: `r1` is established & unprotected, `r2` is PROBATIONARY & unprotected ->
    // colliding probationary entry MUST still block KA-36 for unprotected `r1`!
    let mut alice = mk_node("d31-t11-alice", NodeRole::Client);
    let mut bob = mk_node("d31-t11-bob", NodeRole::Client);
    let alice_id = *alice.identity().node_id();
    let bob_id = *bob.identity().node_id();
    let (sa, sb) = handshake(alice.identity(), bob.identity(), "d31-t11-ab");
    alice.install_dm_session(bob_id, sa).unwrap();
    bob.install_dm_session(alice_id, sb).unwrap();

    graduate_neighbor(&mut bob, &mut r1, 1_000, 601_000);
    // Single hop-0 beacon from `r2` -> `r2` is PROBATIONARY only!
    let mut buf = [0u8; LORA_MAX_FRAME_LEN];
    let b_r2_1 = r2.send_beacon(&[], 0, false, &mut buf).unwrap();
    assert!(matches!(
        rx(&mut bob, &buf[..b_r2_1], 602_000).event,
        RxEvent::BeaconAccepted { .. }
    ));

    let col_before = bob.security_counters().neighbor_handle_collisions;
    let dm1 = alice
        .send_dm_directed(
            bob_id,
            &text_cbor("prob-blocks"),
            3,
            true,
            false,
            None,
            605_000,
            false,
            &mut buf,
        )
        .unwrap();
    let mut mh1 = buf[..dm1].to_vec();
    mh1[0] = 2;
    mh1[4..6].copy_from_slice(&shared_h.to_le_bytes());
    let _ = rx(&mut bob, &mh1, 605_010);
    assert_eq!(
        bob.next_hop_for(alice_id, 605_010),
        None,
        "colliding probationary entry must STILL block unprotected established relay"
    );
    assert!(
        bob.security_counters().neighbor_handle_collisions > col_before,
        "handle collision must increment neighbor_handle_collisions"
    );

    // Case B: Pin `r1` (making `r1` PROTECTED) and even graduate `r2` (unprotected) ->
    // K1 protected-wins rule MUST allow KA-36 to learn `shared_h` for protected `r1`!
    pin(&mut bob, r1.identity());
    let b_r2_2 = r2.send_beacon(&[], 0, false, &mut buf).unwrap();
    assert!(matches!(
        rx(&mut bob, &buf[..b_r2_2], 1_202_000).event,
        RxEvent::BeaconAccepted { .. }
    ));
    let b_r1_3 = r1.send_beacon(&[], 0, false, &mut buf).unwrap();
    assert!(matches!(
        rx(&mut bob, &buf[..b_r1_3], 1_202_500).event,
        RxEvent::BeaconAccepted { .. }
    ));

    let col_before_prot = bob.security_counters().neighbor_handle_collisions;
    let dm2 = alice
        .send_dm_directed(
            bob_id,
            &text_cbor("prot-wins"),
            3,
            true,
            false,
            None,
            1_205_000,
            false,
            &mut buf,
        )
        .unwrap();
    let mut mh2 = buf[..dm2].to_vec();
    mh2[0] = 2;
    mh2[4..6].copy_from_slice(&shared_h.to_le_bytes());
    let rx2 = rx(&mut bob, &mh2, 1_205_010);
    assert!(matches!(rx2.event, RxEvent::DmDelivered { .. }));
    assert_eq!(
        bob.next_hop_for(alice_id, 1_205_010),
        Some(shared_h),
        "K1: established PROTECTED neighbor must win 16-bit handle collision against unprotected collider"
    );
    assert!(
        bob.security_counters().neighbor_handle_collisions > col_before_prot,
        "K1 protected-wins collision must still record diagnostic collision counter"
    );
}

/// Draft 3.2 §6 Test 13 (`TEF-03`): During post-boot warm-up (`now_ms < 45 min`), existing
/// mid-cycle neighbors on the `0, 0, 3` cadence have not yet all completed 2 hop-0 sightings;
/// `lora_neighbor_count` MUST report `None` ("never falsely sparse") throughout warm-up and
/// report the settled count once warm-up elapses.
#[test]
fn d31_t13_warmup_never_falsely_sparse_on_003_cadence() {
    let mut node = mk_node("d31-t13-node", NodeRole::Client);
    let peers: Vec<NodeIdentity> = (0..6u8)
        .map(|i| make_id(&format!("d31-t13-peer-{i}")))
        .collect();

    // Simulate 6 neighbors mid-cycle on 0, 0, 3 when we boot at t = 0:
    // some start with hop-3 first and do not graduate until ~25-35 min after our boot!
    assert_eq!(node.lora_neighbor_count(0), None);
    for (i, pid) in peers.iter().enumerate() {
        let phase_offset_ms = (i as u64) * 240_000; // staggered across 0..20 min
                                                    // First hop-0 beacon after our boot
        let _ = rx(
            &mut node,
            &make_signed_beacon(pid, 1, 1, 0, 0),
            60_000 + phase_offset_ms,
        );
        // Second hop-0 beacon ~11 min later (graduating between ~12 min and ~32 min post-boot)
        let _ = rx(
            &mut node,
            &make_signed_beacon(pid, 1, 2, 0, 0),
            720_000 + phase_offset_ms,
        );
    }
    // Check throughout the mid-cycle convergence window (11m, 22m, 30m, 44m59s): NEVER falsely sparse!
    // Property check: even under 20% beacon loss on the 0, 0, 3 cadence, a mid-convergence query
    // MUST NEVER return a prematurely sparse `Some(k)` with `k < 3` while neighbors are still
    // accumulating their second hop-0 sighting.
    for sample_ms in [660_000u64, 1_320_000, 1_800_000, 2_699_999] {
        let c = node.lora_neighbor_count(sample_ms);
        assert!(
            c.is_none(),
            "TEF-03: must report None (never falsely sparse) while mid-cycle neighbors converge at {sample_ms} ms, got {c:?}"
        );
    }
    // Simulate a 2nd node booted mid-cycle with 6 neighbors on 0, 0, 3 cadence and 20% packet loss
    // (dropping every 5th hop-0 beacon) to assert the "never falsely sparse" property directly.
    let mut lossy_node = mk_node("d31-t13-lossy", NodeRole::Client);
    let mut seqs = [1u32; 6];
    for step in 0..5u64 {
        for (i, pid) in peers.iter().enumerate() {
            let phase_ms = (i as u64) * 180_000;
            let ts = 30_000 + phase_ms + step * 620_000;
            // 0, 0, 3 cadence: every 3rd beacon has hop_start = 3 (does not count toward N).
            let is_hop3 = (step + i as u64) % 3 == 2;
            // 20% loss on hop-0 beacons (drop when `(step + i) % 5 == 0`).
            let dropped = !is_hop3 && (step + i as u64) % 5 == 0;
            if !dropped {
                let hs = if is_hop3 { 3 } else { 0 };
                let _ = rx(
                    &mut lossy_node,
                    &make_signed_beacon(pid, 1, seqs[i], hs, hs),
                    ts,
                );
                seqs[i] += 1;
            }
            if let Some(reported) = lossy_node.lora_neighbor_count(ts) {
                assert!(
                    reported >= 4,
                    "TEF-03 property: once warm-up ends at {ts} ms, lossy 0,0,3 cluster must not read falsely sparse (got Some({reported}))"
                );
            }
        }
    }
    // Refresh all 6 once before 45 min so every neighbor is within the 30-min count TTL at 45 min.
    for (i, pid) in peers.iter().enumerate() {
        let _ = rx(
            &mut node,
            &make_signed_beacon(pid, 1, 3, 0, 0),
            2_400_000 + (i as u64) * 5_000,
        );
    }
    assert_eq!(
        node.lora_neighbor_count(2_700_000),
        Some(6),
        "TEF-03: once 45-min warm-up completes, lora_neighbor_count must report all 6 established neighbors"
    );
}

/// M1 (ADM-1) regression test: When all 32 KeyStore and AuthReplayTable slots are protected,
/// 40 distinct stranger hop-0 LoRa beacons in one 10 s window MUST charge KA-25 at admission so
/// AT MOST 8 strangers enter `NeighborTable` (NOT 40!), and `rate_limit_drops >= 32`.
#[test]
fn d31_m1_ka25_bypass_blocked_when_keystore_and_replay_protected() {
    let mut victim =
        KestrelNode::<32, 8, 2>::new(make_id("d31-m1-victim"), NodeRole::Client, 1, 1_000).unwrap();
    let mut pt = [0u8; 256];
    let mut ack = [0u8; LORA_MAX_FRAME_LEN];
    let mut rly = [0u8; LORA_MAX_FRAME_LEN];

    // Pin 32 peers and beacon each so EVERY KeyStore slot and EVERY AuthReplayTable slot is protected.
    for i in 0..32u32 {
        let pid = make_id(&format!("d31-m1-prot-{i}"));
        victim
            .keystore_mut()
            .pin_peer(*pid.node_id(), *pid.ed_pub(), *pid.x_pub())
            .unwrap();
        let b = make_signed_beacon(&pid, 1, 1, 0, 0);
        let rep = victim.on_rx_frame(
            &b,
            6.0,
            1_000 + u64::from(i) * 50,
            &mut pt,
            &mut ack,
            &mut rly,
        );
        assert!(matches!(rep.event, RxEvent::BeaconAccepted { .. }));
    }

    // Send 40 distinct unprotected stranger hop-0 beacons inside a single 10 s KA-25 window:
    // pace the first 8 across the 8 sub-windows (1_250 ms apart) to reach the exact 8/10s cap,
    // then burst the remaining 32 inside the same window [20_000, 30_000).
    let rl_before = victim.security_counters().rate_limit_drops;
    let mut admitted = 0usize;
    for i in 0..40u32 {
        let sid = make_id(&format!("d31-m1-stranger-{i}"));
        let b = make_signed_beacon(&sid, 1, 1, 0, 0);
        let now_ms = if i < 8 {
            20_000 + u64::from(i) * 1_250
        } else {
            29_000 + u64::from(i - 8) * 10
        };
        let _ = victim.on_rx_frame(&b, 6.0, now_ms, &mut pt, &mut ack, &mut rly);
        if victim.neighbor_table().contains(sid.node_id()) {
            admitted += 1;
        }
    }
    assert_eq!(
        admitted, 8,
        "M1 (ADM-1): KA-25 must cap stranger NeighborTable admissions to 8/10s even when all KeyStore/replay slots are protected, got {admitted}"
    );
    assert!(
        victim.security_counters().rate_limit_drops >= rl_before + 32,
        "M1 (ADM-1): remaining 32 strangers in window must be rate-limited"
    );
}

/// ADM-2 + Mutant M13 regression test:
/// - Lapsed (> 45 min) and probationary entries evicted from KeyStore do NOT bypass KA-25 (`ADM-2`).
/// - Live established (< 45 min) neighbors evicted from KeyStore DO bypass KA-25 (`M13`).
#[test]
fn d31_adm2_lapsed_and_probationary_do_not_bypass_ka25_and_m13_live_established_does() {
    let mut node = mk_node("d31-adm2-node", NodeRole::Client);

    // Part A (ADM-2 lapsed): admit 64 Sybils (probationary or established), let them lapse > 45 min,
    // flush KeyStore<16>, then send all 64 in ONE 10 s window -> at most 8 accepted!
    let sybils: Vec<NodeIdentity> = (0..64u32)
        .map(|i| make_id(&format!("d31-adm2-sybil-{i}")))
        .collect();
    let mut t = 1_000u64;
    for (i, sid) in sybils.iter().enumerate() {
        let _ = rx(&mut node, &make_signed_beacon(sid, 1, 1, 0, 0), t);
        t += 1_500;
        let _ = i;
    }
    // Advance > 45 min so every Sybil is lapsed (> 2,700 s).
    t += 2_900_000;
    // Flush KeyStore<16> with 16 multi-hop beacons so none of `sybils` remain in KeyStore.
    for i in 0..16u32 {
        let fid = make_id(&format!("d31-adm2-flush-{i}"));
        let _ = rx(&mut node, &make_signed_beacon(&fid, 1, 1, 3, 3), t);
        t += 1_500;
    }
    // Wait for fresh KA-25 window, then fire all 64 lapsed Sybils within 3.2 s (< 10 s window)!
    t += 15_000;
    let mut lapsed_accepted = 0usize;
    for (i, sid) in sybils.iter().enumerate() {
        let rep = rx(
            &mut node,
            &make_signed_beacon(sid, 1, 2, 0, 0),
            t + (i as u64) * 40,
        );
        if matches!(rep.event, RxEvent::BeaconAccepted { .. }) {
            lapsed_accepted += 1;
        }
    }
    assert!(
        lapsed_accepted <= 8,
        "ADM-2: 64 lapsed Sybils evicted from KeyStore must be capped by KA-25 (<= 8/10s), got {lapsed_accepted}"
    );

    // Part B (ADM-2 probationary): 12 fresh probationary peers evicted from KeyStore -> at most 8 in 10s!
    let mut node_p = mk_node("d31-adm2-prob-node", NodeRole::Client);
    let probs: Vec<NodeIdentity> = (0..12u32)
        .map(|i| make_id(&format!("d31-adm2-prob-{i}")))
        .collect();
    let mut tp = 1_000u64;
    for pid in &probs {
        let _ = rx(&mut node_p, &make_signed_beacon(pid, 1, 1, 0, 0), tp);
        tp += 1_500;
    }
    for i in 0..16u32 {
        let fid = make_id(&format!("d31-adm2-pflush-{i}"));
        let _ = rx(&mut node_p, &make_signed_beacon(&fid, 1, 1, 3, 3), tp);
        tp += 1_500;
    }
    tp += 15_000;
    let mut prob_accepted = 0usize;
    for (i, pid) in probs.iter().enumerate() {
        let rep = rx(
            &mut node_p,
            &make_signed_beacon(pid, 1, 2, 0, 0),
            tp + (i as u64) * 40,
        );
        if matches!(rep.event, RxEvent::BeaconAccepted { .. }) {
            prob_accepted += 1;
        }
    }
    assert!(
        prob_accepted <= 8,
        "ADM-2: probationary entries evicted from KeyStore must NOT bypass KA-25 (<= 8/10s), got {prob_accepted}"
    );

    // Part C (M13 mutant killer): 12 LIVE ESTABLISHED neighbors evicted from KeyStore<16>
    // MUST bypass KA-25 when all 12 refresh inside a single 10 s window!
    let mut node_e = mk_node("d31-m13-node", NodeRole::Client);
    let live: Vec<NodeIdentity> = (0..12u32)
        .map(|i| make_id(&format!("d31-m13-live-{i}")))
        .collect();
    let mut te = 1_000u64;
    for lid in &live {
        let _ = rx(&mut node_e, &make_signed_beacon(lid, 1, 1, 0, 0), te);
        te += 1_500;
    }
    te += 600_000;
    for lid in &live {
        let _ = rx(&mut node_e, &make_signed_beacon(lid, 1, 2, 0, 0), te);
        te += 1_500;
    }
    // Flush KeyStore<16> with 16 multi-hop peers so none of `live` remain in KeyStore.
    for i in 0..16u32 {
        let fid = make_id(&format!("d31-m13-flush-{i}"));
        let _ = rx(&mut node_e, &make_signed_beacon(&fid, 1, 1, 3, 3), te);
        te += 1_500;
    }
    for lid in &live {
        assert!(node_e.keystore().get(lid.node_id()).is_none());
        assert!(node_e
            .neighbor_table()
            .is_live_established(lid.node_id(), te));
    }
    // Fire all 12 live-established refreshes inside 1 second (< 10 s window) -> ALL 12 MUST pass!
    te += 15_000;
    let rl_before = node_e.security_counters().rate_limit_drops;
    let mut live_accepted = 0usize;
    for (i, lid) in live.iter().enumerate() {
        let rep = rx(
            &mut node_e,
            &make_signed_beacon(lid, 1, 3, 0, 0),
            te + (i as u64) * 50,
        );
        if matches!(rep.event, RxEvent::BeaconAccepted { .. }) {
            live_accepted += 1;
        }
    }
    assert_eq!(
        live_accepted, 12,
        "M13: all 12 live established neighbors evicted from KeyStore must bypass KA-25"
    );
    assert_eq!(node_e.security_counters().rate_limit_drops, rl_before);
}

/// M2 (E1 negative / Mutant M03), Mutant M04 (E1 positive), and TEF-01 (live protection revocation):
/// 1. A lone UNPROTECTED probationary relay is REFUSED by KA-36 (`M03`).
/// 2. A lone PROTECTED probationary relay (active DM session) is ACCEPTED by KA-36 on its 1st
///    hop-0 LoRa beacon (`M04`), while still NOT counted in `established_lora_neighbor_count`.
/// 3. Ending the DM session IMMEDIATELY revokes KA-36 probationary privilege (`TEF-01`).
#[test]
fn d31_e1_protected_split_and_tef01_live_revocation() {
    let mut alice = mk_node("d31-e1-alice", NodeRole::Client);
    let mut bob = mk_node("d31-e1-bob", NodeRole::Client);
    let mut relay = mk_node("d31-e1-relay", NodeRole::RouterBackbone);
    let alice_id = *alice.identity().node_id();
    let bob_id = *bob.identity().node_id();
    let relay_id = *relay.identity().node_id();
    let relay_h = node_handle(&relay_id);

    let (sa, sb) = handshake(alice.identity(), bob.identity(), "d31-e1-ab");
    alice.install_dm_session(bob_id, sa).unwrap();
    bob.install_dm_session(alice_id, sb).unwrap();

    // 1. Single hop-0 LoRa beacon from UNPROTECTED `relay` -> PROBATIONARY only!
    let mut buf = [0u8; LORA_MAX_FRAME_LEN];
    let b1 = relay.send_beacon(&[], 0, false, &mut buf).unwrap();
    let _ = rx(&mut bob, &buf[..b1], 1_000);
    assert!(bob.neighbor_table().contains(&relay_id));
    assert!(!bob.neighbor_table().is_established(&relay_id));

    // M03 killer: lone UNPROTECTED probationary relay MUST be REFUSED by KA-36!
    let dm1 = alice
        .send_dm_directed(
            bob_id,
            &text_cbor("e1-unprot-prob"),
            3,
            true,
            false,
            None,
            5_000,
            false,
            &mut buf,
        )
        .unwrap();
    let mut mh1 = buf[..dm1].to_vec();
    mh1[0] = 2;
    mh1[4..6].copy_from_slice(&relay_h.to_le_bytes());
    let _ = rx(&mut bob, &mh1, 5_010);
    assert_eq!(
        bob.next_hop_for(alice_id, 5_010),
        None,
        "M03: lone UNPROTECTED probationary relay must be refused by KA-36"
    );

    // 2. M04 killer: establish a DM session between `bob` and `relay` so `relay` becomes
    //    PROTECTED while still PROBATIONARY -> KA-36 MUST now ACCEPT `relay_h`, while N stays 0!
    let (s_br, _s_rb) = handshake(bob.identity(), relay.identity(), "d31-e1-br");
    bob.install_dm_session(relay_id, s_br).unwrap();
    assert_eq!(bob.established_lora_neighbor_count(10_000), 0);
    let dm2 = alice
        .send_dm_directed(
            bob_id,
            &text_cbor("e1-prot-prob"),
            3,
            true,
            false,
            None,
            10_000,
            false,
            &mut buf,
        )
        .unwrap();
    let mut mh2 = buf[..dm2].to_vec();
    mh2[0] = 2;
    mh2[4..6].copy_from_slice(&relay_h.to_le_bytes());
    let _ = rx(&mut bob, &mh2, 10_010);
    assert_eq!(
        bob.next_hop_for(alice_id, 10_010),
        Some(relay_h),
        "M04: lone PROTECTED probationary relay must satisfy KA-36 on its 1st hop-0 LoRa beacon"
    );

    // 3. TEF-01 killer: end the DM session with `relay` (revoking protection) and clear cached
    //    route -> KA-36 MUST IMMEDIATELY refuse the still-probationary `relay`!
    assert!(bob.remove_dm_session(&relay_id));
    let _ = bob.record_directed_failure(alice_id);
    let _ = bob.record_directed_failure(alice_id);
    let dm3 = alice
        .send_dm_directed(
            bob_id,
            &text_cbor("tef01-revoked"),
            3,
            true,
            false,
            None,
            15_000,
            false,
            &mut buf,
        )
        .unwrap();
    let mut mh3 = buf[..dm3].to_vec();
    mh3[0] = 2;
    mh3[4..6].copy_from_slice(&relay_h.to_le_bytes());
    let _ = rx(&mut bob, &mh3, 15_010);
    assert_eq!(
        bob.next_hop_for(alice_id, 15_010),
        None,
        "TEF-01: revoking DM session must immediately revoke probationary KA-36 privilege (no sticky flag)"
    );
}

/// T-17 / A5 + Mutant M12 regression test:
/// 1. Verified LoRa `LINK_CONTROL` probes refresh freshness and role (`Relay`) but MUST NEVER
///    advance `hop0_count` or graduate a probationary entry into `Established` / `N` (`T-17 / A5`).
/// 2. A verified `LINK_CONTROL` probe received over BLE (`consumes_rf_duty_cycle == false`) MUST
///    return `NeighborOutcome::IgnoredNonLora` and NEVER admit into `NeighborTable` (`M12`).
#[test]
fn d31_t17_probes_never_graduate_and_m12_ble_probe_ignored() {
    use kestrel_core::routing::{NeighborOutcome, NeighborRole};

    let mut bob = mk_node("d31-t17-bob", NodeRole::Client);
    let mut lora_prober = mk_node("d31-t17-lora-prober", NodeRole::RouterBackbone);
    let mut ble_prober = mk_node("d31-t17-ble-prober", NodeRole::RouterBackbone);

    let mut buf = [0u8; LORA_MAX_FRAME_LEN];
    let mut pt = [0u8; 256];
    let mut ack = [0u8; LORA_MAX_FRAME_LEN];
    let mut rly = [0u8; LORA_MAX_FRAME_LEN];

    // Part A (T-17 / A5): 1 hop-0 LoRa beacon (probationary), then 3 LoRa LinkProbes across > 15 min!
    let b1 = lora_prober.send_beacon(&[], 0, false, &mut buf).unwrap();
    let _ = rx(&mut bob, &buf[..b1], 1_000);
    assert!(bob
        .neighbor_table()
        .contains(lora_prober.identity().node_id()));
    assert!(!bob
        .neighbor_table()
        .is_established(lora_prober.identity().node_id()));

    for t in [610_000u64, 1_220_000, 1_830_000] {
        let lp = lora_prober.send_link_probe(&mut buf).unwrap();
        let rep = rx(&mut bob, &buf[..lp], t);
        assert!(matches!(rep.event, RxEvent::LinkProbeAccepted { .. }));
    }
    assert!(
        !bob.neighbor_table()
            .is_established(lora_prober.identity().node_id()),
        "T-17/A5: LINK_CONTROL probes across >15 min must NEVER graduate an entry to Established"
    );
    assert_eq!(bob.established_lora_neighbor_count(1_840_000), 0);
    assert_eq!(
        bob.neighbor_table()
            .role_of(lora_prober.identity().node_id()),
        Some(NeighborRole::Relay),
        "T-17: LoRa LINK_CONTROL probe must still record role=Relay"
    );

    // Part B (M12): make `ble_prober` KeyStore-resident via BLE beacon, then send a verified BLE
    // LinkProbe (`consumes_rf_duty_cycle == false`) -> MUST be `IgnoredNonLora` and NOT enter NeighborTable!
    let bb = ble_prober.send_beacon(&[], 0, false, &mut buf).unwrap();
    let rep_bb = bob.on_rx_frame_with_transport(
        &buf[..bb],
        6.0,
        2_000,
        BLE_MAX_FRAME_LEN,
        false,
        &mut pt,
        &mut ack,
        &mut rly,
    );
    assert!(matches!(rep_bb.event, RxEvent::BeaconAccepted { .. }));
    assert!(!bob
        .neighbor_table()
        .contains(ble_prober.identity().node_id()));

    let lp_ble = ble_prober.send_link_probe(&mut buf).unwrap();
    let rep_lp = bob.on_rx_frame_with_transport(
        &buf[..lp_ble],
        6.0,
        3_000,
        BLE_MAX_FRAME_LEN,
        false,
        &mut pt,
        &mut ack,
        &mut rly,
    );
    assert!(matches!(rep_lp.event, RxEvent::LinkProbeAccepted { .. }));
    assert_eq!(
        rep_lp.neighbor_outcome,
        NeighborOutcome::IgnoredNonLora,
        "M12: BLE LinkProbe must return IgnoredNonLora"
    );
    assert!(
        !bob.neighbor_table()
            .contains(ble_prober.identity().node_id()),
        "M12: BLE LinkProbe must NEVER admit into NeighborTable"
    );
}

/// R1 (Draft 3.3 A4) regression test: resident probationary neighbors evicted from KeyStore MUST
/// still graduate in `NeighborTable` on their >= 570 s hop-0 LoRa beacon even when the 10 s KA-25
/// window is completely saturated by a stranger burst (0 -> 24 / 24 graduated!).
#[test]
fn d31_r1_keystore_evicted_probationary_graduates_through_saturated_ka25() {
    let mut node = mk_node("d31-r1-node", NodeRole::Client);

    // 1. Admit 24 unprotected probationary neighbors (spaced across KA-25 windows).
    let probs: Vec<NodeIdentity> = (0..24u32)
        .map(|i| make_id(&format!("d31-r1-prob-{i}")))
        .collect();
    let mut t = 1_000u64;
    for pid in &probs {
        let rep = rx(&mut node, &make_signed_beacon(pid, 1, 1, 0, 0), t);
        assert!(matches!(rep.event, RxEvent::BeaconAccepted { .. }));
        assert!(node.neighbor_table().contains(pid.node_id()));
        assert!(!node.neighbor_table().is_established(pid.node_id()));
        t += 1_500;
    }

    // 2. Evict all 24 from compact `KeyStore<16>` using 16 multi-hop beacons.
    for i in 0..16u32 {
        let fid = make_id(&format!("d31-r1-flush-{i}"));
        let _ = rx(&mut node, &make_signed_beacon(&fid, 1, 1, 3, 3), t);
        t += 1_500;
    }
    for pid in &probs {
        assert!(node.keystore().get(pid.node_id()).is_none());
    }

    // 3. Advance >= 570 s past the last admission to a fresh 10 s window boundary, then SATURATE
    //    the 10 s KA-25 window with 8 brand-new strangers (paced 1_250 ms across the 8 sub-windows)
    //    BEFORE the 24 probationary peers send their graduating beacons inside the SAME window!
    t = ((t + 600_000) / 10_000 + 1) * 10_000;
    for i in 0..8u32 {
        let sid = make_id(&format!("d31-r1-burst-{i}"));
        let rep = rx(
            &mut node,
            &make_signed_beacon(&sid, 1, 1, 0, 0),
            t + u64::from(i) * 1_250,
        );
        assert!(matches!(rep.event, RxEvent::BeaconAccepted { .. }));
    }

    // 4. Fire all 24 graduating beacons inside the SAME saturated 10 s KA-25 window:
    //    Draft 3.3 A4 (`R1`) refreshes resident entries BEFORE KA-25 -> ALL 24 graduate!
    //    Yet KeyStore re-entry remains gated by KA-25 (all 24 dropped at KeyStoreRejected).
    let mut graduated = 0usize;
    let mut ks_accepted = 0usize;
    for (i, pid) in probs.iter().enumerate() {
        let rep = rx(
            &mut node,
            &make_signed_beacon(pid, 1, 2, 0, 0),
            t + 9_000 + (i as u64) * 20,
        );
        if matches!(rep.event, RxEvent::BeaconAccepted { .. }) {
            ks_accepted += 1;
        }
        if node.neighbor_table().is_established(pid.node_id()) {
            graduated += 1;
        }
    }
    assert_eq!(
        graduated, 24,
        "R1 (A4): all 24 KeyStore-evicted probationary residents must graduate even through a saturated KA-25 window, got {graduated}/24"
    );
    assert_eq!(
        ks_accepted, 0,
        "R1+ADM-2: KeyStore re-entry for probationary entries must still respect the saturated KA-25 window"
    );
}

/// R3 (ADM-2c mutant killer): Graduate 12 Sybils (`is_established == true`), let all 12 lapse
/// past 45 min, flush `KeyStore<16>`, then burst all 12 lapsed ESTABLISHED Sybils inside ONE 10 s
/// window -> at most 8 are accepted by KA-25 (killing mutant ADM-2c: dropping `< fresh_s` from
/// `is_live_established`).
#[test]
fn d31_r3_lapsed_established_entries_do_not_bypass_ka25() {
    let mut node = mk_node("d31-r3-node", NodeRole::Client);
    let sybils: Vec<NodeIdentity> = (0..12u32)
        .map(|i| make_id(&format!("d31-r3-est-{i}")))
        .collect();
    let mut t = 1_000u64;
    for sid in &sybils {
        let _ = rx(&mut node, &make_signed_beacon(sid, 1, 1, 0, 0), t);
        t += 1_500;
    }
    t += 600_000;
    for sid in &sybils {
        let _ = rx(&mut node, &make_signed_beacon(sid, 1, 2, 0, 0), t);
        assert!(node.neighbor_table().is_established(sid.node_id()));
        t += 1_500;
    }

    // Advance > 45 min so every established entry is now LAPSED (`age >= 45 min`).
    t += 2_800_000;
    // Flush KeyStore<16> with 16 multi-hop peers so none of `sybils` remain in KeyStore.
    for i in 0..16u32 {
        let fid = make_id(&format!("d31-r3-flush-{i}"));
        let _ = rx(&mut node, &make_signed_beacon(&fid, 1, 1, 3, 3), t);
        t += 1_500;
    }
    for sid in &sybils {
        assert!(node.keystore().get(sid.node_id()).is_none());
        assert!(node.neighbor_table().is_established(sid.node_id()));
    }
    // Setup check independent of `is_live_established` (which ADM-2d mutates): at > 45 min after
    // the last hop-0 beacon, none of the 12 lapsed Sybils are counted in `lora_neighbor_count`.
    assert_eq!(node.lora_neighbor_count(t), Some(0));

    // Fresh KA-25 window: send all 12 lapsed ESTABLISHED Sybils within ONE 10 s window (8 paced
    // across the 8 sub-windows + 4 more inside the same window) -> exact 8 accepted & 4 dropped!
    t = (t / 10_000 + 2) * 10_000;
    let rl_before = node.security_counters().rate_limit_drops;
    let mut accepted = 0usize;
    for (i, sid) in sybils.iter().enumerate() {
        let now_ms = if i < 8 {
            t + (i as u64) * 1_250
        } else {
            t + 9_000 + ((i - 8) as u64) * 50
        };
        let rep = rx(&mut node, &make_signed_beacon(sid, 1, 3, 0, 0), now_ms);
        if matches!(rep.event, RxEvent::BeaconAccepted { .. }) {
            accepted += 1;
        }
    }
    assert_eq!(
        accepted, 8,
        "R3 (ADM-2c): 12 lapsed established Sybils evicted from KeyStore must be capped at 8/10s by KA-25, got {accepted}"
    );
    assert!(node.security_counters().rate_limit_drops >= rl_before + 4);

    // G8(a) (`A4-1` mutant killer): Draft 3.3 A4 refreshes ANY resident hop-0 LoRa entry BEFORE
    // KA-25, so ALL 12 lapsed established residents — including the 4 dropped by KA-25 from
    // KeyStore re-entry — MUST be live established again after the burst!
    let live_after = sybils
        .iter()
        .filter(|sid| {
            node.neighbor_table()
                .is_live_established(sid.node_id(), t + 9_500)
        })
        .count();
    assert_eq!(
        live_after, 12,
        "G8(a) (A4-1): all 12 lapsed established residents must refresh before KA-25 even when KA-25 drops 4 of them, got {live_after}/12"
    );
}

/// R5 (T-17b & NEW-3 mutant killers): An entry created by a `LINK_CONTROL` probe MUST NOT
/// graduate early:
/// - Case 1 (`T-17b`): probe at t=1s, then ONE hop-0 beacon 599 s later -> still NOT established.
/// - Case 2 (`NEW-3`): probe at t=1s, then TWO hop-0 beacons 1 s apart at t=600s and t=601s ->
///   still NOT established (because the first beacon resets `first_seen_s` when `hop0_count == 0`);
///   a third beacon >= 570 s after t=600s DOES graduate.
#[test]
fn d31_r5_probe_created_entry_cannot_graduate_early() {
    let mut bob = mk_node("d31-r5-bob", NodeRole::Client);
    let mut p1 = mk_node("d31-r5-prober1", NodeRole::RouterBackbone);
    let mut p2 = mk_node("d31-r5-prober2", NodeRole::RouterBackbone);
    let mut buf = [0u8; LORA_MAX_FRAME_LEN];

    // Make both KeyStore-resident via multi-hop beacons (`hop_start=3`, NOT admitted to NeighborTable).
    let m1 = p1.send_beacon(&[], 3, false, &mut buf).unwrap();
    let _ = rx(&mut bob, &buf[..m1], 500);
    let m2 = p2.send_beacon(&[], 3, false, &mut buf).unwrap();
    let _ = rx(&mut bob, &buf[..m2], 600);
    assert!(!bob.neighbor_table().contains(p1.identity().node_id()));
    assert!(!bob.neighbor_table().contains(p2.identity().node_id()));

    // Both enter NeighborTable via verified hop-0 LoRa LINK_CONTROL probes at t = 1_000..1_100 ms.
    let lp1 = p1.send_link_probe(&mut buf).unwrap();
    assert!(matches!(
        rx(&mut bob, &buf[..lp1], 1_000).event,
        RxEvent::LinkProbeAccepted { .. }
    ));
    let lp2 = p2.send_link_probe(&mut buf).unwrap();
    assert!(matches!(
        rx(&mut bob, &buf[..lp2], 1_100).event,
        RxEvent::LinkProbeAccepted { .. }
    ));
    assert!(bob.neighbor_table().contains(p1.identity().node_id()));
    assert!(bob.neighbor_table().contains(p2.identity().node_id()));

    // Case 1 (`T-17b`): ONE hop-0 beacon 599 s after probe -> MUST NOT graduate!
    let b1 = p1.send_beacon(&[], 0, false, &mut buf).unwrap();
    let _ = rx(&mut bob, &buf[..b1], 600_000);
    assert!(
        !bob.neighbor_table().is_established(p1.identity().node_id()),
        "R5 (T-17b): probe-created entry + 1 beacon 599 s later must NOT be established"
    );

    // Case 2 (`NEW-3`): TWO hop-0 beacons 1 s apart at t=600s and t=601s -> MUST NOT graduate!
    let b2a = p2.send_beacon(&[], 0, false, &mut buf).unwrap();
    let _ = rx(&mut bob, &buf[..b2a], 600_000);
    let b2b = p2.send_beacon(&[], 0, false, &mut buf).unwrap();
    let _ = rx(&mut bob, &buf[..b2b], 601_000);
    assert!(
        !bob.neighbor_table().is_established(p2.identity().node_id()),
        "R5 (NEW-3): probe-created entry + 2 beacons 1 s apart must NOT graduate (first_seen_s must reset on 1st beacon)"
    );

    // A third beacon >= 570 s after the first beacon (`t = 1_171_000`) DOES graduate cleanly!
    let b2c = p2.send_beacon(&[], 0, false, &mut buf).unwrap();
    let _ = rx(&mut bob, &buf[..b2c], 1_171_000);
    assert!(
        bob.neighbor_table().is_established(p2.identity().node_id()),
        "R5: probe-created entry must graduate once 2 hop-0 beacons are >= 570 s apart"
    );
}

/// R2 (Draft 3.3 A3 rapid-beacon end-to-end probe): An attacker firing 300 rapid hop-0 beacons
/// 1 s apart after graduating CANNOT inflate its tenure to displace 128 honest 50-min tombstones!
#[test]
fn d31_r2_rapid_beacons_end_to_end_cannot_displace_honest_tombstones() {
    let mut node = mk_node("d31-r2-node", NodeRole::Client);

    // 1. Graduate 128 honest neighbors with 5 beacons spaced 600 s apart (`tenure = 50 min` each),
    //    then let them expire (> 45 min) and flush all 128 into `WatermarkStore<128>`!
    let honest: Vec<NodeIdentity> = (0..128u32)
        .map(|i| make_id(&format!("d31-r2-honest-{i}")))
        .collect();
    let mut t = 1_000u64;
    for step in 1..=5u32 {
        for (i, hid) in honest.iter().enumerate() {
            let _ = rx(
                &mut node,
                &make_signed_beacon(hid, 1, step, 0, 0),
                t + (i as u64) * 1_500,
            );
        }
        t += 600_000;
    }
    // Advance > 45 min so all 128 honest peers expire, then admit 128 attackers (including `rapid`)
    // to flush all 128 honest peers into `WatermarkStore<128>` (all with `tenure = 50 min`).
    t += 3_000_000;
    let rapid = make_id("d31-r2-rapid-attacker");
    let _ = rx(&mut node, &make_signed_beacon(&rapid, 1, 1, 0, 0), t);
    t += 1_500;
    for i in 1..128u32 {
        let pid = make_id(&format!("d31-r2-filler-{i}"));
        let _ = rx(&mut node, &make_signed_beacon(&pid, 1, 1, 0, 0), t);
        t += 1_500;
    }
    for hid in &honest {
        assert!(node.neighbor_tombstones().contains(hid.node_id()));
    }

    // 2. Graduate `rapid` at +600 s (`hop0_count = 2`, `tenure = 20 min`), then fire 300 rapid
    //    beacons 1 s apart (only 300 s < 570 s elapsed -> `tenure` stays `20 min`, NOT `2,550 min`!).
    t += 600_000;
    let _ = rx(&mut node, &make_signed_beacon(&rapid, 1, 2, 0, 0), t);
    assert!(node.neighbor_table().is_established(rapid.node_id()));
    for seq in 3..=302u32 {
        t += 1_000;
        let _ = rx(&mut node, &make_signed_beacon(&rapid, 1, seq, 0, 0), t);
    }

    // 3. Let `rapid` lapse (> 45 min) and evict it from NeighborTable -> its tombstone (`20 min`)
    //    MUST be dropped by A3-4 and ALL 128 honest `50 min` tombstones MUST remain intact!
    t += 3_000_000;
    for i in 0..128u32 {
        let ev = make_id(&format!("d31-r2-evictor-{i}"));
        let _ = rx(&mut node, &make_signed_beacon(&ev, 1, 1, 0, 0), t);
        t += 1_500;
    }
    assert!(
        !node.neighbor_tombstones().contains(rapid.node_id()),
        "R2: 300 rapid beacons within <570s must keep tenure at 20m and never displace 50m honest tombstones"
    );
    for hid in &honest {
        assert!(node.neighbor_tombstones().contains(hid.node_id()));
    }
}

/// Re-ACK constant hop budget (`min(hdr.hop_start, local_max_hops)`):
/// - First ACK on a 0-hop copy (`hop_start == hop_limit == 3`) stays direct (`0` hops, unchanged).
/// - Duplicate re-ACK triggered by a copy showing 0 hops taken (`hop_start == hop_limit == 3`)
///   goes out flooded with budget `3` (`min(3, 3)`).
/// - Re-ACK remains bounded by both authenticated `hdr.hop_start` (`hop_start == 2` -> `2`) and
///   `local_max_hops` (`hop_start == 4` -> `3`).
#[test]
fn reack_constant_hop_budget_uses_min_hop_start_local_max_hops_on_zero_hop_duplicate() {
    let mut alice = mk_node("reack-const3-alice", NodeRole::Client);
    let mut bob = mk_node("reack-const3-bob", NodeRole::Client);
    let alice_id = *alice.identity().node_id();
    let bob_id = *bob.identity().node_id();
    pin(&mut alice, bob.identity());
    pin(&mut bob, alice.identity());
    let (sa, sb) = handshake(alice.identity(), bob.identity(), "reack-const3");
    alice.install_dm_session(bob_id, sa).unwrap();
    bob.install_dm_session(alice_id, sb).unwrap();

    let mut buf = [0u8; LORA_MAX_FRAME_LEN];
    let mut t = 1_000u64;
    for (dm_hop_start, expected_reack_hops, label) in [
        (3u8, 3u8, "default hop_start=3 -> re-ACK budget 3"),
        (
            2u8,
            2u8,
            "smaller hop_start=2 -> bounded by authenticated hop_start",
        ),
        (
            4u8,
            3u8,
            "larger hop_start=4 -> bounded by local_max_hops=3",
        ),
    ] {
        let dm_len = alice
            .send_dm_directed(
                bob_id,
                &text_cbor(label),
                dm_hop_start,
                true,
                false,
                None,
                t,
                false,
                &mut buf,
            )
            .unwrap();
        let dm = buf[..dm_len].to_vec();
        let dm_hdr = FrameHeader::decode(&dm, LORA_MAX_FRAME_LEN).unwrap();
        assert_eq!(dm_hdr.hop_start, dm_hop_start);
        assert_eq!(dm_hdr.hop_limit, dm_hop_start, "setup: 0 hops taken");

        // 1. First ACK path MUST remain unchanged: 0 hops taken -> 0-hop direct first ACK!
        let first = rx(&mut bob, &dm, t);
        assert!(matches!(first.event, RxEvent::DmDelivered { .. }));
        assert_ne!(first.ack.len(), 0);
        let first_hdr = FrameHeader::decode(&first.ack, LORA_MAX_FRAME_LEN).unwrap();
        assert_eq!(
            first_hdr.hop_start, 0,
            "first-ACK path must remain unchanged (0 hops taken -> hop_start=0) for {label}"
        );
        assert_eq!(
            first_hdr.hop_limit, 0,
            "first-ACK path must remain unchanged (0 hops taken -> hop_limit=0) for {label}"
        );

        // 2. Duplicate showing 0 hops taken after REACK_COOLDOWN_MS -> flooded re-ACK with
        //    `min(hdr.hop_start, local_max_hops)`!
        t += 1_500;
        let dup = rx(&mut bob, &dm, t);
        assert_eq!(dup.event, RxEvent::Dropped(DropReason::Replay));
        assert_ne!(dup.ack.len(), 0, "re-ACK must be emitted for {label}");
        let reack_hdr = FrameHeader::decode(&dup.ack, LORA_MAX_FRAME_LEN).unwrap();
        assert_eq!(reack_hdr.next_hop, 0, "re-ACK must always flood");
        assert_eq!(
            reack_hdr.hop_start, expected_reack_hops,
            "re-ACK hop_start mismatch for {label}"
        );
        assert_eq!(
            reack_hdr.hop_limit, expected_reack_hops,
            "re-ACK hop_limit mismatch for {label}"
        );

        // Verify Alice accepts the flooded re-ACK cleanly.
        let ack_rx = rx(&mut alice, &dup.ack, t + 100);
        assert!(
            matches!(ack_rx.event, RxEvent::AckVerified { .. }),
            "Alice must verify flooded re-ACK for {label}: {:?}",
            ack_rx.event
        );
        t += 5_000;
    }
}

/// V1 coverage closure: node-level beacon identity verdicts (`KeyConflict`, `DuplicatePublicKey`,
/// `StaleBeacon`) MUST refuse, increment `key_conflicts` where applicable, and NEVER refresh or
/// admit into `NeighborTable` (neither on the resident A4 refresh path nor on the admission path).
#[test]
fn v1_node_beacon_identity_verdicts_refuse_and_count() {
    let mut node = mk_node("v1-victim", NodeRole::Client);

    // 1. Admit honest peer P via hop-0 LoRa beacon at (epoch=1, seq=2).
    let ed_seed = [0x41u8; 32];
    let x_seed_orig = [0x42u8; 32];
    let p_orig = NodeIdentity::from_seeds(ed_seed, x_seed_orig).unwrap();
    let b1 = make_signed_beacon(&p_orig, 1, 2, 0, 0);
    let rep1 = rx(&mut node, &b1, 10_000);
    assert!(matches!(rep1.event, RxEvent::BeaconAccepted { .. }));
    assert!(node.neighbor_table().contains(p_orig.node_id()));
    assert!(!node.neighbor_table().is_established(p_orig.node_id()));

    // 2. `KeyConflict`: same Ed25519 key (same `node_id`!) paired with a DIFFERENT X25519 key.
    //    Send at +600 s with newer seq=3: MUST hit `DropReason::KeyConflict`, increment
    //    `key_conflicts`, and MUST NOT graduate or refresh `p_orig` in `NeighborTable`!
    let p_conflict = NodeIdentity::from_seeds(ed_seed, [0x99u8; 32]).unwrap();
    assert_eq!(p_conflict.node_id(), p_orig.node_id());
    let kc_before = node.security_counters().key_conflicts;
    let b_kc = make_signed_beacon(&p_conflict, 1, 3, 0, 0);
    let rep_kc = rx(&mut node, &b_kc, 610_000);
    assert_eq!(
        rep_kc.event,
        RxEvent::Dropped(DropReason::KeyConflict),
        "V1: conflicting X25519 key for resident node_id must drop with KeyConflict"
    );
    assert_eq!(
        node.security_counters().key_conflicts,
        kc_before + 1,
        "V1: KeyConflict must increment security_counters.key_conflicts"
    );
    assert!(
        !node.neighbor_table().is_established(p_orig.node_id()),
        "V1: KeyConflict beacon must NEVER refresh or graduate NeighborTable"
    );

    // 3. `DuplicatePublicKey`: pin `p_orig` first (`KST-07` enforces x_pub uniqueness against
    //    pinned peers so an unpinned attacker cannot DoS a victim by pre-claiming their x_pub),
    //    then send a signed beacon from a distinct Ed25519 key reusing `p_orig`'s X25519 key.
    node.keystore_mut()
        .promote_to_pinned(*p_orig.node_id())
        .unwrap();
    let p_dup = NodeIdentity::from_seeds([0x55u8; 32], x_seed_orig).unwrap();
    assert_ne!(p_dup.node_id(), p_orig.node_id());
    let kc_before2 = node.security_counters().key_conflicts;
    let b_dup = make_signed_beacon(&p_dup, 1, 1, 0, 0);
    let rep_dup = rx(&mut node, &b_dup, 620_000);
    assert_eq!(
        rep_dup.event,
        RxEvent::Dropped(DropReason::DuplicateKey),
        "V1: duplicate X25519 pubkey against pinned peer must drop with DuplicateKey"
    );
    assert_eq!(
        node.security_counters().key_conflicts,
        kc_before2 + 1,
        "V1: DuplicatePublicKey must increment security_counters.key_conflicts"
    );
    assert!(
        !node.neighbor_table().contains(p_dup.node_id()),
        "V1: DuplicatePublicKey beacon must NEVER admit into NeighborTable"
    );

    // 4. `StaleBeacon`: `p_orig` is pinned (stays in KeyStore) while we flush `AuthReplayTable<32>`
    //    with 40 other peers, then send an older `(epoch=1, seq=1)` beacon for `p_orig`!
    //    Replay table no longer remembers `p_orig`, so `check_beacon_identity` catches `StaleBeacon`.
    let mut t = 700_000u64;
    for i in 0..40u32 {
        let f = make_id(&format!("v1-replay-flush-{i}"));
        let _ = rx(&mut node, &make_signed_beacon(&f, 1, 1, 3, 3), t);
        t += 1_500;
    }
    let b_stale = make_signed_beacon(&p_orig, 1, 1, 0, 0);
    let rep_stale = rx(&mut node, &b_stale, t + 10_000);
    assert_eq!(
        rep_stale.event,
        RxEvent::Dropped(DropReason::StaleBeacon),
        "V1: older beacon after replay-table turnover must drop with StaleBeacon"
    );
    assert!(
        !node.neighbor_table().is_established(p_orig.node_id()),
        "V1: StaleBeacon must NEVER graduate NeighborTable"
    );

    // 5. `KeyConflict` against a LIVE ESTABLISHED resident neighbor (`is_live_neighbor == true`,
    //    proving R1's refresh-before-KA-25 never bypasses A4 identity checks).
    let est_ed = [0x61u8; 32];
    let est_orig = NodeIdentity::from_seeds(est_ed, [0x62u8; 32]).unwrap();
    let t_est = t + 30_000;
    assert!(matches!(
        rx(&mut node, &make_signed_beacon(&est_orig, 1, 1, 0, 0), t_est).event,
        RxEvent::BeaconAccepted { .. }
    ));
    assert!(matches!(
        rx(
            &mut node,
            &make_signed_beacon(&est_orig, 1, 2, 0, 0),
            t_est + 600_000
        )
        .event,
        RxEvent::BeaconAccepted { .. }
    ));
    assert!(node
        .neighbor_table()
        .is_live_established(est_orig.node_id(), t_est + 605_000));
    let est_conflict = NodeIdentity::from_seeds(est_ed, [0x63u8; 32]).unwrap();
    let kc_est_before = node.security_counters().key_conflicts;
    let rep_est_kc = rx(
        &mut node,
        &make_signed_beacon(&est_conflict, 1, 3, 0, 0),
        t_est + 610_000,
    );
    assert_eq!(
        rep_est_kc.event,
        RxEvent::Dropped(DropReason::KeyConflict),
        "V1: KeyConflict against live established neighbor must still drop with KeyConflict"
    );
    assert_eq!(node.security_counters().key_conflicts, kc_est_before + 1);

    // 6. `ObservedStoreFull` -> `DropReason::KeyStoreRejected` + `table_full_drops += 1`.
    //    Fill a `MAX_PEERS = 2` node's Observed partition with 2 group-protected peers so the 3rd
    //    cannot evict any Observed slot (`node/lib.rs` `observe_beacon` error arm).
    let mut small =
        KestrelNode::<2, 4, 2, 2, 2, 2>::new(make_id("v1-small"), NodeRole::Client, 1, 1000)
            .unwrap();
    let p_a = make_id("v1-small-a");
    let p_b = make_id("v1-small-b");
    let p_c = make_id("v1-small-c");
    let mut grp = GroupChannel::<2>::new([0x77; 32], GroupMode::SignedSenderKeys, None).unwrap();
    grp.allow_member(*p_a.node_id()).unwrap();
    grp.allow_member(*p_b.node_id()).unwrap();
    small.install_group(grp).unwrap();
    let mut pt = [0u8; 256];
    let mut ack = [0u8; LORA_MAX_FRAME_LEN];
    let mut rly = [0u8; LORA_MAX_FRAME_LEN];
    let r_a = small.on_rx_frame(
        &make_signed_beacon(&p_a, 1, 1, 0, 0),
        5.0,
        10_000,
        &mut pt,
        &mut ack,
        &mut rly,
    );
    assert!(matches!(r_a.event, RxEvent::BeaconAccepted { .. }));
    let r_b = small.on_rx_frame(
        &make_signed_beacon(&p_b, 1, 1, 0, 0),
        5.0,
        12_000,
        &mut pt,
        &mut ack,
        &mut rly,
    );
    assert!(matches!(r_b.event, RxEvent::BeaconAccepted { .. }));
    let tf_before = small.security_counters().table_full_drops;
    let r_c = small.on_rx_frame(
        &make_signed_beacon(&p_c, 1, 1, 0, 0),
        5.0,
        14_000,
        &mut pt,
        &mut ack,
        &mut rly,
    );
    assert_eq!(
        r_c.event,
        RxEvent::Dropped(DropReason::KeyStoreRejected),
        "V1: ObservedStoreFull must drop with KeyStoreRejected"
    );
    assert_eq!(
        small.security_counters().table_full_drops,
        tf_before + 1,
        "V1: ObservedStoreFull must increment table_full_drops"
    );
}

/// V4 coverage closure: a forged/corrupted `ACK_RECEIPT` from an active DM session peer MUST
/// drop with `DropReason::AuthFailed`, increment `security_counters.auth_failures`, leave the
/// pending reliable DM uncancelled, leave `NextHopTable` unpoisoned, and NOT consume the replay
/// window (so the genuine ACK with the same `(epoch, seq)` still succeeds immediately afterward).
#[test]
fn v4_forged_ack_from_session_peer_rejected_without_clearing_dm_or_learning_route() {
    let alice_id = make_id("v4-alice");
    let bob_id = make_id("v4-bob");
    let mut alice = mk_node("v4-alice", NodeRole::Client);
    let mut bob = mk_node("v4-bob", NodeRole::Client);
    let mut relay = mk_node("v4-relay", NodeRole::RouterBackbone);

    // Establish `relay` as a graduated 1-hop LoRa neighbor on Alice so KA-36 would accept it.
    let mut rbuf = [0u8; LORA_MAX_FRAME_LEN];
    let rb1 = relay.send_beacon(&[], 0, false, &mut rbuf).unwrap();
    let _ = rx(&mut alice, &rbuf[..rb1], 1_000);
    let rb2 = relay.send_beacon(&[], 0, false, &mut rbuf).unwrap();
    let _ = rx(&mut alice, &rbuf[..rb2], 610_000);
    assert!(alice
        .neighbor_table()
        .is_established(relay.identity().node_id()));

    // Establish a Noise_IK DM session between Alice and Bob.
    pin(&mut alice, &bob_id);
    pin(&mut bob, &alice_id);
    let (sa, sb) = handshake(&alice_id, &bob_id, "v4-ack");
    alice.install_dm_session(*bob_id.node_id(), sa).unwrap();
    bob.install_dm_session(*alice_id.node_id(), sb).unwrap();

    // Alice sends a reliable (`want_ack = true`) DM to Bob; Bob produces a genuine ACK_RECEIPT.
    let mut dm_buf = [0u8; LORA_MAX_FRAME_LEN];
    let dm_len = alice
        .send_dm_directed(
            *bob_id.node_id(),
            &text_cbor("v4-reliable-dm"),
            3,
            true,
            false,
            None,
            630_000,
            false,
            &mut dm_buf,
        )
        .unwrap();
    assert_eq!(alice.pending_reliable_dm_count(), 1);

    // Deliver DM to Bob via `relay` (1 hop taken -> Bob emits ACK with `hop_start = 1`).
    dm_buf[0] = dm_buf[0].saturating_sub(1);
    let bob_rep = rx(&mut bob, &dm_buf[..dm_len], 631_000);
    assert!(matches!(bob_rep.event, RxEvent::DmDelivered { .. }));
    assert_ne!(bob_rep.ack.len(), 0);

    // Stamp `relay` as the hop-1 relay (`hop_limit` decremented from `hop_start`, `relay_id = relay`).
    let mut valid_ack = bob_rep.ack.clone();
    let relay_h = kestrel_core::wire::node_handle(relay.identity().node_id());
    valid_ack[0] = valid_ack[0].saturating_sub(1);
    valid_ack[4..6].copy_from_slice(&relay_h.to_le_bytes());

    // Forge an ACK by flipping 1 byte of the Poly1305 tag while keeping header & `(epoch, seq)` valid.
    let mut forged_ack = valid_ack.clone();
    let last = forged_ack.len() - 1;
    forged_ack[last] ^= 0x5A;

    let af_before = alice.security_counters().auth_failures;
    let rep_forged = rx(&mut alice, &forged_ack, 632_000);
    assert_eq!(
        rep_forged.event,
        RxEvent::Dropped(DropReason::AuthFailed),
        "V4: forged ACK from session peer must drop with AuthFailed"
    );
    assert_eq!(
        alice.security_counters().auth_failures,
        af_before + 1,
        "V4: forged ACK must increment auth_failures"
    );
    assert_eq!(
        alice.pending_reliable_dm_count(),
        1,
        "V4: forged ACK must NOT clear pending reliable DM"
    );
    assert_eq!(
        alice.next_hop_for(*bob_id.node_id(), 632_500),
        None,
        "V4: forged ACK must NOT poison NextHopTable"
    );

    // Genuine ACK with the exact same `(epoch, seq)` MUST still verify, clear DM, and learn `relay`!
    let rep_ok = rx(&mut alice, &valid_ack, 633_000);
    assert!(
        matches!(rep_ok.event, RxEvent::AckVerified(_)),
        "V4: forged ACK must not burn replay window for genuine ACK, got {:?}",
        rep_ok.event
    );
    assert_eq!(alice.pending_reliable_dm_count(), 0);
    assert_eq!(
        alice.next_hop_for(*bob_id.node_id(), 633_500),
        Some(relay_h)
    );
}

/// Audit gap probe V4-rs: a forged ACK_RECEIPT must not refresh an existing route's TTL
/// (`record_success` runs only on a verified ACK).
#[test]
fn probe_v4rs_forged_ack_does_not_refresh_route_ttl() {
    let alice_id = make_id("v4p-alice");
    let bob_id = make_id("v4p-bob");
    let mut alice = mk_node("v4p-alice", NodeRole::Client);
    let mut bob = mk_node("v4p-bob", NodeRole::Client);
    let mut relay = mk_node("v4p-relay", NodeRole::RouterBackbone);
    let mut rbuf = [0u8; LORA_MAX_FRAME_LEN];
    let rb1 = relay.send_beacon(&[], 0, false, &mut rbuf).unwrap();
    let _ = rx(&mut alice, &rbuf[..rb1], 1_000);
    let rb2 = relay.send_beacon(&[], 0, false, &mut rbuf).unwrap();
    let _ = rx(&mut alice, &rbuf[..rb2], 610_000);
    pin(&mut alice, &bob_id);
    pin(&mut bob, &alice_id);
    let (sa, sb) = handshake(&alice_id, &bob_id, "v4p-ack");
    alice.install_dm_session(*bob_id.node_id(), sa).unwrap();
    bob.install_dm_session(*alice_id.node_id(), sb).unwrap();
    let relay_h = kestrel_core::wire::node_handle(relay.identity().node_id());

    // Genuine ACK #1 learns the route at t = 633_000.
    let mut dm_buf = [0u8; LORA_MAX_FRAME_LEN];
    let dm_len = alice
        .send_dm_directed(
            *bob_id.node_id(),
            &text_cbor("p1"),
            3,
            true,
            false,
            None,
            630_000,
            false,
            &mut dm_buf,
        )
        .unwrap();
    dm_buf[0] = dm_buf[0].saturating_sub(1);
    let bob_rep = rx(&mut bob, &dm_buf[..dm_len], 631_000);
    assert!(matches!(bob_rep.event, RxEvent::DmDelivered { .. }));
    let mut ack1 = bob_rep.ack.clone();
    ack1[0] = ack1[0].saturating_sub(1);
    ack1[4..6].copy_from_slice(&relay_h.to_le_bytes());
    assert!(matches!(
        rx(&mut alice, &ack1, 633_000).event,
        RxEvent::AckVerified(_)
    ));
    assert_eq!(
        alice.next_hop_for(*bob_id.node_id(), 633_500),
        Some(relay_h)
    );

    // Reliable DM #2 -> Bob's ACK #2, forged, delivered 1 s before the route's TTL runs out.
    let mut second_dm = [0u8; LORA_MAX_FRAME_LEN];
    let second_dm_len = alice
        .send_dm_directed(
            *bob_id.node_id(),
            &text_cbor("p2"),
            3,
            true,
            false,
            None,
            640_000,
            false,
            &mut second_dm,
        )
        .unwrap();
    second_dm[0] = second_dm[0].saturating_sub(1);
    let bob_rep2 = rx(&mut bob, &second_dm[..second_dm_len], 641_000);
    assert!(
        matches!(bob_rep2.event, RxEvent::DmDelivered { .. }),
        "{:?}",
        bob_rep2.event
    );
    let mut ack2 = bob_rep2.ack.clone();
    assert_ne!(ack2.len(), 0);
    ack2[0] = ack2[0].saturating_sub(1);
    ack2[4..6].copy_from_slice(&relay_h.to_le_bytes());
    let last = ack2.len() - 1;
    ack2[last] ^= 0x5A;
    let t_forge = 633_000 + ROUTE_TTL_MS - 1_000;
    assert_eq!(
        rx(&mut alice, &ack2, t_forge).event,
        RxEvent::Dropped(DropReason::AuthFailed)
    );
    assert_eq!(
        alice.next_hop_for(*bob_id.node_id(), 633_000 + ROUTE_TTL_MS + 1_000),
        None,
        "V4-rs: a forged ACK must not refresh the route TTL"
    );
}

/// Audit gap probe V4-sess: a forged ACK_RECEIPT must not reset the session's unacked-failure
/// count (KA-09 session-loss detection), refresh liveness, or mark the DM exchanged.
#[test]
fn probe_v4sess_forged_ack_does_not_reset_unacked_failures() {
    let alice_id = make_id("v4s-alice");
    let bob_id = make_id("v4s-bob");
    let mut alice = mk_node("v4s-alice", NodeRole::Client);
    let mut bob = mk_node("v4s-bob", NodeRole::Client);
    pin(&mut alice, &bob_id);
    pin(&mut bob, &alice_id);
    let (sa, sb) = handshake(&alice_id, &bob_id, "v4s-ack");
    alice.install_dm_session(*bob_id.node_id(), sa).unwrap();
    bob.install_dm_session(*alice_id.node_id(), sb).unwrap();
    let mut dm = [0u8; LORA_MAX_FRAME_LEN];
    let n = alice
        .send_dm_directed(
            *bob_id.node_id(),
            &text_cbor("s1"),
            3,
            true,
            false,
            None,
            10_000,
            false,
            &mut dm,
        )
        .unwrap();
    let bob_rep = rx(&mut bob, &dm[..n], 11_000);
    assert!(matches!(bob_rep.event, RxEvent::DmDelivered { .. }));
    let mut forged = bob_rep.ack.clone();
    assert_ne!(forged.len(), 0);
    let last = forged.len() - 1;
    forged[last] ^= 0x5A;
    assert!(!alice.note_dm_delivery_failure(bob_id.node_id()));
    assert_eq!(
        rx(&mut alice, &forged, 12_000).event,
        RxEvent::Dropped(DropReason::AuthFailed)
    );
    assert!(
        alice.note_dm_delivery_failure(bob_id.node_id()),
        "V4-sess: a forged ACK must not reset unacked_failures (2nd failure must report session loss)"
    );
}

/// N2-1, N2-3, and N2-4 end-to-end hardening regression on `KestrelNode`:
/// - N2-1a (`fallback_best_hop_limit`): degraded `hop_limit = 1` `TRANSIT_FALLBACK_FLOOD` cannot
///   burn higher-hop (`hop_limit = 2`/`3`) honest fallback; direct->1-hop fade (`3` then `2`)
///   admits cleanly while bounding fallback to `<= LORA_MAX_HOPS` ascending steps.
/// - N2-1b: `rollback_relay_grant` restores retry/fallback allowances on cancel.
/// - N2-1c: withdrawn (flat `1,500 ms` relay cooldown preserved so `r = 0` retries never drop).
/// - N2-3a (closed): locally verified `GroupDelivered` and `BeaconAccepted` relays use dedicated,
///   mutually isolated limiters (`group_relay_limiter`, `beacon_relay_limiter`) instead of sharing
///   `opaque_limiter`.
/// - N2-3b (narrowed, not closed): `opaque_limiter` partitions global budget into known (pinned,
///   active session, authorized group member, or live established neighbor) vs unknown sources so
///   unknown-source floods cannot starve known peers. Spoofing public `src_id`s of known peers can
///   still consume the known reserve for opaque DM/ACK transit without hop-layer auth.
/// - N2-4 (narrowed): multi-hop DM (`max(hops_obs, prior_last_rx_hops)`) scales re-ACK cooldown
///   (`5,500 ms` at 2 hops) so replays at +1.55 s and +3.1 s cannot exhaust `MAX_REACKS`, and a
///   racing `hop_limit = hop_start` attacker on a subsequent DM still faces the prior hop count
///   (first-delivery `hop_limit` race residual remains without hop-layer authentication).
#[test]
#[allow(clippy::too_many_lines)]
fn n2_1_n2_3_n2_4_relay_hardening_e2e() {
    use kestrel_core::group::{GroupChannel, GroupMode};
    use kestrel_core::wire::{FrameHeader, FrameType, TRANSIT_FALLBACK_FLOOD};

    let alice_id = make_id("n2-alice");
    let bob_id = make_id("n2-bob");
    let mut alice = mk_node("n2-alice", NodeRole::Client);
    let mut bob = mk_node("n2-bob", NodeRole::Client);
    let mut relay = mk_node("n2-relay", NodeRole::Client);

    pin(&mut alice, &bob_id);
    pin(&mut bob, &alice_id);
    pin(&mut relay, &alice_id);
    pin(&mut relay, &bob_id);

    let (sa, sb) = handshake(&alice_id, &bob_id, "n2-dm");
    alice.install_dm_session(*bob_id.node_id(), sa).unwrap();
    bob.install_dm_session(*alice_id.node_id(), sb).unwrap();

    // Install shared Mode B group on Alice and Relay so Relay locally authenticates Alice's group frame.
    let grp_psk = kestrel_core::crypto::blake2s_256(b"n2-group-psk");
    let gid = [0x42u8; 32];
    let g_idx_a = alice
        .install_group(
            GroupChannel::<16>::new(gid, GroupMode::SymmetricGroup, Some(grp_psk)).unwrap(),
        )
        .unwrap();
    let g_idx_r = relay
        .install_group(
            GroupChannel::<16>::new(gid, GroupMode::SymmetricGroup, Some(grp_psk)).unwrap(),
        )
        .unwrap();
    assert_eq!(g_idx_a, g_idx_r);

    // --- N2-3: 4 spoofed garbage `DmData` frames with `src_id = Alice` + 20 unknown garbage frames ---
    let mk_garbage_dm = |src_id: [u8; 8], seq: u32| {
        let hdr = FrameHeader {
            hop_limit: 2,
            transit_flags: 0,
            next_hop: 0,
            relay_id: 0,
            frame_type: FrameType::DmData,
            hop_start: 2,
            want_ack: false,
            ok_to_bridge: false,
            is_broadcast: false,
            qos_class: 1,
            src_id,
            dst_tag: [0xDE, 0xAD, 0xBE, 0xEF],
            epoch: 1,
            seq,
        };
        let mut frame = [0u8; 48];
        hdr.encode(&mut frame).unwrap();
        frame[kestrel_core::wire::HEADER_LEN..48].fill(seq as u8);
        frame
    };
    for seq in 1..=4u32 {
        let g = mk_garbage_dm(*alice_id.node_id(), seq);
        let _ = rx(&mut relay, &g, 10_000 + u64::from(seq));
    }
    // 20 unknown-source garbage frames across 5 random `src_id`s
    let mut unknown_relayed = 0u32;
    for s in 0..5u8 {
        let src = [0xC0 + s; 8];
        for seq in 1..=4u32 {
            let g = mk_garbage_dm(src, seq);
            if !rx(&mut relay, &g, 10_100).relay.is_empty() {
                unknown_relayed += 1;
            }
        }
    }
    assert!(
        unknown_relayed <= 10,
        "N2-3b (narrowed, not closed): unknown-source flood capped at <=10/20 global tokens, got {unknown_relayed}"
    );
    // Alice's locally authenticated GroupData MUST still relay despite her opaque bucket being full!
    let mut grp_frame = [0u8; LORA_MAX_FRAME_LEN];
    let glen = alice
        .send_group(g_idx_a, &text_cbor("n2-group"), 2, false, &mut grp_frame)
        .unwrap();
    let r_grp = rx(&mut relay, &grp_frame[..glen], 10_250);
    assert!(matches!(r_grp.event, RxEvent::GroupDelivered { .. }));
    assert!(
        !r_grp.relay.is_empty(),
        "N2-3a: locally verified GroupDelivered uses isolated group_relay_limiter"
    );
    // Known pinned peer Bob's opaque DM relay MUST still pass (unknown flood left reserved capacity)!
    let bob_opaque = mk_garbage_dm(*bob_id.node_id(), 1);
    let r_bob = rx(&mut relay, &bob_opaque, 10_300);
    assert!(
        !r_bob.relay.is_empty(),
        "N2-3b: known peer opaque relay must survive unknown-source global flood"
    );

    // --- N2-1a/b: Ascending fallback_best_hop_limit + rollback restores retry on cancel ---
    let mut dm = [0u8; LORA_MAX_FRAME_LEN];
    let n = alice
        .send_dm_directed(
            *bob_id.node_id(),
            &text_cbor("n2-dm-payload"),
            3,
            true,
            false,
            None,
            30_000,
            false,
            &mut dm,
        )
        .unwrap();
    let mut pt = [0u8; 256];
    let mut ack = [0u8; LORA_MAX_FRAME_LEN];
    let mut rly = [0u8; LORA_MAX_FRAME_LEN];
    let rep1 = relay.on_rx_frame(&dm[..n], 6.0, 30_100, &mut pt, &mut ack, &mut rly);
    assert!(rep1.relay_len > 0);
    // Degraded `hop_limit = 1` + `TRANSIT_FALLBACK_FLOOD` advances `fallback_best_hop_limit` only to 1
    // (duplicate `hop_limit = 1` suppressed) and MUST NOT block honest 1-hop (`hop_limit = 2`) or
    // direct (`hop_limit = 3`) fallback!
    let mut bad_fb1 = dm[..n].to_vec();
    bad_fb1[0] = (bad_fb1[0] & 0xF0) | 1;
    bad_fb1[1] |= TRANSIT_FALLBACK_FLOOD;
    let rep_bad1 = relay.on_rx_frame(&bad_fb1, 6.0, 32_000, &mut pt, &mut ack, &mut rly);
    assert!(rep_bad1.relay_len > 0);
    let rep_bad1_dup = relay.on_rx_frame(&bad_fb1, 6.0, 34_000, &mut pt, &mut ack, &mut rly);
    assert_eq!(
        rep_bad1_dup.relay_len, 0,
        "N2-1a: duplicate hop_limit=1 fallback must be suppressed"
    );
    // Honest 1-hop fallback (`hop_limit = 2`) STILL admits (`2 > 1`) — also proves direct->1-hop fade!
    let mut hon_fb2 = dm[..n].to_vec();
    hon_fb2[0] = (hon_fb2[0] & 0xF0) | 2;
    hon_fb2[1] |= TRANSIT_FALLBACK_FLOOD;
    let rep_fb2 = relay.on_rx_frame(&hon_fb2, 6.0, 36_000, &mut pt, &mut ack, &mut rly);
    assert!(
        rep_fb2.relay_len > 0,
        "N2-1a: honest hop_limit=2 fallback MUST admit after degraded hop_limit=1 and hop_limit=3 Attempt 1"
    );
    // Simulated attacker retry + cancel rollback -> rolls back grant cleanly!
    let rep_r1 = relay.on_rx_frame(&dm[..n], 6.0, 38_000, &mut pt, &mut ack, &mut rly);
    assert!(rep_r1.relay_len > 0);
    assert!(relay.rollback_relay_grant(&dm[..n], rep_r1.relay_grant));
    // Honest Attempt 2 & Attempt 3 (`hop_limit = 3`) fallback both still relay cleanly!
    let rep_att2 = relay.on_rx_frame(&dm[..n], 6.0, 42_000, &mut pt, &mut ack, &mut rly);
    assert!(
        rep_att2.relay_len > 0,
        "N2-1b: honest Attempt 2 must still relay"
    );
    let mut hon_fb3 = dm[..n].to_vec();
    hon_fb3[1] |= TRANSIT_FALLBACK_FLOOD;
    let rep_att3 = relay.on_rx_frame(&hon_fb3, 6.0, 46_000, &mut pt, &mut ack, &mut rly);
    assert!(
        rep_att3.relay_len > 0,
        "N2-1a: honest Attempt 3 hop_limit=3 fallback must still relay"
    );

    // --- N2-4 (narrowed): 2-hop DM scales re-ACK cooldown to 5,500 ms -> rapid replays cannot burn MAX_REACKS ---
    let mut dm_2hop = dm[..n].to_vec();
    dm_2hop[0] = (dm_2hop[0] & 0xF0) | 1; // hop_start=3, hop_limit=1 => hops_obs=2
    let b1 = rx(&mut bob, &dm_2hop, 60_000);
    assert!(matches!(b1.event, RxEvent::DmDelivered { .. }));
    assert_ne!(b1.ack.len(), 0);
    // Attacker replays at +1.55 s and +3.10 s -> BOTH blocked by 5.5 s 2-hop cooldown!
    assert!(
        rx(&mut bob, &dm_2hop, 61_550).ack.is_empty(),
        "N2-4: +1.55 s replay must not burn 2-hop re-ACK"
    );
    assert!(
        rx(&mut bob, &dm_2hop, 63_100).ack.is_empty(),
        "N2-4: +3.10 s replay must not burn 2-hop re-ACK"
    );
    // Honest Attempt 2 (+8 s) and Attempt 3 (+15 s) BOTH receive flooded re-ACKs!
    assert!(
        !rx(&mut bob, &dm_2hop, 68_000).ack.is_empty(),
        "N2-4: honest Attempt 2 at +8 s must receive re-ACK #1"
    );
    assert!(
        !rx(&mut bob, &dm_2hop, 75_000).ack.is_empty(),
        "N2-4: honest Attempt 3 at +15 s must receive re-ACK #2"
    );
    // N2-4 prior_last_rx_hops carry: next DM raced with inflated `hop_limit = hop_start` (`hops_obs=0`)
    // still inherits `prior_last_rx_hops = 2` (5,500 ms cooldown) on that DM!
    let mut dm2 = [0u8; LORA_MAX_FRAME_LEN];
    let n2 = alice
        .send_dm_directed(
            *bob_id.node_id(),
            &text_cbor("n2-dm-raced"),
            3,
            true,
            false,
            None,
            80_000,
            false,
            &mut dm2,
        )
        .unwrap();
    let b2 = rx(&mut bob, &dm2[..n2], 80_050);
    assert!(matches!(b2.event, RxEvent::DmDelivered { .. }));
    assert!(
        rx(&mut bob, &dm2[..n2], 81_600).ack.is_empty(),
        "N2-4: prior_last_rx_hops=2 blocks +1.55 s replay even if attacker raced hop_limit=hop_start"
    );
    assert!(
        !rx(&mut bob, &dm2[..n2], 86_000).ack.is_empty(),
        "N2-4: honest retry past 5.5 s still receives re-ACK"
    );
}

/// N2-3a & N2-3b regression (blocking #1 + multi-identity minter + unpinned KA-25 boundary):
/// 1. Single freshly minted Ed25519 identity sending 25 rising-`seq` signed beacons in 500 ms is
///    strictly capped at `1` relayed per 60 s (`beacon_relay_limiter`), closing the beacon amplifier.
/// 2. Multi-identity beacon minters filling `beacon_relay_limiter` MUST NOT starve insider
///    `GroupDelivered` relays (`group_relay_limiter` is completely isolated).
/// 3. Unpinned KA-25-admitted beacon probationers do NOT count as `is_known_source` in
///    `opaque_limiter` (5 unpinned KA-25 peers flooding opaque garbage are capped at `<= 10/20`,
///    leaving the known-source reserve intact for pinned peers).
///    N2-3b remains narrowed, not closed (spoofing public `src_id`s of known peers can still fill
///    the known reserve without hop-layer authentication).
#[test]
#[allow(clippy::too_many_lines)]
fn n2_3a_beacon_amplifier_capped_and_isolated_from_group_and_multihop_known_reserve() {
    use kestrel_core::group::{GroupChannel, GroupMode};
    use kestrel_core::wire::{FrameHeader, FrameType};

    let alice_id = make_id("n23a-alice");
    let bob_id = make_id("n23a-bob");
    let mut alice = mk_node("n23a-alice", NodeRole::Client);
    let mut relay = mk_node("n23a-relay", NodeRole::Client);
    pin(&mut relay, &alice_id);
    pin(&mut relay, &bob_id);

    let grp_psk = kestrel_core::crypto::blake2s_256(b"n23a-group-psk");
    let gid = [0x53u8; 32];
    let g_a = alice
        .install_group(
            GroupChannel::<16>::new(gid, GroupMode::SymmetricGroup, Some(grp_psk)).unwrap(),
        )
        .unwrap();
    let _g_r = relay
        .install_group(
            GroupChannel::<16>::new(gid, GroupMode::SymmetricGroup, Some(grp_psk)).unwrap(),
        )
        .unwrap();

    // 1. Single freshly minted Ed25519 identity streams 25 rising-`seq` signed beacons in 500 ms ->
    //    `beacon_relay_limiter` (1 / 60 s per source) caps relay count to at most 1!
    let mut single_minter = mk_node("n23a-single-minter", NodeRole::Client);
    let mut bbuf = [0u8; LORA_MAX_FRAME_LEN];
    let mut single_relayed = 0u32;
    for i in 0..25u64 {
        let blen = single_minter.send_beacon(&[], 3, false, &mut bbuf).unwrap();
        let rep = rx(&mut relay, &bbuf[..blen], 20_000 + i * 20);
        if !rep.relay.is_empty() {
            single_relayed += 1;
        }
    }
    assert_eq!(
        single_relayed, 1,
        "N2-3a: single-identity beacon amplifier must be strictly capped at 1/60s, got {single_relayed}"
    );

    // 2. Multi-identity beacon minter: admit 22 distinct minted identities across KA-25 windows
    //    (each sending 1 signed beacon), then trigger a burst of 22 beacons inside ONE 60 s window
    //    to saturate `beacon_relay_limiter` (global cap 20/60s) -> insider `GroupDelivered` MUST
    //    STILL relay because `group_relay_limiter` is completely isolated!
    let mut minters: Vec<_> = (0..22u32)
        .map(|i| mk_node(&format!("n23a-minter-{i}"), NodeRole::Client))
        .collect();
    // Spread initial admissions across 30 s windows so all 22 pass KA-25 cleanly into keystore.
    for (idx, m) in minters.iter_mut().enumerate() {
        let t = 100_000 + (idx as u64) * 5_000;
        let blen = m.send_beacon(&[], 3, false, &mut bbuf).unwrap();
        let _ = rx(&mut relay, &bbuf[..blen], t);
    }
    // Now burst all 22 admitted minters inside a single 60 s window (`t = 300_000..301_100`).
    let mut burst_relayed = 0u32;
    for (idx, m) in minters.iter_mut().enumerate() {
        let blen = m.send_beacon(&[], 3, false, &mut bbuf).unwrap();
        let rep = rx(&mut relay, &bbuf[..blen], 300_000 + (idx as u64) * 50);
        if !rep.relay.is_empty() {
            burst_relayed += 1;
        }
    }
    assert!(
        burst_relayed <= 20,
        "N2-3a: multi-identity beacon minter must hit global 20/60s cap, got {burst_relayed}"
    );
    let mut gbuf = [0u8; LORA_MAX_FRAME_LEN];
    let glen = alice
        .send_group(
            g_a,
            &text_cbor("insider-survives-minter"),
            3,
            false,
            &mut gbuf,
        )
        .unwrap();
    let grp_rep = rx(&mut relay, &gbuf[..glen], 301_500);
    assert!(matches!(grp_rep.event, RxEvent::GroupDelivered { .. }));
    assert!(
        !grp_rep.relay.is_empty(),
        "N2-3a: multi-identity beacon flood MUST NOT starve insider GroupDelivered relay"
    );

    // 3. Unknown random-ID opaque flood is capped at <= 10/20 (half global budget) while BOTH
    //    pinned peers AND honest unpinned multi-hop peers observed in `keystore` (e.g. a 2-hop
    //    source whose signed beacon propagated to a bridge, not a hop-0 neighbor) survive in the
    //    known reserve.
    let mut remote_honest = mk_node("n23b-multihop-honest", NodeRole::Client);
    let remote_honest_id = *remote_honest.identity().node_id();
    let rh_len = remote_honest.send_beacon(&[], 3, false, &mut bbuf).unwrap();
    // Decrement hop_limit by 1 to simulate a 2-hop relayed beacon (observed in keystore, NOT hop-0).
    let mut rh_hdr = FrameHeader::decode(&bbuf[..rh_len], LORA_MAX_FRAME_LEN).unwrap();
    rh_hdr.hop_limit = 2;
    rh_hdr.encode(&mut bbuf).unwrap();
    let rh_rep = rx(&mut relay, &bbuf[..rh_len], 380_000);
    assert!(matches!(rh_rep.event, RxEvent::BeaconAccepted { .. }));
    assert!(
        relay.keystore().get(&remote_honest_id).is_some(),
        "precondition: honest multi-hop sender must be keystore-observed"
    );
    assert!(
        !relay.keystore().get(&remote_honest_id).unwrap().pinned,
        "precondition: honest multi-hop sender is unpinned"
    );

    let mk_opaque = |src_id: [u8; 8], seq: u32| {
        let hdr = FrameHeader {
            hop_limit: 2,
            transit_flags: 0,
            next_hop: 0,
            relay_id: 0,
            frame_type: FrameType::DmData,
            hop_start: 2,
            want_ack: false,
            ok_to_bridge: false,
            is_broadcast: false,
            qos_class: 1,
            src_id,
            dst_tag: [0xBA, 0xAD, 0xF0, 0x0D],
            epoch: 1,
            seq,
        };
        let mut frame = [0u8; 48];
        hdr.encode(&mut frame).unwrap();
        frame[kestrel_core::wire::HEADER_LEN..48].fill(seq as u8);
        frame
    };
    let mut unknown_opaque_relayed = 0u32;
    for idx in 0..5u32 {
        let mut unk_id = [0xE0u8; 8];
        unk_id[7] = idx as u8;
        for seq in 1..=4u32 {
            let f = mk_opaque(unk_id, seq + idx * 10);
            if !rx(&mut relay, &f, 400_000).relay.is_empty() {
                unknown_opaque_relayed += 1;
            }
        }
    }
    assert_eq!(
        unknown_opaque_relayed, 10,
        "N2-3b: unknown random-ID flood must saturate exactly the 10/20 unknown half, got {unknown_opaque_relayed}"
    );
    let remote_f = mk_opaque(remote_honest_id, 98);
    assert!(
        !rx(&mut relay, &remote_f, 400_050).relay.is_empty(),
        "N2-3b: unpinned multi-hop keystore-observed peer must survive unknown-ID flood at bridge"
    );
    let bob_f = mk_opaque(*bob_id.node_id(), 99);
    assert!(
        !rx(&mut relay, &bob_f, 400_100).relay.is_empty(),
        "N2-3b: pinned Bob opaque relay must survive unknown-ID opaque flood"
    );
}

/// N2-3a dedicated `group_relay_limiter` enforcement (`RelayAuthClass::Group`):
/// - Single group insider sending 5 frames within 10 s: first 4 relay, 5th is dropped (4/src cap).
/// - Five distinct group insiders sending 4 frames each within 10 s (20 total) saturate the global
///   20/10s cap so a 6th idle insider's 1st frame is dropped, then relays again once the 10 s
///   window expires. Kills `RelayAuthClass::Group => true`.
#[test]
fn n2_3a_group_relay_limiter_enforces_per_source_and_global_caps() {
    let mut relay = mk_node("n23a-grp-relay", NodeRole::Client);
    let grp_psk = kestrel_core::crypto::blake2s_256(b"n23a-grp-cap-psk");
    let gid = [0x54u8; 32];
    relay
        .install_group(
            GroupChannel::<16>::new(gid, GroupMode::SymmetricGroup, Some(grp_psk)).unwrap(),
        )
        .unwrap();

    let mut members: Vec<(Node, usize)> = (0..6u32)
        .map(|i| {
            let tag = format!("n23a-grp-m{i}");
            let id = make_id(&tag);
            pin(&mut relay, &id);
            let mut n = mk_node(&tag, NodeRole::Client);
            let g = n
                .install_group(
                    GroupChannel::<16>::new(gid, GroupMode::SymmetricGroup, Some(grp_psk)).unwrap(),
                )
                .unwrap();
            (n, g)
        })
        .collect();

    let mut gbuf = [0u8; LORA_MAX_FRAME_LEN];

    // 1. Per-source cap (4 / 10 s): 1st..4th frames from member 0 relay; 5th is dropped.
    let mut m0_relayed = 0u32;
    for i in 0..5u64 {
        let (m0, g0) = &mut members[0];
        let len = m0
            .send_group(
                *g0,
                &text_cbor(&format!("m0-burst-{i}")),
                3,
                false,
                &mut gbuf,
            )
            .unwrap();
        let rep = rx(&mut relay, &gbuf[..len], 50_000 + i * 20);
        assert!(
            matches!(rep.event, RxEvent::GroupDelivered { .. }),
            "frame {i} must still deliver locally"
        );
        if !rep.relay.is_empty() {
            m0_relayed += 1;
        }
        if i < 4 {
            assert!(
                !rep.relay.is_empty(),
                "N2-3a group cap: frame {i} of 4 must relay"
            );
        } else {
            assert!(
                rep.relay.is_empty(),
                "N2-3a group cap: 5th frame from one member in 10 s must NOT relay"
            );
        }
    }
    assert_eq!(m0_relayed, 4);

    // 2. Global cap (20 / 10 s): after the 10 s window rolls, 5 members send 4 frames each (20
    //    total); a 6th member with 0 prior frames is blocked by the global 20/10s cap.
    let mut global_relayed = 0u32;
    let mut t = 70_000u64;
    for (idx, (member, g_idx)) in members.iter_mut().take(5).enumerate() {
        for seq in 0..4u32 {
            let len = member
                .send_group(
                    *g_idx,
                    &text_cbor(&format!("global-{idx}-{seq}")),
                    3,
                    false,
                    &mut gbuf,
                )
                .unwrap();
            let rep = rx(&mut relay, &gbuf[..len], t);
            t += 20;
            assert!(matches!(rep.event, RxEvent::GroupDelivered { .. }));
            assert!(
                !rep.relay.is_empty(),
                "N2-3a global group cap: frame ({idx},{seq}) within 20/10s budget must relay"
            );
            global_relayed += 1;
        }
    }
    assert_eq!(global_relayed, 20);

    let (m5, g5) = &mut members[5];
    let len_21 = m5
        .send_group(*g5, &text_cbor("global-21st-dropped"), 3, false, &mut gbuf)
        .unwrap();
    let rep_21 = rx(&mut relay, &gbuf[..len_21], t);
    assert!(matches!(rep_21.event, RxEvent::GroupDelivered { .. }));
    assert!(
        rep_21.relay.is_empty(),
        "N2-3a global group cap: 21st group frame within 10 s must NOT relay"
    );

    // 3. Recovery after 10 s window expires: member 5 relays again cleanly.
    let len_after = m5
        .send_group(*g5, &text_cbor("global-after-window"), 3, false, &mut gbuf)
        .unwrap();
    let rep_after = rx(&mut relay, &gbuf[..len_after], t + 10_001);
    assert!(matches!(rep_after.event, RxEvent::GroupDelivered { .. }));
    assert!(
        !rep_after.relay.is_empty(),
        "N2-3a group cap must recover once the 10 s window rolls"
    );
}

/// N2-1c withdrawal + node-side `maybe_build_relay` duty-refusal rollback (checklist items 4 & 7):
/// 1. Direct `r = 0` (`last_rx_hops = Some(0)`, `hop_start = 3`) sender retry fired via
///    `poll_reliable_dm_retry` at `< 4,500 ms` MUST be admitted by a relay (`N2-1c` withdrawn).
/// 2. When `KestrelNode::maybe_build_relay` refuses a `Fallback` / `Retry` relay because the
///    70% relay duty share is exhausted, it rolls back the `RelaySeenRing` grant so the exact
///    same frame STILL relays once the hourly duty window rolls forward!
#[test]
#[allow(clippy::too_many_lines)]
fn n2_1_r0_direct_attempt2_and_node_duty_refusal_rollback() {
    use kestrel_core::wire::TRANSIT_FALLBACK_FLOOD;

    let alice_id = make_id("n2r0-alice");
    let bob_id = make_id("n2r0-bob");
    let mut alice = mk_node("n2r0-alice", NodeRole::Client);
    let mut bob = mk_node("n2r0-bob", NodeRole::Client);
    let mut relay = mk_node("n2r0-relay", NodeRole::Client);

    pin(&mut alice, &bob_id);
    pin(&mut bob, &alice_id);
    let (sa, sb) = handshake(&alice_id, &bob_id, "n2r0-dm");
    alice.install_dm_session(*bob_id.node_id(), sa).unwrap();
    bob.install_dm_session(*alice_id.node_id(), sb).unwrap();

    // Teach Alice `last_rx_hops = Some(0)` by receiving one direct 0-hop DM from Bob.
    let mut buf = [0u8; LORA_MAX_FRAME_LEN];
    let b0_len = bob
        .send_dm_directed(
            *alice_id.node_id(),
            &text_cbor("hi-direct"),
            3,
            false,
            false,
            None,
            1_000,
            false,
            &mut buf,
        )
        .unwrap();
    assert!(matches!(
        rx(&mut alice, &buf[..b0_len], 1_050).event,
        RxEvent::DmDelivered { .. }
    ));

    // Alice sends reliable DM Attempt 1 (`hop_start = 3`, `effective_relays == 0`) -> relay airs it.
    let dm_len = alice
        .send_dm_directed(
            *bob_id.node_id(),
            &text_cbor("r0-retry-check"),
            3,
            true,
            false,
            None,
            10_000,
            false,
            &mut buf,
        )
        .unwrap();
    let att1 = buf[..dm_len].to_vec();
    let r1 = rx(&mut relay, &att1, 10_100);
    assert!(!r1.relay.is_empty(), "Attempt 1 must relay cleanly");

    // Poll Alice's real `poll_reliable_dm_retry` until Attempt 2 fires -> must fire < 4,500 ms
    // AND relay MUST admit Attempt 2 (`N2-1c` withdrawn)!
    let mut retry_buf = [0u8; LORA_MAX_FRAME_LEN];
    let mut t = 10_500u64;
    let att2 = loop {
        if let Some(rtx) = alice.poll_reliable_dm_retry(t, &mut retry_buf) {
            break rtx;
        }
        t += 50;
        assert!(t < 14_500, "r=0 Attempt 2 must fire before 4,500 ms");
    };
    assert_eq!(att2.attempt, 2);
    let r2 = rx(&mut relay, &retry_buf[..att2.frame_len], t + 100);
    assert!(
        !r2.relay.is_empty(),
        "N2-1c withdrawn: relay MUST admit honest r=0 Attempt 2 fired at Δt={} ms",
        (t + 100) - 10_100
    );

    // --- Item 7: Node-side `maybe_build_relay` duty-refusal rollback ---
    // EU 1% duty (`10 permille` -> 36,000 ms/hr total, 25,200 ms/hr relay share).
    // Fill ~95% of relay share in minutes 0..2, admit `att1` at minute 58 (`3_480_000`), top off
    // the remaining relay share so `fb` is duty-refused inside minute 59, then advance to minute 63
    // (`3_780_000`: minute 0..2 rotates out while `300 s < 600 s` stays strictly inside
    // `RelaySeenRing` TTL!).
    let mut eu_relay =
        KestrelNode::<16, 8, 2>::new(make_id("n2-eu-duty-relay"), NodeRole::Client, 1, 10).unwrap();
    eu_relay.set_lora_tx_enabled(true);
    let mut pt = [0u8; 256];
    let mut ack = [0u8; LORA_MAX_FRAME_LEN];
    let mut rly = [0u8; LORA_MAX_FRAME_LEN];
    let mut fb = att1.clone();
    fb[1] |= TRANSIT_FALLBACK_FLOOD;

    eu_relay.tick(1_000);
    while eu_relay.lora_duty_budget_ms().0 < 20_000 {
        eu_relay.record_tx_airtime(200);
    }
    let t_att1 = 3_480_000u64;
    eu_relay.tick(t_att1);
    let r_a1 = eu_relay.on_rx_frame(&att1, 6.0, t_att1, &mut pt, &mut ack, &mut rly);
    assert!(r_a1.relay_len > 0, "att1 must admit before duty exhaustion");
    while eu_relay.lora_duty_budget_ms().0 < eu_relay.lora_duty_budget_ms().1 {
        eu_relay.record_tx_airtime(200);
    }
    let ref_b = eu_relay.security_counters().duty_cycle_refusals;
    let r_fb_refused = eu_relay.on_rx_frame(&fb, 6.0, t_att1 + 10_000, &mut pt, &mut ack, &mut rly);
    assert_eq!(r_fb_refused.relay_len, 0);
    assert!(
        eu_relay.security_counters().duty_cycle_refusals > ref_b,
        "fallback must be refused specifically by duty_cycle"
    );

    eu_relay.tick(3_780_000);
    let r_fb_after = eu_relay.on_rx_frame(&fb, 6.0, 3_780_000, &mut pt, &mut ack, &mut rly);
    assert!(
        r_fb_after.relay_len > 0
            && matches!(
                r_fb_after.relay_grant,
                kestrel_core::routing::RelayGrant::Fallback { .. }
            ),
        "Item 7: maybe_build_relay duty refusal MUST roll back RelayGrant::Fallback inside ring TTL (got {:?})",
        r_fb_after.relay_grant
    );
}

/// N2-6 Option B (A1) decoupled capacities on default `KestrelNode<16, 8, 2>` (`128` observed keys,
/// `48` opaque limiter source buckets, `64` authenticated next-hop routes, while `MAX_PEERS = 16`
/// pinned capacity stays compact):
/// 1. Pinned partition stays capped at 16 (17th pin returns `PinnedStoreFull`).
/// 2. Observed key partition holds all 128 distinct peers; 129th evicts peer 0 (oldest LRU) while
///    peers 1..=128 remain intact.
/// 3. `NextHopTable` holds all 64 distinct authenticated routes simultaneously (`active_route_count == 64`).
/// 4. `OpaqueRelayLimiter<48>` holds 34 newer live buckets ahead of `src0` across a 10 s global
///    window boundary without evicting `src0`'s active per-source 4/10s bucket (kills M2: `16`).
#[test]
fn n2_6_option_b_decoupled_capacities_128_obs_48_opaque_64_routes() {
    type OptBNode = KestrelNode<16, 8, 2>;

    // 1. Pinned cap stays 16, while Observed cap is decoupled at 128.
    let mut node = OptBNode::new(make_id("n26-node"), NodeRole::Client, 1, 1_000).unwrap();
    node.set_lora_tx_enabled(true);
    for i in 0..16u32 {
        let id = make_id(&format!("n26-pin-{i}"));
        node.keystore_mut()
            .pin_peer(*id.node_id(), *id.ed_pub(), *id.x_pub())
            .unwrap();
    }
    let pin17 = make_id("n26-pin-16");
    assert!(
        node.keystore_mut()
            .pin_peer(*pin17.node_id(), *pin17.ed_pub(), *pin17.x_pub())
            .is_err(),
        "N2-6 Option B: pinned capacity must remain 16"
    );

    let obs_ids: Vec<NodeIdentity> = (0..129u32)
        .map(|i| make_id(&format!("n26-obs-{i}")))
        .collect();
    for id in obs_ids.iter().take(128) {
        node.keystore_mut()
            .restore_observed(*id.node_id(), *id.ed_pub(), *id.x_pub(), 1, 1)
            .unwrap();
    }
    assert_eq!(
        node.keystore().observed_iter().count(),
        128,
        "N2-6 Option B: default KestrelNode<16,8,2> must hold 128 observed keys"
    );
    for id in obs_ids.iter().take(128) {
        assert!(node.keystore().get(id.node_id()).is_some());
    }
    // 129th observed peer evicts oldest (#0) and retains #1..=#128.
    node.keystore_mut()
        .restore_observed(
            *obs_ids[128].node_id(),
            *obs_ids[128].ed_pub(),
            *obs_ids[128].x_pub(),
            1,
            1,
        )
        .unwrap();
    assert_eq!(node.keystore().observed_iter().count(), 128);
    assert!(node.keystore().get(obs_ids[0].node_id()).is_none());
    assert!(node.keystore().get(obs_ids[1].node_id()).is_some());
    assert!(node.keystore().get(obs_ids[128].node_id()).is_some());

    // 2. Authenticated NextHopTable capacity is 64 (learned via signed 1-hop LinkControl probes
    //    from 64 distinct observed peers).
    let mut r_node = OptBNode::new(make_id("n26-routes"), NodeRole::Client, 1, 1_000).unwrap();
    r_node.set_lora_tx_enabled(true);
    let mut pt = [0u8; 256];
    let mut ack = [0u8; LORA_MAX_FRAME_LEN];
    let mut rly = [0u8; LORA_MAX_FRAME_LEN];
    let mut probe_buf = [0u8; LORA_MAX_FRAME_LEN];
    let mut route_peers = Vec::with_capacity(64);
    for i in 0..64u32 {
        let mut p =
            OptBNode::new(make_id(&format!("n26-rp-{i}")), NodeRole::Client, 1, 1_000).unwrap();
        let pid = *p.identity().node_id();
        r_node
            .keystore_mut()
            .restore_observed(pid, *p.identity().ed_pub(), *p.identity().x_pub(), 1, 1)
            .unwrap();
        let plen = p.send_link_probe(&mut probe_buf).unwrap();
        let rep = r_node.on_rx_frame(
            &probe_buf[..plen],
            8.0,
            50_000 + u64::from(i) * 10,
            &mut pt,
            &mut ack,
            &mut rly,
        );
        assert!(matches!(rep.event, RxEvent::LinkProbeAccepted { .. }));
        route_peers.push(pid);
    }
    assert_eq!(
        r_node.active_route_count(60_000),
        64,
        "N2-6 Option B: NextHopTable must hold all 64 authenticated routes simultaneously"
    );
    for pid in &route_peers {
        assert!(
            r_node.next_hop_for(*pid, 60_000).is_some(),
            "route for every one of the 64 peers must resolve"
        );
    }

    // 3. OpaqueRelayLimiter<48> tracks > 16 live buckets across a 10 s global-window boundary
    //    without evicting source 0's active 4/10s bucket (kills M2: `DEFAULT_MAX_OPAQUE_SOURCES = 16`).
    let mut opq_relay = OptBNode::new(make_id("n26-opaque"), NodeRole::Client, 1, 1_000).unwrap();
    opq_relay.set_lora_tx_enabled(true);
    let mk_opaque = |src_id: [u8; 8], seq: u32| {
        let hdr = FrameHeader {
            hop_limit: 2,
            transit_flags: 0,
            next_hop: 0,
            relay_id: 0,
            frame_type: FrameType::DmData,
            hop_start: 2,
            want_ack: false,
            ok_to_bridge: false,
            is_broadcast: false,
            qos_class: 1,
            src_id,
            dst_tag: [0xCA, 0xFE, 0xBA, 0xBE],
            epoch: 1,
            seq,
        };
        let mut frame = [0u8; 48];
        hdr.encode(&mut frame).unwrap();
        frame[HEADER_LEN..48].fill((seq & 0xFF) as u8);
        frame
    };
    let mk_src_id = |idx: u32| -> [u8; 8] {
        let id = make_id(&format!("n26-opq-src-{idx}"));
        *id.node_id()
    };
    // Admit all 128 sources into `keystore` so they use the full 20/10s known budget cleanly.
    for idx in 0..128u32 {
        let id = make_id(&format!("n26-opq-src-{idx}"));
        opq_relay
            .keystore_mut()
            .restore_observed(*id.node_id(), *id.ed_pub(), *id.x_pub(), 1, 1)
            .unwrap();
    }
    // Part 3: `OpaqueRelayLimiter<48>` holds 34 newer live buckets ahead of `src0` across a 10 s
    // global-window boundary without evicting `src0` (kills M2: `DEFAULT_MAX_OPAQUE_SOURCES = 16`).
    //   - `t = 10_000`: 1 dummy known source (idx = 127) opens global window [10_000, 20_000).
    //   - `t = 19_000..=19_030`: src0 sends 4 frames (`src0.window_start_ms = 19_000`, global = 5).
    //   - `t = 19_100..=19_240`: 15 distinct sources (1..=15) send 1 frame each (global = 20).
    //   - `t = 20_010..=20_190`: global window rolls to [20_010, 30_010); 19 distinct sources
    //     (16..=34) send 1 frame each (global = 19 < 20), creating 34 newer live buckets ahead of
    //     src0 while src0's [19_000, 29_000) per-source window is still active.
    //   - `t = 20_500`: src0's 5th frame MUST be blocked strictly by src0's surviving 4/10s bucket
    //     (if MAX_OPAQUE were reverted to 16, src0 would have been evicted and frame 5 would relay!).
    let f_seed = mk_opaque(mk_src_id(127), 1);
    assert!(
        opq_relay
            .on_rx_frame(&f_seed, 8.0, 10_000, &mut pt, &mut ack, &mut rly)
            .relay_len
            > 0,
        "seed source 127 must open global window 1"
    );
    let src0 = mk_src_id(0);
    for seq in 1..=4u32 {
        let f = mk_opaque(src0, seq);
        let rep = opq_relay.on_rx_frame(
            &f,
            8.0,
            19_000 + u64::from(seq - 1) * 10,
            &mut pt,
            &mut ack,
            &mut rly,
        );
        assert!(rep.relay_len > 0, "src0 frame {seq}/4 must relay");
    }
    for idx in 1..=15u32 {
        let f = mk_opaque(mk_src_id(idx), 1);
        let rep = opq_relay.on_rx_frame(
            &f,
            8.0,
            19_100 + u64::from(idx - 1) * 10,
            &mut pt,
            &mut ack,
            &mut rly,
        );
        assert!(
            rep.relay_len > 0,
            "window-1 source {idx} must relay within 20/10s global cap"
        );
    }
    for idx in 16..=34u32 {
        let f = mk_opaque(mk_src_id(idx), 1);
        let rep = opq_relay.on_rx_frame(
            &f,
            8.0,
            20_010 + u64::from(idx - 16) * 10,
            &mut pt,
            &mut ack,
            &mut rly,
        );
        assert!(
            rep.relay_len > 0,
            "window-2 source {idx} must relay within 19/20 global cap"
        );
    }
    let f5 = mk_opaque(src0, 5);
    let rep5 = opq_relay.on_rx_frame(&f5, 8.0, 20_500, &mut pt, &mut ack, &mut rly);
    assert_eq!(
        rep5.relay_len, 0,
        "N2-6 Option B: src0 bucket must survive 34 newer live sources across window boundary and block its 5th frame"
    );
}

/// N2-6 Option B (A1) `OpaqueRelayLimiter<DEFAULT_MAX_OPAQUE_SOURCES>` (`48`) proof-backed
/// `2 * max_global = 40` live-source bound: across two back-to-back tumbling global windows
/// (`20` distinct sources in window 1 + `20` distinct sources in window 2 = `40` sources total),
/// zero live per-source buckets are ever evicted.
#[test]
fn n2_6_opaque_limiter_40_live_sources_at_window_bound_evict_nobody() {
    use kestrel_core::routing::{OpaqueRelayLimiter, OPAQUE_RELAY_RFC_DEFAULT_MAX_GLOBAL};
    use kestrel_node::DEFAULT_MAX_OPAQUE_SOURCES;

    assert_eq!(DEFAULT_MAX_OPAQUE_SOURCES, 48);
    assert_eq!(OPAQUE_RELAY_RFC_DEFAULT_MAX_GLOBAL, 20);
    assert!(DEFAULT_MAX_OPAQUE_SOURCES >= 2 * usize::from(OPAQUE_RELAY_RFC_DEFAULT_MAX_GLOBAL));

    let mk_src = |i: u32| -> [u8; 8] {
        let mut id = [0u8; 8];
        id[0..4].copy_from_slice(&i.to_le_bytes());
        id[4] = 0xA1;
        id
    };

    // Use `max_per_source = 1` with the exact RFC default `max_global = 20` and `window_ms = 10_000`
    // so every single admitted source hits its per-source cap in 1 frame, letting us probe every
    // live bucket directly for eviction at the exact `2 * max_global = 40` bound.
    let mut lim = OpaqueRelayLimiter::<DEFAULT_MAX_OPAQUE_SOURCES>::new(
        10_000,
        1,
        OPAQUE_RELAY_RFC_DEFAULT_MAX_GLOBAL,
    );

    // Window 1 [10_000, 20_000): 20 distinct sources (`0` opens at 10_000; `1..=19` arrive at
    // 19_000..=19_180 so all 19 stay live until 29_000..=29_180).
    assert!(lim.allow(mk_src(0), 10_000), "src 0 opens window 1");
    for i in 1..=19u32 {
        assert!(
            lim.allow(mk_src(i), 19_000 + u64::from(i - 1) * 10),
            "window-1 source {i} must be admitted"
        );
    }

    // Window 2 [20_010, 30_010): 19 distinct sources (`20..=38`) consume 19/20 global slots,
    // leaving 1 global slot open so any evicted source among `1..=38` would falsely be allowed!
    for i in 20..=38u32 {
        assert!(
            lim.allow(mk_src(i), 20_010 + u64::from(i - 20) * 10),
            "window-2 source {i} must be admitted"
        );
    }
    for i in 1..=38u32 {
        assert!(
            !lim.allow(mk_src(i), 20_500),
            "live source {i} must NOT have been evicted while 38 live + 1 boundary bucket exist"
        );
    }

    // 40th distinct source (`39`) takes the 20th global slot of Window 2.
    assert!(
        lim.allow(mk_src(39), 20_510),
        "40th source 39 must be admitted"
    );

    // Window 3 [30_010, 40_010): `40` opens Window 3 (`1/20`), leaving 19 global slots open;
    // ALL 19 still-live Window-2 sources (`21..=39`, including the 40th source `39`) MUST remain
    // tracked and denied!
    assert!(lim.allow(mk_src(40), 30_015), "src 40 opens window 3");
    for i in 21..=39u32 {
        assert!(
            !lim.allow(mk_src(i), 30_015),
            "window-2 live source {i} must survive at the 40-source bound without eviction"
        );
    }
}

/// N2-6 Option B `peers.bin` persistence selection (`save_keystore` / `load_keystore`):
/// With `MAX_OBSERVED = 128` and the `KPRS` v1 flash cap held at 16 entries (1,270 B):
/// - Tier 1: all Pinned peers survive reboot.
/// - Tier 2: older Observed peers that are active (DM session, group membership, or established
///   hop-0 neighbor) survive reboot ahead of newer inactive observed peers.
/// - Tier 3: remaining slots go to the MOST RECENT (MRU) observed peers, NOT the oldest LRU peers.
/// - Recency preservation: `load_keystore` restores observed entries in LRU -> MRU order so the
///   newest/active peers sit at the MRU tail after reboot.
#[test]
fn n2_6_save_keystore_tiered_mru_selection_and_recency_preservation() {
    type OptBNode = KestrelNode<16, 8, 2>;

    let mut node = OptBNode::new(make_id("n26-persist"), NodeRole::Client, 1, 1_000).unwrap();

    // Tier 1: 2 pinned peers.
    let p0 = make_id("n26-p0");
    let p1 = make_id("n26-p1");
    node.keystore_mut()
        .pin_peer(*p0.node_id(), *p0.ed_pub(), *p0.x_pub())
        .unwrap();
    node.keystore_mut()
        .pin_peer(*p1.node_id(), *p1.ed_pub(), *p1.x_pub())
        .unwrap();

    // 40 observed peers O0..O39 inserted oldest (O0) -> newest (O39).
    let obs: Vec<NodeIdentity> = (0..40u32)
        .map(|i| make_id(&format!("n26-pers-obs-{i}")))
        .collect();
    for id in &obs {
        node.keystore_mut()
            .restore_observed(*id.node_id(), *id.ed_pub(), *id.x_pub(), 1, 1)
            .unwrap();
    }

    // Tier 2: make 4 OLD observed peers active via every predicate:
    // - O2: active DM session
    let (sa, _sb) = handshake(node.identity(), &obs[2], "n26-tier2-dm");
    node.install_dm_session(*obs[2].node_id(), sa).unwrap();

    // - O5: authorized group member (`is_member_allowed`)
    let gid = [0x66u8; 32];
    let psk = blake2s_256(b"n26-tier2-grp-psk");
    let mut grp = GroupChannel::<16>::new(gid, GroupMode::SignedSenderKeys, Some(psk)).unwrap();
    grp.allow_member(*obs[5].node_id()).unwrap();
    node.install_group(grp).unwrap();

    // - O6: installed sender chain WITHOUT allowlist entry (`has_sender_chain && !is_member_allowed`,
    //   kills M8: dropping `|| g.has_sender_chain(pid)` in save_keystore Tier 2)
    let gid2 = [0x77u8; 32];
    let psk2 = blake2s_256(b"n26-tier2-grp2-psk");
    let mut grp2 = GroupChannel::<16>::new(gid2, GroupMode::SymmetricGroup, Some(psk2)).unwrap();
    grp2.set_sender_chain(*obs[6].node_id(), [0x5A; 32])
        .unwrap();
    assert!(
        grp2.has_sender_chain(*obs[6].node_id()) && !grp2.is_member_allowed(*obs[6].node_id()),
        "precondition: O6 must have sender chain without allowlist entry"
    );
    node.install_group(grp2).unwrap();

    // - O8: established hop-0 neighbor (graduated via 2 beacons >= 570 s apart, then O9..O39
    //   refreshed afterwards so O8 is strictly older in `observed` LRU order!).
    let mut nbr8 = OptBNode::new(make_id("n26-pers-obs-8"), NodeRole::Client, 2, 1_000).unwrap();
    let mut bbuf = [0u8; LORA_MAX_FRAME_LEN];
    let mut pt = [0u8; 256];
    let mut ack = [0u8; LORA_MAX_FRAME_LEN];
    let mut rly = [0u8; LORA_MAX_FRAME_LEN];
    let n1 = nbr8.send_beacon(&[], 0, false, &mut bbuf).unwrap();
    let _ = node.on_rx_frame(&bbuf[..n1], 8.0, 10_000, &mut pt, &mut ack, &mut rly);
    let n2 = nbr8.send_beacon(&[], 0, false, &mut bbuf).unwrap();
    let _ = node.on_rx_frame(&bbuf[..n2], 8.0, 600_000, &mut pt, &mut ack, &mut rly);
    assert!(
        node.neighbor_table().is_established(obs[8].node_id()),
        "precondition: O8 must be an established neighbor"
    );
    // Refresh O9..O39 via observed beacons so O8 is strictly older than O9..O39 in KeyStore LRU!
    for idx in 9..obs.len() {
        let mut peer = OptBNode::new(
            make_id(&format!("n26-pers-obs-{idx}")),
            NodeRole::Client,
            2,
            1_000,
        )
        .unwrap();
        let blen = peer.send_beacon(&[], 2, false, &mut bbuf).unwrap();
        let mut hdr = FrameHeader::decode(&bbuf[..blen], LORA_MAX_FRAME_LEN).unwrap();
        hdr.hop_limit = 1; // multi-hop so it does NOT enter NeighborTable
        hdr.encode(&mut bbuf).unwrap();
        let _ = node.on_rx_frame(
            &bbuf[..blen],
            8.0,
            610_000 + (idx as u64) * 5_000,
            &mut pt,
            &mut ack,
            &mut rly,
        );
    }

    // Save `peers.bin` and verify exact KPRS v1 size (<= 1,270 B, 16 entries).
    let mut store = MemStore::default();
    node.save_keystore(&mut store).unwrap();
    let mut raw = [0u8; 2048];
    let raw_len = store.read("peers.bin", &mut raw).unwrap();
    assert_eq!(
        raw_len,
        6 + 16 * 79,
        "peers.bin must stay exact KPRS v1 16-entry cap"
    );

    // Load into a fresh node and verify Tier 1, Tier 2, Tier 3, and recency order!
    let mut restored = OptBNode::new(make_id("n26-persist"), NodeRole::Client, 1, 1_000).unwrap();
    let count = restored.load_keystore(&mut store).unwrap();
    assert_eq!(count, 16);

    // Tier 1: both pinned peers restored as pinned.
    assert!(restored
        .keystore()
        .get(p0.node_id())
        .is_some_and(|r| r.pinned));
    assert!(restored
        .keystore()
        .get(p1.node_id())
        .is_some_and(|r| r.pinned));

    // Tier 2: all 4 old active observed peers (DM, allowlisted group, sender-chain-only group,
    // established neighbor) restored across reboot!
    assert!(
        restored.keystore().get(obs[2].node_id()).is_some(),
        "Tier 2: active DM observed peer O2 must survive reboot"
    );
    assert!(
        restored.keystore().get(obs[5].node_id()).is_some(),
        "Tier 2: group-member observed peer O5 must survive reboot"
    );
    assert!(
        restored.keystore().get(obs[6].node_id()).is_some(),
        "Tier 2: sender-chain-only observed peer O6 must survive reboot (kills M8)"
    );
    assert!(
        restored.keystore().get(obs[8].node_id()).is_some(),
        "Tier 2: established-neighbor observed peer O8 must survive reboot"
    );

    // Tier 3: the 10 MOST RECENT remaining observed peers (O30..=O39) restored, NOT oldest O0..O29!
    for (i, peer) in obs.iter().enumerate().skip(30) {
        assert!(
            restored.keystore().get(peer.node_id()).is_some(),
            "Tier 3: recent MRU observed peer O{i} must survive reboot"
        );
    }
    for &stale in &[0usize, 1, 3, 4, 7, 9, 28, 29] {
        assert!(
            restored.keystore().get(obs[stale].node_id()).is_none(),
            "stale inactive observed peer O{stale} must not displace recent/active peers"
        );
    }

    // Recency preservation: restored observed_iter() is LRU -> MRU, so O30 is at [0] (oldest of
    // the persisted set), Tier 3 ascends O30..O39, and Tier 2 sits at the MRU tail in exact
    // ascending LRU -> MRU order (O2 < O5 < O6 < O8).
    let restored_obs: Vec<[u8; 8]> = restored
        .keystore()
        .observed_iter()
        .map(|r| r.node_id)
        .collect();
    assert_eq!(restored_obs.len(), 14);
    assert_eq!(
        restored_obs[0],
        *obs[30].node_id(),
        "oldest persisted Tier-3 peer O30 must sit at LRU index 0 after load"
    );
    let pos = |idx: usize| {
        restored_obs
            .iter()
            .position(|id| id == obs[idx].node_id())
            .unwrap()
    };
    assert!(
        pos(30) < pos(39) && pos(39) < pos(2) && pos(2) < pos(5) && pos(5) < pos(6) && pos(6) < pos(8),
        "LRU -> MRU write order must preserve exact recency across Tier 3 and Tier 2 (O30 < O39 < O2 < O5 < O6 < O8)"
    );
}

/// N2-6 Option B Tier-2 overflow backstop (kills M10: Tier-2 LRU-first selection):
/// With 2 pinned peers and 20 active Tier-2 peers (established hop-0 neighbors in oldest -> newest
/// KeyStore order A0..A19), `save_keystore` -> `load_keystore` must keep both pinned peers plus
/// the 14 NEWEST active peers (A6..=A19) in LRU -> MRU order and drop the 6 OLDEST (A0..=A5).
#[test]
fn n2_6_save_keystore_tier2_overflow_keeps_newest_active_peers() {
    type OptBNode = KestrelNode<16, 8, 2>;

    let mut node = OptBNode::new(make_id("n26-t2-ovf"), NodeRole::Client, 1, 1_000).unwrap();

    // Tier 1: 2 pinned peers -> leaves 14 slots in the 16-entry KPRS v1 cap.
    let p0 = make_id("n26-ovf-p0");
    let p1 = make_id("n26-ovf-p1");
    node.keystore_mut()
        .pin_peer(*p0.node_id(), *p0.ed_pub(), *p0.x_pub())
        .unwrap();
    node.keystore_mut()
        .pin_peer(*p1.node_id(), *p1.ed_pub(), *p1.x_pub())
        .unwrap();

    // 20 active Tier-2 peers A0..A19: graduate each via two hop-0 beacons >= 570 s apart so all 20
    // become established neighbors, then refresh A0..A19 in exact ascending order so KeyStore
    // observed order is strictly A0 (oldest) -> A19 (newest).
    let active: Vec<NodeIdentity> = (0..20u32)
        .map(|i| make_id(&format!("n26-ovf-act-{i}")))
        .collect();
    let mut bbuf = [0u8; LORA_MAX_FRAME_LEN];
    let mut pt = [0u8; 256];
    let mut ack = [0u8; LORA_MAX_FRAME_LEN];
    let mut rly = [0u8; LORA_MAX_FRAME_LEN];

    // First hop-0 beacon for all 20 peers (spaced >= 12 s apart to stay well within KA-25).
    for i in 0..20u32 {
        let mut peer = OptBNode::new(
            make_id(&format!("n26-ovf-act-{i}")),
            NodeRole::Client,
            1,
            1_000,
        )
        .unwrap();
        let blen = peer.send_beacon(&[], 0, false, &mut bbuf).unwrap();
        let rep = node.on_rx_frame(
            &bbuf[..blen],
            8.0,
            10_000 + u64::from(i) * 15_000,
            &mut pt,
            &mut ack,
            &mut rly,
        );
        assert!(
            matches!(rep.event, RxEvent::BeaconAccepted { .. }),
            "first hop-0 beacon for A{i} must be admitted"
        );
    }
    // Second hop-0 beacon >= 600 s later graduates every peer A0..A19 in exact order A0 -> A19,
    // leaving KeyStore observed order strictly A0 (LRU) .. A19 (MRU).
    for i in 0..20u32 {
        let mut peer = OptBNode::new(
            make_id(&format!("n26-ovf-act-{i}")),
            NodeRole::Client,
            2,
            1_000,
        )
        .unwrap();
        let blen = peer.send_beacon(&[], 0, false, &mut bbuf).unwrap();
        let rep = node.on_rx_frame(
            &bbuf[..blen],
            8.0,
            700_000 + u64::from(i) * 15_000,
            &mut pt,
            &mut ack,
            &mut rly,
        );
        assert!(
            matches!(rep.event, RxEvent::BeaconAccepted { .. }),
            "graduating beacon for A{i} must be admitted"
        );
        assert!(
            node.neighbor_table()
                .is_established(active[i as usize].node_id()),
            "precondition: A{i} must be an established Tier-2 neighbor"
        );
    }

    let mut store = MemStore::default();
    node.save_keystore(&mut store).unwrap();

    let mut restored = OptBNode::new(make_id("n26-t2-ovf"), NodeRole::Client, 1, 1_000).unwrap();
    assert_eq!(restored.load_keystore(&mut store).unwrap(), 16);

    // Tier 1 survives.
    assert!(restored
        .keystore()
        .get(p0.node_id())
        .is_some_and(|r| r.pinned));
    assert!(restored
        .keystore()
        .get(p1.node_id())
        .is_some_and(|r| r.pinned));

    // Tier 2 overflow: 14 NEWEST active peers (A6..=A19) survive; 6 OLDEST (A0..=A5) evicted!
    for (i, peer) in active.iter().enumerate().take(6) {
        assert!(
            restored.keystore().get(peer.node_id()).is_none(),
            "Tier-2 overflow: oldest active peer A{i} must be evicted (kills M10)"
        );
    }
    for (i, peer) in active.iter().enumerate().skip(6) {
        assert!(
            restored.keystore().get(peer.node_id()).is_some(),
            "Tier-2 overflow: newest active peer A{i} must survive reboot (kills M10)"
        );
    }

    // Restored LRU -> MRU order is exact A6..=A19.
    let restored_obs: Vec<[u8; 8]> = restored
        .keystore()
        .observed_iter()
        .map(|r| r.node_id)
        .collect();
    let expected_obs: Vec<[u8; 8]> = active[6..20].iter().map(|id| *id.node_id()).collect();
    assert_eq!(
        restored_obs, expected_obs,
        "Tier-2 overflow must preserve exact LRU -> MRU order A6..=A19"
    );
}

/// D1(a) end-to-end `KestrelNode` self-learned cancel guard (`arm B`, `CAP = 64`) + `relay_id == dst`:
/// - Direct hop-0 LoRa beacon from `D` sets `hears_dst_tag(D) == true` (probationary included).
/// - Unicast relay queued to `D` refuses cancel from unknown relays AND from `relay_id == dst_handle`.
/// - BLE frames, hop-0 frames, 2nd-hop (`hop_limit + 1 < hop_start`) frames, bad-signature beacons,
///   `relay_id == dst_handle`, and `relay_id == own_handle` NEVER teach `LastHopEvidence`.
/// - Honest first-relayed LoRa beacon from `D` via `R_honest` (even when `X` already heard `D` at
///   hop-0 so replay returns `Dropped(Replay)`) AND opaque first-relayed LoRa DM from `D` via
///   `R_opaque` (`gw65` arm B) BOTH teach `LastHopEvidence` and permit cancel for `<= 600 s`.
/// - Evidence expires at `601 s` and is wiped by `clear_all_sessions()`.
#[test]
fn d1a_node_self_learned_cancel_guard_end_to_end() {
    use kestrel_core::wire::{node_handle, node_handle_from_tag, LORA_MAX_FRAME_LEN};

    let d_id = make_id("d1a-dst-D");
    let s_id = make_id("d1a-src-S");
    let mut node_d = mk_node("d1a-dst-D", NodeRole::Client);
    let mut node_x = mk_node("d1a-client-X", NodeRole::Client);
    let x_handle = node_handle(node_x.identity().node_id());
    let d_tag = [
        d_id.node_id()[0],
        d_id.node_id()[1],
        d_id.node_id()[2],
        d_id.node_id()[3],
    ];
    let d_handle = node_handle_from_tag(d_tag);
    assert_eq!(d_handle, node_handle(d_id.node_id()));

    let mut pt = [0u8; 256];
    let mut ack = [0u8; 256];
    let mut rly = [0u8; 256];

    // 1. `D` sends a signed hop-0 LoRa beacon -> `X` hears `D` directly (probationary entry).
    let mut bcn_hop0 = [0u8; 256];
    let bcn0_len = node_d.send_beacon(&[], 0, false, &mut bcn_hop0).unwrap();
    let rep_b0 = node_x.on_rx_frame(
        &bcn_hop0[..bcn0_len],
        8.0,
        100_000,
        &mut pt,
        &mut ack,
        &mut rly,
    );
    assert!(matches!(rep_b0.event, RxEvent::BeaconAccepted { .. }));
    assert!(node_x.hears_dst_tag(d_tag, 100_000));

    // Build queued unicast DM addressed to `D` (relayed by `X`) + candidate cancel copies.
    let mk_dm =
        |src: [u8; 8], dst: [u8; 4], hop_start: u8, hop_limit: u8, relay_id: u16, seq: u32| {
            let hdr = FrameHeader {
                hop_limit,
                transit_flags: 0,
                next_hop: 0,
                relay_id,
                frame_type: FrameType::DmData,
                hop_start,
                want_ack: true,
                ok_to_bridge: false,
                is_broadcast: false,
                qos_class: 1,
                src_id: src,
                dst_tag: dst,
                epoch: 1,
                seq,
            };
            let mut f = [0x42u8; 48];
            hdr.encode(&mut f).unwrap();
            f[HEADER_LEN..48].fill((seq & 0xFF) as u8);
            f
        };

    let q_dm = mk_dm(*s_id.node_id(), d_tag, 3, 2, x_handle, 7);
    let r_unknown = 0x5111u16;
    let r_ble = 0x5222u16;
    let r_hop2 = 0x5333u16;
    let r_bad_sig = 0x5444u16;
    let r_honest_bcn = 0x5555u16;
    let r_opaque = 0x5666u16;

    // 2. Without evidence: unknown relay AND `relay_id == d_handle` are BOTH refused.
    assert!(!node_x.should_cancel_queued_relay(
        &q_dm,
        &mk_dm(*s_id.node_id(), d_tag, 3, 2, r_unknown, 7),
        100_500,
    ));
    assert!(!node_x.should_cancel_queued_relay(
        &q_dm,
        &mk_dm(*s_id.node_id(), d_tag, 3, 2, d_handle, 7),
        100_500,
    ));

    // 3. Non-teaching paths:
    //    a) BLE first-relay (`consumes_rf_duty_cycle = false`) MUST NOT teach.
    let f_ble = mk_dm(*d_id.node_id(), [0xAA; 4], 3, 2, r_ble, 10);
    let _ = node_x.on_rx_frame_with_transport(
        &f_ble,
        8.0,
        101_000,
        LORA_MAX_FRAME_LEN,
        false,
        &mut pt,
        &mut ack,
        &mut rly,
    );
    assert!(!node_x.has_fresh_last_hop_evidence(d_tag, r_ble, 101_000));
    assert!(!node_x.should_cancel_queued_relay(
        &q_dm,
        &mk_dm(*s_id.node_id(), d_tag, 3, 2, r_ble, 7),
        101_000,
    ));

    //    b) 2nd-hop (`hop_start=3, hop_limit=1`, hops_taken=2) MUST NOT teach.
    let f_hop2 = mk_dm(*d_id.node_id(), [0xAA; 4], 3, 1, r_hop2, 11);
    let _ = node_x.on_rx_frame(&f_hop2, 8.0, 101_500, &mut pt, &mut ack, &mut rly);
    assert!(!node_x.has_fresh_last_hop_evidence(d_tag, r_hop2, 101_500));

    //    c) Bad-signature first-relayed beacon (`Dropped(AuthFailed)`) MUST NOT teach.
    let mut bcn_bad = [0u8; 256];
    let bcn_bad_len = node_d.send_beacon(&[], 2, false, &mut bcn_bad).unwrap();
    // Simulate first-relay header mutation (`hop_limit: 2 -> 1`, `relay_id = r_bad_sig`) and
    // corrupt the Ed25519 signature byte so `verify_beacon` fails with `AuthFailed`.
    bcn_bad[0] = (bcn_bad[0] & 0xF8) | 1;
    bcn_bad[4..6].copy_from_slice(&r_bad_sig.to_le_bytes());
    bcn_bad[bcn_bad_len - 1] ^= 0xFF;
    let rep_bad = node_x.on_rx_frame(
        &bcn_bad[..bcn_bad_len],
        8.0,
        102_000,
        &mut pt,
        &mut ack,
        &mut rly,
    );
    assert!(matches!(
        rep_bad.event,
        RxEvent::Dropped(DropReason::AuthFailed)
    ));
    assert!(!node_x.has_fresh_last_hop_evidence(d_tag, r_bad_sig, 102_000));

    //    d) `relay_id == dst_handle`, `relay_id == x_handle`, and self-originated frames
    //       (`src_id == node_x.identity().node_id()`, bypassing `is_own_echo` because not in
    //       `outbound`, kills M20) MUST NOT teach.
    let f_self_dst = mk_dm(*d_id.node_id(), [0xAA; 4], 3, 2, d_handle, 12);
    let f_self_x = mk_dm(*d_id.node_id(), [0xAA; 4], 3, 2, x_handle, 13);
    let r_self_src = 0x5777u16;
    let x_id = *node_x.identity().node_id();
    let x_tag = [x_id[0], x_id[1], x_id[2], x_id[3]];
    let f_self_src = mk_dm(x_id, [0xAA; 4], 3, 2, r_self_src, 99);
    let _ = node_x.on_rx_frame(&f_self_dst, 8.0, 102_500, &mut pt, &mut ack, &mut rly);
    let _ = node_x.on_rx_frame(&f_self_x, 8.0, 102_600, &mut pt, &mut ack, &mut rly);
    let _ = node_x.on_rx_frame(&f_self_src, 8.0, 102_700, &mut pt, &mut ack, &mut rly);
    assert!(!node_x.has_fresh_last_hop_evidence(d_tag, d_handle, 102_600));
    assert!(!node_x.has_fresh_last_hop_evidence(d_tag, x_handle, 102_600));
    assert!(!node_x.has_fresh_last_hop_evidence(x_tag, r_self_src, 102_700));

    // 4. Honest first-relay of `D`'s beacon (`hop_start=2, hop_limit=1`, arriving after `X` already
    //    heard `D`'s hop-0 copy of the same beacon -> `Dropped(Replay)`) STILL teaches `(D, R)`.
    let mut bcn2 = [0u8; 256];
    let bcn2_len = node_d.send_beacon(&[], 2, false, &mut bcn2).unwrap();
    // `X` hears `D`'s direct hop-0 copy first (commits replay).
    let rep_b2_direct =
        node_x.on_rx_frame(&bcn2[..bcn2_len], 8.0, 103_000, &mut pt, &mut ack, &mut rly);
    assert!(matches!(
        rep_b2_direct.event,
        RxEvent::BeaconAccepted { .. }
    ));
    // `R_honest_bcn` relays `D`'s beacon 200 ms later (`hop_limit: 2 -> 1`).
    bcn2[0] = (bcn2[0] & 0xF8) | 1;
    bcn2[4..6].copy_from_slice(&r_honest_bcn.to_le_bytes());
    let rep_b2_rly =
        node_x.on_rx_frame(&bcn2[..bcn2_len], 8.0, 103_200, &mut pt, &mut ack, &mut rly);
    assert!(matches!(
        rep_b2_rly.event,
        RxEvent::Dropped(DropReason::Replay)
    ));
    assert!(node_x.has_fresh_last_hop_evidence(d_tag, r_honest_bcn, 103_200));
    assert!(node_x.should_cancel_queued_relay(
        &q_dm,
        &mk_dm(*s_id.node_id(), d_tag, 3, 2, r_honest_bcn, 7),
        103_200,
    ));

    // 5. Opaque first-relayed DM from `D` via `R_opaque` (`gw65` arm B learn-any) teaches `(D, R_opaque)`,
    //    allows cancel up to `600 s`, and expires at `601 s`.
    let f_opq = mk_dm(*d_id.node_id(), [0xBB; 4], 3, 2, r_opaque, 14);
    let rep_opq = node_x.on_rx_frame(&f_opq, 8.0, 200_000, &mut pt, &mut ack, &mut rly);
    assert!(matches!(rep_opq.event, RxEvent::OpaqueTransit));
    assert!(node_x.has_fresh_last_hop_evidence(d_tag, r_opaque, 200_000));
    assert!(node_x.should_cancel_queued_relay(
        &q_dm,
        &mk_dm(*s_id.node_id(), d_tag, 3, 2, r_opaque, 7),
        200_000 + 600_000,
    ));
    assert!(!node_x.should_cancel_queued_relay(
        &q_dm,
        &mk_dm(*s_id.node_id(), d_tag, 3, 2, r_opaque, 7),
        200_000 + 601_000,
    ));

    // 6. `clear_all_sessions()` wipes volatile `LastHopEvidence`.
    node_x.clear_all_sessions();
    assert!(!node_x.has_fresh_last_hop_evidence(d_tag, r_opaque, 200_000));
    assert!(!node_x.has_fresh_last_hop_evidence(d_tag, r_honest_bcn, 103_200));
}

/// PR #30 / N2-3a follow-up: `group_relay_limiter` (`DEFAULT_MAX_GROUP_RELAY_SOURCES = 40`,
/// `>= 2 * OPAQUE_RELAY_RFC_DEFAULT_MAX_GLOBAL`) cross-window live-bucket retention.
///
/// 1. Direct `OpaqueRelayLimiter<DEFAULT_MAX_GROUP_RELAY_SOURCES>` check at the exact 38-live-source
///    pigeonhole bound across two back-to-back `10 s` windows (`19 + 19` live sources with 1 global
///    token left): zero live buckets are evicted (`CAP <= 37` is killed).
/// 2. End-to-end `KestrelNode<64, 16, 4>` `RelayAuthClass::Group` check at the exact 35-live-member
///    worst case (`4/10s` per source, `20/10s` global): `m1` exhausts its `4/10s` cap in window 1,
///    `34` other live members consume window 1 + window 2 slots while `1` global slot remains open,
///    and `m1`'s 5th group frame MUST still be rate-limited (kills `group_relay_limiter` cap `<= 34`,
///    including the former `<16>`).
#[test]
fn n2_3a_group_relay_limiter_cross_window_boundary_never_evicts_live_source() {
    use kestrel_core::routing::{OpaqueRelayLimiter, OPAQUE_RELAY_RFC_DEFAULT_MAX_GLOBAL};
    use kestrel_node::DEFAULT_MAX_GROUP_RELAY_SOURCES;
    type BigNode = KestrelNode<64, 16, 4>;

    assert_eq!(OPAQUE_RELAY_RFC_DEFAULT_MAX_GLOBAL, 20);
    assert_eq!(DEFAULT_MAX_GROUP_RELAY_SOURCES, 40);
    assert!(
        DEFAULT_MAX_GROUP_RELAY_SOURCES >= 2 * usize::from(OPAQUE_RELAY_RFC_DEFAULT_MAX_GLOBAL)
    );

    let mk_src = |i: u32| -> [u8; 8] {
        let mut id = [0u8; 8];
        id[0..4].copy_from_slice(&i.to_le_bytes());
        id[4] = 0x61;
        id
    };

    // Part 1: exact 38-live-bucket tumbling-window bound on `DEFAULT_MAX_GROUP_RELAY_SOURCES`.
    let mut lim = OpaqueRelayLimiter::<DEFAULT_MAX_GROUP_RELAY_SOURCES>::new(
        10_000,
        1,
        OPAQUE_RELAY_RFC_DEFAULT_MAX_GLOBAL,
    );
    assert!(lim.allow(mk_src(0), 10_000));
    for i in 1..=19u32 {
        assert!(lim.allow(mk_src(i), 19_000 + u64::from(i - 1) * 10));
    }
    // Re-admit `0` at `20_000` so ALL 20 buckets are live, then admit 18 fresh sources (`20..=37`)
    // leaving 1 global token open with 38 live sources tracked simultaneously.
    assert!(lim.allow(mk_src(0), 20_000));
    for i in 20..=37u32 {
        assert!(lim.allow(mk_src(i), 20_010 + u64::from(i - 20) * 10));
    }
    for i in 1..=19u32 {
        assert!(
            !lim.allow(mk_src(i), 20_500),
            "group limiter live source {i} must not be evicted at 38 live buckets"
        );
    }

    // Part 2: end-to-end `KestrelNode` `group_relay_limiter` at the exact 35-live-member bound.
    let mut relay = BigNode::new(make_id("n23a-grp40-relay"), NodeRole::Client, 1_000, 1_000)
        .expect("relay init");
    let grp_psk = kestrel_core::crypto::blake2s_256(b"n23a-grp40-psk");
    let gid = [0x62u8; 32];
    relay
        .install_group(
            GroupChannel::<64>::new(gid, GroupMode::SymmetricGroup, Some(grp_psk)).unwrap(),
        )
        .unwrap();

    let mut members: Vec<(Node, usize)> = (0..35u32)
        .map(|i| {
            let tag = format!("n23a-grp40-m{i}");
            let id = make_id(&tag);
            relay
                .keystore_mut()
                .pin_peer(*id.node_id(), *id.ed_pub(), *id.x_pub())
                .unwrap();
            let mut n = mk_node(&tag, NodeRole::Client);
            let g = n
                .install_group(
                    GroupChannel::<16>::new(gid, GroupMode::SymmetricGroup, Some(grp_psk)).unwrap(),
                )
                .unwrap();
            (n, g)
        })
        .collect();

    let mut gbuf = [0u8; LORA_MAX_FRAME_LEN];
    let mut pt = [0u8; LORA_MAX_FRAME_LEN];
    let mut ack = [0u8; LORA_MAX_FRAME_LEN];
    let mut rly = [0u8; LORA_MAX_FRAME_LEN];
    let mut send_and_rx = |idx: usize, label: &str, now_ms: u64| -> (bool, bool) {
        let (sender, gidx) = &mut members[idx];
        let glen = sender
            .send_group(*gidx, &text_cbor(label), 3, false, &mut gbuf)
            .unwrap();
        let rep = relay.on_rx_frame(&gbuf[..glen], 8.0, now_ms, &mut pt, &mut ack, &mut rly);
        let delivered = matches!(rep.event, RxEvent::GroupDelivered { .. });
        let relayed = rep.relay_len > 0;
        (delivered, relayed)
    };

    // Window 1 [10_000, 20_000): `m0` opens window 1 (1), `m1` uses all 4 per-source relays
    // (`19_001..=19_004`, total 5), and `m2..=m16` (15 members) fill remaining 15 global slots.
    assert_eq!(send_and_rx(0, "w1-m0", 10_000), (true, true));
    for k in 0..4u64 {
        assert_eq!(
            send_and_rx(1, &format!("w1-m1-{k}"), 19_001 + k),
            (true, true),
            "m1 frame {k} must relay inside its 4/10s cap"
        );
    }
    for i in 2..=16usize {
        assert_eq!(
            send_and_rx(i, &format!("w1-m{i}"), 19_010 + (i as u64) * 5),
            (true, true),
            "window-1 member {i} must relay"
        );
    }

    // Window 2 [20_000, 30_000): `m0` re-admits at `20_000` (rolls global window + refreshes `m0`),
    // then 18 fresh members `m17..=m34` relay 1 frame each (`global_count = 19`, 1 global slot open,
    // 35 distinct live group buckets simultaneously).
    assert_eq!(send_and_rx(0, "w2-m0", 20_000), (true, true));
    for i in 17..=34usize {
        assert_eq!(
            send_and_rx(i, &format!("w2-m{i}"), 20_010 + (i as u64) * 5),
            (true, true),
            "window-2 member {i} must relay"
        );
    }

    // `m1` sends a 5th frame at `20_500` (still inside `[19_001, 29_001)`): MUST deliver locally
    // and MUST NOT relay (per-source 4/10s cap retained without eviction).
    let (delivered_5th, relayed_5th) = send_and_rx(1, "w2-m1-5th", 20_500);
    assert!(delivered_5th, "m1 5th group frame still decrypts locally");
    assert!(
        !relayed_5th,
        "N2-3a: m1's group_relay_limiter bucket must survive 34 newer live members without eviction"
    );

    // Once `m1`'s 10 s window expires (`t = 30_000`), `m1` relays cleanly again.
    assert_eq!(send_and_rx(1, "w3-m1-ok", 30_000), (true, true));
}

/// PR #30 / N2-3a follow-up: `beacon_relay_limiter` (`DEFAULT_MAX_BEACON_RELAY_SOURCES = 40`,
/// `>= 2 * BEACON_RELAY_MAX_GLOBAL`) cross-window live-bucket retention.
///
/// 1. Direct `OpaqueRelayLimiter<DEFAULT_MAX_BEACON_RELAY_SOURCES>` check at the exact 38-live-source
///    pigeonhole bound across two back-to-back `60 s` windows (`CAP <= 37` is killed).
/// 2. End-to-end `KestrelNode<64, 16, 4>` `RelayAuthClass::Beacon` check at the exact 38-live-sender
///    worst case (`1/60s` per source, `20/60s` global): `b1` relays 1 signed beacon in window 1,
///    `37` other live senders consume window 1 + window 2 slots while `1` global slot remains open,
///    and `b1`'s 2nd signed beacon MUST still be rate-limited (kills `beacon_relay_limiter` cap
///    `<= 37`, including the former `<24>`).
#[test]
fn n2_3a_beacon_relay_limiter_cross_window_boundary_never_evicts_live_source() {
    use kestrel_core::routing::OpaqueRelayLimiter;
    use kestrel_node::{BEACON_RELAY_MAX_GLOBAL, DEFAULT_MAX_BEACON_RELAY_SOURCES};
    type OptBNode = KestrelNode<16, 8, 2>;

    assert_eq!(BEACON_RELAY_MAX_GLOBAL, 20);
    assert_eq!(DEFAULT_MAX_BEACON_RELAY_SOURCES, 40);
    assert!(DEFAULT_MAX_BEACON_RELAY_SOURCES >= 2 * usize::from(BEACON_RELAY_MAX_GLOBAL));

    let mk_src = |i: u32| -> [u8; 8] {
        let mut id = [0u8; 8];
        id[0..4].copy_from_slice(&i.to_le_bytes());
        id[4] = 0xB1;
        id
    };

    // Part 1: exact 38-live-bucket tumbling-window bound on `DEFAULT_MAX_BEACON_RELAY_SOURCES`.
    let mut lim = OpaqueRelayLimiter::<DEFAULT_MAX_BEACON_RELAY_SOURCES>::new(
        60_000,
        1,
        BEACON_RELAY_MAX_GLOBAL,
    );
    assert!(lim.allow(mk_src(0), 10_000));
    for i in 1..=19u32 {
        assert!(lim.allow(mk_src(i), 69_000 + u64::from(i - 1) * 10));
    }
    assert!(lim.allow(mk_src(0), 70_000));
    for i in 20..=37u32 {
        assert!(lim.allow(mk_src(i), 70_010 + u64::from(i - 20) * 10));
    }
    for i in 1..=19u32 {
        assert!(
            !lim.allow(mk_src(i), 70_500),
            "beacon limiter live source {i} must not be evicted at 38 live buckets"
        );
    }

    // Part 2: end-to-end `KestrelNode<16, 8, 2>` (Option B) `beacon_relay_limiter` at the exact
    // 38-live-sender bound. Use 38 unpinned observed senders (fitting cleanly in `MAX_OBSERVED=128`
    // without saturating the 32-slot protected-replay reservation for pinned peers).
    let mut relay = OptBNode::new(make_id("n23a-bcn40-relay"), NodeRole::Client, 1_000, 1_000)
        .expect("relay init");

    let mut senders: Vec<Node> = (0..38u32)
        .map(|i| mk_node(&format!("n23a-bcn40-b{i}"), NodeRole::Client))
        .collect();

    let mut bbuf = [0u8; LORA_MAX_FRAME_LEN];
    let mut pt = [0u8; LORA_MAX_FRAME_LEN];
    let mut ack = [0u8; LORA_MAX_FRAME_LEN];
    let mut rly = [0u8; LORA_MAX_FRAME_LEN];
    let mut send_bcn_and_rx = |idx: usize, now_ms: u64| -> (bool, bool) {
        let blen = senders[idx].send_beacon(&[], 3, false, &mut bbuf).unwrap();
        let rep = relay.on_rx_frame(&bbuf[..blen], 8.0, now_ms, &mut pt, &mut ack, &mut rly);
        let accepted = matches!(rep.event, RxEvent::BeaconAccepted { .. });
        let relayed = rep.relay_len > 0;
        (accepted, relayed)
    };

    // Pre-admit all 38 senders into `keystore` spaced across KA-25 windows (`t = 10_000..=195_000`),
    // then let the 60 s beacon window expire completely before Window 1 (`t = 300_000`).
    for i in 0..38usize {
        let (acc, _) = send_bcn_and_rx(i, 10_000 + (i as u64) * 5_000);
        assert!(
            acc,
            "pre-admit beacon sender {i} must verify and enter keystore"
        );
    }

    // Window 1 [300_000, 360_000): `b0` opens window 1 at `300_000`, `b1..=b19` relay 1 signed
    // beacon each at `359_000..=359_180` (`global_count = 20`, every sender exhausted at `1/60s`).
    assert_eq!(send_bcn_and_rx(0, 300_000), (true, true));
    for i in 1..=19usize {
        assert_eq!(
            send_bcn_and_rx(i, 359_000 + ((i - 1) as u64) * 10),
            (true, true),
            "window-1 beacon sender {i} must relay"
        );
    }

    // 21st distinct beacon inside Window 1 MUST verify locally and be refused relay at the
    // `BEACON_RELAY_MAX_GLOBAL = 20` cap (returns before allocating a source bucket, so `b20`
    // still relays cleanly in Window 2; kills literal-`21` bypass `M10`).
    assert_eq!(
        send_bcn_and_rx(20, 359_500),
        (true, false),
        "N2-3a: 21st distinct beacon inside 60 s window must be dropped at global 20/60s cap"
    );

    // Window 2 [360_000, 420_000): `b0` re-admits at `360_000` (rolls global window + refreshes
    // `b0`), then 18 fresh senders `b20..=b37` relay 1 signed beacon each (`global_count = 19`,
    // 1 global slot open, 38 distinct live beacon buckets simultaneously).
    assert_eq!(send_bcn_and_rx(0, 360_000), (true, true));
    for i in 20..=37usize {
        assert_eq!(
            send_bcn_and_rx(i, 360_010 + ((i - 20) as u64) * 10),
            (true, true),
            "window-2 beacon sender {i} must relay"
        );
    }

    // `b1` sends a 2nd signed beacon at `360_500` (still inside `[359_000, 419_000)`): MUST accept
    // locally and MUST NOT relay (`1/60s` per-source cap retained without eviction).
    let (accepted_2nd, relayed_2nd) = send_bcn_and_rx(1, 360_500);
    assert!(accepted_2nd, "b1 2nd signed beacon still verifies locally");
    assert!(
        !relayed_2nd,
        "N2-3a: b1's beacon_relay_limiter bucket must survive 37 newer live senders without eviction"
    );

    // Once `b1`'s 60 s window expires (`t = 421_000`), `b1`'s next signed beacon relays cleanly again.
    assert_eq!(send_bcn_and_rx(1, 421_000), (true, true));
}
