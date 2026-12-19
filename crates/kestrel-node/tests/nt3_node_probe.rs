// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Regression probes for node-level `NeighborTable` & KA-25 invariants (Draft 3.3, gates G1/G2/G6).
#![allow(clippy::unwrap_used, clippy::indexing_slicing, missing_docs)]

use kestrel_core::crypto::{blake2s_256, NodeIdentity};
use kestrel_core::routing::{
    NeighborOutcome, NeighborRole, NeighborTable, NodeRole, WatermarkStore, NEIGHBOR_FRESH_MS,
};
use kestrel_core::wire::LORA_MAX_FRAME_LEN;
use kestrel_node::{DropReason, KestrelNode, RxEvent, RxReport};

type Node = KestrelNode<16, 8, 2, 16, 16, 16>;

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

fn beacon(id: &NodeIdentity, epoch: u16, seq: u32, hs: u8, hl: u8) -> Vec<u8> {
    let mut buf = [0u8; LORA_MAX_FRAME_LEN];
    let n = id
        .build_beacon(epoch, seq, &[], hs, false, &mut buf)
        .unwrap();
    buf[0] = hl;
    buf[..n].to_vec()
}

fn rx(node: &mut Node, f: &[u8], now: u64) -> RxReport {
    let mut pt = [0u8; 255];
    let mut ack = [0u8; 255];
    let mut rel = [0u8; 255];
    node.on_rx_frame(f, 5.0, now, &mut pt, &mut ack, &mut rel)
}

/// R1-b probe: resident (KeyStore-known, live established) neighbour refreshes must NOT consume the
/// KA-25 brand-new quota. 8 residents refresh inside a window opened by one newcomer; a second
/// newcomer in the same window must still be accepted (quota 2/8 used).
#[test]
fn p_r1b_resident_refresh_does_not_charge_ka25() {
    let mut node = mk_node("p-r1b-node", NodeRole::Client);
    let res: Vec<NodeIdentity> = (0..8u32)
        .map(|i| make_id(&format!("p-r1b-res-{i}")))
        .collect();
    let mut t = 1_000u64;
    for r in &res {
        assert!(matches!(
            rx(&mut node, &beacon(r, 1, 1, 0, 0), t).event,
            RxEvent::BeaconAccepted { .. }
        ));
        t += 1_500;
    }
    t += 600_000;
    for r in &res {
        let _ = rx(&mut node, &beacon(r, 1, 2, 0, 0), t);
        t += 1_500;
    }
    for r in &res {
        assert!(
            node.neighbor_table().is_established(r.node_id()),
            "setup: graduated"
        );
        assert!(
            node.keystore().get(r.node_id()).is_some(),
            "setup: KeyStore-resident"
        );
    }
    t += 600_000;
    let x = make_id("p-r1b-newcomer-x");
    assert!(matches!(
        rx(&mut node, &beacon(&x, 1, 1, 0, 0), t).event,
        RxEvent::BeaconAccepted { .. }
    ));
    for (i, r) in res.iter().enumerate() {
        let rep = rx(&mut node, &beacon(r, 1, 3, 0, 0), t + 100 + i as u64 * 100);
        assert!(
            matches!(rep.event, RxEvent::BeaconAccepted { .. }),
            "setup: resident refresh accepted"
        );
    }
    let y = make_id("p-r1b-newcomer-y");
    let rep = rx(&mut node, &beacon(&y, 1, 1, 0, 0), t + 2_000);
    assert!(
        matches!(rep.event, RxEvent::BeaconAccepted { .. }),
        "R1-b: resident refreshes consumed the KA-25 quota; newcomer refused: {:?}",
        rep.event
    );
}

/// R1-b2 probe: KeyStore-evicted probationary residents are charged ONCE (at KeyStore re-entry),
/// never twice. 4 such residents + 4 newcomers in one window: all 4 newcomers accepted.
#[test]
fn p_r1b2_evicted_resident_charged_once() {
    let mut node = mk_node("p-r1b2-node", NodeRole::Client);
    let res: Vec<NodeIdentity> = (0..4u32)
        .map(|i| make_id(&format!("p-r1b2-res-{i}")))
        .collect();
    let mut t = 1_000u64;
    for r in &res {
        let _ = rx(&mut node, &beacon(r, 1, 1, 0, 0), t);
        t += 1_500;
    }
    for i in 0..16u32 {
        let f = make_id(&format!("p-r1b2-flush-{i}"));
        let _ = rx(&mut node, &beacon(&f, 1, 1, 3, 3), t);
        t += 1_500;
    }
    for r in &res {
        assert!(
            node.keystore().get(r.node_id()).is_none(),
            "setup: evicted from KeyStore"
        );
        assert!(
            node.neighbor_table().contains(r.node_id()),
            "setup: resident"
        );
    }
    t = ((t + 600_000) / 10_000 + 1) * 10_000;
    for (i, r) in res.iter().enumerate() {
        let rep = rx(&mut node, &beacon(r, 1, 2, 0, 0), t + i as u64 * 1_250);
        assert!(
            matches!(rep.event, RxEvent::BeaconAccepted { .. }),
            "setup: resident re-entry"
        );
    }
    let mut acc = 0;
    for i in 0..4u32 {
        let n = make_id(&format!("p-r1b2-new-{i}"));
        if matches!(
            rx(
                &mut node,
                &beacon(&n, 1, 1, 0, 0),
                t + 5_000 + u64::from(i) * 1_250
            )
            .event,
            RxEvent::BeaconAccepted { .. }
        ) {
            acc += 1;
        }
    }
    assert_eq!(
        acc, 4,
        "R1-b2: evicted residents double-charged KA-25; only {acc}/4 newcomers accepted"
    );
}

/// R1-f probe: a FORGED (bad signature) hop-0 LoRa beacon of a resident probationary neighbour,
/// with a strictly newer seq and >= 570 s spacing, must not refresh, graduate, or advance the
/// watermark; the genuine beacon with that seq must still graduate it afterwards.
#[test]
fn p_r1f_forged_resident_beacon_does_not_refresh() {
    let mut node = mk_node("p-r1f-node", NodeRole::Client);
    let p = make_id("p-r1f-peer");
    assert!(matches!(
        rx(&mut node, &beacon(&p, 1, 1, 0, 0), 1_000).event,
        RxEvent::BeaconAccepted { .. }
    ));
    let mut forged = beacon(&p, 1, 2, 0, 0);
    let last = forged.len() - 1;
    forged[last] ^= 0x01;
    let rep = rx(&mut node, &forged, 601_000);
    assert_eq!(
        rep.event,
        RxEvent::Dropped(DropReason::AuthFailed),
        "setup: forgery fails auth"
    );
    assert_eq!(
        rep.neighbor_outcome,
        NeighborOutcome::None,
        "R1-f: forged beacon touched the table"
    );
    assert!(
        !node.neighbor_table().is_established(p.node_id()),
        "R1-f: forged beacon graduated the entry"
    );
    let rep2 = rx(&mut node, &beacon(&p, 1, 2, 0, 0), 602_000);
    assert!(
        matches!(rep2.event, RxEvent::BeaconAccepted { .. }),
        "R1-f: genuine beacon blocked: {:?}",
        rep2.event
    );
    assert!(node.neighbor_table().is_established(p.node_id()));
}

/// R1-c1 probe: a replayed LINK_CONTROL probe whose (epoch, seq) EQUALS the entry's watermark,
/// after the AuthReplayTable forgot it, must be refused (StaleWatermark), not refresh the entry.
#[test]
fn p_r1c1_replayed_probe_at_equal_watermark_refused() {
    let mut bob = mk_node("p-r1c1-bob", NodeRole::Client);
    let mut pr = mk_node("p-r1c1-prober", NodeRole::RouterBackbone);
    let mut buf = [0u8; LORA_MAX_FRAME_LEN];
    let n = pr.send_beacon(&[], 0, false, &mut buf).unwrap();
    let _ = rx(&mut bob, &buf[..n], 1_000);
    let n = pr.send_beacon(&[], 0, false, &mut buf).unwrap();
    let _ = rx(&mut bob, &buf[..n], 601_000);
    assert!(
        bob.neighbor_table().is_established(pr.identity().node_id()),
        "setup: graduated"
    );
    let lp = pr.send_link_probe(&mut buf).unwrap();
    let probe = buf[..lp].to_vec();
    let rep = rx(&mut bob, &probe, 602_000);
    assert!(
        matches!(rep.event, RxEvent::LinkProbeAccepted { .. }),
        "setup: probe accepted"
    );
    // Churn 40 identities through KeyStore<16> and the 32-slot AuthReplayTable.
    let mut t = 603_000u64;
    for i in 0..40u32 {
        let c = make_id(&format!("p-r1c1-churn-{i}"));
        let _ = rx(&mut bob, &beacon(&c, 1, 1, 0, 0), t);
        t += 1_500;
    }
    // Re-enter the prober into KeyStore with a NEWER multi-hop beacon (no NeighborTable effect).
    let n = pr.send_beacon(&[], 3, false, &mut buf).unwrap();
    let _ = rx(&mut bob, &buf[..n], t);
    assert!(
        bob.keystore().get(pr.identity().node_id()).is_some(),
        "setup: prober back in KeyStore"
    );
    // Replay the old probe: replay window accepts it (below max, unseen), so the per-entry
    // watermark is the only line of defence.
    let rep = rx(&mut bob, &probe, t + 1_000);
    assert_eq!(
        rep.neighbor_outcome,
        NeighborOutcome::StaleWatermark,
        "R1-c1: replayed equal-watermark probe was not refused by the per-entry watermark: {:?} / {:?}",
        rep.neighbor_outcome,
        rep.event
    );
    assert_eq!(rep.event, RxEvent::Dropped(DropReason::Replay));
}

/// R1-e2 probe: a multi-hop (hop_start=3) LoRa beacon from a resident probationary entry must not
/// refresh or graduate it (A1: only signed hop-0 LoRa sightings count).
#[test]
fn p_r1e2_multihop_beacon_does_not_refresh_resident() {
    let mut node = mk_node("p-r1e2-node", NodeRole::Client);
    let p = make_id("p-r1e2-peer");
    let _ = rx(&mut node, &beacon(&p, 1, 1, 0, 0), 1_000);
    assert!(node.neighbor_table().contains(p.node_id()));
    let rep = rx(&mut node, &beacon(&p, 1, 2, 3, 3), 601_000);
    assert!(
        matches!(rep.event, RxEvent::BeaconAccepted { .. }),
        "setup: multi-hop accepted"
    );
    assert!(
        !node.neighbor_table().is_established(p.node_id()),
        "R1-e2: multi-hop beacon graduated a resident"
    );
}

/// NEW-3b probe (liveness): a probe-created entry whose FIRST beacon arrives soon after the probe
/// must count that beacon, so a second beacon >= 570 s after the first graduates it.
#[test]
fn p_new3b_probe_created_entry_counts_first_beacon() {
    let mut bob = mk_node("p-n3b-bob", NodeRole::Client);
    let mut pr = mk_node("p-n3b-prober", NodeRole::RouterBackbone);
    let mut buf = [0u8; LORA_MAX_FRAME_LEN];
    let m = pr.send_beacon(&[], 3, false, &mut buf).unwrap();
    let _ = rx(&mut bob, &buf[..m], 500);
    let lp = pr.send_link_probe(&mut buf).unwrap();
    assert!(matches!(
        rx(&mut bob, &buf[..lp], 1_000).event,
        RxEvent::LinkProbeAccepted { .. }
    ));
    assert!(
        bob.neighbor_table().contains(pr.identity().node_id()),
        "setup: probe-created"
    );
    let b1 = pr.send_beacon(&[], 0, false, &mut buf).unwrap();
    let _ = rx(&mut bob, &buf[..b1], 10_000);
    let b2 = pr.send_beacon(&[], 0, false, &mut buf).unwrap();
    let _ = rx(&mut bob, &buf[..b2], 580_000);
    assert!(
        bob.neighbor_table().is_established(pr.identity().node_id()),
        "NEW-3b: probe-created entry did not graduate on two hop-0 beacons 570 s apart"
    );
}

/// M15 probe: E2/TEF-02 step 2 -- a PROTECTED candidate always displaces the worst unprotected
/// probationary entry of a full table, regardless of reservoir rank. Eight independent full tables
/// of 4 unprotected probationary incumbents; each protected candidate must be admitted.
#[test]
fn p_m15_protected_candidate_always_displaces_unprotected_probationary() {
    let id = |a: u8, b: u8| [a, b, 0x15, 0, 0, 0, 0, a ^ b];
    let mut refused = 0;
    for k in 0..8u8 {
        let mut tbl = NeighborTable::<4>::new(NEIGHBOR_FRESH_MS);
        let mut wm = WatermarkStore::<4>::new();
        for j in 0..4u8 {
            let (o, _) = tbl.admit_new_with_protected(
                id(k, j),
                1,
                1,
                NeighborRole::Unknown,
                false,
                true,
                10_000 + u64::from(j) * 1_000,
                &mut wm,
                |_| false,
            );
            assert_eq!(o, NeighborOutcome::AdmittedProbationary, "setup");
        }
        let cand = id(k, 0xEE);
        let (o, _) = tbl.admit_new_with_protected(
            cand,
            1,
            1,
            NeighborRole::Unknown,
            true,
            true,
            20_000,
            &mut wm,
            |p| *p == cand,
        );
        if o != NeighborOutcome::AdmittedProbationary {
            refused += 1;
        }
    }
    assert_eq!(
        refused, 0,
        "M15: {refused}/8 protected candidates refused by a full probationary table"
    );
}
