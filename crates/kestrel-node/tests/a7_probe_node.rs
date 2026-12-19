// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Audit probes for Draft 3.4 A7 / A4 re-entry wiring (mutation-gap confirmation, c35d851).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::panic
)]

use kestrel_core::crypto::{hkdf_expand_32, NodeIdentity};
use kestrel_core::routing::{
    NeighborOutcome, NodeRole, KA25_WINDOW_MS, MAX_NEIGHBORS, NEIGHBOR_FRESH_MS,
};
use kestrel_core::wire::LORA_MAX_FRAME_LEN;
use kestrel_node::{DropReason, KestrelNode, RxEvent, RxReport};

type Node = KestrelNode<16, 8, 2, 16, 16, 16>;

fn make_id(tag: &str) -> NodeIdentity {
    let k1 = hkdf_expand_32(&[0x41u8; 32], &[b"kestrel-a7-probe-ed", tag.as_bytes()]);
    let k2 = hkdf_expand_32(&[0x42u8; 32], &[b"kestrel-a7-probe-dh", tag.as_bytes()]);
    NodeIdentity::from_seeds(k1, k2).unwrap()
}

fn beacon(id: &NodeIdentity, epoch: u16, seq: u32, hop_start: u8, hop_limit: u8) -> Vec<u8> {
    let mut buf = [0u8; LORA_MAX_FRAME_LEN];
    let n = id
        .build_beacon(epoch, seq, &[], hop_start, false, &mut buf)
        .unwrap();
    buf[0] = hop_limit;
    buf[..n].to_vec()
}

fn rxt(node: &mut Node, frame: &[u8], now_ms: u64, lora: bool) -> RxReport {
    let mut pt = [0u8; 256];
    let mut ack = [0u8; LORA_MAX_FRAME_LEN];
    let mut rly = [0u8; LORA_MAX_FRAME_LEN];
    node.on_rx_frame_with_transport(
        frame,
        6.0,
        now_ms,
        LORA_MAX_FRAME_LEN,
        lora,
        &mut pt,
        &mut ack,
        &mut rly,
    )
}

fn rx(node: &mut Node, frame: &[u8], now_ms: u64) -> RxReport {
    rxt(node, frame, now_ms, true)
}

fn accepted(r: &RxReport) -> bool {
    matches!(r.event, RxEvent::BeaconAccepted { .. })
}

/// Graduate `dep` on hop-0 LoRa, let it lapse, then evict it with 128 fresh hop-0 fillers so it
/// is tombstoned at (1, 2) and gone from NeighborTable and KeyStore. Returns the next free time.
fn setup_tombstoned(node: &mut Node, tag: &str, dep: &NodeIdentity) -> u64 {
    assert!(accepted(&rx(node, &beacon(dep, 1, 1, 0, 0), 10_000)));
    assert!(accepted(&rx(node, &beacon(dep, 1, 2, 0, 0), 610_000)));
    assert!(node.neighbor_table().is_established(dep.node_id()));
    let mut t = 620_000 + NEIGHBOR_FRESH_MS + 60_000;
    for i in 0..MAX_NEIGHBORS {
        let f = make_id(&format!("{tag}-fill-{i}"));
        assert!(accepted(&rx(node, &beacon(&f, 1, 1, 0, 0), t)));
        t += 1_500;
    }
    assert!(!node.neighbor_table().contains(dep.node_id()));
    assert!(node.neighbor_tombstones().contains(dep.node_id()));
    assert!(node.keystore().get(dep.node_id()).is_none());
    t
}

/// Saturate the window starting at `win` (8 admissions) with MULTI-HOP strangers so that
/// NeighborTable is untouched.
fn saturate_multihop(node: &mut Node, tag: &str, win: u64) {
    assert_eq!(win % KA25_WINDOW_MS, 0);
    for i in 0..8u64 {
        let s = make_id(&format!("{tag}-sat-{i}"));
        let r = rx(node, &beacon(&s, 1, 1, 3, 3), win + i * 1_250);
        assert!(
            accepted(&r),
            "setup: saturating stranger {i}: {:?}",
            r.event
        );
    }
    assert_eq!(node.ka25_gate().admitted_in_window(), 8);
}

/// A7-16b2: A4 re-entry exemption is for hop-0 **LoRa** only. A hop-0 BLE copy of a tombstoned
/// established identity with a strictly newer watermark is brand-new and is refused by a
/// saturated KA-25 window.
#[test]
fn p_a7_16b2_ble_hop0_tombstoned_identity_is_not_ka25_exempt() {
    let mut node = Node::new_with_boot_secret(
        make_id("p16b2-node"),
        NodeRole::Client,
        1,
        1_000,
        Some([0x16; 32]),
    )
    .unwrap();
    let dep = make_id("p16b2-dep");
    let t = setup_tombstoned(&mut node, "p16b2", &dep);
    let win = (t / KA25_WINDOW_MS + 2) * KA25_WINDOW_MS;
    saturate_multihop(&mut node, "p16b2", win);
    let rl0 = node.security_counters().rate_limit_drops;
    let r = rxt(&mut node, &beacon(&dep, 1, 3, 0, 0), win + 9_200, false);
    assert_eq!(
        r.event,
        RxEvent::Dropped(DropReason::KeyStoreRejected),
        "BLE hop-0 copy of a tombstoned identity must not bypass saturated KA-25"
    );
    assert_eq!(node.security_counters().rate_limit_drops, rl0 + 1);
    assert!(node.keystore().get(dep.node_id()).is_none());
}

/// A7-16d1: once a tombstoned identity has re-entered (now a RESIDENT probationary entry), a later
/// newer beacon after KeyStore eviction is brand-new again (only live-established residents are
/// exempt), so a saturated KA-25 window refuses it while the table refresh still runs.
#[test]
fn p_a7_16d1_reentered_resident_probationary_is_not_ka25_exempt() {
    let mut node = Node::new_with_boot_secret(
        make_id("p16d1-node"),
        NodeRole::Client,
        1,
        1_000,
        Some([0x17; 32]),
    )
    .unwrap();
    let dep = make_id("p16d1-dep");
    let t = setup_tombstoned(&mut node, "p16d1", &dep);
    // Let the fillers expire so the re-entry is admitted via the expired-slot path.
    let t_re = t + NEIGHBOR_FRESH_MS + 60_000;
    let r_re = rx(&mut node, &beacon(&dep, 1, 3, 0, 0), t_re);
    assert!(accepted(&r_re), "setup: A4 re-entry: {:?}", r_re.event);
    assert_eq!(r_re.neighbor_outcome, NeighborOutcome::AdmittedProbationary);
    assert!(node.neighbor_table().contains(dep.node_id()));
    assert!(!node.neighbor_table().is_established(dep.node_id()));
    // Flush KeyStore<16> with 16 multi-hop strangers (table untouched).
    let mut tf = t_re + 1_500;
    for i in 0..16u32 {
        let f = make_id(&format!("p16d1-ks-{i}"));
        assert!(accepted(&rx(&mut node, &beacon(&f, 1, 1, 3, 3), tf)));
        tf += 1_500;
    }
    assert!(node.keystore().get(dep.node_id()).is_none());
    assert!(node.neighbor_table().contains(dep.node_id()));
    let win = (tf / KA25_WINDOW_MS + 2) * KA25_WINDOW_MS;
    saturate_multihop(&mut node, "p16d1", win);
    let r = rx(&mut node, &beacon(&dep, 1, 4, 0, 0), win + 9_000);
    assert_eq!(r.neighbor_outcome, NeighborOutcome::Refreshed);
    assert_eq!(
        r.event,
        RxEvent::Dropped(DropReason::KeyStoreRejected),
        "resident probationary (re-entered) identity must be brand-new for KA-25"
    );
}

fn kat_phase(key: &[u8; 32], w: u64) -> u64 {
    let h = hkdf_expand_32(key, &[b"kestrel-v1-ka25-phase", &w.to_le_bytes()]);
    let mut b = [0u8; 8];
    b.copy_from_slice(&h[..8]);
    u64::from_le_bytes(b) % 1_250
}

fn observed_node_phase(mut node: Node, tag: &str, w: u64) -> u64 {
    let base = w * KA25_WINDOW_MS;
    for k in 0..2 {
        let p = make_id(&format!("{tag}-drain-{k}"));
        assert!(accepted(&rx(&mut node, &beacon(&p, 1, 1, 3, 3), base)));
    }
    assert_eq!(node.ka25_gate().avail(), 0);
    for ms in 1..=1_250u64 {
        let p = make_id(&format!("{tag}-scan-{ms}"));
        if accepted(&rx(&mut node, &beacon(&p, 1, 1, 3, 3), base + ms)) {
            return ms % 1_250;
        }
    }
    panic!("no release in 1250 ms");
}

/// KAT (TRNG path): KA-25 secret = HKDF-Expand(trng, "kestrel-v1-ka25-trng" || epoch_le16 ||
/// identity.derive_boot_domain_key("kestrel-v1-ka25-boot", epoch)); the node's observable phase
/// must follow from it.
#[test]
fn p_a7_kat_node_trng_path_ka25_secret() {
    let trng = [0x3Du8; 32];
    for w in [1u64, 2, 5] {
        let tag = format!("kat-trng-{w}");
        let ident = make_id("kat-trng-node");
        let id_key = ident.derive_boot_domain_key(b"kestrel-v1-ka25-boot", 1);
        let ka25 = hkdf_expand_32(
            &trng,
            &[b"kestrel-v1-ka25-trng", &1u16.to_le_bytes(), &id_key],
        );
        let node = Node::new_with_boot_secret(
            make_id("kat-trng-node"),
            NodeRole::Client,
            1,
            1_000,
            Some(trng),
        )
        .unwrap();
        assert_eq!(
            observed_node_phase(node, &tag, w),
            kat_phase(&ka25, w),
            "w {w}"
        );
    }
}

/// KAT (no-TRNG path): KA-25 secret = identity.derive_boot_domain_key("kestrel-v1-ka25-boot", epoch).
#[test]
fn p_a7_kat_node_no_trng_path_ka25_secret() {
    for w in [1u64, 2, 5] {
        let tag = format!("kat-none-{w}");
        let ident = make_id("kat-none-node");
        let ka25 = ident.derive_boot_domain_key(b"kestrel-v1-ka25-boot", 1);
        let node = Node::new(make_id("kat-none-node"), NodeRole::Client, 1, 1_000).unwrap();
        assert_eq!(
            observed_node_phase(node, &tag, w),
            kat_phase(&ka25, w),
            "w {w}"
        );
    }
}

/// ADM-3b (= NEW-4): an authenticated BLE copy of a beacon that arrives with `hop_limit == 0`
/// (exhausted) must NOT arm the per-source BLE-first LoRa relay mark, so a later LoRa copy of the
/// same beacon (still `hop_limit > 0`) hits Replay and is not relayed. Control: a relayable BLE copy
/// (`hop_limit == 1`) does arm it and the LoRa copy is relayed.
#[test]
fn p_adm3b_exhausted_ble_copy_does_not_arm_lora_relay() {
    for (ble_hop_limit, expect_relay) in [(1u8, true), (0u8, false)] {
        let mut node = Node::new(
            make_id(&format!("p3b-node-{ble_hop_limit}")),
            NodeRole::RouterBackbone,
            1,
            1_000,
        )
        .unwrap();
        let p = make_id(&format!("p3b-peer-{ble_hop_limit}"));
        let ble = beacon(&p, 1, 1, 3, ble_hop_limit);
        let r1 = rxt(&mut node, &ble, 10_000, false);
        assert!(accepted(&r1), "setup: BLE copy accepted: {:?}", r1.event);
        let lora = beacon(&p, 1, 1, 3, 2);
        let r2 = rxt(&mut node, &lora, 10_100, true);
        assert_eq!(r2.event, RxEvent::Dropped(DropReason::Replay));
        assert_eq!(
            r2.relay_len > 0,
            expect_relay,
            "BLE hop_limit {ble_hop_limit}: LoRa copy relay_len {}",
            r2.relay_len
        );
    }
}

/// A7-10d: a no-slot refusal increments `rate_limit_drops` exactly like pacing and cap8 refusals.
#[test]
fn p_a7_10d_noslot_refusal_counts_in_rate_limit_drops() {
    let mut node = Node::new_with_boot_secret(
        make_id("p10d-node"),
        NodeRole::Client,
        1,
        1_000,
        Some([0x10; 32]),
    )
    .unwrap();
    for k in 0..2 {
        let s = make_id(&format!("p10d-s{k}"));
        assert!(accepted(&rx(&mut node, &beacon(&s, 1, 1, 0, 0), 10_000)));
    }
    assert_eq!(node.ka25_gate().avail(), 0);
    let rl0 = node.security_counters().rate_limit_drops;
    let s3 = make_id("p10d-s3");
    let r = rx(&mut node, &beacon(&s3, 1, 1, 0, 0), 10_000);
    assert_eq!(r.event, RxEvent::Dropped(DropReason::KeyStoreRejected));
    assert_eq!(node.ka25_gate().noslot_drops(), 1);
    assert_eq!(
        node.security_counters().rate_limit_drops,
        rl0 + 1,
        "noslot refusal must count"
    );
}

/// A7-16d3: a PROBATIONARY entry displaced by step-2 keyed-reservoir eviction leaves no tombstone,
/// so when it returns (KeyStore-evicted, strictly newer beacon) it is brand-new and a saturated
/// KA-25 window refuses it (only departed ESTABLISHED identities get A4 re-entry).
#[test]
fn p_a7_16d3_reservoir_evicted_probationary_is_not_ka25_exempt() {
    let mut node = Node::new_with_boot_secret(
        make_id("p16d3-node"),
        NodeRole::Client,
        1,
        1_000,
        Some([0x18; 32]),
    )
    .unwrap();
    let firsts: Vec<NodeIdentity> = (0..MAX_NEIGHBORS)
        .map(|i| make_id(&format!("p16d3-a-{i}")))
        .collect();
    let mut t = 10_000u64;
    for f in &firsts {
        assert!(accepted(&rx(&mut node, &beacon(f, 1, 1, 0, 0), t)));
        t += 1_500;
    }
    let mut evicted = None;
    for j in 0..200u32 {
        let c = make_id(&format!("p16d3-b-{j}"));
        let _ = rx(&mut node, &beacon(&c, 1, 1, 0, 0), t);
        t += 1_500;
        if let Some(x) = firsts
            .iter()
            .position(|f| !node.neighbor_table().contains(f.node_id()))
        {
            evicted = Some(x);
            if j > 20 {
                break;
            }
        }
    }
    let x = &firsts[evicted.expect("setup: some probationary entry reservoir-evicted")];
    assert!(
        node.keystore().get(x.node_id()).is_none(),
        "setup: X out of KeyStore"
    );
    let win = (t / KA25_WINDOW_MS + 2) * KA25_WINDOW_MS;
    saturate_multihop(&mut node, "p16d3", win);
    let r = rx(&mut node, &beacon(x, 1, 2, 0, 0), win + 9_000);
    assert_eq!(
        r.event,
        RxEvent::Dropped(DropReason::KeyStoreRejected),
        "reservoir-evicted probationary identity must be brand-new for KA-25"
    );
    assert!(!node.neighbor_tombstones().contains(x.node_id()));
}
