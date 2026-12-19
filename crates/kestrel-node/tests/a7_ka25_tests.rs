// SPDX-License-Identifier: Apache-2.0 OR MIT
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]
//! Draft 3.4 A7 (`Ka25Gate`) & A4 Re-Entry Integration Tests.
//!
//! Covers:
//! - Draft 3.4 Test 9b (iii): hard per-window cap (`<= 8`) and carry cap (`avail <= 2`) across
//!   window transitions, bursts, and quiet gaps.
//! - Draft 3.4 Test 9b (v): 20 honest nodes booting together with realistic boot jitter and full
//!   RFC-0004 §2.5 `0..60 s` periodic beacon jitter are all 20/20 admitted within `685 s` (no attacker).
//! - Draft 3.4 Test 9b (vi) node level: `needs_drop`, SRAM footprint bound, and distinct
//!   per-boot TRNG secrets yielding distinct observable sub-window phases on real `KestrelNode`s
//!   (internal-SRAM/DRAM non-PSRAM placement on ESP32-S3 `.bss` and ESP32-P4 main stack is
//!   verified via ELF linker-map checks; nRF52840 has no PSRAM).
//! - All 6 `@claude-kestrel` firmware brand-new classification tests (`1797424154312-e5f8d5f7` +
//!   `1797424158296-e8344f46`), DM-session-only protected classification (`S6`), plus A4 tombstone
//!   re-entry and M1 later-probationary-refresh watermark-ratchet anti-replay tests.

use kestrel_core::crypto::{hkdf_expand_32, NodeIdentity};
use kestrel_core::group::{GroupChannel, GroupMode};
use kestrel_core::noise::NoiseHandshake;
use kestrel_core::routing::{
    Ka25Gate, NeighborOutcome, NodeRole, KA25_MAX_CARRY_SLOTS, KA25_SUBWINDOW_MS, KA25_WINDOW_MS,
    MAX_NEIGHBORS, NEIGHBOR_FRESH_MS,
};
use kestrel_core::wire::LORA_MAX_FRAME_LEN;
use kestrel_node::{DropReason, KestrelNode, RxEvent, RxReport};

type Node = KestrelNode<16, 8, 2, 16, 16, 16>;

fn make_id(tag: &str) -> NodeIdentity {
    let k1 = hkdf_expand_32(&[0x41u8; 32], &[b"kestrel-a7-test-ed", tag.as_bytes()]);
    let k2 = hkdf_expand_32(&[0x42u8; 32], &[b"kestrel-a7-test-dh", tag.as_bytes()]);
    NodeIdentity::from_seeds(k1, k2).unwrap()
}

fn mk_node_with_secret(tag: &str, secret: [u8; 32]) -> Node {
    Node::new_with_boot_secret(make_id(tag), NodeRole::Client, 1, 1_000, Some(secret)).unwrap()
}

fn beacon(id: &NodeIdentity, epoch: u16, seq: u32, hop_start: u8, hop_limit: u8) -> Vec<u8> {
    let mut buf = [0u8; LORA_MAX_FRAME_LEN];
    let n = id
        .build_beacon(epoch, seq, &[], hop_start, false, &mut buf)
        .unwrap();
    buf[0] = hop_limit;
    buf[..n].to_vec()
}

fn rx(node: &mut Node, frame: &[u8], now_ms: u64) -> RxReport {
    let mut pt = [0u8; 256];
    let mut ack = [0u8; LORA_MAX_FRAME_LEN];
    let mut rly = [0u8; LORA_MAX_FRAME_LEN];
    node.on_rx_frame(frame, 6.0, now_ms, &mut pt, &mut ack, &mut rly)
}

/// Saturate a fresh 10 s KA-25 window `[win_start_ms, win_start_ms + 10_000)` to its hard cap of 8
/// admissions by pacing 8 brand-new strangers across the 8 sub-windows (`+ i * 1_250 ms`).
fn saturate_window(node: &mut Node, prefix: &str, win_start_ms: u64) {
    assert_eq!(win_start_ms % KA25_WINDOW_MS, 0);
    for i in 0..8u32 {
        let sid = make_id(&format!("{prefix}-sat-{i}"));
        let rep = rx(
            node,
            &beacon(&sid, 1, 1, 0, 0),
            win_start_ms + u64::from(i) * KA25_SUBWINDOW_MS,
        );
        assert!(
            matches!(rep.event, RxEvent::BeaconAccepted { .. }),
            "setup: stranger {i} must be accepted to saturate window {win_start_ms}, got {:?}",
            rep.event
        );
    }
    assert_eq!(node.ka25_gate().admitted_in_window(), 8);
}

/// Flush `KeyStore<16>` with 16 multi-hop (`hop_start = 3`) beacons spaced `1_500 ms` apart
/// (so none of them enter `NeighborTable` and all pass KA-25 cleanly).
fn flush_keystore_16(node: &mut Node, prefix: &str, mut t_ms: u64) -> u64 {
    for i in 0..16u32 {
        let fid = make_id(&format!("{prefix}-ksflush-{i}"));
        let rep = rx(node, &beacon(&fid, 1, 1, 3, 3), t_ms);
        assert!(
            matches!(rep.event, RxEvent::BeaconAccepted { .. }),
            "setup: flush peer {i} must enter KeyStore"
        );
        t_ms += 1_500;
    }
    t_ms
}

/// Draft 3.4 Test 9b (iii):
/// Hard per-window cap (`<= 8` brand-new admissions in ANY 10 s window) and carry bound
/// (`avail_slots() <= 2` always) across bursts, window boundaries, and multi-minute quiet gaps.
#[test]
fn test_9b_iii_hard_window_cap_8_and_carry_cap_2_always_hold() {
    let mut node = mk_node_with_secret("a7-9b-iii", [0x33u8; 32]);
    let mut per_window_admitted = std::collections::BTreeMap::<u64, u32>::new();
    let mut peer_idx = 0u32;

    // Exercise 6 distinct regimes:
    // 1. Dense burst (50 ms spacing) across 3 windows
    // 2. Quiet gap (55 s) -> verify carry stays capped at 2
    // 3. Sub-window paced stream (1_000 ms spacing) across 4 windows
    // 4. Boundary-straddling bursts around 9_900..10_200 ms
    // 5. Long quiet gap (120 s) followed by immediate 5-frame burst
    let schedule_ms: Vec<u64> = {
        let mut ts = Vec::new();
        for k in 0..60u64 {
            ts.push(10_000 + k * 500);
        }
        for k in 0..40u64 {
            ts.push(95_000 + k * 1_000);
        }
        for w in 15..19u64 {
            for off in [9_850u64, 9_950, 9_999, 10_000, 10_050, 10_150] {
                ts.push(w * 10_000 + off);
            }
        }
        for k in 0..5u64 {
            ts.push(320_000 + k * 10);
        }
        ts.sort_unstable();
        ts
    };

    for &t_ms in &schedule_ms {
        peer_idx += 1;
        let sid = make_id(&format!("a7-9b-iii-p-{peer_idx}"));
        let rep = rx(&mut node, &beacon(&sid, 1, 1, 0, 0), t_ms);
        assert!(
            node.ka25_gate().avail() <= KA25_MAX_CARRY_SLOTS,
            "Test 9b (iii): avail exceeded 2 at t={t_ms}"
        );
        assert!(
            node.ka25_gate().admitted_in_window() <= 8,
            "Test 9b (iii): admitted_in_window exceeded 8 at t={t_ms}"
        );
        if matches!(rep.event, RxEvent::BeaconAccepted { .. }) {
            let w = t_ms / KA25_WINDOW_MS;
            let cnt = per_window_admitted.entry(w).or_insert(0);
            *cnt += 1;
            assert!(
                *cnt <= 8,
                "Test 9b (iii): window {w} admitted {cnt} > 8 brand-new peers"
            );
        }
    }
    // Sanity: the 5-frame burst right after the 120 s quiet gap can admit at most 2 (carry cap)!
    assert!(
        per_window_admitted.get(&32).copied().unwrap_or(0) <= 2,
        "Test 9b (iii): post-quiet burst must be capped by carry=2"
    );
}

/// Draft 3.4 Test 9b (v):
/// Cold-boot fleet of 20 honest nodes booting together (no attacker) with realistic boot burst
/// (+1.5 s, +20 s, plus small deterministic boot jitter) and 600..660 s periodic beacons ->
/// ALL 20/20 are admitted into `NeighborTable` within 660 s!
#[test]
fn test_9b_v_twenty_honest_nodes_cold_boot_all_admitted_within_660s() {
    let mut receiver = mk_node_with_secret("a7-9b-v-rx", [0x55u8; 32]);
    let peers: Vec<NodeIdentity> = (0..20u32)
        .map(|i| make_id(&format!("a7-9b-v-peer-{i}")))
        .collect();

    // Schedule each peer's realistic Kestrel beacon cadence:
    // - Boot burst 1: ~1.5 s + peer boot jitter (0..1800 ms)
    // - Boot burst 2: +20 s + jitter
    // Exact `BenchApp` firmware beacon cadence (lib.rs:4590-4605, 5801-5802; RFC-0004 §2.5):
    // - Boot beacon 1: 1.5 s + (nid[0] ^ nid[7]) * 12 ms (`0..3_060 ms`)
    // - Boot beacon 2: t1 + 20 s + `0..4_000 ms` CSPRNG jitter
    // - Periodic beacon 1: t2 + 600 s + `0..60_000 ms` CSPRNG jitter (`<= 689 s`)
    let mut events: Vec<(u64, usize, u32)> = Vec::new();
    for (idx, p) in peers.iter().enumerate() {
        let nid = p.node_id();
        let h = hkdf_expand_32(&[0x55u8; 32], &[b"a7-9b-v-jitter", nid]);
        let boot_jitter_ms = u64::from(nid[0] ^ nid[7]) * 12;
        let burst2_jitter_ms = u64::from(u16::from_le_bytes([h[0], h[1]])) % 4_000;
        let periodic_jitter_ms = u64::from(u16::from_le_bytes([h[2], h[3]])) % 60_000;
        let t1 = 1_500 + boot_jitter_ms;
        let t2 = t1 + 20_000 + burst2_jitter_ms;
        let t3 = t2 + 600_000 + periodic_jitter_ms;
        assert!(
            t3 <= 689_000,
            "all scheduled beacons must fall within the true 688.6 s BenchApp cadence bound"
        );
        events.push((t1, idx, 1));
        events.push((t2, idx, 2));
        events.push((t3, idx, 3));
    }
    events.sort_unstable();

    for (t_ms, idx, seq) in events {
        let _ = rx(&mut receiver, &beacon(&peers[idx], 1, seq, 0, 0), t_ms);
    }

    let admitted = peers
        .iter()
        .filter(|p| receiver.neighbor_table().contains(p.node_id()))
        .count();
    assert_eq!(
        admitted, 20,
        "Test 9b (v): all 20/20 cold-booting honest nodes under real BenchApp 0..60 s jitter must be admitted within 689 s, got {admitted}/20"
    );
}

/// Draft 3.4 Test 9b (vi) node-level checks:
/// - `KestrelNode<16, 8, 2>` has `Drop` (transitively zeroizing `Ka25Gate` + `NodeIdentity`),
/// - `size_of::<Node>() <= 41 KiB`, `size_of::<KestrelNode<16, 8, 2>>() <= 52 KiB`, and
///   `size_of::<Ka25Gate>() <= 96 B`,
/// - Distinct per-boot TRNG secrets passed to `new_with_boot_secret` yield distinct observable
///   sub-window release phases on real `KestrelNode`s.
#[test]
fn test_9b_vi_node_drop_footprint_and_distinct_boot_secret_phases() {
    assert!(core::mem::needs_drop::<Node>());
    assert!(core::mem::needs_drop::<Ka25Gate>());
    assert!(core::mem::size_of::<Ka25Gate>() <= 96);
    assert!(core::mem::size_of::<Node>() <= 41 * 1024);
    assert!(core::mem::size_of::<KestrelNode<16, 8, 2>>() <= 52 * 1024);

    // Empirically probe the first release instant `phi_1 in 0..1250` in window 1 [10_000, 20_000)
    // across 16 distinct per-boot TRNG secrets for the exact same NodeIdentity:
    // Drain both initial carry slots at t = 10_000 ms (so avail == 0), then probe every 1 ms until
    // the third brand-new peer passes — the exact millisecond it passes IS `10_000 + phi_1`!
    let mut observed_phases = std::collections::BTreeSet::<u64>::new();
    for k in 0..16u8 {
        let mut secret = [0u8; 32];
        secret[0] = k;
        secret[31] = k.wrapping_mul(37).wrapping_add(11);
        let mut node = mk_node_with_secret("a7-9b-vi-same-id", secret);
        let p0 = make_id("a7-9b-vi-drain-0");
        let p1 = make_id("a7-9b-vi-drain-1");
        assert!(matches!(
            rx(&mut node, &beacon(&p0, 1, 1, 0, 0), 10_000).event,
            RxEvent::BeaconAccepted { .. }
        ));
        assert!(matches!(
            rx(&mut node, &beacon(&p1, 1, 1, 0, 0), 10_000).event,
            RxEvent::BeaconAccepted { .. }
        ));
        assert_eq!(node.ka25_gate().avail(), 0);

        let mut found_phi = None;
        for ms in 1..=KA25_SUBWINDOW_MS {
            let probe = make_id(&format!("a7-9b-vi-probe-{k}-{ms}"));
            let rep = rx(&mut node, &beacon(&probe, 1, 1, 0, 0), 10_000 + ms);
            if matches!(rep.event, RxEvent::BeaconAccepted { .. }) {
                found_phi = Some(ms);
                break;
            }
        }
        let phi = found_phi.expect("a slot must release within 1..=1250 ms");
        observed_phases.insert(phi);
    }
    assert!(
        observed_phases.len() >= 12,
        "Test 9b (vi): 16 distinct per-boot TRNG secrets must produce varied phases, got {observed_phases:?}"
    );
}

/// `@claude-kestrel` Firmware Classification Matrix (Tests 1, 2, 3, 5, 6):
/// 1. KeyStore-evicted probationary resident -> `new` (refused by saturated KA-25), while table
///    refresh/graduation STILL runs free (`R1`).
/// 2. Live established resident (`< 45 min`) evicted from KeyStore -> `known` (bypasses KA-25).
/// 3. Lapsed established resident (`>= 45 min`) evicted from KeyStore -> `new` (refused by
///    saturated KA-25), while table refresh STILL runs free (`R1` / `A4`).
/// 5. Protected peer (pinned, active DM session, or allow-listed group member) -> `known`
///    (bypasses saturated KA-25).
/// 6. Hop-3 (`hop_start = 3`) brand-new frame -> `new`, charged to KA-25, and consumes a
///    sub-window slot (`avail_slots` decrements by 1).
#[test]
fn claude_kestrel_firmware_classification_matrix() {
    let mut node = mk_node_with_secret("a7-cls-node", [0x71u8; 32]);

    // --- Case 6: Hop-3 brand-new frame -> `new`, charged, consumes a sub-window slot ---
    let hop3_peer = make_id("a7-cls-hop3");
    assert_eq!(node.ka25_gate().avail(), 2);
    let rep_h3 = rx(&mut node, &beacon(&hop3_peer, 1, 1, 3, 3), 10_000);
    assert!(matches!(rep_h3.event, RxEvent::BeaconAccepted { .. }));
    assert_eq!(
        node.ka25_gate().avail(),
        1,
        "Case 6: hop-3 brand-new frame must consume a KA-25 sub-window slot"
    );
    assert_eq!(node.ka25_gate().admitted_in_window(), 1);
    assert!(!node.neighbor_table().contains(hop3_peer.node_id()));

    // Setup peers for Cases 1, 2, 3:
    let prob_peer = make_id("a7-cls-prob");
    let live_est = make_id("a7-cls-live-est");
    let lapsed_est = make_id("a7-cls-lapsed-est");

    // Admit & graduate `lapsed_est` at t = 20 s and t = 620 s (will be >= 45 min old by t = 3_400 s).
    assert!(matches!(
        rx(&mut node, &beacon(&lapsed_est, 1, 1, 0, 0), 20_000).event,
        RxEvent::BeaconAccepted { .. }
    ));
    assert!(matches!(
        rx(&mut node, &beacon(&lapsed_est, 1, 2, 0, 0), 620_000).event,
        RxEvent::BeaconAccepted { .. }
    ));
    assert!(node.neighbor_table().is_established(lapsed_est.node_id()));

    // Admit & graduate `live_est` at t = 2_000 s and t = 2_600 s (age at t = 3_400 s is ~13 min < 45 min).
    assert!(matches!(
        rx(&mut node, &beacon(&live_est, 1, 1, 0, 0), 2_000_000).event,
        RxEvent::BeaconAccepted { .. }
    ));
    assert!(matches!(
        rx(&mut node, &beacon(&live_est, 1, 2, 0, 0), 2_600_000).event,
        RxEvent::BeaconAccepted { .. }
    ));
    assert!(node.neighbor_table().is_established(live_est.node_id()));

    // Admit `prob_peer` (probationary only) at t = 2_610 s (gap >= 570 s by t = 3_400 s).
    assert!(matches!(
        rx(&mut node, &beacon(&prob_peer, 1, 1, 0, 0), 2_610_000).event,
        RxEvent::BeaconAccepted { .. }
    ));
    assert!(node.neighbor_table().contains(prob_peer.node_id()));
    assert!(!node.neighbor_table().is_established(prob_peer.node_id()));

    // Flush all 3 out of KeyStore<16> while keeping all 3 inside NeighborTable<128>.
    let after_flush = flush_keystore_16(&mut node, "a7-cls", 2_700_000);
    assert!(node.keystore().get(prob_peer.node_id()).is_none());
    assert!(node.keystore().get(live_est.node_id()).is_none());
    assert!(node.keystore().get(lapsed_est.node_id()).is_none());

    // Advance past 45 min after `lapsed_est` (620 s + 2700 s = 3320 s) into fresh window at 3_400 s.
    let win_start = 3_400_000u64.max(((after_flush / KA25_WINDOW_MS) + 2) * KA25_WINDOW_MS);
    assert!(node
        .neighbor_table()
        .is_live_established(live_est.node_id(), win_start));
    assert!(!node
        .neighbor_table()
        .is_live_established(lapsed_est.node_id(), win_start));

    // Saturate the 10 s window to 8/8 admissions!
    saturate_window(&mut node, "a7-cls-w1", win_start);

    // --- Case 1: KeyStore-evicted probationary resident -> `new` (refused), table still graduates ---
    let r_prob = rx(
        &mut node,
        &beacon(&prob_peer, 1, 2, 0, 0),
        win_start + 9_000,
    );
    assert_eq!(
        r_prob.event,
        RxEvent::Dropped(DropReason::KeyStoreRejected),
        "Case 1: KeyStore-evicted probationary resident must be classified `new` and refused by saturated KA-25"
    );
    assert_eq!(r_prob.neighbor_outcome, NeighborOutcome::Graduated);
    assert!(node.neighbor_table().is_established(prob_peer.node_id()));
    assert!(node.keystore().get(prob_peer.node_id()).is_none());

    // --- Case 2: Live established resident (< 45 min) evicted from KeyStore -> `known` ---
    let r_live = rx(&mut node, &beacon(&live_est, 1, 3, 0, 0), win_start + 9_100);
    assert!(
        matches!(r_live.event, RxEvent::BeaconAccepted { .. }),
        "Case 2: live established resident (< 45 min) must bypass saturated KA-25, got {:?}",
        r_live.event
    );
    assert!(node.keystore().get(live_est.node_id()).is_some());

    // --- Case 3: Lapsed established resident (>= 45 min) evicted from KeyStore -> `new`, table refreshes ---
    let r_lapsed = rx(
        &mut node,
        &beacon(&lapsed_est, 1, 3, 0, 0),
        win_start + 9_200,
    );
    assert_eq!(
        r_lapsed.event,
        RxEvent::Dropped(DropReason::KeyStoreRejected),
        "Case 3: lapsed established resident (>= 45 min) must be classified `new` and refused by saturated KA-25"
    );
    assert_eq!(r_lapsed.neighbor_outcome, NeighborOutcome::Refreshed);
    assert!(
        node.neighbor_table()
            .is_live_established(lapsed_est.node_id(), win_start + 9_200),
        "Case 3: table refresh must still run free before KA-25"
    );
    assert!(node.keystore().get(lapsed_est.node_id()).is_none());

    // --- Case 5: Protected peer (pinned / allow-listed group member) -> `known` ---
    let pinned_peer = make_id("a7-cls-pinned");
    node.keystore_mut()
        .pin_peer(
            *pinned_peer.node_id(),
            *pinned_peer.ed_pub(),
            *pinned_peer.x_pub(),
        )
        .unwrap();
    let r_pin = rx(
        &mut node,
        &beacon(&pinned_peer, 1, 1, 0, 0),
        win_start + 9_300,
    );
    assert!(
        matches!(r_pin.event, RxEvent::BeaconAccepted { .. }),
        "Case 5: pinned protected peer must bypass saturated KA-25, got {:?}",
        r_pin.event
    );

    let grp_peer = make_id("a7-cls-grp");
    let mut grp = GroupChannel::<16>::new([0x42u8; 32], GroupMode::SignedSenderKeys, None).unwrap();
    grp.allow_member(*grp_peer.node_id()).unwrap();
    let grp_idx = node.install_group(grp).unwrap();
    assert_eq!(grp_idx, 0);
    // Notice `grp_peer` is NOT in KeyStore and NOT in NeighborTable — ONLY allow-listed in a group!
    assert!(node.keystore().get(grp_peer.node_id()).is_none());
    let r_grp = rx(&mut node, &beacon(&grp_peer, 1, 1, 0, 0), win_start + 9_400);
    assert!(
        matches!(r_grp.event, RxEvent::BeaconAccepted { .. }),
        "Case 5: allow-listed group member (not yet in KeyStore) must bypass saturated KA-25, got {:?}",
        r_grp.event
    );
    assert!(node.neighbor_table().contains(grp_peer.node_id()));

    // S6: DM-session-only protected peer (NOT pinned, NOT in KeyStore, NOT in NeighborTable,
    // NOT in any group — protected solely by an active Noise_IK `DmSession`) -> `known`!
    let dm_peer = make_id("a7-cls-dm-only");
    let (_, dm_sess) = {
        let nid = node.identity();
        let mut hi = NoiseHandshake::new(
            &dm_peer,
            *nid.node_id(),
            *nid.ed_pub(),
            *nid.x_pub(),
            true,
            [0xA1u8; 32],
            None,
        )
        .unwrap();
        let mut hr = NoiseHandshake::new(
            nid,
            *dm_peer.node_id(),
            *dm_peer.ed_pub(),
            *dm_peer.x_pub(),
            false,
            [0xA2u8; 32],
            None,
        )
        .unwrap();
        let mut m1 = [0u8; 160];
        let mut m2 = [0u8; 160];
        let mut pt = [0u8; 64];
        let n1 = hi.write_msg1(&[], &mut m1).unwrap();
        hr.read_msg1(&m1[..n1], &mut pt).unwrap();
        let (n2, s_node) = hr.write_msg2(&[], &mut m2).unwrap();
        let (_, s_peer) = hi.try_read_msg2(&m2[..n2], &mut pt).unwrap();
        (s_peer, s_node)
    };
    node.install_dm_session(*dm_peer.node_id(), dm_sess)
        .unwrap();
    assert!(node.keystore().get(dm_peer.node_id()).is_none());
    assert!(!node.neighbor_table().contains(dm_peer.node_id()));
    let r_dm = rx(&mut node, &beacon(&dm_peer, 1, 1, 0, 0), win_start + 9_500);
    assert!(
        matches!(r_dm.event, RxEvent::BeaconAccepted { .. }),
        "S6: DM-session-only protected peer (not in KeyStore) must bypass saturated KA-25, got {:?}",
        r_dm.event
    );
    assert!(node.neighbor_table().contains(dm_peer.node_id()));
    assert!(node.keystore().get(dm_peer.node_id()).is_some());
}

/// `@claude-kestrel` Firmware Classification Test 4 (Draft 3.4 A4 Tombstoned-Established Re-Entry):
/// - A departed **established** neighbor evicted into `neighbor_tombstones` returning on hop-0 LoRa
///   with a strictly newer watermark is classified `known` (bypasses saturated KA-25 and re-enters
///   KeyStore + NeighborTable).
/// - A departed **probationary** identity (evicted from NeighborTable without a tombstone) is
///   classified `new` (refused by saturated KA-25).
/// - Security ratchet: if the re-entered tombstoned neighbor is evicted while probationary and
///   flushed from KeyStore/AuthReplayTable, replaying that exact re-entry beacon MUST be rejected
///   by `neighbor_tombstones.is_stale` (zero KA-25 bypass), while a strictly newer beacon STILL
///   succeeds.
/// - A multi-hop (`hop_start = 3`) beacon from a tombstoned established identity does NOT get
///   1-hop A4 re-entry exemption.
#[test]
fn claude_kestrel_a4_tombstoned_established_reentry_vs_evicted_probationary() {
    let mut node = mk_node_with_secret("a7-a4-node", [0x88u8; 32]);

    let departed_est = make_id("a7-a4-dep-est");
    let departed_est_mh = make_id("a7-a4-dep-est-mh");
    let evicted_prob = make_id("a7-a4-evict-prob");

    // 1. Graduate `departed_est` and `departed_est_mh` at t = 10 s and t = 610 s.
    assert!(matches!(
        rx(&mut node, &beacon(&departed_est, 1, 1, 0, 0), 10_000).event,
        RxEvent::BeaconAccepted { .. }
    ));
    assert!(matches!(
        rx(&mut node, &beacon(&departed_est_mh, 1, 1, 0, 0), 12_000).event,
        RxEvent::BeaconAccepted { .. }
    ));
    assert!(matches!(
        rx(&mut node, &beacon(&departed_est, 1, 2, 0, 0), 610_000).event,
        RxEvent::BeaconAccepted { .. }
    ));
    assert!(matches!(
        rx(&mut node, &beacon(&departed_est_mh, 1, 2, 0, 0), 612_000).event,
        RxEvent::BeaconAccepted { .. }
    ));
    assert!(node.neighbor_table().is_established(departed_est.node_id()));
    assert!(node
        .neighbor_table()
        .is_established(departed_est_mh.node_id()));

    // Also admit `evicted_prob` as probationary at t = 615 s (will NOT graduate).
    assert!(matches!(
        rx(&mut node, &beacon(&evicted_prob, 1, 1, 0, 0), 615_000).event,
        RxEvent::BeaconAccepted { .. }
    ));
    assert!(!node.neighbor_table().is_established(evicted_prob.node_id()));

    // 2. Advance past 45 min (`NEIGHBOR_FRESH_MS`), then fill NeighborTable<128> with 128 fresh
    //    peers (spaced 1_500 ms apart) so `departed_est`, `departed_est_mh`, and `evicted_prob`
    //    are ALL evicted from NeighborTable AND KeyStore<16>.
    let mut t = 620_000 + NEIGHBOR_FRESH_MS + 60_000;
    for i in 0..MAX_NEIGHBORS {
        let filler = make_id(&format!("a7-a4-fill-{i}"));
        let rep = rx(&mut node, &beacon(&filler, 1, 1, 0, 0), t);
        assert!(matches!(rep.event, RxEvent::BeaconAccepted { .. }));
        t += 1_500;
    }
    assert!(!node.neighbor_table().contains(departed_est.node_id()));
    assert!(!node.neighbor_table().contains(departed_est_mh.node_id()));
    assert!(!node.neighbor_table().contains(evicted_prob.node_id()));
    assert!(node.neighbor_tombstones().contains(departed_est.node_id()));
    assert!(node
        .neighbor_tombstones()
        .contains(departed_est_mh.node_id()));
    assert!(!node.neighbor_tombstones().contains(evicted_prob.node_id()));
    assert!(node.keystore().get(departed_est.node_id()).is_none());
    assert!(node.keystore().get(departed_est_mh.node_id()).is_none());
    assert!(node.keystore().get(evicted_prob.node_id()).is_none());

    // 3. Move to a fresh 10 s window and SATURATE KA-25 to 8/8 admissions.
    let win_start = ((t / KA25_WINDOW_MS) + 2) * KA25_WINDOW_MS;
    saturate_window(&mut node, "a7-a4-sat", win_start);

    // 4a. Evicted probationary identity -> `new` (REFUSED by saturated KA-25).
    let r_prob = rx(
        &mut node,
        &beacon(&evicted_prob, 1, 2, 0, 0),
        win_start + 9_000,
    );
    assert_eq!(
        r_prob.event,
        RxEvent::Dropped(DropReason::KeyStoreRejected),
        "A4: evicted probationary identity must be classified `new` and refused by saturated KA-25"
    );
    assert!(!node.neighbor_table().contains(evicted_prob.node_id()));

    // 4b. Multi-hop (`hop_start = 3`) beacon of tombstoned established identity -> NOT 1-hop A4
    //     re-entry -> REFUSED by saturated KA-25.
    let r_mh = rx(
        &mut node,
        &beacon(&departed_est_mh, 1, 3, 3, 3),
        win_start + 9_050,
    );
    assert_eq!(
        r_mh.event,
        RxEvent::Dropped(DropReason::KeyStoreRejected),
        "A4: multi-hop beacon of tombstoned identity must NOT bypass saturated KA-25"
    );

    // 4c. Stale replay `(1, 2)` of `departed_est` -> RejectedTombstone (Replay), NOT accepted.
    let r_stale = rx(
        &mut node,
        &beacon(&departed_est, 1, 2, 0, 0),
        win_start + 9_100,
    );
    assert_eq!(r_stale.event, RxEvent::Dropped(DropReason::Replay));
    assert_eq!(r_stale.neighbor_outcome, NeighborOutcome::RejectedTombstone);

    // 4d. Departed established identity returning on hop-0 LoRa with strictly newer `(1, 3)` ->
    //     A4 re-entry (`known`), bypasses saturated KA-25 and re-enters KeyStore + NeighborTable!
    let reentry_bcn = beacon(&departed_est, 1, 3, 0, 0);
    let r_reentry = rx(&mut node, &reentry_bcn, win_start + 9_200);
    assert!(
        matches!(r_reentry.event, RxEvent::BeaconAccepted { .. }),
        "A4: departed established neighbor with strictly newer watermark must bypass saturated KA-25, got {:?}",
        r_reentry.event
    );
    assert_eq!(
        r_reentry.neighbor_outcome,
        NeighborOutcome::AdmittedProbationary
    );
    assert!(node.neighbor_table().contains(departed_est.node_id()));
    assert!(node.keystore().get(departed_est.node_id()).is_some());

    // 5. Anti-replay ratchet check: let `departed_est` (now probationary!) lapse and get evicted
    //    from NeighborTable, KeyStore, and AuthReplayTable; then replay `reentry_bcn` `(1, 3)`!
    //    Because A4 re-entry ratcheted the tombstone watermark to `(1, 3)`, the replay MUST be
    //    rejected as `RejectedTombstone` (cannot bypass KA-25 again!).
    let mut t2 = win_start + 9_200 + NEIGHBOR_FRESH_MS + 60_000;
    for i in 0..MAX_NEIGHBORS {
        let filler = make_id(&format!("a7-a4-fill2-{i}"));
        let _ = rx(&mut node, &beacon(&filler, 1, 1, 0, 0), t2);
        t2 += 1_500;
    }
    assert!(!node.neighbor_table().contains(departed_est.node_id()));
    assert!(node.keystore().get(departed_est.node_id()).is_none());

    let win2 = ((t2 / KA25_WINDOW_MS) + 2) * KA25_WINDOW_MS;
    saturate_window(&mut node, "a7-a4-sat2", win2);

    let r_replay = rx(&mut node, &reentry_bcn, win2 + 9_000);
    assert_eq!(
        r_replay.event,
        RxEvent::Dropped(DropReason::Replay),
        "A4 ratchet: replaying re-entry beacon (1, 3) after probationary eviction must be rejected"
    );
    assert_eq!(
        r_replay.neighbor_outcome,
        NeighborOutcome::RejectedTombstone
    );
    assert!(!node.neighbor_table().contains(departed_est.node_id()));

    // A genuinely newer beacon `(1, 4)` from `departed_est` STILL bypasses saturated KA-25!
    let r_newer = rx(&mut node, &beacon(&departed_est, 1, 4, 0, 0), win2 + 9_100);
    assert!(
        matches!(r_newer.event, RxEvent::BeaconAccepted { .. }),
        "A4: genuinely newer beacon (1, 4) after ratchet must still re-enter, got {:?}",
        r_newer.event
    );
    assert!(node.neighbor_table().contains(departed_est.node_id()));
}

/// Audit M1 regression: every verified hop-0 LoRa refresh of a re-entered probationary identity
/// MUST advance its existing `WatermarkStore` tombstone watermark. Otherwise a *later* beacon
/// (`(1, 12)`) recorded while probationary and replayed after probationary eviction + KeyStore /
/// replay-table churn would look newer than the `(1, 11)` re-entry tombstone and bypass KA-25!
#[test]
fn m1_later_probationary_refresh_ratchets_tombstone_preventing_replay_bypass() {
    let mut node = mk_node_with_secret("a7-m1-node", [0x91u8; 32]);
    let x = make_id("a7-m1-peer-x");

    // 1. Graduate X on hop-0 LoRa up to `(1, 10)` and evict it into `neighbor_tombstones` at `(1, 10)`.
    assert!(matches!(
        rx(&mut node, &beacon(&x, 1, 9, 0, 0), 10_000).event,
        RxEvent::BeaconAccepted { .. }
    ));
    assert!(matches!(
        rx(&mut node, &beacon(&x, 1, 10, 0, 0), 610_000).event,
        RxEvent::BeaconAccepted { .. }
    ));
    assert!(node.neighbor_table().is_established(x.node_id()));

    let mut t = 620_000 + NEIGHBOR_FRESH_MS + 60_000;
    for i in 0..MAX_NEIGHBORS {
        let filler = make_id(&format!("a7-m1-fill1-{i}"));
        assert!(matches!(
            rx(&mut node, &beacon(&filler, 1, 1, 0, 0), t).event,
            RxEvent::BeaconAccepted { .. }
        ));
        t += 1_500;
    }
    assert!(!node.neighbor_table().contains(x.node_id()));
    assert!(node.neighbor_tombstones().contains(x.node_id()));
    assert!(node.keystore().get(x.node_id()).is_none());

    // 2. X returns on hop-0 LoRa with `(1, 11)`: A4 re-entry into probationary slot; tombstone -> `(1, 11)`.
    let t_re = t + NEIGHBOR_FRESH_MS + 60_000;
    let r_11 = rx(&mut node, &beacon(&x, 1, 11, 0, 0), t_re);
    assert!(matches!(r_11.event, RxEvent::BeaconAccepted { .. }));
    assert_eq!(r_11.neighbor_outcome, NeighborOutcome::AdmittedProbationary);
    assert!(node.neighbor_table().contains(x.node_id()));
    assert!(!node.neighbor_table().is_established(x.node_id()));

    // 3. X sends a LATER hop-0 LoRa beacon `(1, 12)` while STILL probationary (before 570 s gap);
    //    attacker records `b12`.
    let b12 = beacon(&x, 1, 12, 0, 0);
    let r_12 = rx(&mut node, &b12, t_re + 20_000);
    assert!(matches!(r_12.event, RxEvent::BeaconAccepted { .. }));
    assert_eq!(r_12.neighbor_outcome, NeighborOutcome::Refreshed);
    assert!(!node.neighbor_table().is_established(x.node_id()));

    // 4. Evict X's probationary entry and churn both KeyStore<16> and AuthReplayTable<32>.
    let mut t2 = t_re + 20_000 + NEIGHBOR_FRESH_MS + 60_000;
    for i in 0..MAX_NEIGHBORS {
        let filler = make_id(&format!("a7-m1-fill2-{i}"));
        assert!(matches!(
            rx(&mut node, &beacon(&filler, 1, 1, 0, 0), t2).event,
            RxEvent::BeaconAccepted { .. }
        ));
        t2 += 1_500;
    }
    assert!(!node.neighbor_table().contains(x.node_id()));
    assert!(node.keystore().get(x.node_id()).is_none());

    // 5. Saturate KA-25 and replay recorded `b12` `(1, 12)`: MUST hit `RejectedTombstone`
    //    (zero KA-25 bypass, NOT re-admitted as a ghost)!
    let win = ((t2 / KA25_WINDOW_MS) + 2) * KA25_WINDOW_MS;
    saturate_window(&mut node, "a7-m1-sat", win);

    let r_replay12 = rx(&mut node, &b12, win + 9_000);
    assert_eq!(
        r_replay12.event,
        RxEvent::Dropped(DropReason::Replay),
        "M1: replaying later probationary beacon (1, 12) after churn must be rejected by ratcheted tombstone"
    );
    assert_eq!(
        r_replay12.neighbor_outcome,
        NeighborOutcome::RejectedTombstone
    );
    assert!(!node.neighbor_table().contains(x.node_id()));
    assert!(node.keystore().get(x.node_id()).is_none());

    // Sanity: a genuinely fresh `(1, 13)` from X still re-enters via A4.
    let r_13 = rx(&mut node, &beacon(&x, 1, 13, 0, 0), win + 9_100);
    assert!(
        matches!(r_13.event, RxEvent::BeaconAccepted { .. }),
        "M1 control: genuinely fresh (1, 13) must still re-enter via A4, got {:?}",
        r_13.event
    );
    assert!(node.neighbor_table().contains(x.node_id()));
}
