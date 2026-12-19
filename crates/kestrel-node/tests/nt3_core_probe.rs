// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Regression probes for `NeighborTable` and confirm-LoRa interactions (Draft 3.3, gates G2/G3/G5/G7/G8b/G9).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::many_single_char_names
)]

use kestrel_core::crypto::NodeIdentity;
use kestrel_core::routing::{
    NeighborOutcome, NeighborRole, NeighborTable, NodeRole, WatermarkStore, NEIGHBOR_FRESH_MS,
};
use kestrel_node::{KestrelNode, RxEvent, RxReport};

fn id(n: u8) -> [u8; 8] {
    [n, 0xA3, 0x26, 0, 0, 0, 0, n]
}

fn admit<const C: usize, const W: usize>(
    t: &mut NeighborTable<C>,
    wm: &mut WatermarkStore<W>,
    who: [u8; 8],
    seq: u32,
    counts: bool,
    now_ms: u64,
) -> NeighborOutcome {
    t.admit_new(
        who,
        1,
        seq,
        NeighborRole::Unknown,
        false,
        counts,
        now_ms,
        wm,
    )
    .0
}

/// R2-e: a counted sighting at exactly 570 s after the anchor counts (criterion: "at least 570 s").
#[test]
fn p_r2e_exact_570s_gap_graduates() {
    let mut t = NeighborTable::<4>::new(NEIGHBOR_FRESH_MS);
    let mut wm = WatermarkStore::<4>::new();
    assert_eq!(
        admit(&mut t, &mut wm, id(1), 1, true, 10_000),
        NeighborOutcome::AdmittedProbationary
    );
    assert_eq!(
        t.refresh_existing(id(1), 1, 2, None, true, 580_000),
        Some(NeighborOutcome::Graduated),
        "R2-e: a hop-0 beacon exactly 570 s after the counted anchor must count"
    );
}

/// R2-b3: 569 s (even 569.999 s on the receiver clock) is below the gap and must not count.
#[test]
fn p_r2b3_569s_gap_does_not_graduate() {
    let mut t = NeighborTable::<4>::new(NEIGHBOR_FRESH_MS);
    let mut wm = WatermarkStore::<4>::new();
    let _ = admit(&mut t, &mut wm, id(1), 1, true, 10_000);
    assert_eq!(
        t.refresh_existing(id(1), 1, 2, None, true, 579_999),
        Some(NeighborOutcome::Refreshed),
        "R2-b3: 569 s gap must not graduate"
    );
    assert!(!t.is_established(&id(1)));
    // The uncounted sighting did not move the anchor: 570 s after admission graduates.
    assert_eq!(
        t.refresh_existing(id(1), 1, 3, None, true, 580_000),
        Some(NeighborOutcome::Graduated)
    );
}

/// R2-f: hop0_count saturates; a neighbour heard for more than 255 spaced periods keeps the
/// maximum tenure (2,550 min) and its tombstone outranks a 2,000-min one.
#[test]
fn p_r2f_hop0_count_saturates_and_keeps_max_tenure() {
    let mut t = NeighborTable::<1>::new(NEIGHBOR_FRESH_MS);
    let mut wm = WatermarkStore::<1>::new();
    wm.record_departure(id(7), 1, 1, 2_000);
    let _ = admit(&mut t, &mut wm, id(1), 1, true, 0);
    let mut last_s = 0u64;
    for k in 1..=300u32 {
        last_s = u64::from(k) * 570;
        let _ = t.refresh_existing(id(1), 1, k + 1, None, true, last_s * 1_000);
    }
    assert!(t.is_established(&id(1)));
    // Expire id(1) (> 45 min) and evict it into the full 1-slot store via step 1.
    let _ = admit(&mut t, &mut wm, id(2), 1, true, (last_s + 2_701) * 1_000);
    assert!(t.contains(&id(2)) && !t.contains(&id(1)));
    assert!(
        wm.contains(&id(1)) && !wm.contains(&id(7)),
        "R2-f: a 300-period neighbour must keep saturated tenure 2,550 min and displace a 2,000-min tombstone"
    );
}

/// T-17d: a probe-created entry earns exactly one count from its first beacon, so after
/// graduation its tenure is 20 min, not 30 min (it does not displace a 25-min tombstone).
#[test]
fn p_t17d_probe_created_entry_tenure_is_two_sightings() {
    let mut t = NeighborTable::<1>::new(NEIGHBOR_FRESH_MS);
    let mut wm = WatermarkStore::<1>::new();
    wm.record_departure(id(7), 1, 1, 25);
    // Probe admission: counts_toward_graduation = false.
    let _ = admit(&mut t, &mut wm, id(1), 1, false, 0);
    assert_eq!(
        t.refresh_existing(id(1), 1, 2, None, true, 10_000),
        Some(NeighborOutcome::Refreshed)
    );
    assert_eq!(
        t.refresh_existing(id(1), 1, 3, None, true, 600_000),
        Some(NeighborOutcome::Graduated)
    );
    let _ = admit(&mut t, &mut wm, id(2), 1, true, (600 + 2_701) * 1_000);
    assert!(!t.contains(&id(1)));
    assert!(
        wm.contains(&id(7)) && !wm.contains(&id(1)),
        "T-17d: probe-created entry has tenure 20 min after two counted beacons"
    );
}

/// T-17c2: a probe-created entry's FIRST beacon counts even when it arrives soon after the probe,
/// so probe at 0 s, beacon at 100 s, beacon at 700 s graduates.
#[test]
fn p_t17c2_probe_created_first_beacon_counts_immediately() {
    let mut t = NeighborTable::<4>::new(NEIGHBOR_FRESH_MS);
    let mut wm = WatermarkStore::<4>::new();
    let _ = admit(&mut t, &mut wm, id(1), 1, false, 0);
    assert_eq!(
        t.refresh_existing(id(1), 1, 2, None, true, 100_000),
        Some(NeighborOutcome::Refreshed)
    );
    assert_eq!(
        t.refresh_existing(id(1), 1, 3, None, true, 700_000),
        Some(NeighborOutcome::Graduated),
        "T-17c2: first beacon after a probe must count, so a second beacon 600 s later graduates"
    );
}

/// R2-h: a probationary entry's reservoir rank is pinned to its counted anchor (admission period);
/// an uncounted refresh that crosses a 600 s period boundary must not re-roll it. Compare two
/// tables that differ only by such a refresh: the step-2 victim must be the same for every key.
#[test]
fn p_r2h_uncounted_refresh_does_not_reroll_reservoir_rank() {
    let mut differ = 0usize;
    for k in 0..64u8 {
        let mut key = [0u8; 32];
        key[0] = k;
        key[31] = 0x5A;
        let run = |refresh: bool| -> (bool, bool, NeighborOutcome) {
            let mut t = NeighborTable::<2>::new(NEIGHBOR_FRESH_MS);
            t.set_reservoir_key(key);
            let mut wm = WatermarkStore::<2>::new();
            let _ = admit(&mut t, &mut wm, id(1), 1, true, 590_000); // period 0
            let _ = admit(&mut t, &mut wm, id(2), 1, true, 595_000); // period 0
            if refresh {
                // Uncounted (20 s after anchor), crosses into period 1.
                assert_eq!(
                    t.refresh_existing(id(1), 1, 2, None, true, 610_000),
                    Some(NeighborOutcome::Refreshed)
                );
            }
            let o = admit(&mut t, &mut wm, id(3), 1, true, 620_000);
            (t.contains(&id(1)), t.contains(&id(2)), o)
        };
        if run(false) != run(true) {
            differ += 1;
        }
    }
    assert_eq!(
        differ, 0,
        "R2-h: an uncounted refresh re-rolled the reservoir rank in {differ}/64 keys"
    );
}

/// R4-h (core): a strictly newer LoRa refresh clears a pending BLE-first awaiting flag, so the
/// refreshed watermark cannot be "confirmed" again by a later copy.
#[test]
fn p_r4h_refresh_clears_awaiting_flag_core() {
    let mut t = NeighborTable::<4>::new(NEIGHBOR_FRESH_MS);
    let mut wm = WatermarkStore::<4>::new();
    let _ = admit(&mut t, &mut wm, id(1), 1, true, 0);
    assert!(t.mark_awaiting_lora_confirm(id(1), 1, 2));
    assert_eq!(
        t.refresh_existing(id(1), 1, 3, None, true, 100_000),
        Some(NeighborOutcome::Refreshed)
    );
    assert!(
        t.take_awaiting_lora_confirm(&id(1), 1, 3).is_none(),
        "R4-h: refresh_existing must clear the awaiting flag"
    );
}

/// R4-f (core): only the exact armed (epoch, seq) consumes the flag.
#[test]
fn p_r4f_take_requires_exact_watermark_core() {
    let mut t = NeighborTable::<4>::new(NEIGHBOR_FRESH_MS);
    let mut wm = WatermarkStore::<4>::new();
    let _ = admit(&mut t, &mut wm, id(1), 1, true, 0);
    assert!(t.mark_awaiting_lora_confirm(id(1), 1, 3));
    assert!(
        t.take_awaiting_lora_confirm(&id(1), 1, 2).is_none(),
        "R4-f: older seq must not consume"
    );
    assert!(t.take_awaiting_lora_confirm(&id(1), 1, 3).is_some());
}

// ---- node-level behaviour for the confirm-LoRa mutants ----

type N = KestrelNode<16, 8, 2, 16, 16, 16>;

fn nid(a: u8) -> NodeIdentity {
    NodeIdentity::from_seeds([a; 32], [a.wrapping_add(1); 32]).unwrap()
}

fn rxt(node: &mut N, f: &[u8], now: u64, lora: bool) -> RxReport {
    let mut pt = [0u8; 255];
    let mut ack = [0u8; 255];
    let mut rly = [0u8; 255];
    node.on_rx_frame_with_transport(f, 6.0, now, 255, lora, &mut pt, &mut ack, &mut rly)
}

/// R4-h (node): BLE copy of #3 arms the flag, LoRa #4 refreshes, then a LoRa REPLAY of #4
/// 498 s later must not refresh freshness. At 1,800.1 s after #4 the neighbour is out of N.
#[test]
fn p_r4h_replayed_lora_frame_cannot_extend_freshness() {
    let mut a = N::new(nid(0x71), NodeRole::Client, 1, 1_000).unwrap();
    let mut r = N::new(nid(0x73), NodeRole::RouterBackbone, 1, 1_000).unwrap();
    let mut b = [0u8; 255];
    let n1 = r.send_beacon(&[], 0, false, &mut b).unwrap();
    let _ = rxt(&mut a, &b[..n1], 1_000, true);
    let n2 = r.send_beacon(&[], 0, false, &mut b).unwrap();
    let _ = rxt(&mut a, &b[..n2], 601_000, true);
    assert!(a.neighbor_table().is_established(r.identity().node_id()));
    let n3 = r.send_beacon(&[], 0, false, &mut b).unwrap();
    assert!(matches!(
        rxt(&mut a, &b[..n3], 1_501_000, false).event,
        RxEvent::BeaconAccepted { .. }
    ));
    let n4 = r.send_beacon(&[], 0, false, &mut b).unwrap();
    let f4 = b[..n4].to_vec();
    assert!(matches!(
        rxt(&mut a, &f4, 1_502_000, true).event,
        RxEvent::BeaconAccepted { .. }
    ));
    let rep = rxt(&mut a, &f4, 2_000_000, true);
    assert_ne!(
        rep.neighbor_outcome,
        NeighborOutcome::ConfirmedLora,
        "R4-h: a replayed LoRa frame must not confirm freshness"
    );
    assert_eq!(
        a.lora_neighbor_count(3_302_100),
        Some(0),
        "R4-h: freshness extended by replay"
    );
}

/// R4-f (node): with #3 armed by a BLE copy, a late LoRa copy of the OLDER #2 must not consume
/// the flag; the genuine LoRa copy of #3 still confirms.
#[test]
fn p_r4f_older_lora_copy_does_not_consume_flag() {
    let mut a = N::new(nid(0x81), NodeRole::Client, 1, 1_000).unwrap();
    let mut r = N::new(nid(0x83), NodeRole::RouterBackbone, 1, 1_000).unwrap();
    let mut b = [0u8; 255];
    let n1 = r.send_beacon(&[], 0, false, &mut b).unwrap();
    let _ = rxt(&mut a, &b[..n1], 1_000, true);
    let n2 = r.send_beacon(&[], 0, false, &mut b).unwrap();
    let f2 = b[..n2].to_vec();
    let _ = rxt(&mut a, &f2, 601_000, true);
    let n3 = r.send_beacon(&[], 0, false, &mut b).unwrap();
    let f3 = b[..n3].to_vec();
    assert!(matches!(
        rxt(&mut a, &f3, 1_501_000, false).event,
        RxEvent::BeaconAccepted { .. }
    ));
    let _ = rxt(&mut a, &f2, 1_501_100, true);
    let rep = rxt(&mut a, &f3, 1_501_200, true);
    assert_eq!(
        rep.neighbor_outcome,
        NeighborOutcome::ConfirmedLora,
        "R4-f: an older LoRa copy consumed the confirm flag armed for #3"
    );
}

// ---- TEF-01 (sticky protected bit) family: admit WHILE protected, then revoke ----

/// TEF-01 / TEF-01k / TEF-01r: an entry admitted while protected and since revoked is an
/// ordinary probationary entry for KA-36: no protected match.
#[test]
fn p_tef01k_revoked_protection_gives_no_ka36_priority() {
    let mut t = NeighborTable::<2>::new(NEIGHBOR_FRESH_MS);
    let mut wm = WatermarkStore::<2>::new();
    let (o, _) = t.admit_new_with_protected(
        id(1),
        1,
        1,
        NeighborRole::Unknown,
        true,
        true,
        10_000,
        &mut wm,
        |_| true,
    );
    assert_eq!(o, NeighborOutcome::AdmittedProbationary);
    let h = kestrel_core::wire::node_handle(&id(1));
    assert_eq!(
        t.check_fresh_relay_handle_with(h, 20_000, |_| true),
        (true, false)
    );
    // Protection revoked (DM ended / group member removed): live predicate now false.
    assert_eq!(
        t.check_fresh_relay_handle_with(h, 20_000, |_| false),
        (false, false),
        "TEF-01k: revoked protection must not keep KA-36 priority"
    );
    // Uncounted refresh while probationary must not restore sticky protection.
    assert_eq!(
        t.refresh_existing(id(1), 1, 2, None, true, 30_000),
        Some(NeighborOutcome::Refreshed)
    );
    assert_eq!(
        t.check_fresh_relay_handle_with(h, 40_000, |_| false),
        (false, false),
        "TEF-01r: refreshed revoked probationary entry must not regain KA-36 priority"
    );
}

/// TEF-01 / TEF-01e (step 2): a probationary entry admitted while protected becomes
/// reservoir-evictable once protection is revoked. Over 32 keys at least one unprotected
/// newcomer must displace it (about half should).
#[test]
fn p_tef01e_revoked_probationary_is_reservoir_evictable() {
    let mut admitted = 0usize;
    for k in 0..32u8 {
        let mut key = [0u8; 32];
        key[0] = k;
        key[1] = 0xE1;
        let mut t = NeighborTable::<1>::new(NEIGHBOR_FRESH_MS);
        t.set_reservoir_key(key);
        let mut wm = WatermarkStore::<1>::new();
        let _ = t.admit_new_with_protected(
            id(1),
            1,
            1,
            NeighborRole::Unknown,
            true,
            true,
            10_000,
            &mut wm,
            |_| true,
        );
        let (o, _) = t.admit_new_with_protected(
            id(2),
            1,
            1,
            NeighborRole::Unknown,
            false,
            true,
            20_000,
            &mut wm,
            |_| false,
        );
        if o == NeighborOutcome::AdmittedProbationary {
            admitted += 1;
        }
    }
    assert!(
        admitted > 0,
        "TEF-01e: revoked probationary entry was never reservoir-evictable (0/32)"
    );
}

/// TEF-01 / TEF-01e (step 3): an established entry admitted while protected and since revoked
/// is displaceable by a protected newcomer.
#[test]
fn p_tef01e_revoked_established_is_displaceable_by_protected() {
    let mut t = NeighborTable::<1>::new(NEIGHBOR_FRESH_MS);
    let mut wm = WatermarkStore::<1>::new();
    let _ = t.admit_new_with_protected(
        id(1),
        1,
        1,
        NeighborRole::Unknown,
        true,
        true,
        10_000,
        &mut wm,
        |_| true,
    );
    assert_eq!(
        t.refresh_existing(id(1), 1, 2, None, true, 600_000),
        Some(NeighborOutcome::Graduated)
    );
    let (o, _) = t.admit_new_with_protected(
        id(2),
        1,
        1,
        NeighborRole::Unknown,
        true,
        true,
        610_000,
        &mut wm,
        |_| false,
    );
    assert_eq!(
        o,
        NeighborOutcome::AdmittedProbationary,
        "TEF-01e: revoked established entry kept protection"
    );
    assert!(t.contains(&id(2)) && !t.contains(&id(1)));
}

/// ADM-2d: the KA-25 exemption window is 45 min, not 30. An established neighbour last heard
/// 35 min ago, since evicted from KeyStore, is still live: its beacon is accepted in a KA-25
/// window that 8 brand-new strangers have already saturated.
#[test]
fn p_adm2d_live_established_at_35_min_is_ka25_exempt() {
    let mut a = N::new(nid(0x91), NodeRole::Client, 1, 1_000).unwrap();
    let mut x = N::new(nid(0x93), NodeRole::RouterBackbone, 1, 1_000).unwrap();
    let mut b = [0u8; 255];
    let n = x.send_beacon(&[], 0, false, &mut b).unwrap();
    let _ = rxt(&mut a, &b[..n], 1_000, true);
    let n = x.send_beacon(&[], 0, false, &mut b).unwrap();
    let _ = rxt(&mut a, &b[..n], 601_000, true);
    let xid = *x.identity().node_id();
    assert!(a.neighbor_table().is_established(&xid));
    // Flush X out of KeyStore<16> with 16 multi-hop strangers (not admitted to NeighborTable).
    let mut t = 700_000u64;
    for i in 0..16u8 {
        let mut f = N::new(nid(0x10 + i * 2), NodeRole::Client, 1, 1_000).unwrap();
        let n = f.send_beacon(&[], 3, false, &mut b).unwrap();
        let _ = rxt(&mut a, &b[..n], t, true);
        t += 1_500;
    }
    assert!(a.keystore().get(&xid).is_none());
    // 35 min after X's last LoRa sighting: saturate a 10 s KA-25 window with 8 strangers paced
    // across the 8 sub-windows, then send X inside the same saturated window.
    let t = ((601_000 + 35 * 60_000) / 10_000 + 1) * 10_000;
    for i in 0..8u8 {
        let mut s = N::new(nid(0x40 + i * 2), NodeRole::Client, 1, 1_000).unwrap();
        let n = s.send_beacon(&[], 0, false, &mut b).unwrap();
        assert!(matches!(
            rxt(&mut a, &b[..n], t + u64::from(i) * 1_250, true).event,
            RxEvent::BeaconAccepted { .. }
        ));
    }
    // (no is_live_established setup assert: ADM-2d mutates that predicate itself)
    let n = x.send_beacon(&[], 0, false, &mut b).unwrap();
    let rep = rxt(&mut a, &b[..n], t + 9_500, true);
    assert!(
        matches!(rep.event, RxEvent::BeaconAccepted { .. }),
        "ADM-2d: a live established neighbour (35 min < 45 min) must be KA-25 exempt, got {:?}",
        rep.event
    );
}

/// R4-d (API level): a token whose (epoch, seq) no longer matches the entry's watermark must not
/// refresh last_lora_s. (At the only caller, lib.rs, take and apply run back to back, so this
/// cannot happen through KestrelNode today.)
#[test]
fn p_r4d_stale_token_does_not_apply() {
    let mut t = NeighborTable::<4>::new(NEIGHBOR_FRESH_MS);
    let mut wm = WatermarkStore::<4>::new();
    let _ = admit(&mut t, &mut wm, id(1), 1, true, 0);
    assert_eq!(
        t.refresh_existing(id(1), 1, 2, None, true, 600_000),
        Some(NeighborOutcome::Graduated)
    );
    assert!(t.mark_awaiting_lora_confirm(id(1), 1, 3));
    let tok = t.take_awaiting_lora_confirm(&id(1), 1, 3).unwrap();
    assert_eq!(
        t.refresh_existing(id(1), 1, 4, None, true, 700_000),
        Some(NeighborOutcome::Refreshed)
    );
    assert!(
        !t.apply_lora_confirm(tok, 2_000_000),
        "R4-d: stale token applied"
    );
    // last_lora_s stays at 700 s: out of the 30-min count at 2,500 s.
    assert_eq!(t.established_count(2_500_000), 0);
}

/// G2 (`R1-c1` core): `refresh_existing` refuses an equal `(epoch, seq)` with `StaleWatermark`.
#[test]
fn p_r1c1_refresh_existing_refuses_equal_watermark_core() {
    let mut t = NeighborTable::<4>::new(NEIGHBOR_FRESH_MS);
    let mut wm = WatermarkStore::<4>::new();
    assert_eq!(
        admit(&mut t, &mut wm, id(1), 5, true, 10_000),
        NeighborOutcome::AdmittedProbationary
    );
    assert_eq!(
        t.refresh_existing(id(1), 1, 5, None, true, 610_000),
        Some(NeighborOutcome::StaleWatermark),
        "R1-c1: equal (epoch, seq) must return StaleWatermark"
    );
    assert_eq!(
        t.refresh_existing(id(1), 1, 5, Some(NeighborRole::Relay), false, 620_000),
        Some(NeighborOutcome::StaleWatermark),
        "R1-c1: equal (epoch, seq) probe refresh must return StaleWatermark"
    );
}

/// G9 (`R2-A1`): post-graduation spacing is measured from the last *counted* sighting, not from
/// uncounted burst refreshes.
#[test]
fn p_r2a1_post_graduation_spacing_uses_counted_anchor() {
    let run_case = |final_s: u64, pre_tenure_min: u16| -> bool {
        let mut t = NeighborTable::<1>::new(NEIGHBOR_FRESH_MS);
        let mut wm = WatermarkStore::<1>::new();
        wm.record_departure(id(7), 1, 1, pre_tenure_min);
        let _ = admit(&mut t, &mut wm, id(9), 1, true, 10_000);
        assert_eq!(
            t.refresh_existing(id(9), 1, 2, None, true, 610_000),
            Some(NeighborOutcome::Graduated)
        );
        for i in 1..=30u32 {
            let _ = t.refresh_existing(
                id(9),
                1,
                2 + i,
                None,
                true,
                (610 + u64::from(i) * 10) * 1_000,
            );
        }
        let _ = t.refresh_existing(id(9), 1, 40, None, true, final_s * 1_000);
        let _ = admit(&mut t, &mut wm, id(2), 1, true, (final_s + 2_701) * 1_000);
        wm.contains(&id(9))
    };
    assert!(!run_case(610 + 569, 25));
    assert!(run_case(610 + 570, 25));
    assert!(!run_case(610 + 570, 35));
}

/// Audit gap probe V1-cf: the BLE-first LoRa confirm must not apply when the LoRa copy (validly
/// signed by the same Ed25519 key, same `(epoch, seq)`) carries a conflicting X25519 key.
#[test]
fn probe_v1cf_conflicting_lora_copy_does_not_confirm() {
    let mut a = N::new(nid(0x91), NodeRole::Client, 1, 1_000).unwrap();
    let mut r = N::new(
        NodeIdentity::from_seeds([0x93; 32], [0x94; 32]).unwrap(),
        NodeRole::RouterBackbone,
        1,
        1_000,
    )
    .unwrap();
    let mut r2 = N::new(
        NodeIdentity::from_seeds([0x93; 32], [0x95; 32]).unwrap(),
        NodeRole::RouterBackbone,
        1,
        1_000,
    )
    .unwrap();
    assert_eq!(r.identity().node_id(), r2.identity().node_id());
    let mut b = [0u8; 255];
    let n1 = r.send_beacon(&[], 0, false, &mut b).unwrap();
    let _ = rxt(&mut a, &b[..n1], 1_000, true);
    let n2 = r.send_beacon(&[], 0, false, &mut b).unwrap();
    let _ = rxt(&mut a, &b[..n2], 601_000, true);
    assert!(a.neighbor_table().is_established(r.identity().node_id()));
    let n3 = r.send_beacon(&[], 0, false, &mut b).unwrap();
    let f3 = b[..n3].to_vec();
    let mut b2 = [0u8; 255];
    let _ = r2.send_beacon(&[], 0, false, &mut b2).unwrap();
    let _ = r2.send_beacon(&[], 0, false, &mut b2).unwrap();
    let m3 = r2.send_beacon(&[], 0, false, &mut b2).unwrap();
    let g3 = b2[..m3].to_vec();
    assert!(matches!(
        rxt(&mut a, &f3, 1_501_000, false).event,
        RxEvent::BeaconAccepted { .. }
    ));
    let rep = rxt(&mut a, &g3, 1_501_200, true);
    assert_ne!(
        rep.neighbor_outcome,
        NeighborOutcome::ConfirmedLora,
        "V1-cf: an identity-conflicting LoRa copy must not confirm freshness"
    );
}
