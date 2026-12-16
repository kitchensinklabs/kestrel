// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Regression probes for `NeighborTable` (Draft 3.3, re-audit gates G2/G3/G5/G6/G7/G9).
//! Runs directly under `cargo test -p kestrel-core` using public APIs only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use kestrel_core::routing::{
    NeighborOutcome, NeighborRole, NeighborTable, WatermarkStore, NEIGHBOR_FRESH_MS,
};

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

/// G2 (`R1-c1` core): `refresh_existing` MUST refuse an equal `(epoch, seq)` with
/// `StaleWatermark` on both beacon (`can_graduate = true`) and probe (`can_graduate = false`)
/// paths, without advancing freshness or modifying role.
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
        "R1-c1: equal (epoch, seq) beacon refresh must return StaleWatermark"
    );
    assert!(!t.is_established(&id(1)));
    assert_eq!(
        t.refresh_existing(id(1), 1, 5, Some(NeighborRole::Relay), false, 1_500_000),
        Some(NeighborOutcome::StaleWatermark),
        "R1-c1: equal (epoch, seq) probe refresh must return StaleWatermark"
    );
    // Graduate at seq 6 (t = 610 s), then verify equal (1, 6) at t = 1_500 s neither refreshes
    // freshness nor survives past 1_800 s after 610 s (`t = 2_411 s`).
    assert_eq!(
        t.refresh_existing(id(1), 1, 6, None, true, 610_000),
        Some(NeighborOutcome::Graduated)
    );
    assert_eq!(
        t.refresh_existing(id(1), 1, 6, Some(NeighborRole::Relay), false, 1_500_000),
        Some(NeighborOutcome::StaleWatermark)
    );
    assert_eq!(
        t.established_count(2_411_000),
        0,
        "R1-c1: refused equal-watermark refresh must not extend freshness"
    );
}

/// G9 (`R2-e`): a counted sighting at exactly 570 s after the anchor counts (criterion: "at least 570 s").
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

/// G9 (`R2-b3`): 569 s (even 569.999 s on the receiver clock) is below the gap and must not count.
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

/// G9 (`R2-f`): `hop0_count` saturates; a neighbour heard for more than 255 spaced periods keeps
/// the maximum tenure (2,550 min) and its tombstone outranks a 2,000-min one.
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
    let _ = admit(&mut t, &mut wm, id(2), 1, true, (last_s + 2_701) * 1_000);
    assert!(t.contains(&id(2)) && !t.contains(&id(1)));
    assert!(
        wm.contains(&id(1)) && !wm.contains(&id(7)),
        "R2-f: a 300-period neighbour must keep saturated tenure 2,550 min and displace a 2,000-min tombstone"
    );
}

/// G9 (`R2-A1` counted anchor after graduation): after graduating at `t = 610 s` and sending a
/// rapid uncounted burst (`620..910 s`), spacing for the 3rd counted sighting is measured from the
/// last *counted* sighting (`610 s`), NOT from `last_lora_s` (`910 s`):
/// - refresh at `anchor + 569 s = 1_179 s` stays at `hop0_count = 2` (tenure 20 min < 25 min);
/// - refresh at `anchor + 570 s = 1_180 s` (only 270 s after the burst!) increments `hop0_count`
///   to 3 (tenure 30 min: displaces a 25-min tombstone, does not displace a 35-min tombstone).
#[test]
fn p_r2a1_post_graduation_spacing_uses_counted_anchor() {
    let run_case = |final_s: u64, pre_tenure_min: u16| -> bool {
        let mut t = NeighborTable::<1>::new(NEIGHBOR_FRESH_MS);
        let mut wm = WatermarkStore::<1>::new();
        wm.record_departure(id(7), 1, 1, pre_tenure_min);
        assert_eq!(
            admit(&mut t, &mut wm, id(9), 1, true, 10_000),
            NeighborOutcome::AdmittedProbationary
        );
        assert_eq!(
            t.refresh_existing(id(9), 1, 2, None, true, 610_000),
            Some(NeighborOutcome::Graduated)
        );
        // Rapid burst of 30 uncounted beacons between 620 s and 910 s (`last_lora_s = 910 s`).
        for i in 1..=30u32 {
            let now_ms = (610 + u64::from(i) * 10) * 1_000;
            assert_eq!(
                t.refresh_existing(id(9), 1, 2 + i, None, true, now_ms),
                Some(NeighborOutcome::Refreshed)
            );
        }
        assert_eq!(
            t.refresh_existing(id(9), 1, 40, None, true, final_s * 1_000),
            Some(NeighborOutcome::Refreshed)
        );
        // Expire id(9) (> 45 min) and evict into `wm` to observe exact tenure via tombstone competition.
        let _ = admit(&mut t, &mut wm, id(2), 1, true, (final_s + 2_701) * 1_000);
        assert!(!t.contains(&id(9)));
        wm.contains(&id(9))
    };

    assert!(
        !run_case(610 + 569, 25),
        "R2-A1: refresh at counted_anchor + 569 s after burst must stay at hop0_count=2 (20 min < 25 min)"
    );
    assert!(
        run_case(610 + 570, 25),
        "R2-A1: refresh at counted_anchor + 570 s after burst must increment hop0_count to 3 (30 min > 25 min)"
    );
    assert!(
        !run_case(610 + 570, 35),
        "R2-A1: refresh at counted_anchor + 570 s after burst must yield exact hop0_count=3 (30 min < 35 min)"
    );
}

/// T-17d: a probe-created entry earns exactly one count from its first beacon, so after
/// graduation its tenure is 20 min, not 30 min (it does not displace a 25-min tombstone).
#[test]
fn p_t17d_probe_created_entry_tenure_is_two_sightings() {
    let mut t = NeighborTable::<1>::new(NEIGHBOR_FRESH_MS);
    let mut wm = WatermarkStore::<1>::new();
    wm.record_departure(id(7), 1, 1, 25);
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

/// G7 (`R2-h`): a probationary entry's reservoir rank is pinned to its counted anchor (admission
/// period); an uncounted refresh that crosses a 600 s period boundary must not re-roll it.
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
            let _ = admit(&mut t, &mut wm, id(1), 1, true, 590_000);
            let _ = admit(&mut t, &mut wm, id(2), 1, true, 595_000);
            if refresh {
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

/// G3 (`R4-h` core): a strictly newer LoRa refresh clears a pending BLE-first awaiting flag.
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

/// R4-f (core): only the exact armed `(epoch, seq)` consumes the flag.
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

/// R4-d (API level): a token whose `(epoch, seq)` no longer matches the entry's watermark must not
/// refresh `last_lora_s`.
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
    assert_eq!(t.established_count(2_500_000), 0);
}

/// G5 (`TEF-01 / TEF-01k / TEF-01r`): an entry admitted while protected and since revoked loses
/// KA-36 protected priority both while probationary (including after refresh) and under a
/// 16-bit handle collision after graduation.
#[test]
fn p_tef01k_revoked_protection_gives_no_ka36_priority() {
    let mut t = NeighborTable::<4>::new(NEIGHBOR_FRESH_MS);
    let mut wm = WatermarkStore::<4>::new();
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
    assert_eq!(
        t.check_fresh_relay_handle_with(h, 20_000, |_| false),
        (false, false),
        "TEF-01k: revoked probationary protection must not keep KA-36 priority"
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
    // Graduate `id(1)` and admit a second fresh entry with the exact same 16-bit handle:
    // if `id(1)` retained a sticky protected bit it would win the collision `(true, true)`.
    assert_eq!(
        t.refresh_existing(id(1), 1, 3, None, true, 600_000),
        Some(NeighborOutcome::Graduated)
    );
    let mut colliding = id(1);
    let mut found = false;
    for k in 1..=u32::MAX {
        let cand = [
            (k & 0xFF) as u8,
            ((k >> 8) & 0xFF) as u8,
            ((k >> 16) & 0xFF) as u8,
            0x77,
            0x88,
            0x99,
            0xAA,
            0xBB,
        ];
        if cand != id(1) && kestrel_core::wire::node_handle(&cand) == h {
            colliding = cand;
            found = true;
            break;
        }
    }
    assert!(found, "must find 16-bit handle collision");
    let (o2, _) = t.admit_new_with_protected(
        colliding,
        1,
        1,
        NeighborRole::Unknown,
        false,
        true,
        605_000,
        &mut wm,
        |_| false,
    );
    assert_eq!(o2, NeighborOutcome::AdmittedProbationary);
    assert_eq!(
        t.check_fresh_relay_handle_with(h, 610_000, |_| false),
        (false, true),
        "TEF-01r: revoked graduated entry must not win KA-36 handle collision as protected"
    );
}

/// G5 (`TEF-01 / TEF-01e` step 2): a probationary entry admitted while protected becomes
/// reservoir-evictable once protection is revoked.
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

/// G5 (`TEF-01 / TEF-01e` step 3): an established entry admitted while protected and since revoked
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

/// G6 (`M15`): a PROTECTED candidate always displaces the worst unprotected probationary entry of
/// a full table, regardless of reservoir rank.
#[test]
fn p_m15_protected_candidate_always_displaces_unprotected_probationary() {
    let mk = |a: u8, b: u8| [a, b, 0x15, 0, 0, 0, 0, a ^ b];
    let mut refused = 0;
    for k in 0..8u8 {
        let mut tbl = NeighborTable::<4>::new(NEIGHBOR_FRESH_MS);
        let mut wm = WatermarkStore::<4>::new();
        for j in 0..4u8 {
            let (o, _) = tbl.admit_new_with_protected(
                mk(k, j),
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
        let cand = mk(k, 0xEE);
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
