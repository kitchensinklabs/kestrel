// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Structured signed-event fuzz harness for the Draft 3.3/3.4 1-hop LoRa `NeighborTable<128>`,
//! `WatermarkStore<128>`, KA-25 admission gate, A4 resident refresh, and BLE-first confirm-LoRa
//! (`C5`, `C-M1`, `C-S1`, `C-S8`).
//!
//! Pre-builds a 144-identity (`> MAX_NEIGHBORS = 128`) Ed25519/X25519 pool in `OnceLock` and one
//! `KestrelNode<16, 8, 2>` per input, signs each fuzzer-chosen beacon or `LINK_CONTROL` probe with
//! real Ed25519 keys (optionally applying 4 distinct forgery/substitution modes), and asserts core
//! protocol invariants after every step:
//! 1. `NeighborTable::len() <= MAX_NEIGHBORS` (128) — non-vacuous with `POOL_SIZE = 144`.
//! 2. `WatermarkStore::len() <= MAX_WATERMARK_TOMBSTONES` (128), tombstone watermarks never
//!    regress below the last established watermark, and stale tombstone replays are ALWAYS refused.
//! 3. No identity graduates to established without at least 2 counted hop-0 LoRa beacons spaced
//!    `>= 570 s` apart (`E1` / `A5` / `T-17b`), and `LINK_CONTROL` probes NEVER graduate entries.
//! 4. At most 8 brand-new unprotected identities are admitted/charged in any aligned 10 s KA-25
//!    window (`w = now_ms / 10_000`, matching Draft 3.4 A7 `Ka25Gate`).
//! 5. Per-peer verified watermarks never regress (`is_stale_watermark` monotonic), stale sequences
//!    strictly below committed watermarks never refresh/admit, and forged/substituted frames never
//!    refresh, admit, or graduate.

#![no_main]

use libfuzzer_sys::fuzz_target;
use std::collections::BTreeMap;
use std::sync::OnceLock;

use kestrel_core::crypto::{hkdf_expand_32, NodeIdentity};
use kestrel_core::group::{GroupChannel, GroupMode};
use kestrel_core::routing::{
    NeighborOutcome, NodeRole, MAX_NEIGHBORS, MAX_WATERMARK_TOMBSTONES,
    NEIGHBOR_GRADUATION_MIN_GAP_S,
};
use kestrel_core::wire::LORA_MAX_FRAME_LEN;
use kestrel_node::{DropReason, KestrelNode, RxEvent};

const POOL_SIZE: usize = 144;

static IDENTITY_POOL: OnceLock<Vec<NodeIdentity>> = OnceLock::new();
static VICTIM_SEEDS: OnceLock<([u8; 32], [u8; 32])> = OnceLock::new();

fn identity_pool() -> &'static [NodeIdentity] {
    IDENTITY_POOL.get_or_init(|| {
        (0..POOL_SIZE)
            .map(|idx| {
                let tag = (idx as u32).to_le_bytes();
                let ed = hkdf_expand_32(&[0x51u8; 32], &[b"kestrel-fuzz-nbr-ed", &tag]);
                let dh = hkdf_expand_32(&[0x52u8; 32], &[b"kestrel-fuzz-nbr-dh", &tag]);
                NodeIdentity::from_seeds(ed, dh).unwrap_or_else(|_| unreachable!())
            })
            .collect()
    })
}

fn victim_seeds() -> &'static ([u8; 32], [u8; 32]) {
    VICTIM_SEEDS.get_or_init(|| {
        (
            hkdf_expand_32(&[0xAAu8; 32], &[b"kestrel-fuzz-victim-ed"]),
            hkdf_expand_32(&[0xBBu8; 32], &[b"kestrel-fuzz-victim-dh"]),
        )
    })
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }

    let (victim_ed, victim_dh) = *victim_seeds();
    let Ok(victim_id) = NodeIdentity::from_seeds(victim_ed, victim_dh) else {
        return;
    };
    let Ok(mut node) = KestrelNode::<16, 8, 2>::new(victim_id, NodeRole::Client, 1, 1_000) else {
        return;
    };

    // Install one allow-listed Mode A group so fuzzer steps can toggle live group protection.
    if let Ok(grp) = GroupChannel::<16>::new([0x33u8; 32], GroupMode::SignedSenderKeys, None) {
        let _ = node.install_group(grp);
    }

    let pool = identity_pool();
    let mut seqs = [1u32; POOL_SIZE];
    let mut probe_seqs = [1u32; POOL_SIZE];
    let mut epochs = [1u16; POOL_SIZE];
    // Highest `(epoch, seq)` committed into `NeighborTable` for each pool identity.
    let mut committed_wm = [(0u16, 0u32); POOL_SIZE];
    // Track established peers' last committed watermark ONLY on actual departure transitions
    // (`was_est -> !in_table`) so a re-admitted peer graduating past its old tombstone does not
    // trigger a false regression before it departs again (`tombstone_regress_fp.bin`).
    let mut prev_est = [false; POOL_SIZE];
    let mut departed_est_wm = [(0u16, 0u32); POOL_SIZE];

    // Ground-truth tracker for graduation invariant: (first_counted_beacon_s, counted_beacons).
    let mut honest_counted: BTreeMap<[u8; 8], (u32, u32)> = BTreeMap::new();
    // Exact aligned 10 s KA-25 window counter (`w = now_ms / 10_000`, Draft 3.4 A7 guarantees <= 8)
    // plus hard-coded same-instant carry cap (`<= 2`, catching carry 2 -> 3 mutants).
    let mut win_new_admitted: BTreeMap<u64, u32> = BTreeMap::new();
    let mut last_charged_ms: Option<u64> = None;
    let mut charged_at_same_ms = 0u32;

    let mut frame_buf = [0u8; LORA_MAX_FRAME_LEN];
    let mut pt = [0u8; 256];
    let mut ack = [0u8; LORA_MAX_FRAME_LEN];
    let mut rel = [0u8; LORA_MAX_FRAME_LEN];

    let mut now_ms = 10_000u64;
    let mut pos = 0usize;

    // Consume fixed 4-byte structured event commands.
    while pos + 4 <= data.len() {
        let op = data[pos];
        let peer_idx = usize::from(data[pos + 1]) % POOL_SIZE;
        let dt_code = data[pos + 2];
        let flags = data[pos + 3];
        pos += 4;

        // Monotonic time advance covering sub-second bursts, KA-25 windows, 570 s gaps, & 45 min lapses.
        let step_ms: u64 = match dt_code & 0x07 {
            0 => u64::from(dt_code >> 3) * 10,
            1 => u64::from(dt_code >> 3) * 100,
            2 => u64::from(dt_code >> 3) * 1_250,
            3 => 10_000 + u64::from(dt_code >> 3) * 500,
            4 => 570_000 + u64::from(dt_code >> 3) * 1_000,
            5 => 600_000 + u64::from(dt_code >> 3) * 2_000,
            6 => 1_800_000 + u64::from(dt_code >> 3) * 5_000,
            _ => 2_760_000 + u64::from(dt_code >> 3) * 10_000,
        };
        now_ms = now_ms.saturating_add(step_ms);

        let peer = &pool[peer_idx];
        let pid = *peer.node_id();
        let is_lora = (flags & 0x01) == 0;
        let corrupt_sig = (flags & 0x02) != 0;
        let stale_seq = (flags & 0x04) != 0;
        let hop_start: u8 = if (flags & 0x08) == 0 { 0 } else { 3 };
        let hop_limit: u8 = if (flags & 0x10) == 0 { 0 } else { hop_start };
        let corrupt_mode = (flags >> 5) & 0x03;
        let mut saw_refused_full = false;

        match op & 0x03 {
            0 | 1 => {
                // Signed BEACON_IDENTITY (or 4-mode forgery / stale watermark probe).
                let (ep, seq) = if stale_seq && committed_wm[peer_idx].0 > 0 {
                    // C-S1: generate a strictly older watermark than committed (can fall outside
                    // the 64-entry AuthReplayTable window to hit StaleWatermark / RejectedTombstone).
                    let (ce, cs) = committed_wm[peer_idx];
                    if (flags & 0x40) != 0 && ce > 1 {
                        (ce - 1, 1)
                    } else if cs > 1 {
                        (ce, 1)
                    } else {
                        (ce, cs)
                    }
                } else {
                    let ep = if (flags & 0x20) != 0 {
                        epochs[peer_idx] = epochs[peer_idx].saturating_add(1).max(1);
                        seqs[peer_idx] = 1;
                        probe_seqs[peer_idx] = 1;
                        epochs[peer_idx]
                    } else {
                        epochs[peer_idx]
                    };
                    let s = seqs[peer_idx].max(probe_seqs[peer_idx]);
                    seqs[peer_idx] = s.saturating_add(1).max(1);
                    (ep, s)
                };

                let n = if corrupt_sig && corrupt_mode == 1 {
                    // C-S8 mode 1: identity claim under a DIFFERENT signer's Ed25519 key.
                    let other = &pool[(peer_idx + 1) % POOL_SIZE];
                    let Ok(n) = other.build_beacon(ep, seq, &[], hop_start, false, &mut frame_buf)
                    else {
                        continue;
                    };
                    frame_buf[8..16].copy_from_slice(&pid);
                    n
                } else {
                    let Ok(n) = peer.build_beacon(ep, seq, &[], hop_start, false, &mut frame_buf)
                    else {
                        continue;
                    };
                    n
                };
                frame_buf[0] = hop_limit;

                if corrupt_sig && n > 90 {
                    match corrupt_mode {
                        0 => frame_buf[n - 1] ^= 0x5A, // signature tail flip
                        1 => {}                        // already substituted signer above
                        2 => frame_buf[58] ^= 0x3C,    // X25519 pubkey byte tamper
                        _ => frame_buf[20] ^= 0x01,    // signed header epoch tamper
                    }
                }

                let was_est = node.neighbor_table().is_established(&pid);
                let was_in_tbl = node.neighbor_table().contains(&pid);
                let is_tombstoned_reentry = is_lora
                    && hop_start == 0
                    && hop_limit == 0
                    && !was_in_tbl
                    && node.neighbor_tombstones().contains(&pid)
                    && !node.neighbor_tombstones().is_stale(&pid, ep, seq);
                let was_known = node.keystore().get(&pid).is_some()
                    || node.neighbor_table().is_live_established(&pid, now_ms)
                    || is_tombstoned_reentry
                    || node.has_dm_session(&pid)
                    || node.group(0).is_some_and(|g| g.is_member_allowed(pid));
                let was_tomb_stale = is_lora
                    && hop_start == 0
                    && hop_limit == 0
                    && !was_in_tbl
                    && node.neighbor_tombstones().is_stale(&pid, ep, seq);
                let was_tbl_stale = is_lora
                    && hop_start == 0
                    && hop_limit == 0
                    && was_in_tbl
                    && node.neighbor_table().is_stale_watermark(&pid, ep, seq);
                let tf_before = node.security_counters().table_full_drops;

                let rep = node.on_rx_frame_with_transport(
                    &frame_buf[..n],
                    6.0,
                    now_ms,
                    LORA_MAX_FRAME_LEN,
                    is_lora,
                    &mut pt,
                    &mut ack,
                    &mut rel,
                );

                // Invariant 5: any forgery/substitution MUST NEVER accept, admit, refresh, or graduate.
                if rep.neighbor_outcome == NeighborOutcome::RefusedFull {
                    saw_refused_full = true;
                }
                if corrupt_sig {
                    assert!(
                        !matches!(rep.event, RxEvent::BeaconAccepted { .. }),
                        "forged beacon accepted (mode {corrupt_mode})"
                    );
                    assert!(
                        !matches!(
                            rep.neighbor_outcome,
                            NeighborOutcome::AdmittedProbationary
                                | NeighborOutcome::Refreshed
                                | NeighborOutcome::Graduated
                                | NeighborOutcome::ConfirmedLora
                        ),
                        "forged beacon (mode {corrupt_mode}) mutated NeighborTable: {:?}",
                        rep.neighbor_outcome
                    );
                }

                // Invariant 2 (C-S1): stale tombstone replay MUST ALWAYS be refused and never admit.
                if !corrupt_sig && was_tomb_stale {
                    assert!(
                        matches!(
                            rep.event,
                            RxEvent::Dropped(DropReason::Replay | DropReason::StaleBeacon)
                        ),
                        "stale tombstone replay was not dropped as Replay/StaleBeacon: {:?}",
                        rep.event
                    );
                    assert!(
                        !node.neighbor_table().contains(&pid),
                        "stale tombstone replay admitted into NeighborTable"
                    );
                }

                // Invariant 5 (C-S1): stale resident watermark MUST NEVER refresh or graduate.
                if !corrupt_sig && was_tbl_stale {
                    assert!(
                        matches!(
                            rep.event,
                            RxEvent::Dropped(DropReason::Replay | DropReason::StaleBeacon)
                        ),
                        "stale resident watermark was not dropped as Replay/StaleBeacon: {:?}",
                        rep.event
                    );
                    assert!(
                        !matches!(
                            rep.neighbor_outcome,
                            NeighborOutcome::Refreshed | NeighborOutcome::Graduated
                        ),
                        "stale resident watermark mutated NeighborTable: {:?}",
                        rep.neighbor_outcome
                    );
                }

                // Invariant 1: BLE or multi-hop beacon MUST NEVER admit/graduate in NeighborTable.
                if !is_lora || hop_start != 0 || hop_limit != 0 {
                    assert!(
                        !matches!(
                            rep.neighbor_outcome,
                            NeighborOutcome::AdmittedProbationary
                                | NeighborOutcome::Refreshed
                                | NeighborOutcome::Graduated
                        ),
                        "non-hop0-LoRa beacon mutated NeighborTable: {:?}",
                        rep.neighbor_outcome
                    );
                }

                // Track valid hop-0 LoRa counted sightings & assert watermark monotonicity (C-S1).
                let now_s = (now_ms / 1_000) as u32;
                if !corrupt_sig
                    && is_lora
                    && hop_start == 0
                    && hop_limit == 0
                    && matches!(
                        rep.neighbor_outcome,
                        NeighborOutcome::AdmittedProbationary
                            | NeighborOutcome::Refreshed
                            | NeighborOutcome::Graduated
                    )
                {
                    let prev_wm = committed_wm[peer_idx];
                    if was_in_tbl {
                        assert!(
                            (ep, seq) > prev_wm,
                            "resident watermark regressed: ({ep},{seq}) <= {prev_wm:?}"
                        );
                        committed_wm[peer_idx] = (ep, seq);
                        assert!(
                            node.neighbor_table()
                                .is_stale_watermark(&pid, prev_wm.0, prev_wm.1),
                            "prior committed watermark {prev_wm:?} must remain stale within residency"
                        );
                    } else {
                        // Fresh admission (or re-admission after probationary eviction, which leaves
                        // no tombstone by design — `prior_wm_fp.bin`): reset current-residency wm.
                        committed_wm[peer_idx] = (ep, seq);
                    }
                    assert!(
                        node.neighbor_table().is_stale_watermark(&pid, ep, seq),
                        "committed watermark ({ep},{seq}) must immediately mark as stale on repeat"
                    );

                    if !was_in_tbl && rep.neighbor_outcome == NeighborOutcome::AdmittedProbationary
                    {
                        honest_counted.insert(pid, (now_s, 1));
                    } else if let Some((anchor, cnt)) = honest_counted.get_mut(&pid) {
                        if *cnt == 0 {
                            *anchor = now_s;
                            *cnt = 1;
                        } else if now_s.saturating_sub(*anchor) >= NEIGHBOR_GRADUATION_MIN_GAP_S {
                            *anchor = now_s;
                            *cnt = cnt.saturating_add(1);
                        }
                    } else {
                        honest_counted.insert(pid, (now_s, 1));
                    }
                }

                // Invariant 3: graduation requires >= 2 counted hop-0 LoRa sightings >= 570 s apart.
                if !was_est && node.neighbor_table().is_established(&pid) {
                    let cnt = honest_counted.get(&pid).map_or(0, |&(_, c)| c);
                    assert!(
                        cnt >= 2,
                        "neighbor graduated with only {cnt} counted hop-0 beacons"
                    );
                }

                // Invariant 4 (C-M1 on Draft 3.4 A7): strict aligned 10 s KA-25 window cap (`<= 8`
                // accepted or charged per aligned window `w = now_ms / 10_000`), plus hard-coded
                // same-instant carry cap (`<= 2`, catching carry 2 -> 3 mutants).
                let charged_ka25 = !was_known
                    && (matches!(rep.event, RxEvent::BeaconAccepted { .. })
                        || node.security_counters().table_full_drops > tf_before);
                if charged_ka25 {
                    let w = now_ms / 10_000;
                    let c = win_new_admitted.entry(w).or_insert(0);
                    *c += 1;
                    assert!(
                        *c <= 8,
                        "KA-25 aligned window {w} charged {c} > 8 brand-new unprotected peers"
                    );
                    if last_charged_ms == Some(now_ms) {
                        charged_at_same_ms += 1;
                    } else {
                        last_charged_ms = Some(now_ms);
                        charged_at_same_ms = 1;
                    }
                    assert!(
                        charged_at_same_ms <= 2,
                        "KA-25 same-instant carry cap exceeded at {now_ms} ms: {charged_at_same_ms} > 2"
                    );
                }
            }
            2 => {
                // Signed 1-hop LINK_CONTROL probe (own probe sequence counter, C-S1): MUST NEVER graduate!
                let ep = epochs[peer_idx];
                let seq = probe_seqs[peer_idx].max(seqs[peer_idx]);
                probe_seqs[peer_idx] = seq.saturating_add(1).max(1);
                let role_byte = if (flags & 0x20) == 0 { 0 } else { 2 };
                let Ok(n) = peer.build_link_probe(ep, seq, role_byte, &mut frame_buf) else {
                    continue;
                };
                if corrupt_sig && n > 10 {
                    match corrupt_mode {
                        0 => frame_buf[n - 1] ^= 0xA5,
                        1 => frame_buf[8] ^= 0x01,
                        _ => frame_buf[20] ^= 0x01,
                    }
                }
                let was_est = node.neighbor_table().is_established(&pid);
                let was_in_tbl = node.neighbor_table().contains(&pid);
                let rep = node.on_rx_frame_with_transport(
                    &frame_buf[..n],
                    6.0,
                    now_ms,
                    LORA_MAX_FRAME_LEN,
                    is_lora,
                    &mut pt,
                    &mut ack,
                    &mut rel,
                );
                assert_ne!(
                    rep.neighbor_outcome,
                    NeighborOutcome::Graduated,
                    "LINK_CONTROL probe must NEVER graduate a neighbor"
                );
                if !was_est {
                    assert!(
                        !node.neighbor_table().is_established(&pid),
                        "LINK_CONTROL probe caused graduation"
                    );
                }
                if !corrupt_sig
                    && is_lora
                    && matches!(
                        rep.neighbor_outcome,
                        NeighborOutcome::AdmittedProbationary | NeighborOutcome::Refreshed
                    )
                {
                    if was_in_tbl {
                        if (ep, seq) > committed_wm[peer_idx] {
                            committed_wm[peer_idx] = (ep, seq);
                        }
                    } else {
                        committed_wm[peer_idx] = (ep, seq);
                    }
                    if !was_in_tbl && rep.neighbor_outcome == NeighborOutcome::AdmittedProbationary
                    {
                        honest_counted.insert(pid, ((now_ms / 1_000) as u32, 0));
                    }
                }
                if rep.neighbor_outcome == NeighborOutcome::RefusedFull {
                    saw_refused_full = true;
                }
                if corrupt_sig {
                    assert!(
                        !matches!(rep.event, RxEvent::LinkProbeAccepted { .. }),
                        "forged LINK_CONTROL probe accepted"
                    );
                    assert!(
                        !matches!(
                            rep.neighbor_outcome,
                            NeighborOutcome::AdmittedProbationary
                                | NeighborOutcome::Refreshed
                                | NeighborOutcome::Graduated
                        ),
                        "forged LINK_CONTROL probe mutated NeighborTable: {:?}",
                        rep.neighbor_outcome
                    );
                }
            }
            _ => {
                // Toggle protection (pin or group allow-list) to exercise TEF-01/TEF-02 live predicates.
                if (flags & 0x20) == 0 {
                    if !node.keystore().get(&pid).is_some_and(|p| p.pinned) {
                        let _ = node
                            .keystore_mut()
                            .pin_peer(pid, *peer.ed_pub(), *peer.x_pub());
                    }
                } else if let Some(grp) = node.group_mut(0) {
                    if grp.is_member_allowed(pid) {
                        grp.revoke_member(pid);
                    } else {
                        let _ = grp.allow_member(pid);
                    }
                }
            }
        }

        // Global table & tombstone invariants checked after EVERY single step (C-S1).
        assert!(node.neighbor_table().established_count(now_ms) <= MAX_NEIGHBORS);
        let mut in_table = 0usize;
        let mut in_tombstones = 0usize;
        for (i, p) in pool.iter().enumerate() {
            let id = p.node_id();
            let now_in_tbl = node.neighbor_table().contains(id);
            let now_est = now_in_tbl && node.neighbor_table().is_established(id);
            if now_in_tbl {
                in_table += 1;
            }
            let in_tomb = node.neighbor_tombstones().contains(id);
            if in_tomb {
                in_tombstones += 1;
                if prev_est[i] && !now_in_tbl && committed_wm[i].0 > 0 {
                    // Established neighbor just departed into WatermarkStore: latch departed wm.
                    if committed_wm[i] > departed_est_wm[i] {
                        departed_est_wm[i] = committed_wm[i];
                    }
                }
                if departed_est_wm[i].0 > 0 {
                    assert!(
                        node.neighbor_tombstones().is_stale(
                            id,
                            departed_est_wm[i].0,
                            departed_est_wm[i].1
                        ),
                        "tombstone watermark regressed below last departed established {:?}",
                        departed_est_wm[i]
                    );
                }
            }
            prev_est[i] = now_est;
        }
        assert!(in_table <= MAX_NEIGHBORS);
        assert!(in_tombstones <= MAX_WATERMARK_TOMBSTONES);
        if saw_refused_full {
            assert_eq!(
                in_table, MAX_NEIGHBORS,
                "RefusedFull returned when NeighborTable only held {in_table}/{MAX_NEIGHBORS} entries"
            );
        }
    }
});
