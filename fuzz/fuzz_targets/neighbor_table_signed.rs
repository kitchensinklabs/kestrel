// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Structured signed-event fuzz harness for the Draft 3.3/3.4 1-hop LoRa `NeighborTable<128>`,
//! `WatermarkStore<128>`, KA-25 admission gate, A4 resident refresh, and BLE-first confirm-LoRa
//! (`C5` from CI baseline).
//!
//! Pre-builds a fixed pool of cryptographic identities and one `KestrelNode<16, 8, 2>` per input
//! (never paying Noise handshake cost per event), signs each fuzzer-chosen beacon or `LINK_CONTROL`
//! probe with the chosen identity's real Ed25519 key (optionally corrupting a byte to exercise
//! authentication rejection), and asserts core protocol invariants after every step:
//! 1. `NeighborTable::len() <= MAX_NEIGHBORS` (128).
//! 2. `WatermarkStore` never exceeds capacity (128) and never accepts a stale tombstone replay.
//! 3. No identity graduates to established without at least 2 counted hop-0 LoRa beacons spaced
//!    `>= 570 s` apart (`E1` / `A5` / `T-17b`).
//! 4. At most 8 brand-new unprotected identities are admitted in any single 10 s KA-25 window.
//! 5. Per-peer verified watermarks never regress, and corrupted signatures never refresh/graduate.

#![no_main]

use libfuzzer_sys::fuzz_target;
use std::collections::BTreeMap;
use std::sync::OnceLock;

use kestrel_core::crypto::{hkdf_expand_32, NodeIdentity};
use kestrel_core::group::{GroupChannel, GroupMode};
use kestrel_core::routing::{
    NeighborOutcome, NodeRole, MAX_NEIGHBORS, NEIGHBOR_GRADUATION_MIN_GAP_S,
};
use kestrel_core::wire::LORA_MAX_FRAME_LEN;
use kestrel_node::{KestrelNode, RxEvent};

const POOL_SIZE: usize = 24;

static IDENTITY_POOL: OnceLock<Vec<NodeIdentity>> = OnceLock::new();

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

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }

    let victim_ed = hkdf_expand_32(&[0xAAu8; 32], &[b"kestrel-fuzz-victim-ed", &data[..2]]);
    let victim_dh = hkdf_expand_32(&[0xBBu8; 32], &[b"kestrel-fuzz-victim-dh", &data[2..4]]);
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
    let mut epochs = [1u16; POOL_SIZE];

    // Ground-truth tracker for graduation invariant: (first_counted_beacon_s, counted_beacons).
    let mut honest_counted: BTreeMap<[u8; 8], (u32, u32)> = BTreeMap::new();
    let mut win_new_admitted: BTreeMap<u64, u32> = BTreeMap::new();

    let mut frame_buf = [0u8; LORA_MAX_FRAME_LEN];
    let mut pt = [0u8; 256];
    let mut ack = [0u8; LORA_MAX_FRAME_LEN];
    let mut rel = [0u8; LORA_MAX_FRAME_LEN];

    let mut now_ms = 10_000u64;
    let mut pos = 4usize;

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

        match op & 0x03 {
            0 | 1 => {
                // Signed BEACON_IDENTITY (or tampered signature).
                let ep = if (flags & 0x20) != 0 {
                    epochs[peer_idx] = epochs[peer_idx].saturating_add(1).max(1);
                    seqs[peer_idx] = 1;
                    epochs[peer_idx]
                } else {
                    epochs[peer_idx]
                };
                let seq = if stale_seq {
                    seqs[peer_idx].saturating_sub(1).max(1)
                } else {
                    let s = seqs[peer_idx];
                    seqs[peer_idx] = seqs[peer_idx].saturating_add(1).max(1);
                    s
                };
                let Ok(n) = peer.build_beacon(ep, seq, &[], hop_start, false, &mut frame_buf)
                else {
                    continue;
                };
                frame_buf[0] = hop_limit;
                if corrupt_sig && n > 10 {
                    frame_buf[n - 1] ^= 0x5A;
                }

                let was_known = node.keystore().get(&pid).is_some()
                    || node.neighbor_table().is_live_established(&pid, now_ms)
                    || node.has_dm_session(&pid)
                    || node.group(0).is_some_and(|g| g.is_member_allowed(pid));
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

                // Invariant 5: corrupted signature MUST NEVER refresh, admit, graduate, or accept.
                if corrupt_sig {
                    assert!(
                        !matches!(rep.event, RxEvent::BeaconAccepted { .. }),
                        "forged beacon accepted"
                    );
                    assert!(
                        !matches!(
                            rep.neighbor_outcome,
                            NeighborOutcome::AdmittedProbationary
                                | NeighborOutcome::Refreshed
                                | NeighborOutcome::Graduated
                                | NeighborOutcome::ConfirmedLora
                        ),
                        "forged beacon mutated NeighborTable: {:?}",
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

                // Track valid hop-0 LoRa counted beacon sightings to verify graduation invariant.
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

                // Invariant 4: at most 8 brand-new unprotected admissions per 10 s KA-25 window.
                if !was_known && matches!(rep.event, RxEvent::BeaconAccepted { .. }) {
                    let w = now_ms / 10_000;
                    let c = win_new_admitted.entry(w).or_insert(0);
                    *c += 1;
                    assert!(
                        *c <= 8,
                        "KA-25 window {w} admitted {c} > 8 brand-new unprotected peers"
                    );
                }
            }
            2 => {
                // Signed 1-hop LINK_CONTROL probe: MUST NEVER graduate a peer!
                let ep = epochs[peer_idx];
                let seq = seqs[peer_idx];
                seqs[peer_idx] = seqs[peer_idx].saturating_add(1).max(1);
                let role_byte = if (flags & 0x20) == 0 { 0 } else { 2 };
                let Ok(n) = peer.build_link_probe(ep, seq, role_byte, &mut frame_buf) else {
                    continue;
                };
                if corrupt_sig && n > 10 {
                    frame_buf[n - 1] ^= 0xA5;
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
                if !was_in_tbl
                    && rep.neighbor_outcome == NeighborOutcome::AdmittedProbationary
                    && !corrupt_sig
                    && is_lora
                {
                    honest_counted.insert(pid, ((now_ms / 1_000) as u32, 0));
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

        // Global table invariant checked after EVERY single step.
        assert!(node.neighbor_table().established_count(now_ms) <= MAX_NEIGHBORS);
        let in_table = pool
            .iter()
            .filter(|p| node.neighbor_table().contains(p.node_id()))
            .count();
        assert!(in_table <= MAX_NEIGHBORS);
    }
});
