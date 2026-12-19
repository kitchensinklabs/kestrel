// SPDX-License-Identifier: Apache-2.0 OR MIT
//! End-to-end R1/R2/R3 measurement & regression probes for `NeighborTable` (Draft 3.3).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    missing_docs
)]

use kestrel_core::crypto::{blake2s_256, NodeIdentity};
use kestrel_core::routing::{
    NeighborRole, NeighborTable, NodeRole, WatermarkStore, NEIGHBOR_FRESH_MS,
};
use kestrel_core::wire::LORA_MAX_FRAME_LEN;
use kestrel_node::{KestrelNode, RxEvent};

type Node = KestrelNode<16, 8, 2, 16, 16, 16>;

fn make_id(tag: &str) -> NodeIdentity {
    NodeIdentity::from_seeds(
        blake2s_256(format!("{tag}-ed").as_bytes()),
        blake2s_256(format!("{tag}-x").as_bytes()),
    )
    .unwrap()
}

fn bcn(id: &NodeIdentity, epoch: u16, seq: u32, hs: u8, hl: u8) -> Vec<u8> {
    let mut buf = [0u8; LORA_MAX_FRAME_LEN];
    let n = id
        .build_beacon(epoch, seq, &[], hs, false, &mut buf)
        .unwrap();
    buf[0] = hl;
    buf[..n].to_vec()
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
    f: &[u8],
    now: u64,
) -> RxEvent {
    let mut pt = [0u8; 255];
    let mut ack = [0u8; 255];
    let mut rel = [0u8; 255];
    node.on_rx_frame(f, 5.0, now, &mut pt, &mut ack, &mut rel)
        .event
}

struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }
}

// ---------------------------------------------------------------------------------------------
// P-R1
// ---------------------------------------------------------------------------------------------

/// P1: KeyStore-evicted PROBATIONARY neighbour's graduating beacon in a KA-25 window spent by 8.
#[test]
fn pr1_p1_probationary_refresh_vs_ka25() {
    let mut node: Node = Node::new(make_id("p1-victim"), NodeRole::Client, 1, 1000).unwrap();
    let h = make_id("p1-honest");
    let ev1 = rx(&mut node, &bcn(&h, 1, 1, 0, 0), 1_000);
    assert!(matches!(ev1, RxEvent::BeaconAccepted { .. }));
    let mut t = 20_000u64;
    for i in 0..16u32 {
        let f = make_id(&format!("p1-flush-{i}"));
        let _ = rx(&mut node, &bcn(&f, 1, 1, 3, 3), t);
        t += 1_500;
    }
    assert!(
        node.keystore().get(h.node_id()).is_none(),
        "setup: H evicted from KeyStore"
    );
    let t0 = 700_000u64;
    for k in 0..8u32 {
        let s = make_id(&format!("p1-syb-{k}"));
        let _ = rx(&mut node, &bcn(&s, 1, 1, 0, 0), t0 + u64::from(k) * 100);
    }
    let ev2 = rx(&mut node, &bcn(&h, 1, 2, 0, 0), t0 + 2_000);
    let est = node.neighbor_table().is_established(h.node_id());
    eprintln!("PR1-P1 RESULT: event={ev2:?} established={est}");
}

/// P1b: 24 honest newcomers vs an evenly spaced KA-25-rate Sybil flood.
#[test]
fn pr1_p1b_honest_graduation_under_continuous_flood() {
    let mut node: Node = Node::new(make_id("p1b-victim"), NodeRole::Client, 1, 1000).unwrap();
    let honest: Vec<NodeIdentity> = (0..24u32).map(|i| make_id(&format!("p1b-h-{i}"))).collect();
    let mut rng = Lcg(0x1234_5678_9abc_def0);
    let mut ev: Vec<(u64, u8, u32, u32)> = Vec::new();
    for i in 0..24u32 {
        let t1 = 3_000_000 + rng.next() % 600_000;
        let t2 = t1 + 600_000 + rng.next() % 60_000;
        ev.push((t1, 0, i, 1));
        ev.push((t2, 0, i, 2));
    }
    let mut s = 0u32;
    let mut ts = 2_990_000u64;
    while ts < 4_400_000 {
        ev.push((ts, 1, s, 1));
        s += 1;
        ts += 1_312;
    }
    ev.sort_unstable();
    for (t, kind, idx, seq) in ev {
        let f = if kind == 0 {
            bcn(&honest[idx as usize], 1, seq, 0, 0)
        } else {
            bcn(&make_id(&format!("p1b-s-{idx}")), 1, seq, 0, 0)
        };
        let _ = rx(&mut node, &f, t);
    }
    let resident = honest
        .iter()
        .filter(|h| node.neighbor_table().contains(h.node_id()))
        .count();
    let est = honest
        .iter()
        .filter(|h| node.neighbor_table().is_established(h.node_id()))
        .count();
    eprintln!("PR1-P1b RESULT: honest resident={resident}/24 established={est}/24 sybils={s}");
}

/// P1c: burst flooder, 8 Sybils 220 ms apart at the start of every 10.5 s window.
#[test]
fn pr1_p1c_honest_graduation_under_burst_flood() {
    let mut node: Node = Node::new(make_id("p1c-victim"), NodeRole::Client, 1, 1000).unwrap();
    let honest: Vec<NodeIdentity> = (0..24u32).map(|i| make_id(&format!("p1c-h-{i}"))).collect();
    let mut rng = Lcg(0x0bad_5eed_1234_9876);
    let mut ev: Vec<(u64, u8, u32, u32)> = Vec::new();
    for i in 0..24u32 {
        let t1 = 3_000_000 + rng.next() % 600_000;
        let t2 = t1 + 600_000 + rng.next() % 60_000;
        ev.push((t1, 0, i, 1));
        ev.push((t2, 0, i, 2));
    }
    let mut s = 0u32;
    let mut w = 2_990_000u64;
    while w < 4_400_000 {
        for k in 0..8u64 {
            ev.push((w + k * 220, 1, s, 1));
            s += 1;
        }
        w += 10_500;
    }
    ev.sort_unstable();
    let mut first_ok = 0u32;
    let mut second_ok = 0u32;
    let mut second_ks_evicted = 0u32;
    let mut resident_at_second = 0u32;
    let mut graduated_on_second = 0u32;
    for (t, kind, idx, seq) in ev {
        let f = if kind == 0 {
            let h = &honest[idx as usize];
            if seq == 2 && node.keystore().get(h.node_id()).is_none() {
                second_ks_evicted += 1;
            }
            bcn(h, 1, seq, 0, 0)
        } else {
            bcn(&make_id(&format!("p1c-s-{idx}")), 1, seq, 0, 0)
        };
        let res_before = kind == 0
            && node
                .neighbor_table()
                .contains(honest[idx as usize].node_id());
        let e = rx(&mut node, &f, t);
        if kind == 0 && seq == 2 && res_before {
            resident_at_second += 1;
            if node
                .neighbor_table()
                .is_established(honest[idx as usize].node_id())
            {
                graduated_on_second += 1;
            }
        }
        if kind == 0 && matches!(e, RxEvent::BeaconAccepted { .. }) {
            if seq == 1 {
                first_ok += 1;
            } else {
                second_ok += 1;
            }
        }
    }
    let resident = honest
        .iter()
        .filter(|h| node.neighbor_table().contains(h.node_id()))
        .count();
    let est = honest
        .iter()
        .filter(|h| node.neighbor_table().is_established(h.node_id()))
        .count();
    eprintln!(
        "PR1-P1c RESULT: honest resident={resident}/24 established={est}/24 first_accepted={first_ok} \
         second_accepted_event={second_ok} second_beacon_keystore_evicted={second_ks_evicted} sybils={s} \
         resident_at_second_beacon={resident_at_second} graduated_on_second_beacon={graduated_on_second}"
    );
}

/// P1d: is the KeyStore re-entry of a KeyStore-evicted PROBATIONARY resident still charged to
/// KA-25 when the window has room (ruling: only live established are exempt)? Count how many of
/// 8 following Sybils are accepted in the same window.
#[test]
fn pr1_p1d_probationary_reentry_charge() {
    let mut node: Node = Node::new(make_id("p1d-victim"), NodeRole::Client, 1, 1000).unwrap();
    let h = make_id("p1d-honest");
    let _ = rx(&mut node, &bcn(&h, 1, 1, 0, 0), 1_000);
    let mut t = 20_000u64;
    for i in 0..16u32 {
        let f = make_id(&format!("p1d-flush-{i}"));
        let _ = rx(&mut node, &bcn(&f, 1, 1, 3, 3), t);
        t += 1_500;
    }
    assert!(node.keystore().get(h.node_id()).is_none());
    let t0 = 700_000u64;
    let evh = rx(&mut node, &bcn(&h, 1, 2, 0, 0), t0);
    let mut acc = 0;
    for k in 0..8u32 {
        let s = make_id(&format!("p1d-syb-{k}"));
        if matches!(
            rx(
                &mut node,
                &bcn(&s, 1, 1, 0, 0),
                t0 + 100 + u64::from(k) * 100
            ),
            RxEvent::BeaconAccepted { .. }
        ) {
            acc += 1;
        }
    }
    eprintln!(
        "PR1-P1d RESULT: honest_event={evh:?} established={} sybils_accepted_after={acc}/8 (7 => H charged KA-25)",
        node.neighbor_table().is_established(h.node_id())
    );
}

// ---------------------------------------------------------------------------------------------
// P-R2 (core public API). hop0_count is private: it is inferred exactly from tenure_min via A3-4
// tombstone competition in a WatermarkStore<1> pre-filled with a tombstone of tenure 10*j.
// ---------------------------------------------------------------------------------------------

const ATT: [u8; 8] = [0xA7, 1, 2, 3, 4, 5, 6, 7];
const HON: [u8; 8] = [0x40, 1, 2, 3, 4, 5, 6, 7];
const FILL: [u8; 8] = [0xF1, 1, 2, 3, 4, 5, 6, 7];

/// Run `schedule_ms` (first = admission, rest = strictly newer hop-0 beacons) on a NeighborTable<1>,
/// then evict the attacker 45 min after its last beacon into a WatermarkStore<1> holding a
/// tombstone of tenure `pre_tenure`. Returns (established_at_end, attacker_displaced_pre).
fn run_sched(schedule_ms: &[u64], pre_tenure: u16) -> (bool, bool) {
    let mut tbl = NeighborTable::<1>::new(NEIGHBOR_FRESH_MS);
    let mut wm = WatermarkStore::<1>::new();
    wm.record_departure(HON, 1, 1, pre_tenure);
    let _ = tbl.admit_new(
        ATT,
        1,
        1,
        NeighborRole::Unknown,
        false,
        true,
        schedule_ms[0],
        &mut wm,
    );
    for (i, &t) in schedule_ms.iter().enumerate().skip(1) {
        let _ = tbl.refresh_existing(ATT, 1, 1 + i as u32, None, true, t);
    }
    let est = tbl.is_established(&ATT);
    let last = *schedule_ms.last().unwrap();
    let _ = tbl.admit_new(
        FILL,
        1,
        1,
        NeighborRole::Unknown,
        false,
        true,
        last + NEIGHBOR_FRESH_MS + 1_000,
        &mut wm,
    );
    (est, wm.contains(&ATT))
}

/// Returns (established, hop0_count inferred) ; hop0 None if no tombstone is recorded (not established).
fn infer_hop0(schedule_ms: &[u64]) -> (bool, Option<u16>) {
    let (est, d0) = run_sched(schedule_ms, 0);
    if !d0 {
        return (est, None);
    }
    // displaced(j) is monotone: true iff tenure >= 10*j.
    let (mut lo, mut hi) = (0u16, 256u16); // lo displaced, hi not displaced
    while hi - lo > 1 {
        let mid = u16::midpoint(lo, hi);
        if run_sched(schedule_ms, mid * 10).1 {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    (est, Some(lo))
}

fn periods(schedule_ms: &[u64]) -> u64 {
    (schedule_ms.last().unwrap() - schedule_ms[0]) / 570_000
}

#[test]
fn pr2_core_rapid_beacons() {
    // V1: fresh identity, admission + 300 beacons 1 s apart (300 s elapsed).
    let mut s1 = vec![10_000u64];
    s1.extend((1..=300u64).map(|i| 10_000 + i * 1_000));
    // V2: fresh identity, admission + 300 beacons within 10 s (33 ms apart).
    let mut s2 = vec![10_000u64];
    s2.extend((1..=300u64).map(|i| 10_000 + i * 33));
    // V3: graduated identity (admit 10 s, beacon 610 s), then 300 beacons 1 s apart.
    let mut s3 = vec![10_000u64, 610_000];
    s3.extend((1..=300u64).map(|i| 610_000 + i * 1_000));
    // V4: graduated identity then 300 beacons within 10 s.
    let mut s4 = vec![10_000u64, 610_000];
    s4.extend((1..=300u64).map(|i| 610_000 + i * 33));
    // V5: one hour of 1 s beacons (3,600 beacons) from admission.
    let mut s5 = vec![10_000u64];
    s5.extend((1..=3_600u64).map(|i| 10_000 + i * 1_000));
    // V6: 300 beacons spaced 569 s (just under the gap).
    let mut s6 = vec![10_000u64];
    s6.extend((1..=300u64).map(|i| 10_000 + i * 569_000));
    let mut bad: Vec<String> = Vec::new();
    for (name, s) in [
        ("V1 fresh 300x1s", &s1),
        ("V2 fresh 300 in 10s", &s2),
        ("V3 grad+300x1s", &s3),
        ("V4 grad+300 in 10s", &s4),
        ("V5 fresh 3600x1s", &s5),
        ("V6 fresh 300x569s", &s6),
    ] {
        let (est, h) = infer_hop0(s);
        let p = periods(s);
        eprintln!(
            "PR2-core RESULT {name}: frames={} elapsed_s={} periods570={p} established={est} hop0={h:?} tenure_min={:?} bound={}",
            s.len(),
            (s.last().unwrap() - s[0]) / 1_000,
            h.map(|x| x * 10),
            p + 1
        );
        // Unestablished entries never produce a tombstone, but their count can be at most 1 then.
        if let Some(h) = h {
            if u64::from(h) > p + 1 {
                bad.push(format!("{name}: hop0 {h} > periods+1 {}", p + 1));
            }
        } else if est {
            bad.push(format!("{name}: established but no tombstone"));
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
}

/// Honest schedule on the real bench-app cadence (lib.rs:4569-4593): boot #0 hs=3 at +1.5 s
/// (never hop-0), boot #1 hs=0 at +20..24 s, then periodic 600..660 s with every 3rd periodic
/// beacon hs=3 (not hop-0 at the receiver). Returns hop-0 sighting times (ms) until `until_s`.
fn honest_cadence(seed: u64, until_s: u64, third_counts: bool) -> Vec<u64> {
    let mut r = Lcg(seed);
    let mut out = Vec::new();
    let mut t = 1_500 + 20_000 + r.next() % 4_000; // boot #1 (hs=0)
    out.push(t);
    let mut k = 0u32;
    loop {
        t += 600_000 + r.next() % 60_000;
        if t > until_s * 1_000 {
            break;
        }
        let hs3 = k % 3 == 2;
        k += 1;
        if !hs3 || third_counts {
            out.push(t);
        }
    }
    out
}

#[test]
fn pr2_core_paced_571_vs_honest() {
    // Honest 2 h on the real cadence; and the same with every periodic beacon hop-0.
    let h_real = honest_cadence(0x5eed, 7_200, false);
    let h_all = honest_cadence(0x5eed, 7_200, true);
    let (he, hr) = infer_hop0(&h_real);
    let (_, ha) = infer_hop0(&h_all);
    eprintln!(
        "PR2-paced RESULT honest 2h real cadence (hs=3 every 3rd periodic): hop0_sightings={} established={he} hop0={hr:?} tenure_min={:?}",
        h_real.len(),
        hr.map(|x| x * 10)
    );
    eprintln!(
        "PR2-paced RESULT honest 2h if every periodic beacon were hop-0: hop0_sightings={} hop0={ha:?} tenure_min={:?}",
        h_all.len(),
        ha.map(|x| x * 10)
    );
    // Attacker paced exactly 571 s.
    for hours in [1u64, 2, 4, 8, 24, 48] {
        let n = hours * 3_600 / 571;
        let s: Vec<u64> = (0..=n).map(|i| 10_000 + i * 571_000).collect();
        let (_, a) = infer_hop0(&s);
        eprintln!(
            "PR2-paced RESULT attacker 571s for {hours}h: frames={} hop0={a:?} tenure_min={:?}",
            s.len(),
            a.map(|x| x * 10)
        );
    }
    // Time for a 571 s-paced attacker to reach >= the honest 2 h tenure (equal tenure is enough to
    // displace the oldest-inserted lowest tombstone).
    for (label, target) in [("real", hr.unwrap()), ("all-hop0", ha.unwrap())] {
        let mut n = 1u64;
        loop {
            let s: Vec<u64> = (0..=n).map(|i| 10_000 + i * 571_000).collect();
            let (_, a) = infer_hop0(&s);
            if a.unwrap_or(0) >= target {
                eprintln!(
                    "PR2-paced RESULT attacker reaches honest-2h({label}) tenure {} after {} beacons = {} s ({:.2} h); strictly exceeds after {} s",
                    target * 10,
                    n + 1,
                    n * 571,
                    (n * 571) as f64 / 3_600.0,
                    (n + 1) * 571
                );
                break;
            }
            n += 1;
        }
    }
}

// ---------------------------------------------------------------------------------------------
// P-R2 node level: full WatermarkStore<128> of long-lived honest tombstones vs a rapid beaconer.
// ---------------------------------------------------------------------------------------------

fn pr2_node_run(rapid_gap_ms: u64) {
    let mut node: Node = Node::new(make_id("pr2n-victim"), NodeRole::Client, 1, 1000).unwrap();
    let hs: Vec<NodeIdentity> = (0..128u32)
        .map(|i| make_id(&format!("pr2n-h-{i}")))
        .collect();
    // Phase 1: 128 honest admitted spaced 1_500 ms apart across KA-25 sub-windows; each beacons
    // every 600 s for ~2 h (13 sightings).
    let mut ev: Vec<(u64, u32, u32)> = Vec::new(); // (t_ms, idx, seq)
    for i in 0..128u32 {
        let t1 = 10_000 + u64::from(i) * 1_500;
        for k in 0..13u32 {
            ev.push((t1 + u64::from(k) * 600_000, i, 1 + k));
        }
    }
    ev.sort_unstable();
    for (t, i, seq) in &ev {
        let _ = rx(&mut node, &bcn(&hs[*i as usize], 1, *seq, 0, 0), *t);
    }
    let est_h = hs
        .iter()
        .filter(|h| node.neighbor_table().is_established(h.node_id()))
        .count();
    let last_h = ev.last().unwrap().0;
    // Phase 2: after the honest lapse, the attacker and 127 fillers evict them into tombstones.
    let p2 = last_h + NEIGHBOR_FRESH_MS + 60_000;
    let a = make_id("pr2n-attacker");
    let ea = rx(&mut node, &bcn(&a, 1, 1, 0, 0), p2);
    for j in 0..127u32 {
        let f = make_id(&format!("pr2n-f-{j}"));
        let t = p2 + 11_000 + u64::from(j) * 1_500;
        let _ = rx(&mut node, &bcn(&f, 1, 1, 0, 0), t);
    }
    let h_tomb_full = hs
        .iter()
        .filter(|h| node.neighbor_tombstones().contains(h.node_id()))
        .count();
    // Attacker graduates (+600 s), then 300 rapid beacons.
    let _ = rx(&mut node, &bcn(&a, 1, 2, 0, 0), p2 + 600_000);
    let a_est = node.neighbor_table().is_established(a.node_id());
    let mut acc = 0;
    let mut t = p2 + 600_000;
    for k in 0..300u32 {
        t += rapid_gap_ms;
        if matches!(
            rx(&mut node, &bcn(&a, 1, 3 + k, 0, 0), t),
            RxEvent::BeaconAccepted { .. }
        ) {
            acc += 1;
        }
    }
    // Phase 3: attacker and fillers lapse; 128 new identities evict everything (oldest first).
    let p3 = t + NEIGHBOR_FRESH_MS + 60_000;
    for j in 0..128u32 {
        let g = make_id(&format!("pr2n-g-{j}"));
        let tt = p3 + u64::from(j) * 1_500;
        let _ = rx(&mut node, &bcn(&g, 1, 1, 0, 0), tt);
    }
    let a_in_table = node.neighbor_table().contains(a.node_id());
    let a_tomb = node.neighbor_tombstones().contains(a.node_id());
    let h_tomb = hs
        .iter()
        .filter(|h| node.neighbor_tombstones().contains(h.node_id()))
        .count();
    let h0_replay_refused = node.neighbor_tombstones().is_stale(hs[0].node_id(), 1, 13);
    eprintln!(
        "PR2-node RESULT gap={rapid_gap_ms}ms: honest_established_after_2h={est_h}/128 attacker_admit={ea:?} \
         honest_tombstones_when_store_full={h_tomb_full}/128 attacker_established={a_est} rapid_accepted={acc}/300 \
         attacker_in_table_after_phase3={a_in_table} attacker_tombstoned={a_tomb} honest_tombstones_end={h_tomb}/128 \
         h0_replay_refused={h0_replay_refused}"
    );
    assert!(!a_tomb, "rapid attacker tombstone displaced an honest one");
    assert_eq!(h_tomb, 128);
}

#[test]
fn pr2_node_rapid_1s_cannot_displace_full_store() {
    pr2_node_run(1_000);
}

#[test]
fn pr2_node_rapid_10s_cannot_displace_full_store() {
    pr2_node_run(33);
}

// ---------------------------------------------------------------------------------------------
// P-R2b: honest neighbour on the real cadence, graduation time (node level).
// ---------------------------------------------------------------------------------------------

fn pr2b_run(seed: u64, relayed_third: bool) -> (Option<u64>, Option<u64>) {
    let mut node: Node = Node::new(make_id("pr2b-victim"), NodeRole::Client, 1, 1000).unwrap();
    let h = make_id(&format!("pr2b-h-{seed}"));
    let mut r = Lcg(seed);
    let mut sched: Vec<(u64, u8, u8)> = Vec::new(); // (t_ms, hop_start, hop_limit at receiver)
    let boot = 100_000u64;
    sched.push((boot + 1_500, 3, 3)); // boot #0 direct, hs=3
    let mut t = boot + 1_500 + 20_000 + r.next() % 4_000;
    sched.push((t, 0, 0)); // boot #1
    for k in 0..6u32 {
        t += 600_000 + r.next() % 60_000;
        if k % 3 == 2 {
            sched.push((t, 3, if relayed_third { 2 } else { 3 }));
        } else {
            sched.push((t, 0, 0));
        }
    }
    let mut admitted_at = None;
    let mut grad_at = None;
    for (seq, (tt, hs, hl)) in (1u32..).zip(sched) {
        let _ = rx(&mut node, &bcn(&h, 1, seq, hs, hl), tt);
        if admitted_at.is_none() && node.neighbor_table().contains(h.node_id()) {
            admitted_at = Some(tt - boot);
        }
        if grad_at.is_none() && node.neighbor_table().is_established(h.node_id()) {
            grad_at = Some(tt - boot);
        }
    }
    (admitted_at, grad_at)
}

#[test]
fn pr2b_honest_real_cadence_graduation() {
    for seed in [1u64, 2, 3, 4, 5] {
        for relayed in [false, true] {
            let (a, g) = pr2b_run(seed, relayed);
            eprintln!("PR2b RESULT seed={seed} third_relayed={relayed}: admitted_at_ms={a:?} graduated_at_ms={g:?}");
        }
    }
}

// ---------------------------------------------------------------------------------------------
// P-R3: lapsed established Sybils, KeyStore flushed, burst: <= 8 accepted per 10 s window.
// ---------------------------------------------------------------------------------------------

#[test]
fn pr3_lapsed_established_do_not_bypass_ka25() {
    let mut node: Node = Node::new(make_id("pr3-node"), NodeRole::Client, 1, 1000).unwrap();
    let sy: Vec<NodeIdentity> = (0..12u32)
        .map(|i| make_id(&format!("pr3-sy-{i}")))
        .collect();
    let mut t = 1_000u64;
    // Admit 8, wait for a new KA-25 window, admit 4 (keep all admissions within quota).
    for (i, s) in sy.iter().enumerate() {
        if i == 8 {
            t += 11_000;
        }
        let _ = rx(&mut node, &bcn(s, 1, 1, 0, 0), t);
        t += 500;
    }
    t += 600_000;
    for (i, s) in sy.iter().enumerate() {
        if i == 8 {
            t += 11_000;
        }
        let _ = rx(&mut node, &bcn(s, 1, 2, 0, 0), t);
        t += 500;
    }
    let grad = sy
        .iter()
        .filter(|s| node.neighbor_table().is_established(s.node_id()))
        .count();
    t += 2_760_000;
    for i in 0..16u32 {
        let f = make_id(&format!("pr3-flush-{i}"));
        let _ = rx(&mut node, &bcn(&f, 1, 1, 3, 3), t);
        t += 1_500;
    }
    t += 15_000;
    let ks_evicted = sy
        .iter()
        .filter(|s| node.keystore().get(s.node_id()).is_none())
        .count();
    let resident = sy
        .iter()
        .filter(|s| node.neighbor_table().contains(s.node_id()))
        .count();
    let mut acc = 0;
    let mut refreshed_live = 0;
    for (i, s) in sy.iter().enumerate() {
        if matches!(
            rx(&mut node, &bcn(s, 1, 3, 0, 0), t + i as u64 * 40),
            RxEvent::BeaconAccepted { .. }
        ) {
            acc += 1;
        }
        if node
            .neighbor_table()
            .is_live_established(s.node_id(), t + i as u64 * 40)
        {
            refreshed_live += 1;
        }
    }
    eprintln!(
        "PR3 RESULT: graduated={grad}/12 keystore_evicted={ks_evicted}/12 resident={resident}/12 \
         burst_accepted={acc}/12 (limit 8) table_refreshed_live_after_burst={refreshed_live}/12"
    );
    assert!(acc <= 8, "lapsed established bypassed KA-25: {acc}");
    assert_eq!(
        refreshed_live, 12,
        "A4-1: all 12 lapsed established residents must refresh before KA-25"
    );
}

/// P1e: R1 isolated. 24 probationary residents (admitted under no flood), KeyStore flushed, then
/// a MULTI-HOP burst flooder (8 strangers 220 ms apart at the start of every 10.5 s window; they
/// burn KA-25 but never enter the NeighborTable) while each honest node sends its graduating
/// hop-0 beacon 600..660 s after its first, at a random phase.
#[test]
fn pr1_p1e_r1_isolated_multihop_burst() {
    let mut node: Node = Node::new(make_id("p1e-victim"), NodeRole::Client, 1, 1000).unwrap();
    let honest: Vec<NodeIdentity> = (0..24u32).map(|i| make_id(&format!("p1e-h-{i}"))).collect();
    let mut rng = Lcg(0x00e1_e1e1_2345_6789);
    let mut t = 1_000u64;
    let mut t1s = Vec::new();
    for h in &honest {
        let e = rx(&mut node, &bcn(h, 1, 1, 0, 0), t);
        assert!(matches!(e, RxEvent::BeaconAccepted { .. }));
        t1s.push(t);
        t += 1_500;
    }
    for i in 0..16u32 {
        let f = make_id(&format!("p1e-flush-{i}"));
        let _ = rx(&mut node, &bcn(&f, 1, 1, 3, 3), t);
        t += 1_500;
    }
    let evicted = honest
        .iter()
        .filter(|h| node.keystore().get(h.node_id()).is_none())
        .count();
    let mut ev: Vec<(u64, u8, u32)> = Vec::new();
    for (i, t1) in t1s.iter().enumerate() {
        ev.push((t1 + 600_000 + rng.next() % 60_000, 0, i as u32));
    }
    let mut s = 0u32;
    let mut w = 560_000u64;
    while w < 760_000 {
        for k in 0..8u64 {
            ev.push((w + k * 220, 1, s));
            s += 1;
        }
        w += 10_500;
    }
    ev.sort_unstable();
    let mut ks_accept = 0;
    for (tt, kind, idx) in ev {
        if kind == 0 {
            if matches!(
                rx(&mut node, &bcn(&honest[idx as usize], 1, 2, 0, 0), tt),
                RxEvent::BeaconAccepted { .. }
            ) {
                ks_accept += 1;
            }
        } else {
            let _ = rx(
                &mut node,
                &bcn(&make_id(&format!("p1e-s-{idx}")), 1, 1, 3, 2),
                tt,
            );
        }
    }
    let est = honest
        .iter()
        .filter(|h| node.neighbor_table().is_established(h.node_id()))
        .count();
    eprintln!(
        "PR1-P1e RESULT: keystore_evicted={evicted}/24 established={est}/24 graduating_beacon_accepted_event={ks_accept}/24 multihop_flooders={s} rate_limit_drops={}",
        node.security_counters().rate_limit_drops
    );
}
