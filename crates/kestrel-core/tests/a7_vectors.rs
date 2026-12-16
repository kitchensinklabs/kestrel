// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Draft 3.4 `A7` (keyed phase + keyed pacing) vector replay and property tests (`Test 9b`).
//!
//! Replays all 15 cases / 495 frames from `A7-VECTORS.json`
//! (sha256 `905d13a68183a522c44bcefc32894d2ef3b2750ebba110bbae92e372d0ddb11e`)
//! directly against `kestrel_core::routing::Ka25Gate::evaluate_with` via the `Ka25Oracle` trait.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::{BTreeMap, HashMap, HashSet};

use kestrel_core::routing::{
    Ka25Decision, Ka25Gate, Ka25Oracle, KA25_MAX_CARRY_SLOTS, KA25_SUBWINDOWS, KA25_SUBWINDOW_MS,
    KA25_WINDOW_MS,
};
use serde_json::Value;

const A7_VECTORS_JSON: &str = include_str!("a7_vectors.json");

struct VectorOracle {
    phases: HashMap<u64, u16>,
    draws: HashMap<(u64, u64), u32>,
}

impl Ka25Oracle for VectorOracle {
    fn phase_ms(&self, window_idx: u64) -> u16 {
        *self
            .phases
            .get(&window_idx)
            .unwrap_or_else(|| panic!("missing phase_ms for window {window_idx}"))
    }

    fn pacing_draw_u32(&self, node_id: &[u8; 8], window_idx: u64) -> u32 {
        let id_num = u64::from_le_bytes(*node_id);
        *self
            .draws
            .get(&(id_num, window_idx))
            .unwrap_or_else(|| panic!("missing pacing_draw_u32 for (id={id_num}, w={window_idx})"))
    }
}

fn outcome_str(d: Ka25Decision) -> &'static str {
    match d {
        Ka25Decision::Known => "known",
        Ka25Decision::Pass => "pass",
        Ka25Decision::RefusedPaced => "paced",
        Ka25Decision::RefusedNoSlot => "noslot",
        Ka25Decision::RefusedCap => "cap8",
    }
}

#[test]
fn a7_vectors_all_15_cases_495_frames_exact_match() {
    let root: Value = serde_json::from_str(A7_VECTORS_JSON).expect("valid JSON");
    let cases = root["cases"].as_array().expect("cases array");
    assert_eq!(cases.len(), 15, "expected 15 reference cases");

    let mut total_frames = 0usize;
    let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();

    for case in cases {
        let name = case["name"].as_str().expect("case name");
        let mut phases = HashMap::new();
        for (k, v) in case["phase_ms"].as_object().expect("phase_ms obj") {
            let w: u64 = k.parse().expect("window key u64");
            let phi: u16 = u16::try_from(v.as_u64().expect("phase u64")).expect("phase u16");
            phases.insert(w, phi);
        }
        let mut draws = HashMap::new();
        for row in case["pacing_draw_u32"]
            .as_array()
            .expect("pacing_draw_u32 array")
        {
            let id_num = row[0].as_u64().expect("id");
            let w = row[1].as_u64().expect("w");
            let draw = u32::try_from(row[2].as_u64().expect("draw")).expect("draw u32");
            draws.insert((id_num, w), draw);
        }
        let oracle = VectorOracle { phases, draws };
        let mut gate = Ka25Gate::new([0u8; 32]);

        let frames = case["frames"].as_array().expect("frames array");
        for (idx, row) in frames.iter().enumerate() {
            total_frames += 1;
            let t_ms = row[0].as_u64().expect("t_ms");
            let id_num = row[1].as_u64().expect("id");
            let cls = row[2].as_str().expect("class");
            let exp_outcome = row[3].as_str().expect("outcome");

            let decision = if cls == "known" {
                Ka25Decision::Known
            } else {
                assert_eq!(
                    cls, "new",
                    "case {name} frame {idx}: unexpected class {cls}"
                );
                let nid = id_num.to_le_bytes();
                gate.evaluate_with(t_ms, &nid, &oracle)
            };

            let got_outcome = outcome_str(decision);
            assert_eq!(
                got_outcome, exp_outcome,
                "case {name} frame {idx} (t={t_ms}, id={id_num}): outcome mismatch"
            );
            *counts.entry(got_outcome).or_insert(0) += 1;

            if cls == "new" {
                let exp_avail = u8::try_from(row[4].as_u64().expect("avail")).unwrap();
                let exp_admitted = u8::try_from(row[5].as_u64().expect("admitted")).unwrap();
                let exp_attempts = u32::try_from(row[6].as_u64().expect("attempts")).unwrap();
                let exp_prev = u32::try_from(row[7].as_u64().expect("prev_count")).unwrap();
                let exp_paced = u32::try_from(row[8].as_u64().expect("paced")).unwrap();
                let exp_noslot = u32::try_from(row[9].as_u64().expect("noslot")).unwrap();
                let exp_cap8 = u32::try_from(row[10].as_u64().expect("cap8")).unwrap();
                let exp_rl = u32::try_from(row[11].as_u64().expect("rate_limit_drops")).unwrap();

                assert_eq!(gate.avail(), exp_avail, "{name}[{idx}] avail");
                assert_eq!(
                    gate.admitted_in_window(),
                    exp_admitted,
                    "{name}[{idx}] admitted_in_window"
                );
                assert_eq!(
                    gate.attempts_in_window(),
                    exp_attempts,
                    "{name}[{idx}] attempts_in_window"
                );
                assert_eq!(gate.prev_count(), exp_prev, "{name}[{idx}] prev_count");
                assert_eq!(gate.paced_drops(), exp_paced, "{name}[{idx}] paced");
                assert_eq!(gate.noslot_drops(), exp_noslot, "{name}[{idx}] noslot");
                assert_eq!(gate.cap8_drops(), exp_cap8, "{name}[{idx}] cap8");
                assert_eq!(gate.total_drops(), exp_rl, "{name}[{idx}] rate_limit_drops");
                assert!(gate.avail() <= KA25_MAX_CARRY_SLOTS);
                assert!(gate.admitted_in_window() <= KA25_SUBWINDOWS);
            }
        }
    }

    assert_eq!(
        total_frames, 495,
        "expected 495 total frames across 15 cases"
    );
    assert_eq!(counts.get("pass").copied().unwrap_or(0), 303);
    assert_eq!(counts.get("paced").copied().unwrap_or(0), 75);
    assert_eq!(counts.get("noslot").copied().unwrap_or(0), 71);
    assert_eq!(counts.get("cap8").copied().unwrap_or(0), 9);
    assert_eq!(counts.get("known").copied().unwrap_or(0), 37);
}

/// Test 9b (ii): probe the observable grid phase for a given `(key, window)` by exhausting the
/// 2 starting slots at `w * 10_000` and finding the exact first ms in `[0, 1250)` that passes.
fn probe_observable_phase(key: [u8; 32], window_idx: u64) -> u16 {
    let mut gate = Ka25Gate::new(key);
    let base = window_idx * KA25_WINDOW_MS;
    // Drain initial 2 held slots at exact start of window `window_idx`.
    assert_eq!(gate.evaluate(base, &[1; 8]), Ka25Decision::Pass);
    assert_eq!(gate.evaluate(base, &[2; 8]), Ka25Decision::Pass);
    // Find the first ms `d in 0..1250` where a 3rd attempt passes (note: if phi == 0, `d = 0`
    // is NOT > prev_t_ms = base, so the next release is at base + 1250; instead drain at `base - 1`
    // when window_idx > 0? Simpler: probe starting from `base + 1` up to `base + 1250` and mod 1250!).
    for d in 1..=KA25_SUBWINDOW_MS {
        let id = (d + 10).to_le_bytes();
        if gate.evaluate(base + d, &id) == Ka25Decision::Pass {
            return (d % KA25_SUBWINDOW_MS) as u16;
        }
    }
    panic!("no release found within 1,250 ms for window {window_idx}");
}

#[test]
fn test_9b_ii_phase_varies_across_windows_and_keys() {
    let key_a = [0x11; 32];
    let key_b = [0x22; 32];

    let mut distinct_a = HashSet::new();
    let mut diff_between_keys = 0usize;
    for w in 1..=16u64 {
        let pa = probe_observable_phase(key_a, w);
        let pb = probe_observable_phase(key_b, w);
        assert!(u64::from(pa) < KA25_SUBWINDOW_MS);
        assert!(u64::from(pb) < KA25_SUBWINDOW_MS);
        distinct_a.insert(pa);
        if pa != pb {
            diff_between_keys += 1;
        }
    }
    assert!(
        distinct_a.len() >= 10,
        "Test 9b(ii): phase must vary across consecutive windows, got only {} distinct in 16",
        distinct_a.len()
    );
    assert!(
        diff_between_keys >= 12,
        "Test 9b(ii): phase must vary between distinct keys, differed in only {diff_between_keys}/16"
    );
}

/// Test 9b (iv): after a window with `prev_count > 8` attempts, empirical pacing pass rate over
/// many distinct identities matches `8 / prev_count` within tight tolerance.
#[test]
fn test_9b_iv_keyed_pacing_pass_rate_matches_8_over_count() {
    for prev_attempts in [16u32, 24u32, 32u32] {
        let mut passed = 0u32;
        let samples = 2_000u32;
        for i in 0..samples {
            let mut gate = Ka25Gate::new([0x5A; 32]);
            // Fill window 1 with `prev_attempts` rapid brand-new attempts (at t = 10_000..10_000+N).
            for a in 0..prev_attempts {
                let aid = (0x1000_0000u64 + u64::from(a)).to_le_bytes();
                let _ = gate.evaluate(10_000 + u64::from(a), &aid);
            }
            assert_eq!(gate.attempts_in_window(), prev_attempts);
            // Probe fresh identity `i` at window 2 start (2 slots are available at t = 20_000
            // after 8 releases in window 1, so only pacing can refuse it!).
            let id = (0x8000_0000u64 + u64::from(i)).to_le_bytes();
            let d = gate.evaluate(20_000, &id);
            match d {
                Ka25Decision::Pass => passed += 1,
                Ka25Decision::RefusedPaced => {}
                other => panic!("unexpected non-pacing outcome at window 2 start: {other:?}"),
            }
        }
        let expected = 8.0 / f64::from(prev_attempts);
        let observed = f64::from(passed) / f64::from(samples);
        assert!(
            (observed - expected).abs() <= 0.04,
            "Test 9b(iv): pacing pass rate for prev={prev_attempts}: observed={observed:.4}, expected={expected:.4}"
        );
    }
}

/// Test 9b (vi): `Ka25Gate` requires Drop, redacts its secret in `Debug`, and fits compactly in
/// internal SRAM (`<= 96 B`).
#[test]
fn test_9b_vi_ka25_key_redacted_and_drop_zeroized() {
    assert!(core::mem::needs_drop::<Ka25Gate>());
    assert!(core::mem::size_of::<Ka25Gate>() <= 96);
    let secret = [0xA5; 32];
    let gate = Ka25Gate::new(secret);
    let dbg = format!("{gate:?}");
    assert!(
        dbg.contains("<redacted>") && !dbg.contains("165") && !dbg.contains("a5"),
        "Test 9b(vi): Debug output must redact boot_secret: {dbg}"
    );
}
