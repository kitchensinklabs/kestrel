// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Audit probes for Draft 3.4 A7 `Ka25Gate` (mutation-gap confirmation, c35d851).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use kestrel_core::crypto::hkdf_expand_32;
use kestrel_core::routing::{Ka25Decision, Ka25Gate, Ka25Oracle, WatermarkStore};

struct FixedOracle {
    phase: u16,
    draw: u32,
}
impl Ka25Oracle for FixedOracle {
    fn phase_ms(&self, _w: u64) -> u16 {
        self.phase
    }
    fn pacing_draw_u32(&self, _id: &[u8; 8], _w: u64) -> u32 {
        self.draw
    }
}

fn id(n: u64) -> [u8; 8] {
    n.to_le_bytes()
}

/// A7-08b: reference pacing refuses when `draw * prev_count >= 8 << 32` (inclusive boundary).
/// prev_count = 16, draw = 2^31 gives exactly 8 << 32 -> must be paced.
#[test]
fn p_a7_08b_pacing_boundary_is_inclusive() {
    let o = FixedOracle {
        phase: 0,
        draw: 1u32 << 31,
    };
    let mut g = Ka25Gate::new([0u8; 32]);
    for a in 0..16u64 {
        let _ = g.evaluate_with(10_000 + a, &id(1_000 + a), &o);
    }
    assert_eq!(g.attempts_in_window(), 16);
    let d = g.evaluate_with(20_000, &id(7), &o);
    assert_eq!(g.prev_count(), 16);
    assert_eq!(
        d,
        Ka25Decision::RefusedPaced,
        "draw*prev == 8<<32 must be paced"
    );
}

/// A7-09b: prev_count is 0 when the last window with an attempt is not w-1 (gap of 2+ windows),
/// even when the window before that had prev_count > 8.
#[test]
fn p_a7_09b_prev_count_cleared_after_gap_even_if_stale_prev_was_high() {
    let o = FixedOracle {
        phase: 0,
        draw: u32::MAX,
    };
    let mut g = Ka25Gate::new([0u8; 32]);
    for a in 0..16u64 {
        let _ = g.evaluate_with(10_000 + a, &id(2_000 + a), &o);
    }
    // window 2: one attempt, prev_count = 16 (paced with draw = MAX).
    assert_eq!(
        g.evaluate_with(20_000, &id(9), &o),
        Ka25Decision::RefusedPaced
    );
    assert_eq!(g.prev_count(), 16);
    // window 4 (gap of 2): last window with an attempt was 2 != 3 -> prev_count = 0 -> not paced.
    let d = g.evaluate_with(40_000, &id(10), &o);
    assert_eq!(
        g.prev_count(),
        0,
        "prev_count must be 0 after a 2-window gap"
    );
    assert_eq!(d, Ka25Decision::Pass);
}

fn observed_phase(key: [u8; 32], w: u64) -> u16 {
    let mut g = Ka25Gate::new(key);
    let base = w * 10_000;
    assert_eq!(g.evaluate(base, &id(1)), Ka25Decision::Pass);
    assert_eq!(g.evaluate(base, &id(2)), Ka25Decision::Pass);
    for d in 1..=1_250u64 {
        if g.evaluate(base + d, &id(d + 10)) == Ka25Decision::Pass {
            return (d % 1_250) as u16;
        }
    }
    panic!("no release");
}

fn kat_phase(key: &[u8; 32], w: u64) -> u16 {
    let h = hkdf_expand_32(key, &[b"kestrel-v1-ka25-phase", &w.to_le_bytes()]);
    let mut b = [0u8; 8];
    b.copy_from_slice(&h[..8]);
    (u64::from_le_bytes(b) % 1_250) as u16
}

fn kat_draw(key: &[u8; 32], nid: [u8; 8], w: u64) -> u32 {
    let h = hkdf_expand_32(key, &[b"kestrel-v1-ka25-pacing", &nid, &w.to_le_bytes()]);
    u32::from_le_bytes([h[0], h[1], h[2], h[3]])
}

/// KAT: the internal keyed oracle's observable grid phase equals the RFC-0004 documented
/// derivation `HKDF-Expand(key, "kestrel-v1-ka25-phase" || w_le64)[0..8]_le % 1250`.
#[test]
fn p_a7_kat_internal_phase_matches_documented_derivation() {
    for key in [[0x11u8; 32], [0x5Au8; 32], [0xC3u8; 32]] {
        for w in 1..=24u64 {
            assert_eq!(
                observed_phase(key, w),
                kat_phase(&key, w),
                "key {:02x} w {w}",
                key[0]
            );
        }
    }
}

/// KAT: the internal keyed pacing decision equals the documented derivation
/// `draw = HKDF-Expand(key, "kestrel-v1-ka25-pacing" || id || w_le64)[0..4]_le`, paced iff
/// `draw * prev_count >= 8 << 32` (prev_count = 16 here).
#[test]
fn p_a7_kat_internal_pacing_matches_documented_derivation() {
    let key = [0x5Au8; 32];
    let mut paced = 0;
    for i in 0..96u64 {
        for w in [2u64, 3, 7] {
            let mut g = Ka25Gate::new(key);
            for a in 0..16u64 {
                let _ = g.evaluate((w - 1) * 10_000 + a, &id(0x1000_0000 + a));
            }
            let nid = id(0x8000_0000 + i);
            let d = g.evaluate(w * 10_000, &nid);
            let exp_paced = u128::from(kat_draw(&key, nid, w)) * 16 >= (8u128 << 32);
            let exp = if exp_paced {
                Ka25Decision::RefusedPaced
            } else {
                Ka25Decision::Pass
            };
            if exp_paced {
                paced += 1;
            }
            assert_eq!(d, exp, "id {i} w {w}");
        }
    }
    assert!(paced > 0 && paced < 288);
}

/// A7-12e behavioural (no KAT): the pacing draw is keyed on (identity, WINDOW), so a single
/// identity probed at the start of many different windows (prev_count = 16 each) must see both
/// outcomes.
#[test]
fn p_a7_12e_same_identity_draw_varies_across_windows() {
    let key = [0x77u8; 32];
    let nid = id(0xABCD_EF01);
    let (mut pass, mut paced) = (0, 0);
    for w in 2..=41u64 {
        let mut g = Ka25Gate::new(key);
        for a in 0..16u64 {
            let _ = g.evaluate((w - 1) * 10_000 + a, &id(0x2000_0000 + a));
        }
        match g.evaluate(w * 10_000, &nid) {
            Ka25Decision::Pass => pass += 1,
            Ka25Decision::RefusedPaced => paced += 1,
            other => panic!("unexpected {other:?}"),
        }
    }
    assert!(pass > 0 && paced > 0, "pass={pass} paced={paced}");
}

/// A7-26 behavioural (no KAT): phases cover the whole [0, 1250) range: over 48 windows some
/// phase lands in [1000, 1250).
#[test]
fn p_a7_26_phase_uses_full_subwindow_range() {
    let key = [0x3Cu8; 32];
    let hi = (1..=48u64)
        .filter(|&w| observed_phase(key, w) >= 1_000)
        .count();
    assert!(hi > 0, "no phase >= 1000 in 48 windows");
}

/// A7-15a: dropping a `Ka25Gate` wipes the 32-byte boot secret in place.
#[test]
#[allow(unsafe_code)]
fn p_a7_15a_drop_zeroizes_boot_secret() {
    let pat = [0xA5u8; 32];
    let sz = core::mem::size_of::<Ka25Gate>();
    let mut slot = core::mem::MaybeUninit::<Ka25Gate>::uninit();
    slot.write(Ka25Gate::new(pat));
    let p = slot.as_mut_ptr();
    let read = |p: *const Ka25Gate| -> Vec<u8> {
        (0..sz)
            .map(|i| unsafe { core::ptr::read_volatile(p.cast::<u8>().add(i)) })
            .collect()
    };
    let has_pat = |v: &[u8]| v.windows(32).any(|w| w == pat);
    assert!(has_pat(&read(p)), "setup: secret present before drop");
    unsafe { core::ptr::drop_in_place(p) };
    assert!(
        !has_pat(&read(p)),
        "A7-15a: boot secret still in memory after Drop"
    );
}

/// A7-16c2 (API): `advance_watermark` returns `true` only when it actually advances.
#[test]
fn p_a7_16c2_advance_watermark_equal_is_not_an_advance() {
    let mut s = WatermarkStore::<4>::new();
    let nid = [9u8; 8];
    s.record_departure(nid, 1, 5, 10);
    assert!(
        !s.advance_watermark(&nid, 1, 5),
        "equal watermark must not report an advance"
    );
    assert!(s.advance_watermark(&nid, 1, 6));
    assert!(s.is_stale(&nid, 1, 6));
}

/// A7-12a behavioural (internal oracle, no vector harness): the draw is keyed on (identity,
/// window), so an identity refused by pacing stays refused by pacing for every retry in that
/// window (no per-frame re-roll).
#[test]
fn p_a7_12a_paced_identity_stays_paced_all_window() {
    let key = [0x77u8; 32];
    let mut g = Ka25Gate::new(key);
    for a in 0..16u64 {
        let _ = g.evaluate(10_000 + a, &id(0x2000_0000 + a));
    }
    let nid = (0..64u64)
        .map(|i| id(0x9000_0000 + i))
        .find(|n| g.evaluate(20_000, n) == Ka25Decision::RefusedPaced)
        .expect("setup: a paced identity");
    for k in 1..=40u64 {
        assert_eq!(
            g.evaluate(20_000 + k * 200, &nid),
            Ka25Decision::RefusedPaced,
            "retry {k}"
        );
    }
}
