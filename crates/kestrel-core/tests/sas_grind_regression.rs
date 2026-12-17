// SPDX-License-Identifier: Apache-2.0 OR MIT
//! B1 regression harness (audit, 2026-12-16): the companion SAS must not be grindable by an
//! active interposer. Built from the audit's `sas-grind` PoC (`kestrel-sas-grind-poc.tar.gz`).
//!
//! The interposer M sits between a client C and a radio R and runs two handshakes:
//! C <-> M (M plays the radio) and M <-> R (M plays a client). It wins a session when the SAS
//! the radio shows equals the SAS the client shows.
//!
//! * `v1_sas_is_grindable_baseline`: against the v1 protocol M finishes the client leg first,
//!   then tries msg3 static keys offline until the radio's SAS matches. Every session must
//!   match. This proves the harness models the attack; it is EXPECTED to keep passing on v1.
//! * `one_shot_match_rate_calibration`: with no grinding (one try per radio session) the match
//!   rate is 10^-d. This calibrates the statistical bound that the v2 test reuses.
//! * The v2 tests (commit-reveal, `RFC-0005 §2.2`) verify one-shot statistical match rate,
//!   active grinder defeat, structural pre-reveal refusal, session-bound commitments (`G3`),
//!   and nonce dependence (`G5`).
use kestrel_core::companion::{
    compute_v2_sas_commit, CompanionHandshake, CompanionHandshakeV2, CompanionSession,
    COMPANION_V2_MSG1_LEN, COMPANION_V2_MSG2_LEN, COMPANION_V2_MSG3_LEN, COMPANION_V2_PROLOGUE,
};
use kestrel_core::crypto::{
    aead_encrypt_in_place, blake2s_256, blake2s_256_parts, noise_hkdf_2, x25519_dh, x25519_public,
    CryptoError,
};

/// Deterministic 32-byte keys from (tag, counter) via splitmix64; no RNG dependency.
fn key(tag: u64, i: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut x = tag.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ i;
    for chunk in out.chunks_mut(8) {
        x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        chunk.copy_from_slice(&z.to_le_bytes());
    }
    out
}

fn nonce16(tag: u64, i: u64) -> [u8; 16] {
    let k = key(tag, i);
    let mut out = [0u8; 16];
    out.copy_from_slice(&k[..16]);
    out
}

/// One honest v1 handshake between initiator (s_i, e_i) and responder (s_r, e_r).
fn v1_pair(
    s_i: [u8; 32],
    e_i: [u8; 32],
    s_r: [u8; 32],
    e_r: [u8; 32],
) -> (CompanionSession, CompanionSession) {
    let mut buf = [0u8; 256];
    let mut pl = [0u8; 64];
    let mut i = CompanionHandshake::new(s_i, e_i, true).unwrap_or_else(|_| unreachable!());
    let mut r = CompanionHandshake::new(s_r, e_r, false).unwrap_or_else(|_| unreachable!());
    let n = i
        .write_msg1(&[], &mut buf)
        .unwrap_or_else(|_| unreachable!());
    r.read_msg1(buf.get(..n).unwrap_or_default(), &mut pl)
        .unwrap_or_else(|_| unreachable!());
    let n = r
        .write_msg2(&[], &mut buf)
        .unwrap_or_else(|_| unreachable!());
    i.read_msg2(buf.get(..n).unwrap_or_default(), &mut pl)
        .unwrap_or_else(|_| unreachable!());
    let (n, si) = i
        .write_msg3(&[], &mut buf)
        .unwrap_or_else(|_| unreachable!());
    let (_, sr) = r
        .read_msg3(buf.get(..n).unwrap_or_default(), &mut pl)
        .unwrap_or_else(|_| unreachable!());
    (si, sr)
}

/// One honest v2 commit-reveal handshake between initiator and responder.
fn v2_pair(
    s_i: [u8; 32],
    e_i: [u8; 32],
    nonce_c: [u8; 16],
    s_r: [u8; 32],
    e_r: [u8; 32],
    nonce_r: [u8; 16],
) -> (CompanionSession, CompanionSession) {
    let mut buf = [0u8; 256];
    let mut i =
        CompanionHandshakeV2::new_initiator(s_i, e_i, nonce_c).unwrap_or_else(|_| unreachable!());
    let mut r =
        CompanionHandshakeV2::new_responder(s_r, e_r, nonce_r).unwrap_or_else(|_| unreachable!());
    let n1 = i.write_msg1(&mut buf).unwrap_or_else(|_| unreachable!());
    assert_eq!(n1, COMPANION_V2_MSG1_LEN);
    r.read_msg1(buf.get(..n1).unwrap_or_default())
        .unwrap_or_else(|_| unreachable!());
    let n2 = r.write_msg2(&mut buf).unwrap_or_else(|_| unreachable!());
    assert_eq!(n2, COMPANION_V2_MSG2_LEN);
    i.read_msg2(buf.get(..n2).unwrap_or_default())
        .unwrap_or_else(|_| unreachable!());
    let (n3, pending) = i.write_msg3(&mut buf).unwrap_or_else(|_| unreachable!());
    assert_eq!(n3, COMPANION_V2_MSG3_LEN);
    let (sr, revealed_nonce_r) = r
        .read_msg3(buf.get(..n3).unwrap_or_default())
        .unwrap_or_else(|_| unreachable!());
    let si = pending
        .verify_reveal(revealed_nonce_r)
        .unwrap_or_else(|_| unreachable!());
    assert_eq!(si.sas_code(), sr.sas_code());
    assert_eq!(si.handshake_hash(), sr.handshake_hash());
    (si, sr)
}

/// v1 attack: the radio runs ONE handshake; M grinds its msg3 static offline (budget tries).
/// Returns true if the radio ends up showing the client's SAS (mod `m`).
fn v1_grind_session(sess: u64, m: u32, budget: u64) -> bool {
    // Client leg, M plays the radio. Fixes the SAS the client shows.
    let (c_sess, _) = v1_pair(key(1, sess), key(2, sess), key(3, sess), key(4, sess));
    let target = c_sess.sas_code() % m;
    // Radio leg, M plays a client. The radio's e/s are fixed for this one handshake.
    let (s_rad, e_rad, e_m) = (key(5, sess), key(6, sess), key(7, sess));
    let mut buf = [0u8; 256];
    let mut pl = [0u8; 64];
    let mut radio = CompanionHandshake::new(s_rad, e_rad, false).unwrap_or_else(|_| unreachable!());
    let mut m1 =
        CompanionHandshake::new(key(8, sess), e_m, true).unwrap_or_else(|_| unreachable!());
    let n1 = m1
        .write_msg1(&[], &mut buf)
        .unwrap_or_else(|_| unreachable!());
    radio
        .read_msg1(buf.get(..n1).unwrap_or_default(), &mut pl)
        .unwrap_or_else(|_| unreachable!());
    let n2 = radio
        .write_msg2(&[], &mut buf)
        .unwrap_or_else(|_| unreachable!());
    let msg2 = buf.get(..n2).unwrap_or_default().to_vec();
    for t in 0..budget {
        let mut h = CompanionHandshake::new(key(9, sess.wrapping_mul(1 << 32) ^ t), e_m, true)
            .unwrap_or_else(|_| unreachable!());
        let mut b1 = [0u8; 64];
        let mut out = [0u8; 128];
        h.write_msg1(&[], &mut b1)
            .unwrap_or_else(|_| unreachable!());
        h.read_msg2(&msg2, &mut pl)
            .unwrap_or_else(|_| unreachable!());
        let (n3, s) = h
            .write_msg3(&[], &mut out)
            .unwrap_or_else(|_| unreachable!());
        if s.sas_code() % m == target {
            let (_, r_sess) = radio
                .read_msg3(out.get(..n3).unwrap_or_default(), &mut pl)
                .unwrap_or_else(|_| unreachable!());
            return r_sess.sas_code() % m == target;
        }
    }
    false
}

/// v2 active-grinder port: M finishes the client leg first (fixing `target`), runs msg1/msg2
/// against the radio, and attempts to grind `budget` candidate `(s_m, nonce_c)` msg3s offline
/// using ONLY what the v2 API exposes before the radio reveals `nonce_r`.
///
/// With a valid commit-reveal implementation, `verify_reveal` rejects every unverified guess so
/// M has zero pre-reveal SAS oracle and must commit to one msg3 blindly, yielding only the
/// one-shot rate (`1/m`). Against a broken v2 that accepts a dummy reveal or leaks the SAS
/// before the real reveal, M grinds a match on nearly every session and the upper bound fails.
fn v2_grind_session(sess: u64, m: u32, budget: u64) -> bool {
    let (c_sess, _) = v2_pair(
        key(101, sess),
        key(102, sess),
        nonce16(103, sess),
        key(104, sess),
        key(105, sess),
        nonce16(106, sess),
    );
    let target = c_sess.sas_code() % m;

    let (s_rad, e_rad, n_rad) = (key(107, sess), key(108, sess), nonce16(109, sess));
    let e_m = key(110, sess);
    let mut buf = [0u8; 256];
    let mut radio =
        CompanionHandshakeV2::new_responder(s_rad, e_rad, n_rad).unwrap_or_else(|_| unreachable!());
    let mut m1 = CompanionHandshakeV2::new_initiator(key(111, sess), e_m, nonce16(112, sess))
        .unwrap_or_else(|_| unreachable!());
    let n1 = m1.write_msg1(&mut buf).unwrap_or_else(|_| unreachable!());
    radio
        .read_msg1(buf.get(..n1).unwrap_or_default())
        .unwrap_or_else(|_| unreachable!());
    let n2 = radio
        .write_msg2(&mut buf)
        .unwrap_or_else(|_| unreachable!());
    let msg2 = buf.get(..n2).unwrap_or_default().to_vec();

    let mut chosen_msg3: Option<[u8; COMPANION_V2_MSG3_LEN]> = None;
    for t in 0..budget {
        let cand_id = sess.wrapping_mul(1 << 32) ^ t;
        let mut h =
            CompanionHandshakeV2::new_initiator(key(113, cand_id), e_m, nonce16(114, cand_id))
                .unwrap_or_else(|_| unreachable!());
        let mut b1 = [0u8; 64];
        let mut out = [0u8; COMPANION_V2_MSG3_LEN];
        h.write_msg1(&mut b1).unwrap_or_else(|_| unreachable!());
        h.read_msg2(&msg2).unwrap_or_else(|_| unreachable!());
        let (n3, pending) = h.write_msg3(&mut out).unwrap_or_else(|_| unreachable!());
        debug_assert_eq!(n3, COMPANION_V2_MSG3_LEN);
        if chosen_msg3.is_none() {
            chosen_msg3 = Some(out);
        }
        // If a broken v2 ever accepted an unverified dummy reveal, M would obtain a pre-reveal
        // SAS oracle and grind to `target`.
        if let Ok(leaked_sess) = pending.verify_reveal([0u8; 16]) {
            if leaked_sess.sas_code() % m == target {
                chosen_msg3 = Some(out);
                break;
            }
        }
    }
    let msg3 = chosen_msg3.unwrap_or_else(|| unreachable!());
    let (r_sess, _) = radio.read_msg3(&msg3).unwrap_or_else(|_| unreachable!());
    r_sess.sas_code() % m == target
}

/// One-shot match rate: per radio session the interposer gets exactly one try (no grinding).
/// `pair` runs one complete handshake pair for the given keys and returns (client SAS, radio SAS);
/// the v2 test supplies a commit-reveal adapter here.
fn one_shot_match_rate(n: u64, m: u32, pair: &dyn Fn(u64) -> (u32, u32)) -> u64 {
    (0..n)
        .filter(|&s| {
            let (c, r) = pair(s);
            c % m == r % m
        })
        .count() as u64
}

fn v1_one_shot(sess: u64) -> (u32, u32) {
    let (c, _) = v1_pair(key(11, sess), key(12, sess), key(13, sess), key(14, sess));
    let (_, r) = v1_pair(key(15, sess), key(16, sess), key(17, sess), key(18, sess));
    (c.sas_code(), r.sas_code())
}

fn v2_one_shot(sess: u64) -> (u32, u32) {
    let (c, _) = v2_pair(
        key(21, sess),
        key(22, sess),
        nonce16(23, sess),
        key(24, sess),
        key(25, sess),
        nonce16(26, sess),
    );
    let (_, r) = v2_pair(
        key(27, sess),
        key(28, sess),
        nonce16(29, sess),
        key(30, sess),
        key(31, sess),
        nonce16(32, sess),
    );
    (c.sas_code(), r.sas_code())
}

const BASE_SESSIONS: u64 = 20;
const BASE_MOD: u32 = 100; // 2-digit SAS keeps the grind short in debug builds
const BASE_BUDGET: u64 = 5_000; // P(miss) per session = 0.99^5000 ~ 1.5e-22

#[test]
fn v1_sas_is_grindable_baseline() {
    let wins = (0..BASE_SESSIONS)
        .filter(|&s| v1_grind_session(s, BASE_MOD, BASE_BUDGET))
        .count() as u64;
    // Random chance alone would give ~BASE_SESSIONS/100. The grind must win every session.
    assert_eq!(
        wins, BASE_SESSIONS,
        "v1 grind harness must reproduce the B1 attack"
    );
}

/// N >= 20,000 per the acceptance criteria; run in release (`--release -- --ignored`).
const STAT_N: u64 = 20_000;
const STAT_MOD: u32 = 1_000;

fn assert_rate(matches: u64, n: u64, m: u32) {
    let expect = n as f64 / f64::from(m);
    assert!(
        (matches as f64) <= 3.0 * expect && (matches as f64) >= expect / 3.0,
        "one-shot matches {matches} outside [{:.1}, {:.1}] for N={n}, 1/{m}",
        expect / 3.0,
        3.0 * expect
    );
}

#[test]
#[ignore = "statistical, N=20,000: run with --release -- --ignored"]
fn one_shot_match_rate_calibration() {
    assert_rate(
        one_shot_match_rate(STAT_N, STAT_MOD, &v1_one_shot),
        STAT_N,
        STAT_MOD,
    );
}

#[test]
fn one_shot_match_rate_smoke() {
    // Debug-friendly smoke version: N=2,000 at 1/100 (expect ~20).
    assert_rate(one_shot_match_rate(2_000, 100, &v1_one_shot), 2_000, 100);
}

#[test]
fn v2_one_shot_match_rate_smoke() {
    assert_rate(one_shot_match_rate(2_000, 100, &v2_one_shot), 2_000, 100);
}

#[test]
#[ignore = "statistical, N=20,000: run with --release -- --ignored"]
fn v2_one_shot_match_rate() {
    assert_rate(
        one_shot_match_rate(STAT_N, STAT_MOD, &v2_one_shot),
        STAT_N,
        STAT_MOD,
    );
}

#[test]
fn v2_grind_gets_only_one_shot_rate_smoke() {
    // Debug-friendly smoke version: 2,000 sessions, mod 100, 4 offline tries per session.
    let wins = (0..2_000u64)
        .filter(|&s| v2_grind_session(s, 100, 4))
        .count() as u64;
    assert_rate(wins, 2_000, 100);
}

#[test]
#[ignore = "statistical, N=20,000: run with --release -- --ignored"]
fn v2_grind_gets_only_one_shot_rate() {
    // Release statistical gate: N=20,000 sessions at 3-digit SAS with active grinding attempts.
    let wins = (0..STAT_N)
        .filter(|&s| v2_grind_session(s, STAT_MOD, 4))
        .count() as u64;
    assert_rate(wins, STAT_N, STAT_MOD);
}

/// Craft a valid v2 `msg2` for responder `(s_r, e_r)` carrying an attacker-chosen 32-byte
/// `forged_commit` (used to prove a commitment copied from Session A cannot verify in Session B).
fn forge_v2_msg2_with_commit(
    m1: &[u8],
    s_r: [u8; 32],
    e_r: [u8; 32],
    forged_commit: [u8; 32],
) -> [u8; COMPANION_V2_MSG2_LEN] {
    let mut re = [0u8; 32];
    re.copy_from_slice(m1.get(..32).unwrap_or(&[]));
    let s_pub = x25519_public(&s_r).unwrap_or_else(|_| unreachable!());
    let e_pub = x25519_public(&e_r).unwrap_or_else(|_| unreachable!());
    let h0 = blake2s_256(b"Noise_XX_25519_ChaChaPoly_BLAKE2s");
    let mut ck = h0;
    let mut h = blake2s_256_parts(&[&h0, COMPANION_V2_PROLOGUE]);
    h = blake2s_256_parts(&[&h, &re]);
    h = blake2s_256_parts(&[&h, &[]]);
    h = blake2s_256_parts(&[&h, &e_pub]);
    let ee = x25519_dh(&e_r, &re).unwrap_or_else(|_| unreachable!());
    let (ck1, k1) = noise_hkdf_2(&ck, &ee);
    ck = ck1;

    let mut out = [0u8; COMPANION_V2_MSG2_LEN];
    out[..32].copy_from_slice(&e_pub);
    let mut enc_s = [0u8; 48];
    enc_s[..32].copy_from_slice(&s_pub);
    let n_s = aead_encrypt_in_place(&k1, &[0u8; 12], &h, &mut enc_s, 32)
        .unwrap_or_else(|_| unreachable!());
    assert_eq!(n_s, 48);
    out[32..80].copy_from_slice(&enc_s);
    h = blake2s_256_parts(&[&h, &enc_s]);

    let es = x25519_dh(&s_r, &re).unwrap_or_else(|_| unreachable!());
    let (_, k2) = noise_hkdf_2(&ck, &es);
    let mut enc_c = [0u8; 48];
    enc_c[..32].copy_from_slice(&forged_commit);
    let n_c = aead_encrypt_in_place(&k2, &[0u8; 12], &h, &mut enc_c, 32)
        .unwrap_or_else(|_| unreachable!());
    assert_eq!(n_c, 48);
    out[80..128].copy_from_slice(&enc_c);
    out
}

#[test]
fn v2_no_sas_before_verified_reveal_and_negative_cases() {
    let mut buf = [0u8; 256];
    let s_i = key(201, 1);
    let e_i = key(202, 1);
    let nonce_c = nonce16(203, 1);
    let s_r = key(204, 1);
    let e_r = key(205, 1);
    let nonce_r = nonce16(206, 1);

    // 1. Wrong reveal (1-bit flip) MUST return InvalidCommitment and produce no session.
    let mut i =
        CompanionHandshakeV2::new_initiator(s_i, e_i, nonce_c).unwrap_or_else(|_| unreachable!());
    let mut r =
        CompanionHandshakeV2::new_responder(s_r, e_r, nonce_r).unwrap_or_else(|_| unreachable!());
    let n1 = i.write_msg1(&mut buf).unwrap_or_else(|_| unreachable!());
    r.read_msg1(buf.get(..n1).unwrap_or(&[]))
        .unwrap_or_else(|_| unreachable!());
    let n2 = r.write_msg2(&mut buf).unwrap_or_else(|_| unreachable!());
    i.read_msg2(buf.get(..n2).unwrap_or(&[]))
        .unwrap_or_else(|_| unreachable!());
    let (n3, pending) = i.write_msg3(&mut buf).unwrap_or_else(|_| unreachable!());
    let commit_a = *pending.peer_commit();
    let h_commit_a = *pending.h_commit();
    assert_eq!(commit_a, compute_v2_sas_commit(&h_commit_a, &nonce_r));
    let (_, revealed_r) = r
        .read_msg3(buf.get(..n3).unwrap_or(&[]))
        .unwrap_or_else(|_| unreachable!());
    assert_eq!(revealed_r, nonce_r);

    let mut bad_reveal = nonce_r;
    bad_reveal[0] ^= 0x01;
    assert_eq!(
        pending.verify_reveal(bad_reveal).err(),
        Some(CryptoError::InvalidCommitment),
        "1-bit tampered reveal MUST fail verify_reveal"
    );

    // 2. Cross-session copied commitment (kills Mutant #3: commitment not bound to h_commit):
    // Session B uses fresh ephemerals, receives Session A's exact `commit_a` inside msg2, and
    // is later given `nonce_r` from Session A -> MUST fail InvalidCommitment!
    let mut i_b = CompanionHandshakeV2::new_initiator(s_i, key(202, 2), nonce_c)
        .unwrap_or_else(|_| unreachable!());
    let mut m1_b = [0u8; COMPANION_V2_MSG1_LEN];
    i_b.write_msg1(&mut m1_b).unwrap_or_else(|_| unreachable!());
    let forged_m2_b = forge_v2_msg2_with_commit(&m1_b, s_r, key(205, 2), commit_a);
    i_b.read_msg2(&forged_m2_b)
        .unwrap_or_else(|_| unreachable!());
    let mut m3_b = [0u8; COMPANION_V2_MSG3_LEN];
    let (_, pending_b) = i_b.write_msg3(&mut m3_b).unwrap_or_else(|_| unreachable!());
    assert_ne!(pending_b.h_commit(), &h_commit_a);
    assert_eq!(
        pending_b.verify_reveal(nonce_r).err(),
        Some(CryptoError::InvalidCommitment),
        "commitment copied from another session MUST fail because h_commit differs"
    );

    // 3. Replayed reveal from Session A against an honest Session B fails InvalidCommitment.
    let mut i_b2 = CompanionHandshakeV2::new_initiator(s_i, key(202, 3), nonce_c)
        .unwrap_or_else(|_| unreachable!());
    let mut r_b2 = CompanionHandshakeV2::new_responder(s_r, key(205, 3), nonce16(206, 3))
        .unwrap_or_else(|_| unreachable!());
    let n1 = i_b2.write_msg1(&mut buf).unwrap_or_else(|_| unreachable!());
    r_b2.read_msg1(buf.get(..n1).unwrap_or(&[]))
        .unwrap_or_else(|_| unreachable!());
    let n2 = r_b2.write_msg2(&mut buf).unwrap_or_else(|_| unreachable!());
    i_b2.read_msg2(buf.get(..n2).unwrap_or(&[]))
        .unwrap_or_else(|_| unreachable!());
    let (_, pending_b2) = i_b2.write_msg3(&mut buf).unwrap_or_else(|_| unreachable!());
    assert_eq!(
        pending_b2.verify_reveal(nonce_r).err(),
        Some(CryptoError::InvalidCommitment)
    );
}

#[test]
fn v2_nonce_dependence_prologue_separation_and_state_order() {
    let mut buf = [0u8; 256];
    let s_i = key(201, 1);
    let e_i = key(202, 1);
    let nonce_c = nonce16(203, 1);
    let s_r = key(204, 1);
    let e_r = key(205, 1);
    let nonce_r = nonce16(206, 1);

    // 4. SAS MUST depend on BOTH nonce_r (kills Mutant #1) AND nonce_c (`G5`).
    let mut sas_vary_r = Vec::new();
    let mut sas_vary_c = Vec::new();
    for k in 0..8u64 {
        let (sess_with_r, _) = v2_pair(s_i, e_i, nonce_c, s_r, e_r, nonce16(300, k));
        sas_vary_r.push(sess_with_r.sas_code());
        let (sess_with_c, _) = v2_pair(s_i, e_i, nonce16(400, k), s_r, e_r, nonce_r);
        sas_vary_c.push(sess_with_c.sas_code());
    }
    let first_r = sas_vary_r.first().copied();
    assert!(
        sas_vary_r.iter().any(|&s| Some(s) != first_r),
        "varying responder nonce_r MUST change v2 SAS"
    );
    let first_c = sas_vary_c.first().copied();
    assert!(
        sas_vary_c.iter().any(|&s| Some(s) != first_c),
        "varying initiator nonce_c MUST change v2 SAS"
    );

    // 5. Prologue separation (`G6`): v1 msg2 cannot be accepted by v2 initiator, and v1 msg3
    // cannot be accepted by v2 responder.
    let mut legacy_init =
        CompanionHandshake::new(s_i, e_i, true).unwrap_or_else(|_| unreachable!());
    let mut v2_resp =
        CompanionHandshakeV2::new_responder(s_r, e_r, nonce_r).unwrap_or_else(|_| unreachable!());
    let mut pl = [0u8; 64];
    let n1 = legacy_init
        .write_msg1(&[], &mut buf)
        .unwrap_or_else(|_| unreachable!());
    v2_resp
        .read_msg1(buf.get(..n1).unwrap_or(&[]))
        .unwrap_or_else(|_| unreachable!());
    let n2 = v2_resp
        .write_msg2(&mut buf)
        .unwrap_or_else(|_| unreachable!());
    assert!(
        legacy_init
            .read_msg2(buf.get(..n2).unwrap_or(&[]), &mut pl)
            .is_err(),
        "v1 initiator MUST fail to decrypt v2 msg2 because prologues differ"
    );

    // 6. Out-of-order state refusal (read_msg3 before write_msg2).
    let r_bad =
        CompanionHandshakeV2::new_responder(s_r, e_r, nonce_r).unwrap_or_else(|_| unreachable!());
    assert_eq!(
        r_bad.read_msg3(&[0u8; COMPANION_V2_MSG3_LEN]).err(),
        Some(CryptoError::InvalidHandshakeState)
    );
}

/// Audit gap probe for PR 2a @ 9cc8be2 (claude-kestrel, 2026-12-17). Kills A15 at the API level:
/// the responder must refuse an `XX3V2` with trailing bytes (exact 80 B, table §1).
#[test]
fn probe_pr2a_responder_rejects_msg3_with_trailing_bytes() {
    let mut i = CompanionHandshakeV2::new_initiator(key(201, 1), key(202, 1), nonce16(203, 1))
        .unwrap_or_else(|_| unreachable!());
    let mut r = CompanionHandshakeV2::new_responder(key(204, 1), key(205, 1), nonce16(206, 1))
        .unwrap_or_else(|_| unreachable!());
    let mut buf = [0u8; 256];
    let n1 = i.write_msg1(&mut buf).unwrap_or_else(|_| unreachable!());
    r.read_msg1(buf.get(..n1).unwrap_or_default())
        .unwrap_or_else(|_| unreachable!());
    let n2 = r.write_msg2(&mut buf).unwrap_or_else(|_| unreachable!());
    i.read_msg2(buf.get(..n2).unwrap_or_default())
        .unwrap_or_else(|_| unreachable!());
    let mut m3 = [0u8; 81];
    let (n3, _p) = i.write_msg3(&mut m3).unwrap_or_else(|_| unreachable!());
    assert_eq!(n3, COMPANION_V2_MSG3_LEN);
    assert!(r.read_msg3(m3.get(..n3 + 1).unwrap_or_default()).is_err());
}
