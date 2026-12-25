// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Integration & adversarial tests for `OpenSosEngine` (PR 2: `RFC-0001 SG-9`, `RFC-0003 §6`,
//! `RFC-0004 §1.3 / §3.2 / §4.0a`, Draft 5 §5–§10, Departures A1/A11/B1/C1/C5/C6/C7).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::match_wildcard_for_single_variants
)]

use std::collections::BTreeMap;

use kestrel_core::open::{
    parse_open_pre_verify, verify_open_signature, DistressBuildOutcome, OpenFrameParams,
    OpenIdentity, OpenPosition, OPEN_KIND_DISTRESS, OPEN_KIND_DISTRESS_CANCEL,
    OPEN_KIND_DISTRESS_KEY, OPEN_KIND_DISTRESS_TEST, OPEN_KIND_INTERROGATE, OPEN_KIND_TEXT,
    OPEN_KIND_URGENT, POS_SRC_GNSS,
};
use kestrel_core::routing::{NodeRole, RegionId};
use kestrel_core::wire::{node_handle, LORA_MAX_FRAME_LEN, MUTABLE_PREFIX_LEN};
use kestrel_hal::{SecureStorage, StorageError};
use kestrel_node::open_sos::{
    distress_relay_budget_allows, interrogate_answer_budget_allows, triggers_distress_alarm,
    AssumedRegionSource, InterrogateAction, OpenDropReason, OpenRelayTier, OpenRxOutcome,
    OpenSosEngine, DISTRESS_KEEPALIVE_THIN_MS, MAX_QUEUED_DISTRESS_CANCELS, OPEN_CORRUPT_GEN_BASE,
    OPEN_ROTATION_LOCK_SECS, OPEN_SOS_STORAGE_KEY, POST_SOS_DM_WINDOW_MS,
    POST_SOS_PENDING_HS_TTL_MS,
};

struct MemSecureStorage {
    map: BTreeMap<String, Vec<u8>>,
}

impl MemSecureStorage {
    fn new() -> Self {
        Self {
            map: BTreeMap::new(),
        }
    }
}

impl SecureStorage for MemSecureStorage {
    fn read(&self, key: &str, out: &mut [u8]) -> Result<usize, StorageError> {
        let Some(v) = self.map.get(key) else {
            return Err(StorageError::NotFound);
        };
        if v.len() > out.len() {
            return Err(StorageError::Corrupt);
        }
        out[..v.len()].copy_from_slice(v);
        Ok(v.len())
    }

    fn write(&mut self, key: &str, value: &[u8]) -> Result<(), StorageError> {
        self.map.insert(key.to_string(), value.to_vec());
        Ok(())
    }
}

fn derive_id(seed_byte: u8, gen: u32) -> OpenIdentity {
    OpenIdentity::derive_from_seeds(&[seed_byte; 32], &[seed_byte ^ 0xA5; 32], gen).unwrap()
}

fn find_id_with_pow(seed_byte: u8, min_bits: u8) -> OpenIdentity {
    let ed = [seed_byte; 32];
    let x = [seed_byte ^ 0xA5; 32];
    for g in 0u32..50_000 {
        if let Ok(id) = OpenIdentity::derive_from_seeds(&ed, &x, g) {
            if id.pow_bits() >= min_bits {
                return id;
            }
        }
    }
    panic!("failed to find identity with >= {min_bits} PoW bits");
}

fn build_simple_frame(
    id: &OpenIdentity,
    kind: u8,
    epoch: u16,
    seq: u32,
    hop_start: u8,
    incident_id: [u8; 8],
    secs: u32,
    position: Option<OpenPosition>,
    challenge_echo: Option<u32>,
    text: &str,
) -> Vec<u8> {
    let params = OpenFrameParams {
        epoch,
        seq,
        hop_start,
        kind,
        incident_id,
        secs_since_activation: secs,
        batt_pct: 80,
        battery_critical: false,
        triage: [0, 0],
        ext: &[],
        position,
        gps_utc: position.map(|_| 1_798_000_000),
        challenge_echo,
        text,
        include_dh_key: kind == OPEN_KIND_DISTRESS_KEY,
    };
    let mut buf = [0u8; LORA_MAX_FRAME_LEN];
    let n = id
        .build_frame(&params, LORA_MAX_FRAME_LEN, &mut buf)
        .unwrap();
    buf[..n].to_vec()
}

#[test]
fn a1_reboot_persistence_auto_resume_and_corrupt_epoch_recovery() {
    let mut storage = MemSecureStorage::new();
    // Pre-populate unrelated region.bin to prove Open/SOS never mutates it.
    storage.write("region.bin", b"USER-REGION").unwrap();

    let mut engine = OpenSosEngine::boot_from_storage(&mut storage, 1_000, 0x1111_2222).unwrap();
    assert_eq!(engine.persisted_state().open_epoch, 1);
    assert_eq!(engine.persisted_state().open_id_gen, 0);
    assert!(!engine.is_distress_active());

    let inc_id = [0xD1, 0x57, 0x5E, 0x55, 0x00, 0x00, 0x00, 0x01];
    engine
        .activate_incident(inc_id, false, 10_000, &mut storage)
        .unwrap();
    engine
        .set_assumed_region(
            RegionId::Eu868SubG3,
            AssumedRegionSource::Gnss,
            &mut storage,
        )
        .unwrap();
    assert!(engine.is_distress_active());
    assert!(engine.is_leaf_forced());

    let id = derive_id(0x11, engine.persisted_state().open_id_gen);
    let mut f1 = [0u8; LORA_MAX_FRAME_LEN];
    let mut f2 = [0u8; LORA_MAX_FRAME_LEN];
    // Fire first beacon at t = 10_000 ms (elapsed 0 s), then second at t = 40_000 ms (elapsed 30 s).
    let out1 = engine
        .poll_scheduled_distress_tx(
            &id,
            10_000,
            6,
            90,
            [1, 0],
            None,
            None,
            "BROKEN LEG",
            &mut f1,
            &mut f2,
            &mut storage,
        )
        .unwrap();
    assert!(out1.is_some());
    let out2 = engine
        .poll_scheduled_distress_tx(
            &id,
            40_000,
            6,
            89,
            [1, 0],
            None,
            None,
            "BROKEN LEG",
            &mut f1,
            &mut f2,
            &mut storage,
        )
        .unwrap();
    assert!(out2.is_some());

    // Simulate power loss & reboot at fresh clock t = 5_000 ms.
    let mut rebooted = OpenSosEngine::boot_from_storage(&mut storage, 5_000, 0x3333_4444).unwrap();
    assert_eq!(rebooted.persisted_state().open_epoch, 2);
    assert_eq!(rebooted.persisted_state().open_id_gen, 0);
    assert!(rebooted.is_distress_active());
    assert!(rebooted.is_leaf_forced());
    assert_eq!(rebooted.persisted_state().incident_id, inc_id);
    assert_eq!(
        rebooted.assumed_region(),
        Some((RegionId::Eu868SubG3, AssumedRegionSource::Gnss))
    );
    assert!(rebooted.persisted_state().secs_since_activation >= 30);

    // Immediate boot-resume beacon MUST fire at reboot timestamp with bumped epoch == 2.
    let resumed = rebooted
        .poll_scheduled_distress_tx(
            &id,
            5_000,
            6,
            85,
            [1, 0],
            None,
            None,
            "BROKEN LEG",
            &mut f1,
            &mut f2,
            &mut storage,
        )
        .unwrap()
        .expect("boot-resume beacon must fire immediately");
    let frame_len = match resumed {
        DistressBuildOutcome::Single { frame1_len: n, .. }
        | DistressBuildOutcome::Pair { frame1_len: n, .. } => n,
    };
    let parsed = parse_open_pre_verify(&f1[..frame_len], LORA_MAX_FRAME_LEN).unwrap();
    assert_eq!(parsed.header.epoch, 2);
    assert_eq!(parsed.incident_id, inc_id);
    assert!(parsed.secs_since_activation >= 30);
    verify_open_signature(&parsed, &f1[..frame_len]).unwrap();

    // Prove region.bin was NEVER modified by incident-scoped assumed_region.
    let mut reg_buf = [0u8; 32];
    let rn = storage.read("region.bin", &mut reg_buf).unwrap();
    assert_eq!(&reg_buf[..rn], b"USER-REGION");

    // Corrupt open_sos.bin -> MUST jump into TRNG disjoint high-bit generation space
    // (>= 0x8000_0000) and align mint_cursor_gen rather than replaying gen 0 or gen 1!
    storage.write(OPEN_SOS_STORAGE_KEY, b"CORRUPT!").unwrap();
    let recovered = OpenSosEngine::boot_from_storage(&mut storage, 100, 0x1234_5678).unwrap();
    let expected_gen = OPEN_CORRUPT_GEN_BASE | (0x1234_5678 & 0x7FFF_FFFF);
    assert_eq!(recovered.persisted_state().open_id_gen, expected_gen);
    assert_eq!(recovered.persisted_state().mint_cursor_gen, expected_gen);
    assert_eq!(recovered.persisted_state().open_epoch, 1);
    assert_eq!(recovered.corrupt_epoch_bumps(), 1);

    // Second corruption with distinct TRNG value -> distinct disjoint generation (never collides with gen 1!).
    storage.write(OPEN_SOS_STORAGE_KEY, b"CORRUPT2").unwrap();
    let recovered2 = OpenSosEngine::boot_from_storage(&mut storage, 200, 0x2222_3333).unwrap();
    let expected_gen2 = OPEN_CORRUPT_GEN_BASE | (0x2222_3333 & 0x7FFF_FFFF);
    assert_eq!(recovered2.persisted_state().open_id_gen, expected_gen2);
    assert_ne!(recovered2.persisted_state().open_id_gen, expected_gen);
    assert_eq!(recovered2.persisted_state().mint_cursor_gen, expected_gen2);
}

#[test]
fn sg9_1_verify_before_record_forged_frame_cannot_poison_dedup_or_ring() {
    let mut relay = OpenSosEngine::new();
    let victim = derive_id(0x22, 0);
    let inc = [0xAA; 8];
    let genuine = build_simple_frame(
        &victim,
        OPEN_KIND_DISTRESS,
        1,
        1,
        6,
        inc,
        0,
        None,
        None,
        "HELP",
    );

    // Forge signature (keep exact same open_pub, epoch=1, seq=1, src_id, body).
    let mut forged = genuine.clone();
    let last = forged.len() - 1;
    forged[last] ^= 0x5A;

    let res_forged = relay.on_rx_open_frame(
        &forged,
        LORA_MAX_FRAME_LEN,
        1_000,
        NodeRole::RouterBackbone,
        &[0x99; 8],
        true,
    );
    assert_eq!(
        res_forged,
        OpenRxOutcome::Dropped(OpenDropReason::InvalidSignature)
    );
    assert_eq!(relay.verify_calls(), 1);
    assert_eq!(relay.pending_relay_count(), 0);

    // Genuine frame arrives 1 hop away (hop_limit = 5 < hop_start = 6) -> MUST succeed!
    let mut genuine_1hop = genuine.clone();
    genuine_1hop[0] = 5;
    let res_genuine = relay.on_rx_open_frame(
        &genuine_1hop,
        LORA_MAX_FRAME_LEN,
        2_000,
        NodeRole::RouterBackbone,
        &[0x99; 8],
        true,
    );
    match res_genuine {
        OpenRxOutcome::Verified {
            kind,
            relay_queued,
            relay_tier,
            ..
        } => {
            assert_eq!(kind, OPEN_KIND_DISTRESS);
            assert!(relay_queued);
            assert_eq!(relay_tier, Some(OpenRelayTier::DistressNewIncident));
        }
        other => panic!("expected Verified after forged attempt, got {other:?}"),
    }
    assert_eq!(relay.verify_calls(), 2);

    // Exact multi-path echo at same/lower hop_limit (5) -> RingDuplicate WITHOUT spending verify_strict.
    let res_echo = relay.on_rx_open_frame(
        &genuine_1hop,
        LORA_MAX_FRAME_LEN,
        2_050,
        NodeRole::RouterBackbone,
        &[0x99; 8],
        true,
    );
    assert_eq!(
        res_echo,
        OpenRxOutcome::Dropped(OpenDropReason::RingDuplicate)
    );
    assert_eq!(relay.verify_calls(), 2);

    // Same immutable payload arriving with strictly HIGHER valid hop_limit (6 <= hop_start=6)
    // -> bypasses seen-ring, caught by read-only distress_dedup WITHOUT spending verify_strict.
    let res_replay = relay.on_rx_open_frame(
        &genuine,
        LORA_MAX_FRAME_LEN,
        2_100,
        NodeRole::RouterBackbone,
        &[0x99; 8],
        true,
    );
    assert_eq!(
        res_replay,
        OpenRxOutcome::Dropped(OpenDropReason::ReplayDuplicate)
    );
    assert_eq!(relay.verify_calls(), 2);
}

#[test]
fn c1_separate_distress_and_text_dedup_tables_resist_text_flood_eviction() {
    let mut relay = OpenSosEngine::new();
    relay.set_non_urgent_pow_floor(0); // Focus purely on dedup isolation

    let victim = derive_id(0x33, 0);
    let sos = build_simple_frame(
        &victim,
        OPEN_KIND_DISTRESS,
        1,
        1,
        5,
        [0xBB; 8],
        0,
        None,
        None,
        "SOS",
    );
    let mut sos_1hop = sos.clone();
    sos_1hop[0] = 4;
    let r = relay.on_rx_open_frame(
        &sos_1hop,
        LORA_MAX_FRAME_LEN,
        1_000,
        NodeRole::RouterBackbone,
        &[0x10; 8],
        true,
    );
    assert!(matches!(r, OpenRxOutcome::Verified { .. }));

    // Flood 40 distinct verified TEXT frames (> OPEN_DEDUP_CAP = 32) across 40 seconds.
    for i in 0u32..40 {
        let sender = derive_id(0x40, i);
        let txt = build_simple_frame(
            &sender,
            OPEN_KIND_TEXT,
            1,
            1,
            3,
            [0u8; 8],
            0,
            None,
            None,
            "CHATTER",
        );
        let rx = relay.on_rx_open_frame(
            &txt,
            LORA_MAX_FRAME_LEN,
            10_000 + u64::from(i) * 1_000,
            NodeRole::RouterBackbone,
            &[0x10; 8],
            true,
        );
        assert!(matches!(rx, OpenRxOutcome::Verified { .. }));
    }

    // Re-send original SOS with higher valid hop_limit (5 <= hop_start=5, bypasses seen_ring)
    // -> MUST STILL be in distress_dedup!
    let rx_again = relay.on_rx_open_frame(
        &sos,
        LORA_MAX_FRAME_LEN,
        60_000,
        NodeRole::RouterBackbone,
        &[0x10; 8],
        true,
    );
    assert_eq!(
        rx_again,
        OpenRxOutcome::Dropped(OpenDropReason::ReplayDuplicate)
    );
}

#[test]
fn verify_rate_limiter_reserves_distress_slots_and_enforces_per_origin_rr() {
    let mut relay = OpenSosEngine::new();
    relay.set_non_urgent_pow_floor(0);

    // Same millisecond t = 10_000: exhaust non-urgent 2/s verify budget with TEXT frames.
    for i in 0u32..2 {
        let id = derive_id(0x50, i);
        let txt = build_simple_frame(&id, OPEN_KIND_TEXT, 1, 1, 3, [0; 8], 0, None, None, "T");
        let r = relay.on_rx_open_frame(
            &txt,
            LORA_MAX_FRAME_LEN,
            10_000,
            NodeRole::RouterBackbone,
            &[1; 8],
            true,
        );
        assert!(matches!(r, OpenRxOutcome::Verified { .. }));
    }
    // 3rd TEXT in same second -> VerifyRateLimited!
    let id3 = derive_id(0x50, 2);
    let txt3 = build_simple_frame(&id3, OPEN_KIND_TEXT, 1, 1, 3, [0; 8], 0, None, None, "T3");
    assert_eq!(
        relay.on_rx_open_frame(
            &txt3,
            LORA_MAX_FRAME_LEN,
            10_000,
            NodeRole::RouterBackbone,
            &[1; 8],
            true
        ),
        OpenRxOutcome::Dropped(OpenDropReason::VerifyRateLimited)
    );

    // In the EXACT SAME millisecond, DISTRESS still gets its reserved 2/s verify slots!
    let victim_a = derive_id(0x51, 0);
    let sos_a = build_simple_frame(
        &victim_a,
        OPEN_KIND_DISTRESS,
        1,
        1,
        6,
        [0x11; 8],
        0,
        None,
        None,
        "A",
    );
    assert!(matches!(
        relay.on_rx_open_frame(
            &sos_a,
            LORA_MAX_FRAME_LEN,
            10_000,
            NodeRole::RouterBackbone,
            &[1; 8],
            true
        ),
        OpenRxOutcome::Verified { .. }
    ));

    // Next second (t = 12_000): single attacker key floods forged DISTRESS frames.
    // Slot 1 spent on attacker -> fails verify_strict; slot 2 MUST reject attacker BEFORE verify_strict
    // so victim B's genuine DISTRESS in the same second succeeds!
    let attacker = derive_id(0x52, 0);
    let mut bad1 = build_simple_frame(
        &attacker,
        OPEN_KIND_DISTRESS,
        1,
        1,
        6,
        [0x22; 8],
        0,
        None,
        None,
        "X1",
    );
    let l1 = bad1.len() - 1;
    bad1[l1] ^= 1;
    let mut bad2 = build_simple_frame(
        &attacker,
        OPEN_KIND_DISTRESS,
        1,
        2,
        6,
        [0x22; 8],
        0,
        None,
        None,
        "X2",
    );
    let l2 = bad2.len() - 1;
    bad2[l2] ^= 1;

    assert_eq!(
        relay.on_rx_open_frame(
            &bad1,
            LORA_MAX_FRAME_LEN,
            12_000,
            NodeRole::RouterBackbone,
            &[1; 8],
            true
        ),
        OpenRxOutcome::Dropped(OpenDropReason::InvalidSignature)
    );
    let calls_before = relay.verify_calls();
    assert_eq!(
        relay.on_rx_open_frame(
            &bad2,
            LORA_MAX_FRAME_LEN,
            12_010,
            NodeRole::RouterBackbone,
            &[1; 8],
            true
        ),
        OpenRxOutcome::Dropped(OpenDropReason::VerifyRateLimited)
    );
    assert_eq!(
        relay.verify_calls(),
        calls_before,
        "2nd flood from same origin must not spend verify_strict"
    );

    let victim_b = derive_id(0x53, 0);
    let sos_b = build_simple_frame(
        &victim_b,
        OPEN_KIND_DISTRESS,
        1,
        1,
        6,
        [0x33; 8],
        0,
        None,
        None,
        "B",
    );
    assert!(matches!(
        relay.on_rx_open_frame(
            &sos_b,
            LORA_MAX_FRAME_LEN,
            12_020,
            NodeRole::RouterBackbone,
            &[1; 8],
            true
        ),
        OpenRxOutcome::Verified { .. }
    ));

    // Next second (t = 14_000): legitimate 2-frame opportunistic pair (DISTRESS + DISTRESS_KEY)
    // from ONE victim in the same second MUST BOTH verify!
    let victim_c = derive_id(0x54, 0);
    let params = OpenFrameParams {
        epoch: 1,
        seq: 1,
        hop_start: 6,
        kind: OPEN_KIND_DISTRESS,
        incident_id: [0x44; 8],
        secs_since_activation: 0,
        batt_pct: 75,
        battery_critical: false,
        triage: [0, 0],
        ext: &[],
        position: Some(OpenPosition {
            lat_e7: 374_220_000,
            lon_e7: -1_220_840_000,
            alt_m: 15,
            acc_m: 8,
            fix_age_s: 2,
            src: POS_SRC_GNSS,
            precision_flags: 0,
        }),
        gps_utc: Some(1_798_000_000),
        challenge_echo: None,
        text: "NEED EVAC LONG MESSAGE THAT SPLITS INTO OPPORTUNISTIC KEY FRAME!!",
        include_dh_key: true,
    };
    let mut f1 = [0u8; LORA_MAX_FRAME_LEN];
    let mut f2 = [0u8; LORA_MAX_FRAME_LEN];
    let DistressBuildOutcome::Pair {
        frame1_len,
        frame2_len,
    } = victim_c
        .build_distress_opportunistic(&params, &mut f1, &mut f2)
        .unwrap()
    else {
        panic!("expected Pair");
    };
    assert!(matches!(
        relay.on_rx_open_frame(
            &f1[..frame1_len],
            LORA_MAX_FRAME_LEN,
            14_000,
            NodeRole::RouterBackbone,
            &[1; 8],
            true
        ),
        OpenRxOutcome::Verified {
            kind: OPEN_KIND_DISTRESS,
            ..
        }
    ));
    assert!(matches!(
        relay.on_rx_open_frame(
            &f2[..frame2_len],
            LORA_MAX_FRAME_LEN,
            14_010,
            NodeRole::RouterBackbone,
            &[1; 8],
            true
        ),
        OpenRxOutcome::Verified {
            kind: OPEN_KIND_DISTRESS_KEY,
            ..
        }
    ));
}

#[test]
fn relay_priority_saturation_all_seven_tiers_cancel_always_carried_and_pow_ranking() {
    let mut relay = OpenSosEngine::new();
    relay.set_non_urgent_pow_floor(0);
    let our_id = [0x77; 8];

    // 1. Prime an incident for victim V so we can generate New, ChangedFix, ChallengeEcho, KeepAlive, Cancel.
    let v = derive_id(0x61, 0);
    let inc_v = [0x91; 8];
    let pos1 = OpenPosition {
        lat_e7: 400_000_000,
        lon_e7: -1_050_000_000,
        alt_m: 1600,
        acc_m: 20,
        fix_age_s: 1,
        src: POS_SRC_GNSS,
        precision_flags: 0,
    };
    let pos2 = OpenPosition {
        lat_e7: 400_005_000,
        lon_e7: -1_050_000_000,
        alt_m: 1600,
        acc_m: 5,
        fix_age_s: 1,
        src: POS_SRC_GNSS,
        precision_flags: 0,
    };

    // Prime first 2 frames of incident V and drain them so V moves past "first frames".
    let f_p1 = build_simple_frame(
        &v,
        OPEN_KIND_DISTRESS,
        1,
        1,
        6,
        inc_v,
        0,
        Some(pos1),
        None,
        "P1",
    );
    let f_p2 = build_simple_frame(
        &v,
        OPEN_KIND_DISTRESS,
        1,
        2,
        6,
        inc_v,
        30,
        Some(pos1),
        None,
        "P2",
    );
    assert!(matches!(
        relay.on_rx_open_frame(
            &f_p1,
            LORA_MAX_FRAME_LEN,
            1_000,
            NodeRole::RouterBackbone,
            &our_id,
            true
        ),
        OpenRxOutcome::Verified {
            relay_tier: Some(OpenRelayTier::DistressNewIncident),
            ..
        }
    ));
    assert!(matches!(
        relay.on_rx_open_frame(
            &f_p2,
            LORA_MAX_FRAME_LEN,
            31_000,
            NodeRole::RouterBackbone,
            &our_id,
            true
        ),
        OpenRxOutcome::Verified {
            relay_tier: Some(OpenRelayTier::DistressNewIncident),
            ..
        }
    ));
    assert!(relay.pop_next_relay().is_some());
    assert!(relay.pop_next_relay().is_some());

    // Verify first DISTRESS_KEY rides at ChangedFixOrFirstKey, while repeat < 270 s is thinned.
    let k1 = build_simple_frame(
        &v,
        OPEN_KIND_DISTRESS_KEY,
        1,
        3,
        6,
        inc_v,
        60,
        None,
        None,
        "",
    );
    let k2 = build_simple_frame(
        &v,
        OPEN_KIND_DISTRESS_KEY,
        1,
        4,
        6,
        inc_v,
        90,
        None,
        None,
        "",
    );
    assert!(matches!(
        relay.on_rx_open_frame(
            &k1,
            LORA_MAX_FRAME_LEN,
            61_000,
            NodeRole::RouterBackbone,
            &our_id,
            true
        ),
        OpenRxOutcome::Verified {
            relay_tier: Some(OpenRelayTier::DistressChangedFixOrFirstKey),
            ..
        }
    ));
    assert!(matches!(
        relay.on_rx_open_frame(
            &k2,
            LORA_MAX_FRAME_LEN,
            91_000,
            NodeRole::RouterBackbone,
            &our_id,
            true
        ),
        OpenRxOutcome::Verified {
            relay_queued: false,
            ..
        }
    ));
    assert!(relay.pop_next_relay().is_some());

    // Now enqueue ALL 7 tiers (plus two TEXT frames with distinct PoW bits) into the 8-slot queue
    // in REVERSE priority order, verifying strict priority pop order!
    let low_pow_id = derive_id(0x62, 0);
    let high_pow_id = find_id_with_pow(0x63, low_pow_id.pow_bits().saturating_add(4));
    let urg_id = derive_id(0x64, 0);
    let new_v = derive_id(0x65, 0);

    let t_low = build_simple_frame(
        &low_pow_id,
        OPEN_KIND_TEXT,
        1,
        1,
        3,
        [0; 8],
        0,
        None,
        None,
        "LOW",
    );
    let t_high = build_simple_frame(
        &high_pow_id,
        OPEN_KIND_TEXT,
        1,
        1,
        3,
        [0; 8],
        0,
        None,
        None,
        "HIGH",
    );
    let f_urg = build_simple_frame(
        &urg_id,
        OPEN_KIND_URGENT,
        1,
        1,
        3,
        [0; 8],
        0,
        None,
        None,
        "URG",
    );
    // Unchanged keep-alive from V after >= 270 s thinning floor:
    let t_ka = 91_000 + DISTRESS_KEEPALIVE_THIN_MS + 5_000;
    let f_ka = build_simple_frame(
        &v,
        OPEN_KIND_DISTRESS,
        1,
        5,
        6,
        inc_v,
        400,
        Some(pos1),
        None,
        "KA",
    );
    // Challenge echo from V:
    let f_echo = build_simple_frame(
        &v,
        OPEN_KIND_DISTRESS,
        1,
        6,
        6,
        inc_v,
        405,
        Some(pos1),
        Some(0x1234_5678),
        "ECHO",
    );
    // Changed fix from V:
    let f_fix = build_simple_frame(
        &v,
        OPEN_KIND_DISTRESS,
        1,
        7,
        6,
        inc_v,
        410,
        Some(pos2),
        None,
        "FIX",
    );
    // Brand-new incident from new_v:
    let f_new = build_simple_frame(
        &new_v,
        OPEN_KIND_DISTRESS,
        1,
        1,
        6,
        [0x92; 8],
        0,
        Some(pos1),
        None,
        "NEW",
    );
    // DISTRESS_CANCEL from V (even after V's origin bucket is exhausted!):
    let f_cancel = build_simple_frame(
        &v,
        OPEN_KIND_DISTRESS_CANCEL,
        1,
        8,
        6,
        inc_v,
        420,
        None,
        None,
        "SAFE",
    );

    assert!(matches!(
        relay.on_rx_open_frame(
            &t_low,
            LORA_MAX_FRAME_LEN,
            t_ka,
            NodeRole::RouterBackbone,
            &our_id,
            true
        ),
        OpenRxOutcome::Verified {
            relay_tier: Some(OpenRelayTier::Text),
            ..
        }
    ));
    assert!(matches!(
        relay.on_rx_open_frame(
            &t_high,
            LORA_MAX_FRAME_LEN,
            t_ka + 2_000,
            NodeRole::RouterBackbone,
            &our_id,
            true
        ),
        OpenRxOutcome::Verified {
            relay_tier: Some(OpenRelayTier::Text),
            ..
        }
    ));
    assert!(matches!(
        relay.on_rx_open_frame(
            &f_urg,
            LORA_MAX_FRAME_LEN,
            t_ka + 4_000,
            NodeRole::RouterBackbone,
            &our_id,
            true
        ),
        OpenRxOutcome::Verified {
            relay_tier: Some(OpenRelayTier::UrgentOrInterrogate),
            ..
        }
    ));
    assert!(matches!(
        relay.on_rx_open_frame(
            &f_ka,
            LORA_MAX_FRAME_LEN,
            t_ka + 6_000,
            NodeRole::RouterBackbone,
            &our_id,
            true
        ),
        OpenRxOutcome::Verified {
            relay_tier: Some(OpenRelayTier::DistressKeepAlive),
            ..
        }
    ));
    assert!(matches!(
        relay.on_rx_open_frame(
            &f_echo,
            LORA_MAX_FRAME_LEN,
            t_ka + 8_000,
            NodeRole::RouterBackbone,
            &our_id,
            true
        ),
        OpenRxOutcome::Verified {
            relay_tier: Some(OpenRelayTier::DistressChallengeEcho),
            ..
        }
    ));
    assert!(matches!(
        relay.on_rx_open_frame(
            &f_fix,
            LORA_MAX_FRAME_LEN,
            t_ka + 10_000,
            NodeRole::RouterBackbone,
            &our_id,
            true
        ),
        OpenRxOutcome::Verified {
            relay_tier: Some(OpenRelayTier::DistressChangedFixOrFirstKey),
            ..
        }
    ));
    assert!(matches!(
        relay.on_rx_open_frame(
            &f_new,
            LORA_MAX_FRAME_LEN,
            t_ka + 12_000,
            NodeRole::RouterBackbone,
            &our_id,
            true
        ),
        OpenRxOutcome::Verified {
            relay_tier: Some(OpenRelayTier::DistressNewIncident),
            ..
        }
    ));
    // V has now used 6+ DISTRESS tokens, yet DISTRESS_CANCEL MUST still be carried!
    assert!(matches!(
        relay.on_rx_open_frame(
            &f_cancel,
            LORA_MAX_FRAME_LEN,
            t_ka + 14_000,
            NodeRole::RouterBackbone,
            &our_id,
            true
        ),
        OpenRxOutcome::Verified {
            relay_tier: Some(OpenRelayTier::DistressCancel),
            ..
        }
    ));
    assert_eq!(relay.pending_relay_count(), 8);

    // Pop all 8 and verify exact tier + PoW order AND verify relay header mutation preserves Ed25519 sig!
    let expected_tiers = [
        OpenRelayTier::DistressCancel,
        OpenRelayTier::DistressNewIncident,
        OpenRelayTier::DistressChangedFixOrFirstKey,
        OpenRelayTier::DistressChallengeEcho,
        OpenRelayTier::DistressKeepAlive,
        OpenRelayTier::UrgentOrInterrogate,
        OpenRelayTier::Text,
        OpenRelayTier::Text,
    ];
    let mut popped = Vec::new();
    for expected in expected_tiers {
        let item = relay.pop_next_relay().expect("expected queued item");
        assert_eq!(item.tier(), expected);
        let bytes = item.frame_bytes();
        let parsed = parse_open_pre_verify(bytes, LORA_MAX_FRAME_LEN).unwrap();
        verify_open_signature(&parsed, bytes)
            .expect("relayed frame must remain cryptographically valid");
        assert_eq!(parsed.header.relay_id, node_handle(&our_id));
        popped.push((expected, parsed.text.to_string(), bytes.to_vec()));
    }
    assert!(relay.pop_next_relay().is_none());
    // Higher-PoW TEXT ("HIGH") MUST pop ahead of lower-PoW TEXT ("LOW")!
    assert_eq!(popped[6].1, "HIGH");
    assert_eq!(popped[7].1, "LOW");
    // Verify immutable tail frame[6..] of relayed CANCEL matches original byte-for-byte.
    assert_eq!(
        &popped[0].2[MUTABLE_PREFIX_LEN..],
        &f_cancel[MUTABLE_PREFIX_LEN..]
    );
    assert_eq!(popped[0].2[0], 5); // hop_limit decremented 6 -> 5

    // Verify keep-alive newest-first superseding within an origin (Departure C6):
    let ka_old = build_simple_frame(
        &v,
        OPEN_KIND_DISTRESS,
        1,
        20,
        6,
        inc_v,
        1_000,
        Some(pos2),
        None,
        "KA_OLD",
    );
    let ka_new = build_simple_frame(
        &v,
        OPEN_KIND_DISTRESS,
        1,
        21,
        6,
        inc_v,
        1_300,
        Some(pos2),
        None,
        "KA_NEW",
    );
    let t_s1 = t_ka + 600_000;
    let t_s2 = t_s1 + DISTRESS_KEEPALIVE_THIN_MS + 10_000;
    assert!(matches!(
        relay.on_rx_open_frame(
            &ka_old,
            LORA_MAX_FRAME_LEN,
            t_s1,
            NodeRole::RouterBackbone,
            &our_id,
            true
        ),
        OpenRxOutcome::Verified {
            relay_tier: Some(OpenRelayTier::DistressKeepAlive),
            ..
        }
    ));
    assert!(matches!(
        relay.on_rx_open_frame(
            &ka_new,
            LORA_MAX_FRAME_LEN,
            t_s2,
            NodeRole::RouterBackbone,
            &our_id,
            true
        ),
        OpenRxOutcome::Verified {
            relay_tier: Some(OpenRelayTier::DistressKeepAlive),
            ..
        }
    ));
    // Newer keep-alive superseded the older one in place (1 slot, newest text).
    assert_eq!(relay.pending_relay_count(), 1);
    let item = relay.pop_next_relay().unwrap();
    let p = parse_open_pre_verify(item.frame_bytes(), LORA_MAX_FRAME_LEN).unwrap();
    assert_eq!(p.text, "KA_NEW");
}

#[test]
fn sg9_7_hard_no_external_silence_and_leaf_forcing_during_active_distress() {
    let mut storage = MemSecureStorage::new();
    let mut node = OpenSosEngine::boot_from_storage(&mut storage, 0, 0x5555_6666).unwrap();
    let id = derive_id(0x71, 0);
    let inc = [0xC1; 8];
    node.activate_incident(inc, false, 0, &mut storage).unwrap();

    // Active incident forces LEAF: inbound verified frames from others MUST NOT be queued for relay.
    let other = derive_id(0x72, 0);
    let other_cancel = build_simple_frame(
        &other,
        OPEN_KIND_DISTRESS_CANCEL,
        1,
        1,
        6,
        inc,
        10,
        None,
        None,
        "STOP",
    );
    let rx = node.on_rx_open_frame(
        &other_cancel,
        LORA_MAX_FRAME_LEN,
        1_000,
        NodeRole::RouterBackbone,
        &[0xAA; 8],
        true,
    );
    assert!(matches!(
        rx,
        OpenRxOutcome::Verified {
            relay_queued: false,
            ..
        }
    ));
    assert_eq!(node.pending_relay_count(), 0);
    assert!(
        node.is_distress_active(),
        "external CANCEL must NEVER silence our active DISTRESS"
    );

    // Verify exact activation burst schedule (0, 30, 60, 120, 180 s) then steady 300 s (480, 780 s).
    let expected_times_ms = [0u64, 30_000, 60_000, 120_000, 180_000, 480_000, 780_000];
    let mut f1 = [0u8; LORA_MAX_FRAME_LEN];
    let mut f2 = [0u8; LORA_MAX_FRAME_LEN];
    for &t in &expected_times_ms {
        if t > 0 {
            // 1 ms before due -> must NOT fire yet.
            assert!(node
                .poll_scheduled_distress_tx(
                    &id,
                    t - 1,
                    6,
                    80,
                    [0, 0],
                    None,
                    None,
                    "SOS",
                    &mut f1,
                    &mut f2,
                    &mut storage
                )
                .unwrap()
                .is_none());
        }
        assert!(
            node.poll_scheduled_distress_tx(
                &id,
                t,
                6,
                80,
                [0, 0],
                None,
                None,
                "SOS",
                &mut f1,
                &mut f2,
                &mut storage
            )
            .unwrap()
            .is_some(),
            "expected DISTRESS beacon at {t} ms"
        );
    }

    // Deliberate local user cancel: clears active + emits 3 signed DISTRESS_CANCEL frames spaced 60 s apart.
    assert!(node.cancel_incident(800_000, &mut storage).unwrap());
    assert!(!node.is_distress_active());
    assert!(!node.is_leaf_forced());
    assert!(node.assumed_region().is_none());

    let mut out = [0u8; LORA_MAX_FRAME_LEN];
    for i in 0u64..3 {
        let t = 800_000 + i * 60_000;
        let n = node
            .poll_cancel_tx(&id, t, 6, 80, "SAFE", &mut out)
            .unwrap()
            .expect("expected DISTRESS_CANCEL repeat");
        let parsed = parse_open_pre_verify(&out[..n], LORA_MAX_FRAME_LEN).unwrap();
        assert_eq!(parsed.kind, OPEN_KIND_DISTRESS_CANCEL);
        assert_eq!(parsed.incident_id, inc);
        verify_open_signature(&parsed, &out[..n]).unwrap();
    }
    assert!(node
        .poll_cancel_tx(&id, 1_000_000, 6, 80, "SAFE", &mut out)
        .unwrap()
        .is_none());
}

#[test]
fn sg9_3_interrogation_answer_caps_and_30s_beacon_fold() {
    let mut storage = MemSecureStorage::new();
    let mut victim_node = OpenSosEngine::boot_from_storage(&mut storage, 0, 0x7777_8888).unwrap();
    victim_node.set_non_urgent_pow_floor(0);
    let victim_id = derive_id(0x81, 0);
    let inc = [0xE1; 8];
    victim_node
        .activate_incident(inc, false, 0, &mut storage)
        .unwrap();

    // Advance into steady 300 s cadence: fire burst at 0, 30, 60, 120, 180 s -> next beacon due at 480_000 ms.
    let mut f1 = [0u8; LORA_MAX_FRAME_LEN];
    let mut f2 = [0u8; LORA_MAX_FRAME_LEN];
    for t in [0u64, 30_000, 60_000, 120_000, 180_000] {
        victim_node
            .poll_scheduled_distress_tx(
                &victim_id,
                t,
                6,
                70,
                [0, 0],
                None,
                None,
                "SOS",
                &mut f1,
                &mut f2,
                &mut storage,
            )
            .unwrap()
            .unwrap();
    }

    // 1. Wrong incident_id -> InterrogateAction::None.
    let sar1 = derive_id(0x82, 0);
    let wrong_q = build_simple_frame(
        &sar1,
        OPEN_KIND_INTERROGATE,
        1,
        1,
        3,
        [0x99; 8],
        0,
        None,
        Some(0x1111),
        "PING",
    );
    assert!(matches!(
        victim_node.on_rx_open_frame(
            &wrong_q,
            LORA_MAX_FRAME_LEN,
            200_000,
            NodeRole::Client,
            &[0xAA; 8],
            true
        ),
        OpenRxOutcome::Verified {
            interrogate_action: InterrogateAction::None,
            ..
        }
    ));

    // 2. Valid INTERROGATE > 30 s before next beacon -> EmitImmediateAnswer.
    let q1 = build_simple_frame(
        &sar1,
        OPEN_KIND_INTERROGATE,
        1,
        2,
        3,
        inc,
        0,
        None,
        Some(0xCAFE_BABE),
        "PING1",
    );
    assert!(matches!(
        victim_node.on_rx_open_frame(
            &q1,
            LORA_MAX_FRAME_LEN,
            200_000,
            NodeRole::Client,
            &[0xAA; 8],
            true
        ),
        OpenRxOutcome::Verified {
            interrogate_action: InterrogateAction::EmitImmediateAnswer { nonce: 0xCAFE_BABE },
            ..
        }
    ));
    let ans = victim_node
        .build_interrogate_answer(
            &victim_id,
            200_050,
            6,
            70,
            [0, 0],
            None,
            None,
            0xCAFE_BABE,
            "ALIVE",
            &mut f1,
            &mut f2,
        )
        .unwrap();
    let n = match ans {
        DistressBuildOutcome::Single { frame1_len: n, .. }
        | DistressBuildOutcome::Pair { frame1_len: n, .. } => n,
    };
    let parsed_ans = parse_open_pre_verify(&f1[..n], LORA_MAX_FRAME_LEN).unwrap();
    assert_eq!(parsed_ans.challenge_echo, Some(0xCAFE_BABE));
    verify_open_signature(&parsed_ans, &f1[..n]).unwrap();

    // 3. Global 1/min cap blocks a different requester 30 s later.
    let sar2 = derive_id(0x83, 0);
    let q2 = build_simple_frame(
        &sar2,
        OPEN_KIND_INTERROGATE,
        1,
        1,
        3,
        inc,
        0,
        None,
        Some(0x2222),
        "PING2",
    );
    assert!(matches!(
        victim_node.on_rx_open_frame(
            &q2,
            LORA_MAX_FRAME_LEN,
            230_000,
            NodeRole::Client,
            &[0xAA; 8],
            true
        ),
        OpenRxOutcome::Verified {
            interrogate_action: InterrogateAction::None,
            ..
        }
    ));

    // 4. Per-requester 1/5min cap blocks sar1 70 s later, while sar2 succeeds 70 s later!
    let q1_early = build_simple_frame(
        &sar1,
        OPEN_KIND_INTERROGATE,
        1,
        3,
        3,
        inc,
        0,
        None,
        Some(0x3333),
        "PING1B",
    );
    assert!(matches!(
        victim_node.on_rx_open_frame(
            &q1_early,
            LORA_MAX_FRAME_LEN,
            270_000,
            NodeRole::Client,
            &[0xAA; 8],
            true
        ),
        OpenRxOutcome::Verified {
            interrogate_action: InterrogateAction::None,
            ..
        }
    ));
    let q2_ok = build_simple_frame(
        &sar2,
        OPEN_KIND_INTERROGATE,
        1,
        2,
        3,
        inc,
        0,
        None,
        Some(0x4444),
        "PING2B",
    );
    assert!(matches!(
        victim_node.on_rx_open_frame(
            &q2_ok,
            LORA_MAX_FRAME_LEN,
            270_000,
            NodeRole::Client,
            &[0xAA; 8],
            true
        ),
        OpenRxOutcome::Verified {
            interrogate_action: InterrogateAction::EmitImmediateAnswer { nonce: 0x4444 },
            ..
        }
    ));

    // 5. Budget-denied (`local_tx_interrogate_budget_ok = false`) returns None.
    let sar3 = derive_id(0x84, 0);
    let q3 = build_simple_frame(
        &sar3,
        OPEN_KIND_INTERROGATE,
        1,
        1,
        3,
        inc,
        0,
        None,
        Some(0x5555),
        "PING3",
    );
    assert!(matches!(
        victim_node.on_rx_open_frame(
            &q3,
            LORA_MAX_FRAME_LEN,
            340_000,
            NodeRole::Client,
            &[0xAA; 8],
            false
        ),
        OpenRxOutcome::Verified {
            interrogate_action: InterrogateAction::None,
            ..
        }
    ));

    // 6. Within 30 s of next scheduled beacon (due 480_000 ms; arrives at 460_000 ms):
    //    folds challenge_echo into the scheduled beacon!
    let q_fold = build_simple_frame(
        &sar3,
        OPEN_KIND_INTERROGATE,
        1,
        2,
        3,
        inc,
        0,
        None,
        Some(0xF01D_0001),
        "FOLD",
    );
    assert!(matches!(
        victim_node.on_rx_open_frame(
            &q_fold,
            LORA_MAX_FRAME_LEN,
            460_000,
            NodeRole::Client,
            &[0xAA; 8],
            true
        ),
        OpenRxOutcome::Verified {
            interrogate_action: InterrogateAction::FoldedIntoScheduledBeacon { nonce: 0xF01D_0001 },
            ..
        }
    ));
    let folded_out = victim_node
        .poll_scheduled_distress_tx(
            &victim_id,
            480_000,
            6,
            68,
            [0, 0],
            None,
            None,
            "SOS",
            &mut f1,
            &mut f2,
            &mut storage,
        )
        .unwrap()
        .expect("scheduled beacon must fire at 480 s");
    let fn_len = match folded_out {
        DistressBuildOutcome::Single { frame1_len: n, .. }
        | DistressBuildOutcome::Pair { frame1_len: n, .. } => n,
    };
    let parsed_folded = parse_open_pre_verify(&f1[..fn_len], LORA_MAX_FRAME_LEN).unwrap();
    assert_eq!(parsed_folded.challenge_echo, Some(0xF01D_0001));
    verify_open_signature(&parsed_folded, &f1[..fn_len]).unwrap();

    // 7. Rolling 6/hour cap: already answered 2 times (200k, 270k). Answer 4 more distinct requesters
    //    spaced 65 s apart (total 6 in hour), then 7th MUST be dropped!
    for idx in 0u8..4 {
        let sar = derive_id(0x90 + idx, 0);
        let t = 520_000 + u64::from(idx) * 65_000;
        let q = build_simple_frame(
            &sar,
            OPEN_KIND_INTERROGATE,
            1,
            1,
            3,
            inc,
            0,
            None,
            Some(0x7000 + u32::from(idx)),
            "Q",
        );
        assert!(matches!(
            victim_node.on_rx_open_frame(
                &q,
                LORA_MAX_FRAME_LEN,
                t,
                NodeRole::Client,
                &[0xAA; 8],
                true
            ),
            OpenRxOutcome::Verified {
                interrogate_action: InterrogateAction::EmitImmediateAnswer { .. },
                ..
            }
        ));
    }
    // Advance the scheduled 780 s beacon so next_beacon_due_ms is 1,080 s (> 30 s away at 850 s).
    assert!(victim_node
        .poll_scheduled_distress_tx(
            &victim_id,
            780_000,
            6,
            66,
            [0, 0],
            None,
            None,
            "SOS",
            &mut f1,
            &mut f2,
            &mut storage,
        )
        .unwrap()
        .is_some());
    let sar_7th = derive_id(0x99, 0);
    let q7 = build_simple_frame(
        &sar_7th,
        OPEN_KIND_INTERROGATE,
        1,
        1,
        3,
        inc,
        0,
        None,
        Some(0x7777),
        "Q7",
    );
    assert!(matches!(
        victim_node.on_rx_open_frame(
            &q7,
            LORA_MAX_FRAME_LEN,
            850_000,
            NodeRole::Client,
            &[0xAA; 8],
            true
        ),
        OpenRxOutcome::Verified {
            interrogate_action: InterrogateAction::None,
            ..
        }
    ));
}

#[test]
fn a11_post_sos_dm_window_rotation_lock_and_airtime_shares() {
    let mut storage = MemSecureStorage::new();
    let mut engine = OpenSosEngine::boot_from_storage(&mut storage, 0, 0x9999_AAAA).unwrap();
    let inc = [0xF1; 8];
    engine
        .activate_incident(inc, false, 10_000, &mut storage)
        .unwrap();

    // Mid-incident: rotation strictly blocked.
    assert!(!engine.can_rotate_identity());
    assert!(!engine.promote_minted_generation(42, &mut storage).unwrap());
    engine.checkpoint_mint_cursor(123, &mut storage).unwrap();
    assert_eq!(engine.persisted_state().mint_cursor_gen, 123);
    assert_eq!(engine.persisted_state().open_id_gen, 0);

    // Post-SOS DM window: admits first responder only, protects it while open, closes on establishment!
    let r1 = [0x01; 8];
    let r2 = [0x02; 8];
    assert!(engine.dm_window().is_open(10_000));
    assert!(engine.dm_window_mut().try_admit_handshake(r1, 20_000));
    assert_eq!(engine.dm_window().protected_responder_id(20_000), Some(r1));
    assert!(!engine.dm_window_mut().try_admit_handshake(r2, 20_001));
    assert!(engine.dm_window_mut().on_dm_established(r1, 20_001));
    assert!(!engine.dm_window().is_open(20_002));
    // Responder keystore protection MUST stay active across the established rescue DM!
    assert_eq!(engine.dm_window().protected_responder_id(20_002), Some(r1));
    // Repeat Msg1 even from r1 is rejected once established (Departure A11)!
    assert!(!engine.dm_window_mut().try_admit_handshake(r1, 20_003));
    engine.dm_window_mut().release_protection();
    assert_eq!(engine.dm_window().protected_responder_id(20_004), None);

    // Separate expiry check on fresh incident: expires cleanly after 30 min.
    engine.cancel_incident(30_000, &mut storage).unwrap();
    // 72 h lock remains active after cancel until ticked down or resolved!
    assert!(!engine.can_rotate_identity());
    engine.tick_rotation_lock(OPEN_ROTATION_LOCK_SECS - 1);
    assert!(!engine.can_rotate_identity());
    engine.tick_rotation_lock(1);
    assert!(engine.can_rotate_identity());
    assert!(engine.promote_minted_generation(42, &mut storage).unwrap());
    assert_eq!(engine.persisted_state().open_id_gen, 42);
    assert_eq!(engine.persisted_state().open_epoch, 1);

    // Also test explicit resolve_post_incident_lock and 30 min DM window timeout.
    engine
        .activate_incident([0xF2; 8], false, 100_000, &mut storage)
        .unwrap();
    assert!(engine.dm_window().is_open(100_000 + POST_SOS_DM_WINDOW_MS));
    assert!(!engine
        .dm_window()
        .is_open(100_000 + POST_SOS_DM_WINDOW_MS + 1));
    assert!(!engine
        .dm_window_mut()
        .try_admit_handshake(r2, 100_000 + POST_SOS_DM_WINDOW_MS + 1));
    engine.cancel_incident(200_000, &mut storage).unwrap();
    assert!(!engine.can_rotate_identity());
    engine.resolve_post_incident_lock(&mut storage).unwrap();
    assert!(engine.can_rotate_identity());

    // Airtime budget share helpers (RFC-0004 §3.2: 10% DISTRESS relay, 20% INTERROGATE answer).
    assert!(distress_relay_budget_allows(0, 3_600, 36_000));
    assert!(!distress_relay_budget_allows(3_600, 1, 36_000));
    assert!(interrogate_answer_budget_allows(0, 7_200, 36_000));
    assert!(!interrogate_answer_budget_allows(7_200, 1, 36_000));

    // Alarm trigger guard: ONLY real DISTRESS fires a loud alarm (standalone DISTRESS_KEY and
    // DISTRESS_TEST drills must never trigger an alarm).
    assert!(triggers_distress_alarm(OPEN_KIND_DISTRESS));
    assert!(!triggers_distress_alarm(OPEN_KIND_DISTRESS_KEY));
    assert!(!triggers_distress_alarm(OPEN_KIND_DISTRESS_TEST));
    assert!(!triggers_distress_alarm(OPEN_KIND_DISTRESS_CANCEL));
    assert!(!triggers_distress_alarm(OPEN_KIND_TEXT));
    assert!(!triggers_distress_alarm(OPEN_KIND_URGENT));
    assert!(!triggers_distress_alarm(OPEN_KIND_INTERROGATE));
}

#[test]
fn pr2_m1_distress_cancel_flood_cannot_evict_victim_distress_or_exceed_cancel_cap() {
    let mut relay = OpenSosEngine::new();
    let our_id = [0x88; 8];

    // Enqueue 6 genuine victims' new DISTRESS frames into the 8-slot queue.
    for i in 0u8..6 {
        let v = derive_id(0x10 + i, 0);
        let f = build_simple_frame(
            &v,
            OPEN_KIND_DISTRESS,
            1,
            1,
            6,
            [0xA0 + i; 8],
            0,
            None,
            None,
            "VICTIM",
        );
        let r = relay.on_rx_open_frame(
            &f,
            LORA_MAX_FRAME_LEN,
            1_000 + u64::from(i) * 1_000,
            NodeRole::RouterBackbone,
            &our_id,
            true,
        );
        assert!(matches!(
            r,
            OpenRxOutcome::Verified {
                relay_queued: true,
                relay_tier: Some(OpenRelayTier::DistressNewIncident),
                ..
            }
        ));
    }
    assert_eq!(relay.pending_relay_count(), 6);

    // 1. Single attacker key floods 5 self-signed cancels for same incident:
    //    - First 3 pass cancel bucket (superseding in-place in 1 slot!).
    //    - 4th+5th are rejected by dedicated cancel origin bucket (burst=3).
    let att0 = derive_id(0xB0, 0);
    for seq in 1u32..=5 {
        let c = build_simple_frame(
            &att0,
            OPEN_KIND_DISTRESS_CANCEL,
            1,
            seq,
            6,
            [0xFE; 8],
            10,
            None,
            None,
            "SPAM_C",
        );
        let r = relay.on_rx_open_frame(
            &c,
            LORA_MAX_FRAME_LEN,
            20_000 + u64::from(seq) * 1_000,
            NodeRole::RouterBackbone,
            &our_id,
            true,
        );
        if seq <= 3 {
            assert!(matches!(
                r,
                OpenRxOutcome::Verified {
                    relay_queued: true,
                    relay_tier: Some(OpenRelayTier::DistressCancel),
                    ..
                }
            ));
        } else {
            assert!(matches!(
                r,
                OpenRxOutcome::Verified {
                    relay_queued: false,
                    ..
                }
            ));
        }
    }
    // In-place supersede kept att0's cancels in a single slot (6 victims + 1 cancel = 7)!
    assert_eq!(relay.pending_relay_count(), 7);

    // 2. Multi-key Sybil cancel flood (5 distinct attacker keys) CANNOT exceed
    //    MAX_QUEUED_DISTRESS_CANCELS (2) slots and CANNOT evict any of the 6 victim DISTRESS slots!
    for k in 1u8..=5 {
        let sybil = derive_id(0xB0 + k, 0);
        let c = build_simple_frame(
            &sybil,
            OPEN_KIND_DISTRESS_CANCEL,
            1,
            1,
            6,
            [0xE0 + k; 8],
            10,
            None,
            None,
            "SYBIL_C",
        );
        let _ = relay.on_rx_open_frame(
            &c,
            LORA_MAX_FRAME_LEN,
            40_000 + u64::from(k) * 1_000,
            NodeRole::RouterBackbone,
            &our_id,
            true,
        );
    }

    let mut cancel_popped = 0usize;
    let mut victim_popped = 0usize;
    while let Some(item) = relay.pop_next_relay() {
        match item.tier() {
            OpenRelayTier::DistressCancel => cancel_popped += 1,
            OpenRelayTier::DistressNewIncident => victim_popped += 1,
            other => panic!("unexpected tier {other:?}"),
        }
    }
    assert_eq!(cancel_popped, MAX_QUEUED_DISTRESS_CANCELS);
    assert_eq!(
        victim_popped, 6,
        "all 6 genuine victim DISTRESS frames must survive multi-key Tier 0 cancel flood"
    );
}

#[test]
fn pr2_m2_post_sos_dm_window_retry_timeout_and_established_protection() {
    let mut storage = MemSecureStorage::new();
    let mut engine = OpenSosEngine::boot_from_storage(&mut storage, 0, 0x1010_2020).unwrap();
    engine
        .activate_incident([0xD2; 8], false, 10_000, &mut storage)
        .unwrap();

    let spoofer = [0xEE; 8];
    let sar = [0x5A; 8];

    // Spoofer sends a single Msg1 -> admitted temporarily, blocking SAR during TTL.
    assert!(engine.dm_window_mut().try_admit_handshake(spoofer, 10_000));
    assert!(!engine.dm_window_mut().try_admit_handshake(sar, 50_000));

    // Spoofer resending Msg1 at +119 s MUST NOT slide `pending_since_ms` forward!
    assert!(engine
        .dm_window_mut()
        .try_admit_handshake(spoofer, 10_000 + POST_SOS_PENDING_HS_TTL_MS - 1_000));

    // After uncompleted pending handshake TTL (120 s from FIRST admission), SAR takes over cleanly!
    let t_after_ttl = 10_000 + POST_SOS_PENDING_HS_TTL_MS;
    assert!(engine.dm_window_mut().try_admit_handshake(sar, t_after_ttl));
    assert_eq!(
        engine
            .dm_window()
            .protected_responder_id(t_after_ttl + 1_000),
        Some(sar)
    );

    // Lost Msg2 on LoRa: SAR retries Msg1 idempotently -> MUST be accepted!
    assert!(engine
        .dm_window_mut()
        .try_admit_handshake(sar, t_after_ttl + 5_000));

    // Explicit handshake failure helper releases immediately if SAR fails before completion.
    engine.dm_window_mut().on_handshake_failed(sar);
    assert_eq!(
        engine
            .dm_window()
            .protected_responder_id(t_after_ttl + 6_000),
        None
    );

    // Re-admit SAR and establish rescue DM -> window closes to new Msg1, protection STAYS active!
    assert!(engine
        .dm_window_mut()
        .try_admit_handshake(sar, t_after_ttl + 10_000));
    assert!(engine
        .dm_window_mut()
        .on_dm_established(sar, t_after_ttl + 12_000));
    assert!(!engine.dm_window().is_open(t_after_ttl + 12_001));
    assert!(!engine
        .dm_window_mut()
        .try_admit_handshake(sar, t_after_ttl + 12_002));
    assert_eq!(
        engine
            .dm_window()
            .protected_responder_id(t_after_ttl + 12_002),
        Some(sar)
    );
    // Subsequent DISTRESS TX extends rescue responder protection without re-opening Msg1 window.
    engine.dm_window_mut().on_distress_tx(t_after_ttl + 300_000);
    assert!(!engine.dm_window().is_open(t_after_ttl + 300_001));
    assert_eq!(
        engine
            .dm_window()
            .protected_responder_id(t_after_ttl + 300_000 + POST_SOS_DM_WINDOW_MS),
        Some(sar)
    );
}

#[test]
fn pr2_m4_thinned_keepalives_never_burn_victim_origin_tokens() {
    let mut relay = OpenSosEngine::new();
    let our_id = [0x77; 8];
    let victim = derive_id(0xC5, 0);
    let inc = [0xC5; 8];
    let pos1 = OpenPosition {
        lat_e7: 377_000_000,
        lon_e7: -1_224_000_000,
        alt_m: 100,
        acc_m: 30,
        fix_age_s: 2,
        src: POS_SRC_GNSS,
        precision_flags: 0,
    };
    let pos2 = OpenPosition {
        lat_e7: 377_010_000,
        lon_e7: -1_224_000_000,
        alt_m: 100,
        acc_m: 5,
        fix_age_s: 1,
        src: POS_SRC_GNSS,
        precision_flags: 0,
    };

    // Prime 2 initial frames (2 tokens consumed out of burst=6 -> 4 tokens left).
    for seq in 1u32..=2 {
        let f = build_simple_frame(
            &victim,
            OPEN_KIND_DISTRESS,
            1,
            seq,
            6,
            inc,
            (seq - 1) * 30,
            Some(pos1),
            None,
            "INIT",
        );
        assert!(matches!(
            relay.on_rx_open_frame(
                &f,
                LORA_MAX_FRAME_LEN,
                1_000 + u64::from(seq) * 2_000,
                NodeRole::RouterBackbone,
                &our_id,
                true,
            ),
            OpenRxOutcome::Verified {
                relay_queued: true,
                relay_tier: Some(OpenRelayTier::DistressNewIncident),
                ..
            }
        ));
    }

    // Send 10 unchanged keep-alives inside < 270 s (all thinned & NOT relayed).
    // These MUST burn ZERO DISTRESS origin tokens!
    for seq in 3u32..=12 {
        let f = build_simple_frame(
            &victim,
            OPEN_KIND_DISTRESS,
            1,
            seq,
            6,
            inc,
            60 + seq * 2,
            Some(pos1),
            None,
            "THINNED",
        );
        assert!(matches!(
            relay.on_rx_open_frame(
                &f,
                LORA_MAX_FRAME_LEN,
                10_000 + u64::from(seq) * 2_000,
                NodeRole::RouterBackbone,
                &our_id,
                true,
            ),
            OpenRxOutcome::Verified {
                relay_queued: false,
                ..
            }
        ));
    }

    // Now send a genuine changed GPS fix (Tier 2) and challenge echo (Tier 3) right after:
    // BOTH MUST BE ADMITTED because thinned frames didn't burn the victim's token bucket!
    let f_fix = build_simple_frame(
        &victim,
        OPEN_KIND_DISTRESS,
        1,
        20,
        6,
        inc,
        100,
        Some(pos2),
        None,
        "FIX",
    );
    assert!(matches!(
        relay.on_rx_open_frame(
            &f_fix,
            LORA_MAX_FRAME_LEN,
            40_000,
            NodeRole::RouterBackbone,
            &our_id,
            true,
        ),
        OpenRxOutcome::Verified {
            relay_queued: true,
            relay_tier: Some(OpenRelayTier::DistressChangedFixOrFirstKey),
            ..
        }
    ));
    let f_echo = build_simple_frame(
        &victim,
        OPEN_KIND_DISTRESS,
        1,
        21,
        6,
        inc,
        105,
        Some(pos2),
        Some(0xBEEF_CAFE),
        "ECHO",
    );
    assert!(matches!(
        relay.on_rx_open_frame(
            &f_echo,
            LORA_MAX_FRAME_LEN,
            42_000,
            NodeRole::RouterBackbone,
            &our_id,
            true,
        ),
        OpenRxOutcome::Verified {
            relay_queued: true,
            relay_tier: Some(OpenRelayTier::DistressChallengeEcho),
            ..
        }
    ));
}
