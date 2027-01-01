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
use kestrel_hal::{CryptoRng, RngError, SecureStorage, StorageError};
use kestrel_node::open_sos::{
    distress_relay_budget_allows, interrogate_answer_budget_allows, triggers_distress_alarm,
    AssumedRegionSource, InterrogateAction, OpenDropReason, OpenRelayTier, OpenRxOutcome,
    OpenSosEngine, DISTRESS_CANCEL_ORIGIN_BURST, DISTRESS_CANCEL_ORIGIN_REFILL_MS,
    DISTRESS_KEEPALIVE_THIN_MS, DISTRESS_ORIGIN_BUCKET_BURST, MAX_QUEUED_DISTRESS_CANCELS,
    OPEN_CORRUPT_GEN_BASE, OPEN_ROTATION_LOCK_SECS, OPEN_SOS_STORAGE_KEY, POST_SOS_COOLDOWN_CAP,
    POST_SOS_DM_WINDOW_MS, POST_SOS_PENDING_HS_TTL_MS, POST_SOS_PENDING_RETRY_MIN_GAP_MS,
    POST_SOS_PENDING_SLOTS, POST_SOS_RESPONDER_COOLDOWN_MS,
};

struct StubRng {
    next_u32: u32,
    fail: bool,
}

impl StubRng {
    const fn new(seed: u32) -> Self {
        Self {
            next_u32: seed,
            fail: false,
        }
    }

    const fn failing() -> Self {
        Self {
            next_u32: 0,
            fail: true,
        }
    }
}

impl CryptoRng for StubRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        if self.fail {
            return Err(RngError);
        }
        let bytes = self.next_u32.to_le_bytes();
        for (i, b) in dest.iter_mut().enumerate() {
            *b = bytes[i % 4];
        }
        self.next_u32 = self.next_u32.wrapping_add(0x0101_0101);
        Ok(())
    }
}

struct CorruptReadStorage {
    inner: MemSecureStorage,
    corrupt_read_key: Option<String>,
}

impl CorruptReadStorage {
    fn new(key: &str) -> Self {
        Self {
            inner: MemSecureStorage::new(),
            corrupt_read_key: Some(key.to_string()),
        }
    }
}

impl SecureStorage for CorruptReadStorage {
    fn read(&self, key: &str, out: &mut [u8]) -> Result<usize, StorageError> {
        if self.corrupt_read_key.as_deref() == Some(key) {
            return Err(StorageError::Corrupt);
        }
        self.inner.read(key, out)
    }

    fn write(&mut self, key: &str, value: &[u8]) -> Result<(), StorageError> {
        self.corrupt_read_key = None;
        self.inner.write(key, value)
    }
}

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

    let mut rng = StubRng::new(0x1111_2222);
    let mut engine = OpenSosEngine::boot_from_storage(&mut storage, &mut rng, 1_000).unwrap();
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
    let mut rng_boot = StubRng::new(0x3333_4444);
    let mut rebooted =
        OpenSosEngine::boot_from_storage(&mut storage, &mut rng_boot, 5_000).unwrap();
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

    // Corrupt open_sos.bin (decode error arm) -> MUST jump into TRNG disjoint high-bit
    // generation space (>= 0x8000_0000) and set mint_cursor_gen = gen + 1!
    storage.write(OPEN_SOS_STORAGE_KEY, b"CORRUPT!").unwrap();
    let mut rng1 = StubRng::new(0x1234_5678);
    let recovered = OpenSosEngine::boot_from_storage(&mut storage, &mut rng1, 100).unwrap();
    let expected_gen = OPEN_CORRUPT_GEN_BASE | (0x1234_5678 & 0x7FFF_FFFF);
    assert_eq!(recovered.persisted_state().open_id_gen, expected_gen);
    assert_eq!(
        recovered.persisted_state().mint_cursor_gen,
        expected_gen.wrapping_add(1)
    );
    assert_eq!(recovered.persisted_state().open_epoch, 1);
    assert_eq!(recovered.corrupt_epoch_bumps(), 1);

    // Second corruption with distinct TRNG value -> distinct disjoint generation.
    storage.write(OPEN_SOS_STORAGE_KEY, b"CORRUPT2").unwrap();
    let mut rng2 = StubRng::new(0x2222_3333);
    let recovered2 = OpenSosEngine::boot_from_storage(&mut storage, &mut rng2, 200).unwrap();
    let expected_gen2 = OPEN_CORRUPT_GEN_BASE | (0x2222_3333 & 0x7FFF_FFFF);
    assert_eq!(recovered2.persisted_state().open_id_gen, expected_gen2);
    assert_ne!(recovered2.persisted_state().open_id_gen, expected_gen);
    assert_eq!(
        recovered2.persisted_state().mint_cursor_gen,
        expected_gen2.wrapping_add(1)
    );

    // Storage-read Err(StorageError::Corrupt) arm (kills M3a-read / M3b-read mutations!).
    let mut corrupt_read_store = CorruptReadStorage::new(OPEN_SOS_STORAGE_KEY);
    let mut rng3 = StubRng::new(0x4444_5555);
    let recovered_read =
        OpenSosEngine::boot_from_storage(&mut corrupt_read_store, &mut rng3, 300).unwrap();
    let expected_gen3 = OPEN_CORRUPT_GEN_BASE | (0x4444_5555 & 0x7FFF_FFFF);
    assert_eq!(recovered_read.persisted_state().open_id_gen, expected_gen3);
    assert_eq!(
        recovered_read.persisted_state().mint_cursor_gen,
        expected_gen3.wrapping_add(1)
    );
    assert_eq!(recovered_read.persisted_state().open_epoch, 1);
    assert_eq!(recovered_read.corrupt_epoch_bumps(), 1);

    // Failing hardware TRNG on corrupt recovery MUST fail closed with StorageError::Io.
    let mut corrupt_read_fail = CorruptReadStorage::new(OPEN_SOS_STORAGE_KEY);
    let mut bad_rng = StubRng::failing();
    assert!(matches!(
        OpenSosEngine::boot_from_storage(&mut corrupt_read_fail, &mut bad_rng, 400),
        Err(StorageError::Io)
    ));

    // N-1: set_assumed_region MUST refuse AssumedRegionSource::None so decode cannot fail on reboot!
    let mut n1_store = MemSecureStorage::new();
    let mut n1_rng = StubRng::new(0x0102_0304);
    let mut n1_engine = OpenSosEngine::boot_from_storage(&mut n1_store, &mut n1_rng, 0).unwrap();
    n1_engine
        .activate_incident([0xAA; 8], false, 100, &mut n1_store)
        .unwrap();
    assert_eq!(
        n1_engine.set_assumed_region(
            RegionId::Us915Wide500k,
            AssumedRegionSource::None,
            &mut n1_store
        ),
        Err(StorageError::Corrupt)
    );
    assert!(n1_engine.assumed_region().is_none());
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

    // Byte-identical higher-hop copy (5 -> 6 <= hop_start=6) while `genuine_1hop` is STILL
    // waiting in `relay_queue` upgrades its queued outbound hop_limit in place with ZERO
    // `verify_strict` calls and returns `HopUpgraded` (never re-adding to the local inbox).
    let mut genuine_4hop = genuine.clone();
    genuine_4hop[0] = 4;
    let res_upgrade = relay.on_rx_open_frame(
        &genuine,
        LORA_MAX_FRAME_LEN,
        2_100,
        NodeRole::RouterBackbone,
        &[0x99; 8],
        true,
    );
    assert!(matches!(
        res_upgrade,
        OpenRxOutcome::HopUpgraded {
            relay_queued: true,
            ..
        }
    ));
    assert_eq!(
        relay.verify_calls(),
        2,
        "byte-exact in-place relay_queue hop upgrade MUST be verify-free"
    );
    let popped_upgraded = relay.pop_next_relay().expect("upgraded relay queued");
    assert_eq!(
        popped_upgraded.frame_bytes()[0],
        6,
        "in-place upgrade must bump outbound hop_limit from 4 to 6 (DISTRESS hop_start=7 -> 7-1)"
    );

    // Equal or lower hop copy after upgrade is dropped pre-crypto as RingDuplicate.
    let res_replay = relay.on_rx_open_frame(
        &genuine_4hop,
        LORA_MAX_FRAME_LEN,
        2_150,
        NodeRole::RouterBackbone,
        &[0x99; 8],
        true,
    );
    assert_eq!(
        res_replay,
        OpenRxOutcome::Dropped(OpenDropReason::RingDuplicate)
    );
    assert_eq!(relay.verify_calls(), 2);

    // Sequential low-hop replays (0 -> 1 -> 2 -> 6) on the SAME signed frame:
    // - hop 0 -> first sighting (`Verified`, not relayed, +1 verify)
    // - hop 1 -> not in `relay_queue`, so MUST go through `verify_strict` (+1 verify) and
    //   return `HopUpgraded` (Finding A + B)
    // - hop 2 and hop 6 while hop 1 is STILL in `relay_queue` -> byte-exact in-place queue
    //   upgrade (+0 verifies) returning `HopUpgraded`!
    let genuine2 = build_simple_frame(
        &victim,
        OPEN_KIND_DISTRESS,
        1,
        2,
        6,
        [0xAB; 8],
        10,
        None,
        None,
        "HELP2",
    );
    let mut g2_h0 = genuine2.clone();
    g2_h0[0] = 0;
    let mut g2_h1 = genuine2.clone();
    g2_h1[0] = 1;
    let mut g2_h2 = genuine2.clone();
    g2_h2[0] = 2;
    let mut g2_h6 = genuine2.clone();
    g2_h6[0] = 6;
    assert!(matches!(
        relay.on_rx_open_frame(
            &g2_h0,
            LORA_MAX_FRAME_LEN,
            4_000,
            NodeRole::RouterBackbone,
            &[0x99; 8],
            true
        ),
        OpenRxOutcome::Verified {
            relay_queued: false,
            ..
        }
    ));
    let calls_after_first = relay.verify_calls();
    // hop 1 arrives in a new verify-budget window (5_000 ms) and is NOT in `relay_queue`:
    // MUST spend 1 `verify_strict` call and enqueue at outbound hop 0.
    assert!(matches!(
        relay.on_rx_open_frame(
            &g2_h1,
            LORA_MAX_FRAME_LEN,
            5_050,
            NodeRole::RouterBackbone,
            &[0x99; 8],
            true
        ),
        OpenRxOutcome::HopUpgraded {
            relay_queued: true,
            ..
        }
    ));
    assert_eq!(
        relay.verify_calls(),
        calls_after_first + 1,
        "non-queued higher-hop upgrade MUST run verify_strict (Finding A)"
    );
    // While g2_h1 is still waiting in `relay_queue`, byte-identical hop 2 and hop 6 upgrade
    // in place at ZERO extra verify cost and return `HopUpgraded`.
    assert!(matches!(
        relay.on_rx_open_frame(
            &g2_h2,
            LORA_MAX_FRAME_LEN,
            5_100,
            NodeRole::RouterBackbone,
            &[0x99; 8],
            true
        ),
        OpenRxOutcome::HopUpgraded {
            relay_queued: true,
            ..
        }
    ));
    assert!(matches!(
        relay.on_rx_open_frame(
            &g2_h6,
            LORA_MAX_FRAME_LEN,
            5_150,
            NodeRole::RouterBackbone,
            &[0x99; 8],
            true
        ),
        OpenRxOutcome::HopUpgraded {
            relay_queued: true,
            ..
        }
    ));
    assert_eq!(
        relay.verify_calls(),
        calls_after_first + 1,
        "in-place relay_queue hop upgrades (1 -> 2 -> 6) MUST spend 0 extra verify_strict"
    );
    let popped_g2 = relay.pop_next_relay().expect("g2 queued");
    assert_eq!(popped_g2.frame_bytes()[0], 5);
    // Repeated copy at hop_limit 6 is now caught pre-crypto as RingDuplicate.
    assert_eq!(
        relay.on_rx_open_frame(
            &g2_h6,
            LORA_MAX_FRAME_LEN,
            5_200,
            NodeRole::RouterBackbone,
            &[0x99; 8],
            true
        ),
        OpenRxOutcome::Dropped(OpenDropReason::RingDuplicate)
    );
    assert_eq!(relay.verify_calls(), calls_after_first + 1);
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
        6,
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
    // Pop the queued hop-4 relay so subsequent higher-hop copies exercise the verified dedup path.
    assert!(relay.pop_next_relay().is_some());

    // Flood 70 distinct verified TEXT frames (> OPEN_SEEN_RING_CAP = 64 and > OPEN_DEDUP_CAP = 32)
    // across 70 seconds so `sos` is evicted from `seen_ring` while surviving in `distress_dedup`.
    for i in 0u32..70 {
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

    // Re-send original SOS at equal/lower hop_limit (4, evicted from seen_ring) -> MUST STILL be
    // caught pre-crypto by isolated `distress_dedup`!
    let calls_before = relay.verify_calls();
    let rx_same_hop = relay.on_rx_open_frame(
        &sos_1hop,
        LORA_MAX_FRAME_LEN,
        90_000,
        NodeRole::RouterBackbone,
        &[0x10; 8],
        true,
    );
    assert_eq!(
        rx_same_hop,
        OpenRxOutcome::Dropped(OpenDropReason::ReplayDuplicate)
    );
    assert_eq!(relay.verify_calls(), calls_before);

    // On a seen-ring miss with strictly higher hop_limit (4 -> 5), monotonic `verify_strict`-gated
    // upgrade runs (+1 verify), returns `HopUpgraded`, and advances `distress_dedup.best_hop = 5`.
    let mut sos_5hop = sos.clone();
    sos_5hop[0] = 5;
    let rx_miss_upgrade = relay.on_rx_open_frame(
        &sos_5hop,
        LORA_MAX_FRAME_LEN,
        91_000,
        NodeRole::RouterBackbone,
        &[0x10; 8],
        true,
    );
    assert!(matches!(
        rx_miss_upgrade,
        OpenRxOutcome::HopUpgraded {
            relay_queued: true,
            ..
        }
    ));
    assert_eq!(relay.verify_calls(), calls_before + 1);
    let popped_5 = relay.pop_next_relay().expect("hop-5 upgrade queued");
    assert_eq!(popped_5.frame_bytes()[0], 4);

    // Finding A.3 (closing N03 ring-eviction residual): evict `seen_ring` a second time (> 64 TEXT
    // frames), then deliver the genuine higher-hop copy (5 -> 6). Monotonic verified upgrade MUST
    // still accept & relay it (+1 verify, `HopUpgraded`), bounded at <= 7 verifies/frame!
    for i in 70u32..140 {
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
            "CHATTER2",
        );
        let rx = relay.on_rx_open_frame(
            &txt,
            LORA_MAX_FRAME_LEN,
            100_000 + u64::from(i - 70) * 1_000,
            NodeRole::RouterBackbone,
            &[0x10; 8],
            true,
        );
        assert!(matches!(rx, OpenRxOutcome::Verified { .. }));
    }
    let calls_before_second_miss = relay.verify_calls();
    let rx_second_miss_upgrade = relay.on_rx_open_frame(
        &sos,
        LORA_MAX_FRAME_LEN,
        180_000,
        NodeRole::RouterBackbone,
        &[0x10; 8],
        true,
    );
    assert!(
        matches!(
            rx_second_miss_upgrade,
            OpenRxOutcome::HopUpgraded {
                relay_queued: true,
                ..
            }
        ),
        "A.3: monotonic verified hop upgrade after second ring eviction must succeed, got {rx_second_miss_upgrade:?}"
    );
    assert_eq!(
        relay.verify_calls(),
        calls_before_second_miss + 1,
        "A.3: second ring-miss upgrade must spend 1 verify_strict call"
    );
    let popped_6 = relay.pop_next_relay().expect("hop-6 upgrade queued");
    assert_eq!(popped_6.frame_bytes()[0], 6);

    // After a third seen-ring eviction, equal/lower hop (5 or 6) drops pre-crypto as ReplayDuplicate!
    for i in 140u32..210 {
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
            "CHATTER3",
        );
        let rx = relay.on_rx_open_frame(
            &txt,
            LORA_MAX_FRAME_LEN,
            200_000 + u64::from(i - 140) * 1_000,
            NodeRole::RouterBackbone,
            &[0x10; 8],
            true,
        );
        assert!(matches!(rx, OpenRxOutcome::Verified { .. }));
    }
    let calls_before_replay = relay.verify_calls();
    assert_eq!(
        relay.on_rx_open_frame(
            &sos,
            LORA_MAX_FRAME_LEN,
            280_000,
            NodeRole::RouterBackbone,
            &[0x10; 8],
            true,
        ),
        OpenRxOutcome::Dropped(OpenDropReason::ReplayDuplicate)
    );
    assert_eq!(relay.verify_calls(), calls_before_replay);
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
    // Unchanged keep-alive from V after >= 270 s thinning floor (same pos and unchanged text):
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
        "P2",
    );
    // Challenge echo from V (unchanged pos and text so echo tier is tested in isolation):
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
        "P2",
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
    // Separate tracked victim `v_cancel` whose DISTRESS origin bucket (burst=6) is ACTUALLY
    // exhausted before cancelling, proving tracked DISTRESS_CANCEL bypasses the DISTRESS bucket
    // AND does not purge unrelated victim `v`'s queued frames!
    let v_cancel = derive_id(0x63, 0);
    let inc_cancel = [0x93; 8];
    for s in 1u32..=6 {
        let p = OpenPosition {
            lat_e7: 377_000_000 + (s as i32) * 1_000,
            lon_e7: -1_224_000_000,
            alt_m: 100,
            acc_m: 10,
            fix_age_s: 1,
            src: POS_SRC_GNSS,
            precision_flags: 0,
        };
        let fc = build_simple_frame(
            &v_cancel,
            OPEN_KIND_DISTRESS,
            1,
            s,
            6,
            inc_cancel,
            s * 2,
            Some(p),
            None,
            "EXHAUST",
        );
        let _ = relay.on_rx_open_frame(
            &fc,
            LORA_MAX_FRAME_LEN,
            t_ka - 10_000 + u64::from(s) * 1_200,
            NodeRole::RouterBackbone,
            &our_id,
            true,
        );
        let _ = relay.pop_next_relay();
    }
    // Verify v_cancel's DISTRESS bucket is truly exhausted (7th changed fix refused).
    let f_exhausted = build_simple_frame(
        &v_cancel,
        OPEN_KIND_DISTRESS,
        1,
        7,
        6,
        inc_cancel,
        30,
        Some(OpenPosition {
            lat_e7: 377_099_000,
            lon_e7: -1_224_000_000,
            alt_m: 100,
            acc_m: 10,
            fix_age_s: 1,
            src: POS_SRC_GNSS,
            precision_flags: 0,
        }),
        None,
        "DENIED",
    );
    assert!(matches!(
        relay.on_rx_open_frame(
            &f_exhausted,
            LORA_MAX_FRAME_LEN,
            t_ka - 1_000,
            NodeRole::RouterBackbone,
            &our_id,
            true
        ),
        OpenRxOutcome::Verified {
            relay_queued: false,
            ..
        }
    ));

    // Tracked DISTRESS_CANCEL from v_cancel MUST still be carried even with 0 DISTRESS tokens!
    let f_cancel = build_simple_frame(
        &v_cancel,
        OPEN_KIND_DISTRESS_CANCEL,
        1,
        8,
        6,
        inc_cancel,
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
    assert_eq!(popped[0].2[0], 6); // hop_limit decremented 7 -> 6 (0x83 forced hop_start=7 per RFC-0002 §2.4)

    // Verify keep-alive newest-first superseding within an origin (Departure C6):
    // Both keep-alives carry unchanged pos (`pos2`) and unchanged text (`"FIX"`), differing in
    // `seq` (`20` vs `21`) and `secs_since_activation` (`1_000` vs `1_300`).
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
        "FIX",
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
        "FIX",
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
    // Newer keep-alive superseded the older one in place (1 slot, newest seq & secs).
    assert_eq!(relay.pending_relay_count(), 1);
    let item = relay.pop_next_relay().unwrap();
    let p = parse_open_pre_verify(item.frame_bytes(), LORA_MAX_FRAME_LEN).unwrap();
    assert_eq!(p.header.seq, 21);
    assert_eq!(p.secs_since_activation, 1_300);
}

#[test]
fn sg9_7_hard_no_external_silence_and_leaf_forcing_during_active_distress() {
    let mut storage = MemSecureStorage::new();
    let mut rng = StubRng::new(0x5555_6666);
    let mut node = OpenSosEngine::boot_from_storage(&mut storage, &mut rng, 0).unwrap();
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
    let mut rng = StubRng::new(0x7777_8888);
    let mut victim_node = OpenSosEngine::boot_from_storage(&mut storage, &mut rng, 0).unwrap();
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
    let mut rng = StubRng::new(0x9999_AAAA);
    let mut engine = OpenSosEngine::boot_from_storage(&mut storage, &mut rng, 0).unwrap();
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

    // Post-SOS DM window (`K = 2` approved M-2 hybrid): admits up to 2 concurrent pending
    // responders, rejects a 3rd while both are live, protects both while pending, and closes on
    // first establishment while clearing the other pending slot!
    assert_eq!(POST_SOS_PENDING_SLOTS, 2);
    let r1 = [0x01; 8];
    let r2 = [0x02; 8];
    let r3 = [0x03; 8];
    assert!(engine.dm_window().is_open(10_000));
    assert!(engine.dm_window_mut().try_admit_handshake(r1, 20_000));
    assert_eq!(engine.dm_window().protected_responder_id(20_000), Some(r1));
    assert!(engine.dm_window_mut().try_admit_handshake(r2, 20_001));
    assert!(engine.dm_window().is_protected_responder(r1, 20_001));
    assert!(engine.dm_window().is_protected_responder(r2, 20_001));
    assert!(!engine.dm_window_mut().try_admit_handshake(r3, 20_001));
    assert!(engine.dm_window_mut().on_dm_established(r1, 20_001));
    assert!(!engine.dm_window().is_open(20_002));
    // Responder keystore protection MUST stay active across the established rescue DM, while r2 is cleared!
    assert_eq!(engine.dm_window().protected_responder_id(20_002), Some(r1));
    assert!(!engine.dm_window().is_protected_responder(r2, 20_002));
    assert!(!engine.dm_window_mut().on_dm_established(r2, 20_002));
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
    // Re-promoting the already-live generation MUST be refused so (epoch, seq) cannot reset!
    assert!(!engine.promote_minted_generation(42, &mut storage).unwrap());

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

    // 0. Fill ALL 8 relay queue slots with genuine victims' DISTRESS frames:
    //    neither untracked Sybil cancels nor tracked cancels for other incidents may evict ANY!
    let mut full_relay = OpenSosEngine::new();
    let tracked_victim = derive_id(0x01, 0);
    let tracked_inc = [0x01; 8];
    let first_tv = build_simple_frame(
        &tracked_victim,
        OPEN_KIND_DISTRESS,
        1,
        1,
        6,
        tracked_inc,
        0,
        None,
        None,
        "TV",
    );
    let _ = full_relay.on_rx_open_frame(
        &first_tv,
        LORA_MAX_FRAME_LEN,
        100,
        NodeRole::RouterBackbone,
        &our_id,
        true,
    );
    let _ = full_relay.pop_next_relay(); // tracked_victim is now tracked, queue is empty!

    for i in 0u8..8 {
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
            "FULL8",
        );
        assert!(matches!(
            full_relay.on_rx_open_frame(
                &f,
                LORA_MAX_FRAME_LEN,
                1_000 + u64::from(i) * 1_000,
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
    assert_eq!(full_relay.pending_relay_count(), 8);

    // Send 2 untracked Sybil cancels + 1 tracked cancel while all 8 slots hold DISTRESS:
    // ZERO of the 8 victim DISTRESS frames may be evicted!
    for k in 0u8..2 {
        let syb = derive_id(0xC0 + k, 0);
        let c = build_simple_frame(
            &syb,
            OPEN_KIND_DISTRESS_CANCEL,
            1,
            1,
            6,
            [0xF0 + k; 8],
            10,
            None,
            None,
            "SYB_FULL",
        );
        assert!(matches!(
            full_relay.on_rx_open_frame(
                &c,
                LORA_MAX_FRAME_LEN,
                20_000 + u64::from(k) * 1_000,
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
    let tv_cancel = build_simple_frame(
        &tracked_victim,
        OPEN_KIND_DISTRESS_CANCEL,
        1,
        2,
        6,
        tracked_inc,
        20,
        None,
        None,
        "TV_CANCEL",
    );
    assert!(matches!(
        full_relay.on_rx_open_frame(
            &tv_cancel,
            LORA_MAX_FRAME_LEN,
            25_000,
            NodeRole::RouterBackbone,
            &our_id,
            true,
        ),
        OpenRxOutcome::Verified {
            relay_queued: false,
            ..
        }
    ));
    let mut full8_victims = 0usize;
    while let Some(item) = full_relay.pop_next_relay() {
        assert_eq!(item.tier(), OpenRelayTier::DistressNewIncident);
        full8_victims += 1;
    }
    assert_eq!(
        full8_victims, 8,
        "all 8 queued DISTRESS victims must survive cancel attempts on a full queue"
    );

    // 1. Enqueue 6 genuine victims' new DISTRESS frames into the 8-slot queue.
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

    // 2. Single attacker key floods 5 untracked self-signed cancels for same incident:
    //    - Ranked `DistressCancelUntracked` (below DISTRESS tiers!).
    //    - First 3 pass cancel bucket (superseding in-place in 1 slot!).
    //    - 4th+5th rejected by dedicated cancel origin bucket (burst=3); 6th at +299s still rejected,
    //      7th at +300s admitted (pins exact 300 s cancel refill interval!).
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
                    relay_tier: Some(OpenRelayTier::DistressCancelUntracked),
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
    assert_eq!(relay.pending_relay_count(), 7);
    let c_early = build_simple_frame(
        &att0,
        OPEN_KIND_DISTRESS_CANCEL,
        1,
        6,
        6,
        [0xFE; 8],
        310,
        None,
        None,
        "EARLY",
    );
    assert!(matches!(
        relay.on_rx_open_frame(
            &c_early,
            LORA_MAX_FRAME_LEN,
            21_000 + DISTRESS_CANCEL_ORIGIN_REFILL_MS - 1_000,
            NodeRole::RouterBackbone,
            &our_id,
            true,
        ),
        OpenRxOutcome::Verified {
            relay_queued: false,
            ..
        }
    ));
    let c_refilled = build_simple_frame(
        &att0,
        OPEN_KIND_DISTRESS_CANCEL,
        1,
        7,
        6,
        [0xFE; 8],
        330,
        None,
        None,
        "REFILLED",
    );
    assert!(matches!(
        relay.on_rx_open_frame(
            &c_refilled,
            LORA_MAX_FRAME_LEN,
            23_000 + DISTRESS_CANCEL_ORIGIN_REFILL_MS,
            NodeRole::RouterBackbone,
            &our_id,
            true,
        ),
        OpenRxOutcome::Verified {
            relay_queued: true,
            relay_tier: Some(OpenRelayTier::DistressCancelUntracked),
            ..
        }
    ));

    // 3. Multi-key Sybil cancel flood (5 distinct attacker keys) CANNOT exceed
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
            400_000 + u64::from(k) * 1_000,
            NodeRole::RouterBackbone,
            &our_id,
            true,
        );
    }

    // All 6 victim DISTRESS frames MUST pop BEFORE the 2 untracked cancels!
    let mut tiers = Vec::new();
    while let Some(item) = relay.pop_next_relay() {
        tiers.push(item.tier());
    }
    assert_eq!(tiers.len(), 6 + MAX_QUEUED_DISTRESS_CANCELS);
    assert!(tiers[..6]
        .iter()
        .all(|t| *t == OpenRelayTier::DistressNewIncident));
    assert!(tiers[6..]
        .iter()
        .all(|t| *t == OpenRelayTier::DistressCancelUntracked));

    // 4. Pop-time fairness under sustained 1-tracked-cancel-per-pop flood AND fresh-key Tier-1 flood!
    let mut fair_relay = OpenSosEngine::new();
    // Seed 3 victims whose incidents are tracked + 3 queued DISTRESS frames.
    for i in 0u8..3 {
        let v = derive_id(0x30 + i, 0);
        let f = build_simple_frame(
            &v,
            OPEN_KIND_DISTRESS,
            1,
            1,
            6,
            [0x30 + i; 8],
            0,
            None,
            None,
            "WAIT_SOS",
        );
        let _ = fair_relay.on_rx_open_frame(
            &f,
            LORA_MAX_FRAME_LEN,
            1_000 + u64::from(i) * 1_000,
            NodeRole::RouterBackbone,
            &our_id,
            true,
        );
    }
    // Seed 12 tracked attacker incidents (then pop them so they are tracked, leaving 3 victims queued).
    let mut att_ids = Vec::new();
    for k in 0u8..9 {
        let a = derive_id(0x70 + k, 0);
        let f = build_simple_frame(
            &a,
            OPEN_KIND_DISTRESS,
            1,
            1,
            6,
            [0x70 + k; 8],
            0,
            None,
            None,
            "SEED_A",
        );
        let _ = fair_relay.on_rx_open_frame(
            &f,
            LORA_MAX_FRAME_LEN,
            10_000 + u64::from(k) * 1_000,
            NodeRole::RouterBackbone,
            &our_id,
            true,
        );
        // Drain only the newly inserted attacker seed (keep 3 victims queued by re-seeding below).
        att_ids.push(a);
    }
    while fair_relay.pop_next_relay().is_some() {}
    // Queue 4 victim DISTRESS frames (Tier 1) that wait while 1 tracked cancel arrives before every pop.
    for i in 0u8..4 {
        let v = derive_id(0x40 + i, 0);
        let f = build_simple_frame(
            &v,
            OPEN_KIND_DISTRESS,
            1,
            1,
            6,
            [0x40 + i; 8],
            0,
            None,
            None,
            "V_FAIR",
        );
        let _ = fair_relay.on_rx_open_frame(
            &f,
            LORA_MAX_FRAME_LEN,
            30_000 + u64::from(i) * 1_000,
            NodeRole::RouterBackbone,
            &our_id,
            true,
        );
    }
    let mut distress_served = 0usize;
    let mut cancel_served = 0usize;
    for (step, att_id) in att_ids.iter().enumerate().take(9) {
        let c = build_simple_frame(
            att_id,
            OPEN_KIND_DISTRESS_CANCEL,
            1,
            2,
            6,
            [0x70 + step as u8; 8],
            20,
            None,
            None,
            "C_FLOOD",
        );
        let _ = fair_relay.on_rx_open_frame(
            &c,
            LORA_MAX_FRAME_LEN,
            50_000 + (step as u64) * 1_200,
            NodeRole::RouterBackbone,
            &our_id,
            true,
        );
        if let Some(popped) = fair_relay.pop_next_relay() {
            if popped.tier() == OpenRelayTier::DistressCancel {
                cancel_served += 1;
            } else {
                distress_served += 1;
            }
        }
    }
    assert!(
        distress_served >= 3,
        "pop-time fairness must yield to waiting DISTRESS frames under cancel flood (got {distress_served} distress, {cancel_served} cancel)"
    );

    // 5. Idle 24 h bucket anchor lag fix (M-1b): after 24 h idle, origin can burst AT MOST
    //    DISTRESS_CANCEL_ORIGIN_BURST (3) cancels and DISTRESS_ORIGIN_BUCKET_BURST (6) distress!
    let mut idle_relay = OpenSosEngine::new();
    let idle_id = derive_id(0xD9, 0);
    let first_c = build_simple_frame(
        &idle_id,
        OPEN_KIND_DISTRESS_CANCEL,
        1,
        1,
        6,
        [0xD9; 8],
        10,
        None,
        None,
        "C1",
    );
    let _ = idle_relay.on_rx_open_frame(
        &first_c,
        LORA_MAX_FRAME_LEN,
        1_000,
        NodeRole::RouterBackbone,
        &our_id,
        true,
    );
    let _ = idle_relay.pop_next_relay();
    // Advance 24 hours (86,400,000 ms) and try to burst 10 cancels back-to-back!
    let t_24h = 86_401_000u64;
    let mut admitted_after_24h = 0u8;
    for seq in 2u32..=11 {
        let c = build_simple_frame(
            &idle_id,
            OPEN_KIND_DISTRESS_CANCEL,
            1,
            seq,
            6,
            [0xD9; 8],
            10 + seq,
            None,
            None,
            "IDLE_BURST",
        );
        let r = idle_relay.on_rx_open_frame(
            &c,
            LORA_MAX_FRAME_LEN,
            t_24h + u64::from(seq) * 1_200,
            NodeRole::RouterBackbone,
            &our_id,
            true,
        );
        if matches!(
            r,
            OpenRxOutcome::Verified {
                relay_queued: true,
                ..
            }
        ) {
            admitted_after_24h += 1;
            let _ = idle_relay.pop_next_relay();
        }
    }
    assert_eq!(
        admitted_after_24h, DISTRESS_CANCEL_ORIGIN_BURST,
        "24 h idle bucket must burst at most DISTRESS_CANCEL_ORIGIN_BURST (3), never 98!"
    );

    // Same 24 h idle check for DISTRESS origin bucket (max burst == 6).
    let mut distress_after_24h = 0u8;
    for seq in 1u32..=10 {
        let p = OpenPosition {
            lat_e7: 377_000_000 + (seq as i32) * 10_000,
            lon_e7: -1_224_000_000,
            alt_m: 100,
            acc_m: 10,
            fix_age_s: 1,
            src: POS_SRC_GNSS,
            precision_flags: 0,
        };
        let d = build_simple_frame(
            &idle_id,
            OPEN_KIND_DISTRESS,
            1,
            100 + seq,
            6,
            [0xDA; 8],
            seq,
            Some(p),
            None,
            "IDLE_D",
        );
        let r = idle_relay.on_rx_open_frame(
            &d,
            LORA_MAX_FRAME_LEN,
            t_24h + 20_000 + u64::from(seq) * 1_200,
            NodeRole::RouterBackbone,
            &our_id,
            true,
        );
        if matches!(
            r,
            OpenRxOutcome::Verified {
                relay_queued: true,
                ..
            }
        ) {
            distress_after_24h += 1;
            let _ = idle_relay.pop_next_relay();
        }
    }
    assert_eq!(distress_after_24h, DISTRESS_ORIGIN_BUCKET_BURST);
}

#[test]
fn pr2_m2_post_sos_dm_window_retry_timeout_and_established_protection() {
    // Pin ruled M-2 hybrid constants as exact literals so accidental parameter drift fails fast.
    assert_eq!(POST_SOS_PENDING_SLOTS, 2);
    assert_eq!(POST_SOS_PENDING_HS_TTL_MS, 120_000);
    assert_eq!(POST_SOS_RESPONDER_COOLDOWN_MS, 300_000);
    assert_eq!(POST_SOS_PENDING_RETRY_MIN_GAP_MS, 10_000);
    assert_eq!(POST_SOS_COOLDOWN_CAP, 8);

    let mut storage = MemSecureStorage::new();
    let mut rng = StubRng::new(0x1010_2020);
    let mut engine = OpenSosEngine::boot_from_storage(&mut storage, &mut rng, 0).unwrap();
    engine
        .activate_incident([0xD2; 8], false, 10_000, &mut storage)
        .unwrap();

    let spoofer1 = [0xEE; 8];
    let spoofer2 = [0xED; 8];
    let sar = [0x5A; 8];

    // Approved M-2 hybrid (K = 2): a single squatter occupies slot 0 while slot 1 stays free!
    assert!(engine.dm_window_mut().try_admit_handshake(spoofer1, 10_000));
    // Pending protection TTL pinned (kills M2b-prot mutation!): active at +119_999 ms, gone at +120_000 ms.
    assert_eq!(
        engine
            .dm_window()
            .protected_responder_id(10_000 + POST_SOS_PENDING_HS_TTL_MS - 1),
        Some(spoofer1)
    );
    assert_eq!(
        engine
            .dm_window()
            .protected_responder_id(10_000 + POST_SOS_PENDING_HS_TTL_MS),
        None
    );

    // Second squatter fills slot 1 (`K = 2` full) -> 3rd responder (`sar`) blocked while both live.
    assert!(engine.dm_window_mut().try_admit_handshake(spoofer2, 30_000));
    assert!(engine.dm_window().is_protected_responder(spoofer1, 50_000));
    assert!(engine.dm_window().is_protected_responder(spoofer2, 50_000));
    assert!(!engine.dm_window_mut().try_admit_handshake(sar, 50_000));

    // Spoofer1 resending Msg1 at +119 s MUST NOT slide `pending_since_ms` forward (kills M2d!).
    assert!(engine
        .dm_window_mut()
        .try_admit_handshake(spoofer1, 10_000 + POST_SOS_PENDING_HS_TTL_MS - 1_000));

    // After uncompleted pending handshake TTL (120 s from FIRST admission), spoofer1 expires onto
    // 300 s per-peer cooldown AND SAR takes slot 0 cleanly while spoofer2 is still live in slot 1!
    let t_after_ttl = 10_000 + POST_SOS_PENDING_HS_TTL_MS;
    assert!(engine.dm_window().is_on_cooldown(spoofer1, t_after_ttl));
    assert!(engine.dm_window_mut().try_admit_handshake(sar, t_after_ttl));
    assert!(engine
        .dm_window()
        .is_protected_responder(sar, t_after_ttl + 1_000));
    assert!(!engine
        .dm_window()
        .is_protected_responder(spoofer1, t_after_ttl + 1_000));

    // Once spoofer2 ALSO expires (at 30_000 + 120_000 = 150_000), a slot is open — yet spoofer1
    // MUST remain blocked by its 300 s per-peer cooldown!
    let t_after_s2 = 30_000 + POST_SOS_PENDING_HS_TTL_MS;
    assert!(!engine
        .dm_window_mut()
        .try_admit_handshake(spoofer1, t_after_s2 + 1_000));

    // release_protection() while pending clears pending slots WITHOUT closing open window (M-2b).
    engine.dm_window_mut().release_protection();
    assert!(engine.dm_window().is_open(t_after_s2 + 2_000));
    assert!(engine
        .dm_window_mut()
        .try_admit_handshake(sar, t_after_s2 + 3_000));

    // Lost Msg2 on LoRa: same-ID retry MUST enforce `POST_SOS_PENDING_RETRY_MIN_GAP_MS` (10 s)
    // spacing (blocking 4/s Msg2 amplification) while allowing honest retry at >= 10 s without
    // consuming slot 1 or sliding `pending_since_ms`.
    let t_sar_admit = t_after_s2 + 3_000;
    assert!(!engine
        .dm_window_mut()
        .try_admit_handshake(sar, t_sar_admit + POST_SOS_PENDING_RETRY_MIN_GAP_MS - 1));
    assert!(engine
        .dm_window_mut()
        .try_admit_handshake(sar, t_sar_admit + POST_SOS_PENDING_RETRY_MIN_GAP_MS));

    // Fill slot 1 with another responder `[0xBB; 8]`, then pin that `on_handshake_failed` ignores
    // unknown IDs (neither clearing nor cooling them down), and when called for a live pending ID
    // clears ONLY that slot AND applies the 300 s cooldown (blocking fast-fail re-admission bypass!).
    let other_pending = [0xBB; 8];
    let t_retry = t_sar_admit + POST_SOS_PENDING_RETRY_MIN_GAP_MS;
    assert!(engine
        .dm_window_mut()
        .try_admit_handshake(other_pending, t_retry + 100));
    assert!(!engine
        .dm_window_mut()
        .try_admit_handshake([0xCC; 8], t_retry + 200));
    engine
        .dm_window_mut()
        .on_handshake_failed([0xDD; 8], t_retry + 500);
    assert!(!engine.dm_window().is_on_cooldown([0xDD; 8], t_retry + 501));
    assert!(engine
        .dm_window()
        .is_protected_responder(sar, t_retry + 500));
    assert!(!engine
        .dm_window_mut()
        .try_admit_handshake([0xCC; 8], t_retry + 600));
    let t_fail_other = t_retry + 1_000;
    engine
        .dm_window_mut()
        .on_handshake_failed(other_pending, t_fail_other);
    assert!(!engine
        .dm_window()
        .is_protected_responder(other_pending, t_fail_other + 1));
    assert!(engine
        .dm_window()
        .is_protected_responder(sar, t_fail_other + 1));
    // Fast-fail squatter (`other_pending`) MUST be blocked by 300 s cooldown even with a free slot!
    assert!(!engine
        .dm_window_mut()
        .try_admit_handshake(other_pending, t_fail_other + 2));
    assert!(engine.dm_window().is_on_cooldown(
        other_pending,
        t_fail_other + POST_SOS_RESPONDER_COOLDOWN_MS - 1
    ));
    assert!(!engine
        .dm_window()
        .is_on_cooldown(other_pending, t_fail_other + POST_SOS_RESPONDER_COOLDOWN_MS));

    // Admit a fresh second pending responder `[0xCC; 8]` alongside `sar`, then establish `sar` ->
    // window closes, `[0xCC; 8]` is cleared cleanly without cooldown, and `sar` protection STAYS active!
    let other_live = [0xCC; 8];
    assert!(engine
        .dm_window_mut()
        .try_admit_handshake(other_live, t_fail_other + 1_000));
    // Un-admitted responder ID MUST be refused by on_dm_established without closing the window!
    assert!(!engine
        .dm_window_mut()
        .on_dm_established([0xEE; 8], t_fail_other + 2_000));
    assert!(engine.dm_window().is_open(t_fail_other + 2_001));
    assert!(engine
        .dm_window()
        .is_protected_responder(sar, t_fail_other + 2_001));
    assert!(engine
        .dm_window_mut()
        .on_dm_established(sar, t_fail_other + 3_000));
    assert!(!engine.dm_window().is_open(t_fail_other + 3_001));
    assert!(!engine
        .dm_window_mut()
        .try_admit_handshake(sar, t_fail_other + 3_002));
    assert!(!engine
        .dm_window()
        .is_protected_responder(other_live, t_fail_other + 3_002));
    assert!(!engine
        .dm_window()
        .is_on_cooldown(other_live, t_fail_other + 3_002));
    assert_eq!(
        engine
            .dm_window()
            .protected_responder_id(t_fail_other + 3_002),
        Some(sar)
    );
    // Subsequent DISTRESS TX extends rescue responder protection without re-opening Msg1 window.
    engine
        .dm_window_mut()
        .on_distress_tx(t_fail_other + 200_000);
    assert!(!engine.dm_window().is_open(t_fail_other + 200_001));
    assert_eq!(
        engine
            .dm_window()
            .protected_responder_id(t_fail_other + 200_000 + POST_SOS_DM_WINDOW_MS),
        Some(sar)
    );
    // Victim-side explicit drop_responder_and_reopen() at 400_000 (< spoofer1 cooldown end 430_000)
    // drops `sar`, places `sar` on 300 s cooldown, and reopens the window!
    let t_drop = 400_000;
    engine.dm_window_mut().drop_responder_and_reopen(t_drop);
    assert!(!engine.dm_window_mut().on_dm_established(sar, t_drop + 1));
    assert_eq!(engine.dm_window().protected_responder_id(t_drop + 1), None);
    assert!(engine.dm_window().is_open(t_drop + 1));
    // Dropped responder `sar` is blocked by 300 s cooldown, while fresh responder `[0x99; 8]` is admitted!
    assert!(!engine.dm_window_mut().try_admit_handshake(sar, t_drop + 2));
    assert!(engine
        .dm_window_mut()
        .try_admit_handshake([0x99; 8], t_drop + 2));
    // Exact spoofer1 cooldown boundary (`t_after_ttl + 300_000 = 430_000`): refused at -1 ms, admitted at +0 ms!
    let t_s1_cd_end = t_after_ttl + POST_SOS_RESPONDER_COOLDOWN_MS;
    assert!(!engine
        .dm_window_mut()
        .try_admit_handshake(spoofer1, t_s1_cd_end - 1));
    assert!(engine
        .dm_window_mut()
        .try_admit_handshake(spoofer1, t_s1_cd_end));

    // Pin Catch 2 (`drop_responder_and_reopen` sweeps stale already-expired pending slots first so
    // an expired slot past its anchored `expiry + 300 s` cooldown is NOT slapped with a brand-new
    // `now + 300 s` cooldown) AND Catch 3 (`on_dm_established` fails closed at `anchor + 30 min + 1`
    // matching `is_open` and `protected_responder_ids` even if `pending_since` is < 120 s old).
    let mut edge_engine = OpenSosEngine::boot_from_storage(&mut storage, &mut rng, 0).unwrap();
    edge_engine
        .activate_incident([0xD3; 8], false, 1_000, &mut storage)
        .unwrap();
    let stale_r = [0xA1; 8];
    assert!(edge_engine
        .dm_window_mut()
        .try_admit_handshake(stale_r, 10_000));
    // Never swept; call drop_responder_and_reopen AFTER stale_r's anchored expiry+cooldown (430_000).
    let t_late_drop = 10_000 + POST_SOS_PENDING_HS_TTL_MS + POST_SOS_RESPONDER_COOLDOWN_MS;
    edge_engine
        .dm_window_mut()
        .drop_responder_and_reopen(t_late_drop);
    assert!(
        !edge_engine.dm_window().is_on_cooldown(stale_r, t_late_drop + 1),
        "stale already-expired pending slot must get anchored expiry+300s cooldown, not fresh now+300s"
    );
    // Admit a late responder 10 s before the 30-min anchor expires; at anchor + 30 min + 1 ms,
    // both `protected_responder_ids` AND `on_dm_established` MUST fail closed consistently!
    let late_r = [0xA2; 8];
    let t_before_30m = t_late_drop + POST_SOS_DM_WINDOW_MS - 10_000;
    assert!(edge_engine
        .dm_window_mut()
        .try_admit_handshake(late_r, t_before_30m));
    let t_past_30m = t_late_drop + POST_SOS_DM_WINDOW_MS + 1;
    assert!(!edge_engine
        .dm_window()
        .is_protected_responder(late_r, t_past_30m));
    assert!(!edge_engine
        .dm_window_mut()
        .on_dm_established(late_r, t_past_30m));
    assert_eq!(
        edge_engine.dm_window().protected_responder_id(t_past_30m),
        None
    );

    // Pin PR #49 follow-ups:
    // (1) Establishing slot 0 clears slot 1 WITHOUT applying cooldown to slot 1 — verified by
    //     calling drop_responder_and_reopen while slot 1 would still be < 120 s old if not cleared
    //     (kills any mutant that omits clearing `self.pending` inside `on_dm_established`!).
    // (2) Exercise slot 1 directly for BOTH `on_dm_established` (clearing slot 0) AND
    //     `on_handshake_failed` (cooling down slot 1 while keeping slot 0 protected).
    // (3) Deliberate `cancel_incident` closes the post-SOS DM window immediately.
    let mut slot_eng = OpenSosEngine::boot_from_storage(&mut storage, &mut rng, 0).unwrap();
    slot_eng
        .activate_incident([0xD4; 8], false, 1_000, &mut storage)
        .unwrap();
    let r_slot0 = [0xB0; 8];
    let r_slot1 = [0xB1; 8];
    let r_slot1b = [0xB2; 8];
    assert!(slot_eng.dm_window_mut().try_admit_handshake(r_slot0, 2_000));
    assert!(slot_eng.dm_window_mut().try_admit_handshake(r_slot1, 3_000));
    assert!(slot_eng.dm_window_mut().on_dm_established(r_slot0, 5_000));
    // Reopen at t = 10_000 (r_slot1 was admitted at 3_000, only 7 s ago!). If on_dm_established
    // failed to clear pending slot 1, drop_responder_and_reopen would slap r_slot1 with a 300 s cooldown!
    slot_eng.dm_window_mut().drop_responder_and_reopen(10_000);
    assert!(slot_eng.dm_window().is_on_cooldown(r_slot0, 10_001));
    assert!(
        !slot_eng.dm_window().is_on_cooldown(r_slot1, 10_001),
        "on_dm_established must clear other pending slots so later reopen never cools them down"
    );
    // Now fill slot 0 (`r_slot1`) and slot 1 (`r_slot1b`), fail slot 1 directly, and verify
    // slot 0 stays protected while slot 1 enters 300 s cooldown.
    assert!(slot_eng
        .dm_window_mut()
        .try_admit_handshake(r_slot1, 11_000));
    assert!(slot_eng
        .dm_window_mut()
        .try_admit_handshake(r_slot1b, 12_000));
    slot_eng
        .dm_window_mut()
        .on_handshake_failed(r_slot1b, 15_000);
    assert!(slot_eng.dm_window().is_protected_responder(r_slot1, 15_001));
    assert!(!slot_eng
        .dm_window()
        .is_protected_responder(r_slot1b, 15_001));
    assert!(slot_eng.dm_window().is_on_cooldown(r_slot1b, 15_001));
    // Now admit a fresh responder `[0xB3; 8]` into slot 1 and establish FROM SLOT 1!
    let r_slot1_win = [0xB3; 8];
    assert!(slot_eng
        .dm_window_mut()
        .try_admit_handshake(r_slot1_win, 16_000));
    assert!(slot_eng
        .dm_window_mut()
        .on_dm_established(r_slot1_win, 18_000));
    assert_eq!(
        slot_eng.dm_window().established_responder(),
        Some(r_slot1_win)
    );
    assert!(!slot_eng.dm_window().is_protected_responder(r_slot1, 18_001));
    // Reopen at t = 20_000: slot 0 (`r_slot1`) must NOT be on cooldown (it was cleared on slot-1 establish!).
    slot_eng.dm_window_mut().drop_responder_and_reopen(20_000);
    assert!(!slot_eng.dm_window().is_on_cooldown(r_slot1, 20_001));
    assert!(slot_eng.dm_window().is_on_cooldown(r_slot1_win, 20_001));
    assert!(slot_eng.dm_window().is_open(20_001));
    // Pin C-8 regression fix: establish -> release_protection() -> on_distress_tx(t) MUST keep
    // the window closed so a later DISTRESS beacon cannot reopen admission to a new responder!
    let mut rel_eng = OpenSosEngine::boot_from_storage(&mut storage, &mut rng, 0).unwrap();
    rel_eng
        .activate_incident([0xD5; 8], false, 1_000, &mut storage)
        .unwrap();
    let r_pin = [0xC0; 8];
    let r_intruder = [0xC1; 8];
    assert!(rel_eng.dm_window_mut().try_admit_handshake(r_pin, 2_000));
    assert!(rel_eng.dm_window_mut().on_dm_established(r_pin, 3_000));
    rel_eng.dm_window_mut().release_protection();
    rel_eng.dm_window_mut().on_distress_tx(10_000);
    assert!(
        !rel_eng.dm_window().is_open(10_001),
        "on_distress_tx after release_protection MUST NOT reopen an already-established incident window"
    );
    assert!(!rel_eng
        .dm_window_mut()
        .try_admit_handshake(r_intruder, 10_002));
    assert_eq!(rel_eng.dm_window().protected_responder_id(10_002), None);
    assert!(!rel_eng
        .dm_window_mut()
        .on_dm_established(r_intruder, 10_003));
    // Pin M9 (reset_for_new_incident clears dm_established after prior establish + release):
    rel_eng
        .activate_incident([0xD6; 8], false, 20_000, &mut storage)
        .unwrap();
    assert!(rel_eng.dm_window().is_open(20_001));
    assert!(rel_eng
        .dm_window_mut()
        .try_admit_handshake(r_intruder, 20_002));
    // Pin F-03 (release_pending_no_cooldown releases slot cleanly with ZERO 300 s cooldown):
    rel_eng
        .dm_window_mut()
        .release_pending_no_cooldown(r_intruder);
    assert!(!rel_eng
        .dm_window()
        .is_protected_responder(r_intruder, 20_003));
    assert!(!rel_eng.dm_window().is_on_cooldown(r_intruder, 20_003));
    assert!(rel_eng
        .dm_window_mut()
        .try_admit_handshake(r_intruder, 20_004));
    // Pin F-22 (OpenSosEngine::alloc_open_seq advances independently):
    let s_a = rel_eng.alloc_open_seq().unwrap();
    let s_b = rel_eng.alloc_open_seq().unwrap();
    assert_eq!(s_b, s_a + 1);

    // Deliberate cancel_incident MUST close the post-SOS DM window immediately!
    assert!(slot_eng.cancel_incident(25_000, &mut storage).unwrap());
    assert!(!slot_eng.dm_window().is_open(25_001));
    assert!(!slot_eng
        .dm_window_mut()
        .try_admit_handshake([0xB4; 8], 25_002));
    // N-01: direct post-cancel on_distress_tx on an already-established incident stays closed too!
    rel_eng
        .dm_window_mut()
        .on_dm_established(r_intruder, 20_010);
    assert!(rel_eng.cancel_incident(21_000, &mut storage).unwrap());
    rel_eng.dm_window_mut().on_distress_tx(22_000);
    assert!(!rel_eng.dm_window().is_open(22_001));
}

#[test]
fn pr2_m3_folded_interrogate_echo_never_stalls_scheduled_distress_beacons() {
    let mut storage = MemSecureStorage::new();
    let mut rng = StubRng::new(0x3141_5926);
    let mut victim = OpenSosEngine::boot_from_storage(&mut storage, &mut rng, 0).unwrap();
    victim.set_non_urgent_pow_floor(0);
    let vid = derive_id(0x88, 0);
    let inc = [0x88; 8];
    victim
        .activate_incident(inc, false, 0, &mut storage)
        .unwrap();

    // Advance into steady 300 s cadence -> next beacon due at 480_000 ms.
    let mut f1 = [0u8; LORA_MAX_FRAME_LEN];
    let mut f2 = [0u8; LORA_MAX_FRAME_LEN];
    for t in [0u64, 30_000, 60_000, 120_000, 180_000] {
        assert!(victim
            .poll_scheduled_distress_tx(
                &vid,
                t,
                7,
                80,
                [1, 0],
                None,
                None,
                "SOS",
                &mut f1,
                &mut f2,
                &mut storage,
            )
            .unwrap()
            .is_some());
    }

    // Responder sends INTERROGATE 20 s before due (t = 460_000 ms) -> folded into imminent beacon!
    let resp = derive_id(0x89, 0);
    let interr = build_simple_frame(
        &resp,
        OPEN_KIND_INTERROGATE,
        1,
        1,
        3,
        inc,
        0,
        None,
        Some(0xCAFE_1234),
        "COPY?",
    );
    assert!(matches!(
        victim.on_rx_open_frame(
            &interr,
            LORA_MAX_FRAME_LEN,
            460_000,
            NodeRole::Client,
            &[0x11; 8],
            true,
        ),
        OpenRxOutcome::Verified {
            interrogate_action: InterrogateAction::FoldedIntoScheduledBeacon { nonce: 0xCAFE_1234 },
            ..
        }
    ));

    // Exact 91 B text + position + GPS time (previously overflowed 255 B when +4 B echo folded!):
    // MUST succeed at due t = 480_000 ms, include echo (cleanly truncating text), and advance schedule!
    let pos = OpenPosition {
        lat_e7: 377_749_295,
        lon_e7: -1_224_194_155,
        alt_m: 1200,
        acc_m: 5,
        fix_age_s: 3,
        src: POS_SRC_GNSS,
        precision_flags: 0,
    };
    let text_91 = "A".repeat(91);
    let res = victim
        .poll_scheduled_distress_tx(
            &vid,
            480_000,
            7,
            75,
            [1, 1],
            Some(pos),
            Some(1_798_200_000),
            &text_91,
            &mut f1,
            &mut f2,
            &mut storage,
        )
        .unwrap()
        .expect("folded echo with 91 B text must NEVER stall scheduled DISTRESS");
    let f1_len = match res {
        DistressBuildOutcome::Single { frame1_len, .. }
        | DistressBuildOutcome::Pair { frame1_len, .. } => frame1_len,
    };
    let parsed = parse_open_pre_verify(&f1[..f1_len], LORA_MAX_FRAME_LEN).unwrap();
    assert_eq!(parsed.challenge_echo, Some(0xCAFE_1234));
    verify_open_signature(&parsed, &f1[..f1_len]).unwrap();

    // Schedule MUST have advanced (next due at 780_000 ms, so 480_001 ms returns None).
    assert!(victim
        .poll_scheduled_distress_tx(
            &vid,
            480_001,
            7,
            75,
            [1, 1],
            Some(pos),
            Some(1_798_200_001),
            &text_91,
            &mut f1,
            &mut f2,
            &mut storage,
        )
        .unwrap()
        .is_none());

    // Also pin N3a (atomic seq/echo commit on genuine build error) + M-3 fallback without echo:
    // Fold a second echo at t = 760_000 ms, then pass a tiny 100 B buffer that fails even without
    // echo -> must return Err and preserve open_seq and pending_challenge_echo so next valid poll
    // STILL delivers the echo!
    let interr2 = build_simple_frame(
        &resp,
        OPEN_KIND_INTERROGATE,
        1,
        2,
        3,
        inc,
        0,
        None,
        Some(0xBEEF_5678),
        "COPY2?",
    );
    assert!(matches!(
        victim.on_rx_open_frame(
            &interr2,
            LORA_MAX_FRAME_LEN,
            760_000,
            NodeRole::Client,
            &[0x11; 8],
            true,
        ),
        OpenRxOutcome::Verified {
            interrogate_action: InterrogateAction::FoldedIntoScheduledBeacon { nonce: 0xBEEF_5678 },
            ..
        }
    ));
    let mut tiny = [0u8; 100];
    assert!(victim
        .poll_scheduled_distress_tx(
            &vid,
            780_000,
            7,
            75,
            [1, 1],
            Some(pos),
            Some(1_798_200_300),
            "SHORT",
            &mut tiny,
            &mut f2,
            &mut storage,
        )
        .is_err());
    // Retry immediately with a normal buffer -> echo 0xBEEF_5678 MUST still be delivered!
    let retry_outcome = victim
        .poll_scheduled_distress_tx(
            &vid,
            780_001,
            7,
            75,
            [1, 1],
            Some(pos),
            Some(1_798_200_301),
            "SHORT",
            &mut f1,
            &mut f2,
            &mut storage,
        )
        .unwrap()
        .expect("retry after build error must still deliver preserved echo");
    let f1_len2 = match retry_outcome {
        DistressBuildOutcome::Single { frame1_len, .. }
        | DistressBuildOutcome::Pair { frame1_len, .. } => frame1_len,
    };
    let parsed2 = parse_open_pre_verify(&f1[..f1_len2], LORA_MAX_FRAME_LEN).unwrap();
    assert_eq!(parsed2.challenge_echo, Some(0xBEEF_5678));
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

    // Send 10 unchanged keep-alives inside < 270 s (same pos & text; all thinned & NOT relayed).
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
            "INIT",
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
        "FIX",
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

    // Catch B (`ReclaimExcessTier1`): an 8-slot queue filled with 8 fresh-key Tier 1 frames
    // MUST reclaim an excess Tier 1 slot (> 4) when a tracked victim's Tier 2 ChangedFix arrives!
    while relay.pop_next_relay().is_some() {}
    for k in 0u8..8 {
        let filler = derive_id(0xE0 + k, 0);
        let ff = build_simple_frame(
            &filler,
            OPEN_KIND_DISTRESS,
            1,
            1,
            6,
            [0xE0 + k; 8],
            0,
            None,
            None,
            "T1_FULL",
        );
        assert!(matches!(
            relay.on_rx_open_frame(
                &ff,
                LORA_MAX_FRAME_LEN,
                50_000 + u64::from(k) * 1_200,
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
    let pos_reclaim = OpenPosition {
        lat_e7: 377_040_000,
        lon_e7: -1_224_000_000,
        alt_m: 100,
        acc_m: 3,
        fix_age_s: 1,
        src: POS_SRC_GNSS,
        precision_flags: 0,
    };
    let f_reclaim_fix = build_simple_frame(
        &victim,
        OPEN_KIND_DISTRESS,
        1,
        29,
        6,
        inc,
        115,
        Some(pos_reclaim),
        None,
        "RECLAIM_FIX",
    );
    assert!(matches!(
        relay.on_rx_open_frame(
            &f_reclaim_fix,
            LORA_MAX_FRAME_LEN,
            65_000,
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

    // Catch B (`6 Tier 1 + 2 Tier 0`): incoming Tier 2 MUST still reclaim an excess Tier 1 slot!
    while relay.pop_next_relay().is_some() {}
    for k in 0u8..2 {
        let cv = derive_id(0xD0 + k, 0);
        let cinc = [0xD0 + k; 8];
        let cd = build_simple_frame(&cv, OPEN_KIND_DISTRESS, 1, 1, 6, cinc, 0, None, None, "CD");
        let _ = relay.on_rx_open_frame(
            &cd,
            LORA_MAX_FRAME_LEN,
            66_000 + u64::from(k) * 1_200,
            NodeRole::RouterBackbone,
            &our_id,
            true,
        );
        let _ = relay.pop_next_relay();
        let cc = build_simple_frame(
            &cv,
            OPEN_KIND_DISTRESS_CANCEL,
            1,
            2,
            6,
            cinc,
            5,
            None,
            None,
            "CC",
        );
        assert!(matches!(
            relay.on_rx_open_frame(
                &cc,
                LORA_MAX_FRAME_LEN,
                69_000 + u64::from(k) * 1_200,
                NodeRole::RouterBackbone,
                &our_id,
                true,
            ),
            OpenRxOutcome::Verified {
                relay_queued: true,
                relay_tier: Some(OpenRelayTier::DistressCancel),
                ..
            }
        ));
    }
    for k in 0u8..6 {
        let filler = derive_id(0xD8 + k, 0);
        let ff = build_simple_frame(
            &filler,
            OPEN_KIND_DISTRESS,
            1,
            1,
            6,
            [0xD8 + k; 8],
            0,
            None,
            None,
            "T1_6P2",
        );
        assert!(matches!(
            relay.on_rx_open_frame(
                &ff,
                LORA_MAX_FRAME_LEN,
                72_000 + u64::from(k) * 1_200,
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
    let pos_6p2 = OpenPosition {
        lat_e7: 377_045_000,
        lon_e7: -1_224_000_000,
        alt_m: 100,
        acc_m: 3,
        fix_age_s: 1,
        src: POS_SRC_GNSS,
        precision_flags: 0,
    };
    let f_reclaim_6p2 = build_simple_frame(
        &victim,
        OPEN_KIND_DISTRESS,
        1,
        30,
        6,
        inc,
        118,
        Some(pos_6p2),
        None,
        "RECLAIM_6P2",
    );
    assert!(matches!(
        relay.on_rx_open_frame(
            &f_reclaim_6p2,
            LORA_MAX_FRAME_LEN,
            80_000,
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

    // M-4 peek-enqueue-commit: on a fresh engine (no origin-table eviction), fill queue with
    // 4 Tier 1 + 4 higher-priority Tier 2 frames (tier1_count == 4, cancel_count == 0, and
    // each Tier 2 filler has lower rr_count than `m4_victim`), so `m4_victim`'s Tier 2
    // ChangedFix is genuinely refused and MUST NOT mutate `last_pos`/`last_ka`!
    let mut m4_relay = OpenSosEngine::new();
    let m4_victim = derive_id(0x74, 0);
    let m4_inc = [0x74; 8];
    let m4_d0 = build_simple_frame(
        &m4_victim,
        OPEN_KIND_DISTRESS,
        1,
        1,
        6,
        m4_inc,
        0,
        Some(pos1),
        None,
        "M4_INIT",
    );
    let _ = m4_relay.on_rx_open_frame(
        &m4_d0,
        LORA_MAX_FRAME_LEN,
        1_000,
        NodeRole::RouterBackbone,
        &our_id,
        true,
    );
    let _ = m4_relay.pop_next_relay();
    let m4_d1 = build_simple_frame(
        &m4_victim,
        OPEN_KIND_DISTRESS,
        1,
        2,
        6,
        m4_inc,
        200,
        Some(pos2),
        None,
        "M4_POS2",
    );
    let _ = m4_relay.on_rx_open_frame(
        &m4_d1,
        LORA_MAX_FRAME_LEN,
        3_000,
        NodeRole::RouterBackbone,
        &our_id,
        true,
    );
    let _ = m4_relay.pop_next_relay();
    // m4_victim now has rr_count = 2. First register 4 higher-PoW tracked victims, then fill
    // exactly 4 Tier 2 + 4 Tier 1 (tier1_count == 4, cancel_count == 0 -> no reclaimable slots):
    let mut tv_ids = Vec::new();
    for k in 0u8..4 {
        let tv = find_id_with_pow(0xC0 + k, m4_victim.pow_bits().saturating_add(1));
        let tinc = [0xC0 + k; 8];
        let d0 = build_simple_frame(
            &tv,
            OPEN_KIND_DISTRESS,
            1,
            1,
            6,
            tinc,
            0,
            Some(pos1),
            None,
            "TV_INIT",
        );
        let _ = m4_relay.on_rx_open_frame(
            &d0,
            LORA_MAX_FRAME_LEN,
            10_000 + u64::from(k) * 1_200,
            NodeRole::RouterBackbone,
            &our_id,
            true,
        );
        let _ = m4_relay.pop_next_relay();
        tv_ids.push((tv, tinc));
    }
    assert_eq!(m4_relay.pending_relay_count(), 0);
    for (k, (tv, tinc)) in tv_ids.iter().enumerate() {
        let d1 = build_simple_frame(
            tv,
            OPEN_KIND_DISTRESS,
            1,
            2,
            6,
            *tinc,
            200,
            Some(pos2),
            None,
            "TV_T2",
        );
        assert!(matches!(
            m4_relay.on_rx_open_frame(
                &d1,
                LORA_MAX_FRAME_LEN,
                20_000 + (k as u64) * 1_200,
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
    }
    for k in 0u8..4 {
        let filler = derive_id(0xC8 + k, 0);
        let ff = build_simple_frame(
            &filler,
            OPEN_KIND_DISTRESS,
            1,
            1,
            6,
            [0xC8 + k; 8],
            0,
            None,
            None,
            "T1_4CAP",
        );
        assert!(matches!(
            m4_relay.on_rx_open_frame(
                &ff,
                LORA_MAX_FRAME_LEN,
                30_000 + u64::from(k) * 1_200,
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
    let pos3 = OpenPosition {
        lat_e7: 377_050_000,
        lon_e7: -1_224_000_000,
        alt_m: 100,
        acc_m: 3,
        fix_age_s: 1,
        src: POS_SRC_GNSS,
        precision_flags: 0,
    };
    let f_refused_fix = build_simple_frame(
        &m4_victim,
        OPEN_KIND_DISTRESS,
        1,
        3,
        6,
        m4_inc,
        210,
        Some(pos3),
        None,
        "REFUSED_FIX",
    );
    assert!(matches!(
        m4_relay.on_rx_open_frame(
            &f_refused_fix,
            LORA_MAX_FRAME_LEN,
            40_000,
            NodeRole::RouterBackbone,
            &our_id,
            true,
        ),
        OpenRxOutcome::Verified {
            relay_queued: false,
            ..
        }
    ));
    // Free 1 slot and re-send pos3 inside < 270 s: MUST be admitted as ChangedFix (not thinned)!
    let _ = m4_relay.pop_next_relay();
    let f_retry_fix = build_simple_frame(
        &m4_victim,
        OPEN_KIND_DISTRESS,
        1,
        4,
        6,
        m4_inc,
        215,
        Some(pos3),
        None,
        "RETRY_FIX",
    );
    assert!(matches!(
        m4_relay.on_rx_open_frame(
            &f_retry_fix,
            LORA_MAX_FRAME_LEN,
            42_000,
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

    // Catch A: Alternating Tier 0 (tracked cancel) + Tier 1 (fresh-key DISTRESS) flood MUST NOT
    // starve waiting tracked Tier 2–4 victims!
    let mut alt_relay = OpenSosEngine::new();
    let alt_v = derive_id(0xA1, 0);
    let alt_inc = [0xA1; 8];
    let alt_init = build_simple_frame(
        &alt_v,
        OPEN_KIND_DISTRESS,
        1,
        1,
        6,
        alt_inc,
        0,
        Some(pos1),
        None,
        "ALT_INIT",
    );
    let _ = alt_relay.on_rx_open_frame(
        &alt_init,
        LORA_MAX_FRAME_LEN,
        1_000,
        NodeRole::RouterBackbone,
        &our_id,
        true,
    );
    let _ = alt_relay.pop_next_relay();
    // Pre-register 4 attacker victims so they can emit tracked Tier 0 cancels.
    let mut cancel_ids = Vec::new();
    for k in 0u8..4 {
        let av = derive_id(0xA4 + k, 0);
        let ainc = [0xA4 + k; 8];
        let ad = build_simple_frame(&av, OPEN_KIND_DISTRESS, 1, 1, 6, ainc, 0, None, None, "AD");
        let _ = alt_relay.on_rx_open_frame(
            &ad,
            LORA_MAX_FRAME_LEN,
            5_000 + u64::from(k) * 1_200,
            NodeRole::RouterBackbone,
            &our_id,
            true,
        );
        let _ = alt_relay.pop_next_relay();
        cancel_ids.push((av, ainc));
    }
    // Enqueue tracked victim's Tier 2 ChangedFix:
    let alt_fix = build_simple_frame(
        &alt_v,
        OPEN_KIND_DISTRESS,
        1,
        2,
        6,
        alt_inc,
        200,
        Some(pos2),
        None,
        "ALT_T2",
    );
    assert!(matches!(
        alt_relay.on_rx_open_frame(
            &alt_fix,
            LORA_MAX_FRAME_LEN,
            15_000,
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
    let mut alt_t2_served = 0usize;
    for step in 0u8..6 {
        let ts = 20_000 + u64::from(step) * 1_200;
        if step % 2 == 0 {
            let (ref av, ainc) = cancel_ids[(step / 2) as usize];
            let cc = build_simple_frame(
                av,
                OPEN_KIND_DISTRESS_CANCEL,
                1,
                2,
                6,
                ainc,
                30,
                None,
                None,
                "ALT_T0",
            );
            let _ = alt_relay.on_rx_open_frame(
                &cc,
                LORA_MAX_FRAME_LEN,
                ts,
                NodeRole::RouterBackbone,
                &our_id,
                true,
            );
        } else {
            let syb = derive_id(0xB0 + step, 0);
            let sf = build_simple_frame(
                &syb,
                OPEN_KIND_DISTRESS,
                1,
                1,
                6,
                [0xB0 + step; 8],
                0,
                None,
                None,
                "ALT_T1",
            );
            let _ = alt_relay.on_rx_open_frame(
                &sf,
                LORA_MAX_FRAME_LEN,
                ts,
                NodeRole::RouterBackbone,
                &our_id,
                true,
            );
        }
        if let Some(item) = alt_relay.pop_next_relay() {
            if item.tier() == OpenRelayTier::DistressChangedFixOrFirstKey {
                alt_t2_served += 1;
            }
        }
    }
    assert!(
        alt_t2_served >= 1,
        "alternating Tier 0 / Tier 1 flood must not starve tracked Tier 2 victim"
    );

    // M-1 pop-time fairness under fresh-key Tier-1 flood: tracked Tier 2–4 frames MUST advance
    // at least once every 3 pops instead of starving forever behind new Tier-1 keys!
    let mut t2_served = 0usize;
    for step in 0u8..9 {
        let syb = derive_id(0x90 + step, 0);
        let sf = build_simple_frame(
            &syb,
            OPEN_KIND_DISTRESS,
            1,
            1,
            6,
            [0x90 + step; 8],
            0,
            None,
            None,
            "T1_FLOOD",
        );
        let _ = relay.on_rx_open_frame(
            &sf,
            LORA_MAX_FRAME_LEN,
            115_000 + u64::from(step) * 1_200,
            NodeRole::RouterBackbone,
            &our_id,
            true,
        );
        if let Some(item) = relay.pop_next_relay() {
            if item.tier() == OpenRelayTier::DistressChangedFixOrFirstKey {
                t2_served += 1;
            }
        }
    }
    assert!(
        t2_served >= 1,
        "pop-time fairness must serve waiting Tier 2 ChangedFix under fresh-key Tier-1 flood"
    );

    // Non-blocking nits: promote_minted_generation rejects rollback to older gen, and
    // corrupt recovery at u32::MAX stays masked in OPEN_CORRUPT_GEN_BASE (0x8000_0000).
    let mut nit_store = MemSecureStorage::new();
    let mut max_rng = StubRng::new(u32::MAX);
    let _ = nit_store.write(OPEN_SOS_STORAGE_KEY, &[0xFF; 5]);
    let mut nit_eng = OpenSosEngine::boot_from_storage(&mut nit_store, &mut max_rng, 1_000)
        .expect("corrupt boot at u32::MAX must succeed");
    assert_eq!(nit_eng.persisted_state().open_id_gen, u32::MAX);
    assert_eq!(
        nit_eng.persisted_state().mint_cursor_gen,
        OPEN_CORRUPT_GEN_BASE,
        "u32::MAX corrupt recovery must wrap mint_cursor_gen within high-bit space, not 0"
    );
    assert!(
        !nit_eng
            .promote_minted_generation(0, &mut nit_store)
            .unwrap(),
        "must reject rollback from corrupt space to low-bit generation 0"
    );
    let mut mono_store = MemSecureStorage::new();
    let mut mono_rng = StubRng::new(0x1111_1111);
    let mut promo_engine = OpenSosEngine::boot_from_storage(&mut mono_store, &mut mono_rng, 1_000)
        .expect("clean boot");
    assert!(promo_engine
        .promote_minted_generation(2, &mut mono_store)
        .unwrap());
    assert!(
        !promo_engine
            .promote_minted_generation(1, &mut mono_store)
            .unwrap(),
        "must reject monotonic rollback from gen 2 to gen 1"
    );
    assert_eq!(promo_engine.persisted_state().open_id_gen, 2);

    // M-1c: 3rd honest tracked cancel admitted when free slots exist, AND tracked cancel purges
    // any stale queued DISTRESS frames belonging to that exact cancelled incident!
    let mut clean_relay = OpenSosEngine::new();
    for k in 0u8..3 {
        let hv = derive_id(0x50 + k, 0);
        let inc_k = [0x50 + k; 8];
        let d = build_simple_frame(
            &hv,
            OPEN_KIND_DISTRESS,
            1,
            1,
            6,
            inc_k,
            0,
            None,
            None,
            "H_SOS",
        );
        let _ = clean_relay.on_rx_open_frame(
            &d,
            LORA_MAX_FRAME_LEN,
            1_000 + u64::from(k) * 1_200,
            NodeRole::RouterBackbone,
            &our_id,
            true,
        );
        let c = build_simple_frame(
            &hv,
            OPEN_KIND_DISTRESS_CANCEL,
            1,
            2,
            6,
            inc_k,
            10,
            None,
            None,
            "H_CANCEL",
        );
        assert!(matches!(
            clean_relay.on_rx_open_frame(
                &c,
                LORA_MAX_FRAME_LEN,
                10_000 + u64::from(k) * 1_200,
                NodeRole::RouterBackbone,
                &our_id,
                true,
            ),
            OpenRxOutcome::Verified {
                relay_queued: true,
                relay_tier: Some(OpenRelayTier::DistressCancel),
                ..
            }
        ));
    }
    // All 3 honest victims' stale DISTRESS frames were purged; only their 3 tracked cancels remain!
    assert_eq!(clean_relay.pending_relay_count(), 3);
    for _ in 0..3 {
        assert_eq!(
            clean_relay.pop_next_relay().unwrap().tier(),
            OpenRelayTier::DistressCancel
        );
    }

    // C-2 regression: checking yield_cancel BEFORE yield_tier01 prevents a C-C-A attacker pattern
    // (2 tracked cancels + 1 tracked Tier-2 frame every 3 pops) from starving queued honest
    // new-incident Tier-1 frames! Both queued honest Tier-1 frames MUST pop within 8 pops.
    let mut cca_relay = OpenSosEngine::new();
    // Seed an attacker tracked incident whose Tier-2 ChangedFix frames can be fed on 'A' steps.
    let att_t2 = derive_id(0xD0, 0);
    let att_t2_inc = [0xD0; 8];
    let att_pos0 = OpenPosition {
        lat_e7: 377_000_000,
        lon_e7: -1_224_000_000,
        alt_m: 10,
        acc_m: 10,
        fix_age_s: 1,
        src: POS_SRC_GNSS,
        precision_flags: 0,
    };
    let seed_t2 = build_simple_frame(
        &att_t2,
        OPEN_KIND_DISTRESS,
        1,
        1,
        6,
        att_t2_inc,
        0,
        Some(att_pos0),
        None,
        "SEED_T2",
    );
    let _ = cca_relay.on_rx_open_frame(
        &seed_t2,
        LORA_MAX_FRAME_LEN,
        1_000,
        NodeRole::RouterBackbone,
        &our_id,
        true,
    );
    let _ = cca_relay.pop_next_relay();

    // Seed 6 attacker tracked incidents for tracked cancels ('C' steps), draining their initial SOS.
    for k in 0u8..6 {
        let cid = derive_id(0xD1 + k, 0);
        let cinc = [0xD1 + k; 8];
        let df = build_simple_frame(
            &cid,
            OPEN_KIND_DISTRESS,
            1,
            1,
            6,
            cinc,
            0,
            None,
            None,
            "SEED_C",
        );
        let _ = cca_relay.on_rx_open_frame(
            &df,
            LORA_MAX_FRAME_LEN,
            2_500 + u64::from(k) * 1_200,
            NodeRole::RouterBackbone,
            &our_id,
            true,
        );
        let _ = cca_relay.pop_next_relay();
    }

    // Queue 2 honest new-incident Tier-1 SOS frames.
    let hv1 = derive_id(0xE1, 0);
    let hv2 = derive_id(0xE2, 0);
    for (idx, (hv, inc)) in [(&hv1, [0xE1; 8]), (&hv2, [0xE2; 8])]
        .into_iter()
        .enumerate()
    {
        let hf = build_simple_frame(
            hv,
            OPEN_KIND_DISTRESS,
            1,
            1,
            6,
            inc,
            0,
            None,
            None,
            "HONEST_NEW_SOS",
        );
        assert!(matches!(
            cca_relay.on_rx_open_frame(
                &hf,
                LORA_MAX_FRAME_LEN,
                20_000 + (idx as u64) * 1_200,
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

    // Feed C, C, A pattern every 3 pops for 8 pops: both honest new-incident Tier-1 frames MUST pop!
    let mut honest_t1_popped = 0usize;
    let mut cca_cancel_cursor = 0u8;
    let mut t2_seq = 2u32;
    for pop_idx in 0usize..8 {
        let ts = 30_000 + (pop_idx as u64) * 1_200;
        if pop_idx % 3 < 2 {
            let cid = derive_id(0xD1 + cca_cancel_cursor, 0);
            let cinc = [0xD1 + cca_cancel_cursor; 8];
            cca_cancel_cursor += 1;
            let cf = build_simple_frame(
                &cid,
                OPEN_KIND_DISTRESS_CANCEL,
                1,
                2,
                6,
                cinc,
                20,
                None,
                None,
                "CCA_C",
            );
            let _ = cca_relay.on_rx_open_frame(
                &cf,
                LORA_MAX_FRAME_LEN,
                ts,
                NodeRole::RouterBackbone,
                &our_id,
                true,
            );
        } else {
            let mut pos_chg = att_pos0;
            pos_chg.lat_e7 += (t2_seq as i32) * 50_000;
            let af = build_simple_frame(
                &att_t2,
                OPEN_KIND_DISTRESS,
                1,
                t2_seq,
                6,
                att_t2_inc,
                t2_seq * 30,
                Some(pos_chg),
                None,
                "CCA_A",
            );
            t2_seq += 1;
            let _ = cca_relay.on_rx_open_frame(
                &af,
                LORA_MAX_FRAME_LEN,
                ts,
                NodeRole::RouterBackbone,
                &our_id,
                true,
            );
        }
        if let Some(popped) = cca_relay.pop_next_relay() {
            if popped.tier() == OpenRelayTier::DistressNewIncident
                && (popped.frame_bytes().get(8..16) == Some(&hv1.open_src_id()[..])
                    || popped.frame_bytes().get(8..16) == Some(&hv2.open_src_id()[..]))
            {
                honest_t1_popped += 1;
            }
        }
    }
    assert_eq!(
        honest_t1_popped, 2,
        "yield_cancel before yield_tier01 must pop both queued honest Tier-1 frames within 8 pops under C-C-A"
    );

    // Blocker regression (ReclaimExcessTier1 vs TEXT):
    // Queue 5 x Tier-1 + 3 x TEXT (full 8 slots). When a Tier-2 arrives, a TEXT slot MUST be
    // evicted (NOT an honest Tier-1!), leaving all 5 Tier-1 + 1 Tier-2 + 2 TEXT!
    let mut t1_text_relay = OpenSosEngine::new();
    t1_text_relay.set_non_urgent_pow_floor(0);
    // Seed a tracked incident first and pop its initial SOS so its follow-up is Tier-2.
    let v_t2 = derive_id(0xF0, 0);
    let inc_t2 = [0xF0; 8];
    let p_a = OpenPosition {
        lat_e7: 377_000_000,
        lon_e7: -1_224_000_000,
        alt_m: 10,
        acc_m: 10,
        fix_age_s: 1,
        src: POS_SRC_GNSS,
        precision_flags: 0,
    };
    let p_b = OpenPosition {
        lat_e7: 377_100_000,
        ..p_a
    };
    let f_t2_seed = build_simple_frame(
        &v_t2,
        OPEN_KIND_DISTRESS,
        1,
        1,
        6,
        inc_t2,
        0,
        Some(p_a),
        None,
        "SEED_T2_TXT",
    );
    let _ = t1_text_relay.on_rx_open_frame(
        &f_t2_seed,
        LORA_MAX_FRAME_LEN,
        1_000,
        NodeRole::RouterBackbone,
        &our_id,
        true,
    );
    let _ = t1_text_relay.pop_next_relay();
    // Fill 5 x Tier-1 + 3 x TEXT.
    for k in 0u8..5 {
        let id_k = derive_id(0xF1 + k, 0);
        let f_k = build_simple_frame(
            &id_k,
            OPEN_KIND_DISTRESS,
            1,
            1,
            6,
            [0xF1 + k; 8],
            0,
            None,
            None,
            "T1_SLOT",
        );
        assert!(matches!(
            t1_text_relay.on_rx_open_frame(
                &f_k,
                LORA_MAX_FRAME_LEN,
                3_000 + u64::from(k) * 1_200,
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
    for k in 0u8..3 {
        let id_txt = derive_id(0xA1 + k, 0);
        let f_txt = build_simple_frame(
            &id_txt,
            OPEN_KIND_TEXT,
            1,
            1,
            3,
            [0u8; 8],
            0,
            None,
            None,
            "TXT_SLOT",
        );
        assert!(matches!(
            t1_text_relay.on_rx_open_frame(
                &f_txt,
                LORA_MAX_FRAME_LEN,
                12_000 + u64::from(k) * 1_200,
                NodeRole::RouterBackbone,
                &our_id,
                true,
            ),
            OpenRxOutcome::Verified {
                relay_queued: true,
                relay_tier: Some(OpenRelayTier::Text),
                ..
            }
        ));
    }
    assert_eq!(t1_text_relay.pending_relay_count(), 8);
    // Arriving Tier-2 MUST evict a TEXT, keeping all 5 Tier-1 frames intact!
    let f_t2_arr = build_simple_frame(
        &v_t2,
        OPEN_KIND_DISTRESS,
        1,
        2,
        6,
        inc_t2,
        200,
        Some(p_b),
        None,
        "T2_ARRIVE",
    );
    assert!(matches!(
        t1_text_relay.on_rx_open_frame(
            &f_t2_arr,
            LORA_MAX_FRAME_LEN,
            20_000,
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
    let mut popped_tiers = Vec::new();
    while let Some(item) = t1_text_relay.pop_next_relay() {
        popped_tiers.push(item.tier());
    }
    assert_eq!(
        popped_tiers
            .iter()
            .filter(|t| **t == OpenRelayTier::DistressNewIncident)
            .count(),
        5,
        "arriving T2 must evict TEXT before reclaiming excess Tier 1"
    );
    assert_eq!(
        popped_tiers
            .iter()
            .filter(|t| **t == OpenRelayTier::DistressChangedFixOrFirstKey)
            .count(),
        1
    );
    assert_eq!(
        popped_tiers
            .iter()
            .filter(|t| **t == OpenRelayTier::Text)
            .count(),
        2,
        "exactly one TEXT slot must have been evicted"
    );
    // Also pin exact Tier 0/1 pop yield at consecutive_tier01_pops == 2 (kills 2 -> 3 mutant):
    // Seed pop was Tier-1 (#1), popped_tiers[0] is Tier-1 (#2), so popped_tiers[1] MUST yield to T2!
    assert_eq!(popped_tiers[0], OpenRelayTier::DistressNewIncident);
    assert_eq!(
        popped_tiers[1],
        OpenRelayTier::DistressChangedFixOrFirstKey,
        "yield_tier01 must yield to waiting T2 after exact 2 consecutive Tier-1 pops (not 3)"
    );

    // Same priority rule for ReclaimExcessCancel vs TEXT:
    // Queue 3 x tracked Cancel + 5 x TEXT (full 8 slots). Arriving T1 MUST evict a TEXT, keeping all 3 Cancels!
    let mut cancel_text_relay = OpenSosEngine::new();
    cancel_text_relay.set_non_urgent_pow_floor(0);
    for k in 0u8..3 {
        let cid = derive_id(0x31 + k, 0);
        let cinc = [0x31 + k; 8];
        let sd = build_simple_frame(
            &cid,
            OPEN_KIND_DISTRESS,
            1,
            1,
            6,
            cinc,
            0,
            None,
            None,
            "SEED_CT",
        );
        let _ = cancel_text_relay.on_rx_open_frame(
            &sd,
            LORA_MAX_FRAME_LEN,
            1_000 + u64::from(k) * 1_200,
            NodeRole::RouterBackbone,
            &our_id,
            true,
        );
        let _ = cancel_text_relay.pop_next_relay();
    }
    for k in 0u8..3 {
        let cid = derive_id(0x31 + k, 0);
        let cinc = [0x31 + k; 8];
        let cf = build_simple_frame(
            &cid,
            OPEN_KIND_DISTRESS_CANCEL,
            1,
            2,
            6,
            cinc,
            20,
            None,
            None,
            "CT_CANCEL",
        );
        assert!(matches!(
            cancel_text_relay.on_rx_open_frame(
                &cf,
                LORA_MAX_FRAME_LEN,
                10_000 + u64::from(k) * 1_200,
                NodeRole::RouterBackbone,
                &our_id,
                true,
            ),
            OpenRxOutcome::Verified {
                relay_queued: true,
                relay_tier: Some(OpenRelayTier::DistressCancel),
                ..
            }
        ));
    }
    for k in 0u8..5 {
        let id_txt = derive_id(0x41 + k, 0);
        let f_txt = build_simple_frame(
            &id_txt,
            OPEN_KIND_TEXT,
            1,
            1,
            3,
            [0u8; 8],
            0,
            None,
            None,
            "CT_TXT",
        );
        assert!(matches!(
            cancel_text_relay.on_rx_open_frame(
                &f_txt,
                LORA_MAX_FRAME_LEN,
                20_000 + u64::from(k) * 1_200,
                NodeRole::RouterBackbone,
                &our_id,
                true,
            ),
            OpenRxOutcome::Verified {
                relay_queued: true,
                relay_tier: Some(OpenRelayTier::Text),
                ..
            }
        ));
    }
    let hv_ct = derive_id(0x4F, 0);
    let f_ct_t1 = build_simple_frame(
        &hv_ct,
        OPEN_KIND_DISTRESS,
        1,
        1,
        6,
        [0x4F; 8],
        0,
        None,
        None,
        "CT_T1",
    );
    assert!(matches!(
        cancel_text_relay.on_rx_open_frame(
            &f_ct_t1,
            LORA_MAX_FRAME_LEN,
            30_000,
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
    let mut ct_tiers = Vec::new();
    while let Some(item) = cancel_text_relay.pop_next_relay() {
        ct_tiers.push(item.tier());
    }
    assert_eq!(
        ct_tiers
            .iter()
            .filter(|t| **t == OpenRelayTier::DistressCancel)
            .count(),
        3,
        "arriving DISTRESS must evict TEXT before reclaiming excess cancels"
    );
    assert_eq!(
        ct_tiers
            .iter()
            .filter(|t| **t == OpenRelayTier::Text)
            .count(),
        4
    );

    // Exact Tier-1 cap pin (kills MAX_QUEUED_TIER1_NEW_INCIDENTS 4 -> 6 mutant):
    // Fill 5 x Tier-1 + 3 x Tier-2 (ZERO non-DISTRESS slots). Arriving 4th Tier-2 MUST reclaim
    // the 5th Tier-1 (leaving 4 x T1 + 4 x T2), and then a lower-priority Tier-4 keep-alive MUST
    // NOT reclaim below cap 4!
    let mut cap_relay = OpenSosEngine::new();
    // Seed 5 tracked incidents and pop their initial SOS so their follow-ups are Tier-2 / Tier-4.
    for k in 0u8..5 {
        let vid_k = derive_id(0x20 + k, 0);
        let inc_k = [0x20 + k; 8];
        let sd = build_simple_frame(
            &vid_k,
            OPEN_KIND_DISTRESS,
            1,
            1,
            6,
            inc_k,
            0,
            Some(p_a),
            None,
            "CAP_SEED",
        );
        let _ = cap_relay.on_rx_open_frame(
            &sd,
            LORA_MAX_FRAME_LEN,
            1_000 + u64::from(k) * 1_200,
            NodeRole::RouterBackbone,
            &our_id,
            true,
        );
        let _ = cap_relay.pop_next_relay();
    }
    // Enqueue 5 x Tier-1 + 3 x Tier-2 (full 8 slots, zero TEXT/URGENT).
    for k in 0u8..5 {
        let nt1 = derive_id(0x2A + k, 0);
        let f = build_simple_frame(
            &nt1,
            OPEN_KIND_DISTRESS,
            1,
            1,
            6,
            [0x2A + k; 8],
            0,
            None,
            None,
            "CAP_T1",
        );
        assert!(matches!(
            cap_relay.on_rx_open_frame(
                &f,
                LORA_MAX_FRAME_LEN,
                10_000 + u64::from(k) * 1_200,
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
    for k in 0u8..3 {
        let vid_k = derive_id(0x20 + k, 0);
        let inc_k = [0x20 + k; 8];
        let f2 = build_simple_frame(
            &vid_k,
            OPEN_KIND_DISTRESS,
            1,
            2,
            6,
            inc_k,
            200,
            Some(p_b),
            None,
            "CAP_T2",
        );
        assert!(matches!(
            cap_relay.on_rx_open_frame(
                &f2,
                LORA_MAX_FRAME_LEN,
                20_000 + u64::from(k) * 1_200,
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
    }
    assert_eq!(cap_relay.pending_relay_count(), 8);
    // 4th Tier-2 MUST reclaim excess Tier-1 (5 -> 4); the drained 4 x T1 + 4 x T2 asserts below
    // pin the exact slot counts and kill the MAX_QUEUED_TIER1_NEW_INCIDENTS 4 -> 6 mutant.
    let vid_3 = derive_id(0x23, 0);
    let f2_fourth = build_simple_frame(
        &vid_3,
        OPEN_KIND_DISTRESS,
        1,
        2,
        6,
        [0x23; 8],
        200,
        Some(p_b),
        None,
        "CAP_T2_4TH",
    );
    assert!(matches!(
        cap_relay.on_rx_open_frame(
            &f2_fourth,
            LORA_MAX_FRAME_LEN,
            30_000,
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
    // Now queue holds 4 x T1 + 4 x T2: a lower-priority Tier-4 keep-alive MUST NOT reclaim below cap 4!
    let vid_4 = derive_id(0x24, 0);
    let f4_ka = build_simple_frame(
        &vid_4,
        OPEN_KIND_DISTRESS,
        1,
        2,
        6,
        [0x24; 8],
        300,
        Some(p_a),
        None,
        "CAP_T4_KA",
    );
    assert!(matches!(
        cap_relay.on_rx_open_frame(
            &f4_ka,
            LORA_MAX_FRAME_LEN,
            350_000,
            NodeRole::RouterBackbone,
            &our_id,
            true,
        ),
        OpenRxOutcome::Verified {
            relay_queued: false,
            ..
        }
    ));
    let mut cap_tiers = Vec::new();
    while let Some(item) = cap_relay.pop_next_relay() {
        cap_tiers.push(item.tier());
    }
    assert_eq!(cap_tiers.len(), 8);
    assert_eq!(
        cap_tiers
            .iter()
            .filter(|t| **t == OpenRelayTier::DistressNewIncident)
            .count(),
        4,
        "4th Tier-2 must reclaim excess Tier-1 down to MAX_QUEUED_TIER1_NEW_INCIDENTS (4)"
    );
    assert_eq!(
        cap_tiers
            .iter()
            .filter(|t| **t == OpenRelayTier::DistressChangedFixOrFirstKey)
            .count(),
        4,
        "queue must retain all 4 Tier-2 frames (kills MAX_QUEUED_TIER1_NEW_INCIDENTS 4 -> 6 mutant)"
    );

    // Pin Tier-5 untracked cancel eviction via NonDistressOnly BEFORE ReclaimExcessTier1:
    // Fill 5 x Tier-1 + 2 x Tier-2 + 1 x Tier-5 (untracked cancel, cancel_count = 1 <= 2).
    // An arriving 3rd Tier-2 MUST evict the untracked Tier-5 cancel (leaving 5 x T1 + 3 x T2 + 0 x T5)
    // rather than skipping T5 and reclaiming one of the 5 Tier-1 new-incident frames.
    let mut t5_relay = OpenSosEngine::new();
    for k in 0u8..3 {
        let vid_k = derive_id(0x60 + k, 0);
        let inc_k = [0x60 + k; 8];
        let sd = build_simple_frame(
            &vid_k,
            OPEN_KIND_DISTRESS,
            1,
            1,
            6,
            inc_k,
            0,
            Some(p_a),
            None,
            "T5_SEED",
        );
        let _ = t5_relay.on_rx_open_frame(
            &sd,
            LORA_MAX_FRAME_LEN,
            1_000 + u64::from(k) * 1_200,
            NodeRole::RouterBackbone,
            &our_id,
            true,
        );
        let _ = t5_relay.pop_next_relay();
    }
    for k in 0u8..5 {
        let nt1 = derive_id(0x68 + k, 0);
        let f = build_simple_frame(
            &nt1,
            OPEN_KIND_DISTRESS,
            1,
            1,
            6,
            [0x68 + k; 8],
            0,
            None,
            None,
            "T5_T1",
        );
        assert!(matches!(
            t5_relay.on_rx_open_frame(
                &f,
                LORA_MAX_FRAME_LEN,
                10_000 + u64::from(k) * 1_200,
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
    for k in 0u8..2 {
        let vid_k = derive_id(0x60 + k, 0);
        let f2 = build_simple_frame(
            &vid_k,
            OPEN_KIND_DISTRESS,
            1,
            2,
            6,
            [0x60 + k; 8],
            200,
            Some(p_b),
            None,
            "T5_T2",
        );
        assert!(matches!(
            t5_relay.on_rx_open_frame(
                &f2,
                LORA_MAX_FRAME_LEN,
                20_000 + u64::from(k) * 1_200,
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
    }
    let untracked_id = derive_id(0x6F, 0);
    let f_t5 = build_simple_frame(
        &untracked_id,
        OPEN_KIND_DISTRESS_CANCEL,
        1,
        1,
        7,
        [0x6F; 8],
        0,
        None,
        None,
        "T5_UNTRACKED",
    );
    assert!(matches!(
        t5_relay.on_rx_open_frame(
            &f_t5,
            LORA_MAX_FRAME_LEN,
            25_000,
            NodeRole::RouterBackbone,
            &our_id,
            true,
        ),
        OpenRxOutcome::Verified {
            relay_queued: true,
            relay_tier: Some(OpenRelayTier::DistressCancelUntracked),
            ..
        }
    ));
    assert_eq!(t5_relay.pending_relay_count(), 8);
    let vid_2 = derive_id(0x62, 0);
    let f2_third = build_simple_frame(
        &vid_2,
        OPEN_KIND_DISTRESS,
        1,
        2,
        6,
        [0x62; 8],
        200,
        Some(p_b),
        None,
        "T5_T2_3RD",
    );
    assert!(matches!(
        t5_relay.on_rx_open_frame(
            &f2_third,
            LORA_MAX_FRAME_LEN,
            30_000,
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
    let mut t5_tiers = Vec::new();
    while let Some(item) = t5_relay.pop_next_relay() {
        t5_tiers.push(item.tier());
    }
    assert_eq!(t5_tiers.len(), 8);
    assert_eq!(
        t5_tiers
            .iter()
            .filter(|t| **t == OpenRelayTier::DistressCancelUntracked)
            .count(),
        0,
        "arriving DISTRESS must evict untracked T5 cancel before reclaiming excess Tier-1"
    );
    assert_eq!(
        t5_tiers
            .iter()
            .filter(|t| **t == OpenRelayTier::DistressNewIncident)
            .count(),
        5,
        "all 5 Tier-1 new-incident frames must survive when an untracked T5 cancel is available to evict"
    );
    assert_eq!(
        t5_tiers
            .iter()
            .filter(|t| **t == OpenRelayTier::DistressChangedFixOrFirstKey)
            .count(),
        3
    );

    // Hop-0 dedup pre-emption fix (claude-kestrel #5 / KA-37-style hop-aware Open dedup):
    // A hop-0 replay of a genuine DISTRESS MUST NOT suppress relaying of a subsequent higher-hop
    // copy of the same signed frame, while equal-or-lower subsequent copies remain suppressed.
    let mut hop_relay = OpenSosEngine::new();
    let hop_v = OpenIdentity::derive_from_seeds(&[0xE1; 32], &[0xE2; 32], 0).unwrap();
    let mut hop_f = [0u8; LORA_MAX_FRAME_LEN];
    let hop_params = OpenFrameParams {
        epoch: 1,
        seq: 1,
        hop_start: 3,
        kind: OPEN_KIND_DISTRESS,
        incident_id: [0xE3; 8],
        secs_since_activation: 0,
        batt_pct: 80,
        battery_critical: false,
        triage: [0, 0],
        ext: &[],
        position: None,
        gps_utc: None,
        challenge_echo: None,
        text: "hop0 dedup test",
        include_dh_key: false,
    };
    let hop_n = hop_v
        .build_frame(&hop_params, LORA_MAX_FRAME_LEN, &mut hop_f)
        .unwrap();
    let mut hop0_copy = hop_f[..hop_n].to_vec();
    hop0_copy[0] &= 0xF0; // spoofed/degraded hop_limit = 0
    let r0 = hop_relay.on_rx_open_frame(
        &hop0_copy,
        LORA_MAX_FRAME_LEN,
        1_000,
        NodeRole::Client,
        &[0x99; 8],
        true,
    );
    assert!(matches!(
        r0,
        OpenRxOutcome::Verified {
            relay_queued: false,
            ..
        }
    ));
    // Monotonic verified hop upgrade (Finding A + B): attacker sends hop 0, then hop 1 (even if
    // hop 1 already popped and transmitted!), BEFORE the genuine hop 3 copy arrives. Non-queued
    // upgrades run through `verify_strict` (bounded <= 7 verifies/frame), return `HopUpgraded`
    // (never re-adding to inbox), and genuine hop 3 is relayed at hop_limit = 2!
    let mut hop1_copy = hop_f[..hop_n].to_vec();
    hop1_copy[0] = (hop1_copy[0] & 0xF0) | 1;
    let calls_after_h0 = hop_relay.verify_calls();
    let r1 = hop_relay.on_rx_open_frame(
        &hop1_copy,
        LORA_MAX_FRAME_LEN,
        2_050,
        NodeRole::Client,
        &[0x99; 8],
        true,
    );
    assert!(matches!(
        r1,
        OpenRxOutcome::HopUpgraded {
            relay_queued: true,
            ..
        }
    ));
    assert_eq!(hop_relay.verify_calls(), calls_after_h0 + 1);
    // Pop hop 1 as if it already aired with crippled hop_limit = 0.
    let popped_h1 = hop_relay.pop_next_relay().expect("hop1 queued");
    assert_eq!(popped_h1.frame_bytes()[0], 0);

    let mut hop3_copy = hop_f[..hop_n].to_vec();
    hop3_copy[0] = (hop3_copy[0] & 0xF0) | 3; // genuine hop_limit = 3 arrives after hop 0 + hop 1
    let r3 = hop_relay.on_rx_open_frame(
        &hop3_copy,
        LORA_MAX_FRAME_LEN,
        3_100,
        NodeRole::Client,
        &[0x99; 8],
        true,
    );
    assert!(
        matches!(
            r3,
            OpenRxOutcome::HopUpgraded {
                relay_queued: true,
                ..
            }
        ),
        "genuine hop-3 copy MUST NOT be defeated by prior hop-0 + hop-1 replays, got {r3:?}"
    );
    let popped_h3 = hop_relay
        .pop_next_relay()
        .expect("genuine hop-3 copy must be relayed at hop_limit = 2");
    assert_eq!(popped_h3.frame_bytes()[0], 2);
    assert_eq!(
        hop_relay.verify_calls(),
        calls_after_h0 + 2,
        "non-queued monotonic upgrades (0 -> 1 -> 3) must verify each new enqueue"
    );
    // Repeated hop-3 copy is now caught pre-crypto as RingDuplicate.
    assert_eq!(
        hop_relay.on_rx_open_frame(
            &hop3_copy,
            LORA_MAX_FRAME_LEN,
            3_200,
            NodeRole::Client,
            &[0x99; 8],
            true,
        ),
        OpenRxOutcome::Dropped(OpenDropReason::RingDuplicate)
    );
    assert_eq!(hop_relay.verify_calls(), calls_after_h0 + 2);
}

#[test]
fn new_e1_lazy_open_epoch_bumps_once_per_boot_only_at_first_open_tx() {
    let mut storage = MemSecureStorage::new();
    let mut rng = StubRng::new(0x5555_6666);

    // Boot 1 (virgin): no flash write, open_epoch = 1.
    let mut e1 = OpenSosEngine::boot_from_storage(&mut storage, &mut rng, 1_000).unwrap();
    assert!(!e1.was_persisted_on_boot());
    assert_eq!(e1.persisted_state().open_epoch, 1);

    // First SOS activated & cancelled -> `open_sos.bin` now exists on flash with open_epoch = 1.
    e1.activate_incident([0xAA; 8], false, 2_000, &mut storage)
        .unwrap();
    assert_eq!(e1.persisted_state().open_epoch, 1);
    assert!(e1.cancel_incident(3_000, &mut storage).unwrap());

    // 5 subsequent idle non-SOS reboots AFTER the first SOS: `open_epoch` MUST stay 1 and NEVER
    // write flash on boot (breaking lockstep with private `node.epoch` after first SOS too!).
    for boot_idx in 0u64..5 {
        let eb =
            OpenSosEngine::boot_from_storage(&mut storage, &mut rng, 10_000 + boot_idx * 1_000)
                .unwrap();
        assert!(
            !eb.was_persisted_on_boot(),
            "NEW-E1: idle post-SOS boot {boot_idx} must NOT write open_sos.bin"
        );
        assert_eq!(
            eb.persisted_state().open_epoch,
            1,
            "NEW-E1: idle post-SOS boot {boot_idx} must NOT bump open_epoch"
        );
    }

    // Boot 6: first Open TX lazily bumps open_epoch 1 -> 2 and persists once; second TX stays at 2.
    let mut e6 = OpenSosEngine::boot_from_storage(&mut storage, &mut rng, 20_000).unwrap();
    assert!(!e6.was_persisted_on_boot());
    assert_eq!(e6.persisted_state().open_epoch, 1);
    assert!(e6.ensure_tx_epoch_ready(&mut storage).unwrap());
    assert_eq!(e6.persisted_state().open_epoch, 2);
    assert!(!e6.ensure_tx_epoch_ready(&mut storage).unwrap());
    assert_eq!(e6.persisted_state().open_epoch, 2);

    // Boot 7: activating a new SOS incident lazily bumps open_epoch 2 -> 3 atomically.
    let mut e7 = OpenSosEngine::boot_from_storage(&mut storage, &mut rng, 30_000).unwrap();
    assert!(!e7.was_persisted_on_boot());
    assert_eq!(e7.persisted_state().open_epoch, 2);
    e7.activate_incident([0xBB; 8], false, 31_000, &mut storage)
        .unwrap();
    assert_eq!(e7.persisted_state().open_epoch, 3);
}

struct FlakyStorage {
    inner: MemSecureStorage,
    fail_writes: bool,
}

impl SecureStorage for FlakyStorage {
    fn read(&self, key: &str, out: &mut [u8]) -> Result<usize, StorageError> {
        self.inner.read(key, out)
    }

    fn write(&mut self, key: &str, data: &[u8]) -> Result<(), StorageError> {
        if self.fail_writes {
            return Err(StorageError::Io);
        }
        self.inner.write(key, data)
    }
}

#[test]
fn pr51_findings_a_b_c_e_security_and_transactional_regressions() {
    // --- Finding A + B: forged higher-hop frame fails verify_strict; byte-exact queued upgrade
    // is verify-free ONLY for strictly higher hop and never re-triggers INTERROGATE. ---
    let mut relay = OpenSosEngine::new();
    let victim = derive_id(0x71, 0);
    let valid_sos = build_simple_frame(
        &victim,
        OPEN_KIND_DISTRESS,
        1,
        1,
        5,
        [0x71; 8],
        0,
        None,
        None,
        "HELP",
    );
    let mut h1 = valid_sos.clone();
    h1[0] = 1;
    assert!(matches!(
        relay.on_rx_open_frame(
            &h1,
            LORA_MAX_FRAME_LEN,
            1_000,
            NodeRole::RouterBackbone,
            &[0x22; 8],
            true
        ),
        OpenRxOutcome::Verified {
            relay_queued: true,
            ..
        }
    ));
    let calls_1 = relay.verify_calls();

    // Forged higher-hop frame sharing (open_pub, epoch, seq) with invalid signature MUST fail
    // byte-exact queue match AND fail verify_strict (never silently upgraded or accepted!).
    let mut forged_h2 = valid_sos.clone();
    forged_h2[0] = 2;
    let last_idx = forged_h2.len() - 1;
    forged_h2[last_idx] ^= 0xFF;
    assert_eq!(
        relay.on_rx_open_frame(
            &forged_h2,
            LORA_MAX_FRAME_LEN,
            2_000,
            NodeRole::RouterBackbone,
            &[0x22; 8],
            true
        ),
        OpenRxOutcome::Dropped(OpenDropReason::InvalidSignature)
    );
    assert_eq!(relay.verify_calls(), calls_1 + 1);

    // Lower-hop echo while a higher-hop copy sits in relay_queue (even after seen_ring eviction!)
    // MUST NOT trigger try_upgrade_queued_relay_hop and MUST drop as ReplayDuplicate at 0 verifies.
    let mut h3 = valid_sos.clone();
    h3[0] = 3;
    assert!(matches!(
        relay.on_rx_open_frame(
            &h3,
            LORA_MAX_FRAME_LEN,
            2_100,
            NodeRole::RouterBackbone,
            &[0x22; 8],
            true
        ),
        OpenRxOutcome::HopUpgraded {
            relay_queued: true,
            ..
        }
    ));
    assert_eq!(relay.verify_calls(), calls_1 + 1); // byte-exact in-place upgrade
    relay.set_non_urgent_pow_floor(0);
    for i in 0u32..70 {
        let sender = derive_id(0x88, i);
        let txt = build_simple_frame(&sender, OPEN_KIND_TEXT, 1, 1, 3, [0; 8], 0, None, None, "X");
        let _ = relay.on_rx_open_frame(
            &txt,
            LORA_MAX_FRAME_LEN,
            10_000 + u64::from(i) * 1_000,
            NodeRole::Leaf,
            &[0x22; 8],
            true,
        );
    }
    let calls_after_evict = relay.verify_calls();
    let mut h2 = valid_sos.clone();
    h2[0] = 2;
    assert_eq!(
        relay.on_rx_open_frame(
            &h2,
            LORA_MAX_FRAME_LEN,
            90_000,
            NodeRole::RouterBackbone,
            &[0x22; 8],
            true
        ),
        OpenRxOutcome::Dropped(OpenDropReason::ReplayDuplicate),
        "lower-hop copy after ring eviction must NOT match queued higher-hop slot"
    );
    assert_eq!(relay.verify_calls(), calls_after_evict);

    // --- Finding B: higher-hop INTERROGATE upgrade returns HopUpgraded (never re-answers). ---
    let mut victim_eng = OpenSosEngine::new();
    let mut v_store = MemSecureStorage::new();
    let inc = [0x44; 8];
    victim_eng
        .activate_incident(inc, false, 1_000, &mut v_store)
        .unwrap();
    // Advance past activation burst so next steady beacon is >30 s away (triggers EmitImmediateAnswer).
    let mut bf1 = [0u8; LORA_MAX_FRAME_LEN];
    let mut bf2 = [0u8; LORA_MAX_FRAME_LEN];
    for t in [1_000u64, 31_000, 91_000, 211_000] {
        let _ = victim_eng.poll_scheduled_distress_tx(
            &victim,
            t,
            7,
            0xFF,
            [0, 0],
            None,
            None,
            "",
            &mut bf1,
            &mut bf2,
            &mut v_store,
        );
    }
    let resp = derive_id(0x72, 0);
    let mut interr_h0 = build_simple_frame(
        &resp,
        OPEN_KIND_INTERROGATE,
        1,
        1,
        3,
        inc,
        0,
        None,
        Some(0xDEAD_BEEF),
        "",
    );
    interr_h0[0] = 0;
    victim_eng.set_non_urgent_pow_floor(0);
    let first_interr = victim_eng.on_rx_open_frame(
        &interr_h0,
        LORA_MAX_FRAME_LEN,
        215_000,
        NodeRole::Leaf,
        &[0x33; 8],
        true,
    );
    assert!(matches!(
        first_interr,
        OpenRxOutcome::Verified {
            interrogate_action: InterrogateAction::EmitImmediateAnswer { nonce: 0xDEAD_BEEF },
            ..
        }
    ));
    let mut interr_h3 = interr_h0.clone();
    interr_h3[0] = 3;
    let upgrade_interr = victim_eng.on_rx_open_frame(
        &interr_h3,
        LORA_MAX_FRAME_LEN,
        217_000,
        NodeRole::Leaf,
        &[0x33; 8],
        true,
    );
    assert!(
        matches!(
            upgrade_interr,
            OpenRxOutcome::HopUpgraded {
                relay_queued: false,
                ..
            }
        ),
        "higher-hop INTERROGATE upgrade must return HopUpgraded, got {upgrade_interr:?}"
    );

    // --- Finding C: transactional ensure_tx_epoch_ready & activate_incident on write failure ---
    let mut flaky = FlakyStorage {
        inner: MemSecureStorage::new(),
        fail_writes: false,
    };
    let mut rng = StubRng::new(0x1122_3344);
    let mut b1 = OpenSosEngine::boot_from_storage(&mut flaky, &mut rng, 1_000).unwrap();
    b1.activate_incident([0xAA; 8], false, 2_000, &mut flaky)
        .unwrap();
    assert!(b1.cancel_incident(3_000, &mut flaky).unwrap());

    // Reboot idle: open_epoch = 1 on flash, lazy bump owed.
    let mut b2 = OpenSosEngine::boot_from_storage(&mut flaky, &mut rng, 10_000).unwrap();
    assert_eq!(b2.persisted_state().open_epoch, 1);

    // Inject flash write failure during ensure_tx_epoch_ready -> RAM & flags MUST NOT mutate!
    flaky.fail_writes = true;
    assert_eq!(
        b2.ensure_tx_epoch_ready(&mut flaky),
        Err(StorageError::Io),
        "C: ensure_tx_epoch_ready must propagate write error"
    );
    assert_eq!(
        b2.persisted_state().open_epoch,
        1,
        "C: failed write must NOT bump open_epoch in RAM"
    );
    // Inject flash write failure during activate_incident -> MUST NOT activate or beacon!
    assert_eq!(
        b2.activate_incident([0xBB; 8], false, 11_000, &mut flaky),
        Err(StorageError::Io)
    );
    assert!(
        !b2.is_distress_active(),
        "C: failed activate_incident must NOT leave incident_active=true"
    );
    assert_eq!(
        b2.persisted_state().open_epoch,
        1,
        "C: failed activate_incident must NOT bump open_epoch in RAM"
    );
    let mut f1 = [0u8; LORA_MAX_FRAME_LEN];
    let mut f2 = [0u8; LORA_MAX_FRAME_LEN];
    assert!(
        b2.poll_scheduled_distress_tx(
            &victim,
            12_000,
            7,
            0xFF,
            [0, 0],
            None,
            None,
            "",
            &mut f1,
            &mut f2,
            &mut flaky
        )
        .unwrap()
        .is_none(),
        "C: failed activate_incident must NOT emit distress beacons"
    );

    // Once flash recovers, ensure_tx_epoch_ready retries cleanly and returns Ok(true) with epoch=2!
    flaky.fail_writes = false;
    assert_eq!(b2.ensure_tx_epoch_ready(&mut flaky), Ok(true));
    assert_eq!(b2.persisted_state().open_epoch, 2);
    assert_eq!(b2.ensure_tx_epoch_ready(&mut flaky), Ok(false));

    // Reboot idle again (open_epoch = 2): fail activate_incident once, then recover and succeed!
    let mut b3 = OpenSosEngine::boot_from_storage(&mut flaky, &mut rng, 20_000).unwrap();
    assert_eq!(b3.persisted_state().open_epoch, 2);
    flaky.fail_writes = true;
    assert_eq!(
        b3.activate_incident([0xCC; 8], false, 21_000, &mut flaky),
        Err(StorageError::Io)
    );
    assert!(!b3.is_distress_active());
    assert_eq!(b3.persisted_state().open_epoch, 2);
    flaky.fail_writes = false;
    b3.activate_incident([0xCC; 8], false, 22_000, &mut flaky)
        .unwrap();
    assert!(b3.is_distress_active());
    assert_eq!(b3.persisted_state().open_epoch, 3);

    // --- Finding E + Option 2: restore_failed fails closed on Open TEXT & flash writes, while
    //     `activate_incident_ephemeral` still lets SOS transmit in RAM under a fresh TRNG
    //     corrupt-recovery generation WITHOUT ever persisting or overwriting `open_sos.bin`! ---
    let mut failed = OpenSosEngine::new();
    failed.mark_restore_failed();
    assert!(failed.is_restore_failed());
    assert_eq!(
        failed.ensure_tx_epoch_ready(&mut flaky),
        Err(StorageError::Io)
    );
    assert_eq!(
        failed.activate_incident([0xDD; 8], false, 30_000, &mut flaky),
        Err(StorageError::Io)
    );
    assert!(!failed.is_distress_active());
    let eph_gen = failed
        .activate_incident_ephemeral([0xDD; 8], false, 30_000, &mut rng)
        .unwrap();
    assert_ne!(
        eph_gen & 0x8000_0000,
        0,
        "Option 2: ephemeral SOS generation must live in disjoint high-bit TRNG space"
    );
    assert!(failed.is_distress_active());
    assert!(failed.is_ephemeral_sos());
    assert_eq!(failed.persisted_state().open_epoch, 1);
    assert_eq!(
        failed.ensure_tx_epoch_ready(&mut flaky),
        Err(StorageError::Io),
        "Option 2: Open TEXT must STILL fail closed on ephemeral SOS boot"
    );
    let eph_id = derive_id(0x71, eph_gen);
    let mut ef1 = [0u8; LORA_MAX_FRAME_LEN];
    let mut ef2 = [0u8; LORA_MAX_FRAME_LEN];
    assert!(
        failed
            .poll_scheduled_distress_tx(
                &eph_id,
                30_000,
                7,
                0xFF,
                [0, 0],
                None,
                None,
                "EPH SOS",
                &mut ef1,
                &mut ef2,
                &mut flaky
            )
            .unwrap()
            .is_some(),
        "Option 2: ephemeral SOS must emit signed DISTRESS beacons"
    );
    failed
        .set_assumed_region(RegionId::Eu868SubG3, AssumedRegionSource::Gnss, &mut flaky)
        .unwrap();
    assert!(failed.cancel_incident(35_000, &mut flaky).unwrap());
    assert!(failed.has_pending_cancel());
    assert!(failed.is_ephemeral_mode());
    // Stored flash record must STILL hold b3's (gen=0, epoch=3), NEVER overwritten by ephemeral SOS!
    let verify_b4 = OpenSosEngine::boot_from_storage(&mut flaky, &mut rng, 40_000).unwrap();
    assert_eq!(verify_b4.persisted_state().open_id_gen, 0);
    assert_eq!(verify_b4.persisted_state().open_epoch, 4); // active b3 auto-resumed 3 -> 4

    // --- 17-mutant killers: U05, U10, U06, U03, E06, E07, E08 ---
    // U05 / U10 / U06: two distinct valid DISTRESS frames of IDENTICAL wire length queued at hop 1.
    // Upgrading bravo at hop 4 MUST raise ONLY bravo in place to `4 - 1 = 3` (kills U05, U10)
    // while leaving equal-length alpha untouched at `0` (kills U06).
    let mut u_relay = OpenSosEngine::new();
    let victim_alpha = derive_id(0x91, 0);
    let victim_bravo = derive_id(0x92, 0);
    let alpha_full = build_simple_frame(
        &victim_alpha,
        OPEN_KIND_DISTRESS,
        1,
        1,
        7,
        [0x91; 8],
        0,
        None,
        None,
        "SAME_LEN",
    );
    let bravo_full = build_simple_frame(
        &victim_bravo,
        OPEN_KIND_DISTRESS,
        1,
        1,
        7,
        [0x92; 8],
        0,
        None,
        None,
        "SAME_LEN",
    );
    assert_eq!(
        alpha_full.len(),
        bravo_full.len(),
        "U06 fixture requires equal-length queued frames"
    );
    let mut alpha_h1 = alpha_full.clone();
    alpha_h1[0] = 1;
    let mut bravo_h1 = bravo_full.clone();
    bravo_h1[0] = 1;
    assert!(matches!(
        u_relay.on_rx_open_frame(
            &alpha_h1,
            LORA_MAX_FRAME_LEN,
            1_000,
            NodeRole::RouterBackbone,
            &[0x55; 8],
            true
        ),
        OpenRxOutcome::Verified {
            relay_queued: true,
            ..
        }
    ));
    assert!(matches!(
        u_relay.on_rx_open_frame(
            &bravo_h1,
            LORA_MAX_FRAME_LEN,
            2_000,
            NodeRole::RouterBackbone,
            &[0x55; 8],
            true
        ),
        OpenRxOutcome::Verified {
            relay_queued: true,
            ..
        }
    ));
    let u_calls = u_relay.verify_calls();
    // Forged frame of identical length at hop 4 MUST NOT match either queued slot (kills U06).
    let mut forged_same_len = bravo_full.clone();
    forged_same_len[0] = 4;
    let forged_last = forged_same_len.len() - 1;
    forged_same_len[forged_last] ^= 0x3C;
    assert_eq!(
        u_relay.on_rx_open_frame(
            &forged_same_len,
            LORA_MAX_FRAME_LEN,
            3_000,
            NodeRole::RouterBackbone,
            &[0x55; 8],
            true
        ),
        OpenRxOutcome::Dropped(OpenDropReason::InvalidSignature)
    );
    assert_eq!(u_relay.verify_calls(), u_calls + 1);

    // Genuine bravo at hop 4 upgrades bravo in place at 0 verifies to outbound hop 3 (`4 - 1`).
    let mut bravo_h4 = bravo_full.clone();
    bravo_h4[0] = 4;
    assert!(matches!(
        u_relay.on_rx_open_frame(
            &bravo_h4,
            LORA_MAX_FRAME_LEN,
            3_100,
            NodeRole::RouterBackbone,
            &[0x55; 8],
            true
        ),
        OpenRxOutcome::HopUpgraded {
            relay_queued: true,
            ..
        }
    ));
    assert_eq!(u_relay.verify_calls(), u_calls + 1);

    let mut alpha_popped_hop = None;
    let mut bravo_popped_hop = None;
    while let Some(q) = u_relay.pop_next_relay() {
        let parsed_q =
            kestrel_core::open::parse_open_pre_verify(q.frame_bytes(), LORA_MAX_FRAME_LEN).unwrap();
        if parsed_q.open_pub == *victim_alpha.open_pub() {
            alpha_popped_hop = Some(q.frame_bytes()[0]);
        } else if parsed_q.open_pub == *victim_bravo.open_pub() {
            bravo_popped_hop = Some(q.frame_bytes()[0]);
        }
    }
    assert_eq!(
        bravo_popped_hop,
        Some(3),
        "U05/U10: bravo queued outbound hop must be upgraded in place to 4 - 1 = 3"
    );
    assert_eq!(
        alpha_popped_hop,
        Some(0),
        "U06: equal-length distinct alpha queued outbound hop MUST remain untouched at 0"
    );

    // U03 killer: after bravo was upgraded in place (1 -> 4) and popped, evict `seen_ring` with
    // 70 TEXT frames, then replay bravo at hop 2 (1 < 2 < 4). Because the in-place upgrade
    // refreshed `distress_dedup` to best_hop = 4, hop 2 MUST drop pre-crypto as ReplayDuplicate!
    u_relay.set_non_urgent_pow_floor(0);
    for i in 0u32..70 {
        let sender = derive_id(0x95, i);
        let txt = build_simple_frame(&sender, OPEN_KIND_TEXT, 1, 1, 3, [0; 8], 0, None, None, "T");
        let _ = u_relay.on_rx_open_frame(
            &txt,
            LORA_MAX_FRAME_LEN,
            10_000 + u64::from(i) * 1_000,
            NodeRole::Leaf,
            &[0x55; 8],
            true,
        );
    }
    let calls_before_u03 = u_relay.verify_calls();
    let mut bravo_h2 = bravo_full.clone();
    bravo_h2[0] = 2;
    assert_eq!(
        u_relay.on_rx_open_frame(
            &bravo_h2,
            LORA_MAX_FRAME_LEN,
            90_000,
            NodeRole::RouterBackbone,
            &[0x55; 8],
            true
        ),
        OpenRxOutcome::Dropped(OpenDropReason::ReplayDuplicate),
        "U03: in-place queue upgrade must refresh class dedup best_hop so hop 2 drops after ring eviction"
    );
    assert_eq!(u_relay.verify_calls(), calls_before_u03);

    // E06 killer: auto-resume boot MUST persist the bumped open_epoch directly to storage BEFORE
    // returning from `boot_from_storage`.
    let mut e06_store = MemSecureStorage::new();
    let mut e06_rng = StubRng::new(0xE060_E060);
    let mut e06_b1 = OpenSosEngine::boot_from_storage(&mut e06_store, &mut e06_rng, 1_000).unwrap();
    e06_b1
        .activate_incident([0xE6; 8], false, 2_000, &mut e06_store)
        .unwrap();
    let e06_b2 = OpenSosEngine::boot_from_storage(&mut e06_store, &mut e06_rng, 10_000).unwrap();
    assert!(e06_b2.was_persisted_on_boot());
    assert_eq!(e06_b2.persisted_state().open_epoch, 2);
    let mut raw_e06 = [0u8; 64];
    let n_e06 = e06_store
        .read(kestrel_node::open_sos::OPEN_SOS_STORAGE_KEY, &mut raw_e06)
        .unwrap();
    let dec_e06 = kestrel_node::open_sos::PersistedOpenState::decode(&raw_e06[..n_e06]).unwrap();
    assert_eq!(
        dec_e06.open_epoch, 2,
        "E06: auto-resume boot must have persisted bumped open_epoch=2 to flash before returning"
    );

    // E07 / E08 killers: lazy u16::MAX wrap on BOTH `ensure_tx_epoch_ready` AND `activate_incident`
    // MUST advance `open_id_gen` by +1 and reset `open_epoch` to 1 on flash!
    let mut wrap_store1 = MemSecureStorage::new();
    let wrap_st1 = kestrel_node::open_sos::PersistedOpenState {
        open_id_gen: 7,
        mint_cursor_gen: 8,
        open_epoch: u16::MAX,
        incident_active: false,
        incident_is_test: false,
        incident_id: [0u8; 8],
        secs_since_activation: 0,
        assumed_region: None,
        assumed_source: AssumedRegionSource::None,
        rotation_lock_remaining_s: 0,
    };
    wrap_store1
        .write(
            kestrel_node::open_sos::OPEN_SOS_STORAGE_KEY,
            &wrap_st1.encode(),
        )
        .unwrap();
    let mut wrap_eng1 =
        OpenSosEngine::boot_from_storage(&mut wrap_store1, &mut e06_rng, 1_000).unwrap();
    assert!(!wrap_eng1.was_persisted_on_boot());
    assert_eq!(wrap_eng1.persisted_state().open_id_gen, 7);
    assert_eq!(wrap_eng1.persisted_state().open_epoch, u16::MAX);
    assert_eq!(wrap_eng1.ensure_tx_epoch_ready(&mut wrap_store1), Ok(true));
    assert_eq!(
        wrap_eng1.persisted_state().open_id_gen,
        8,
        "E07/E08: lazy u16::MAX wrap in ensure_tx_epoch_ready must increment open_id_gen"
    );
    assert_eq!(wrap_eng1.persisted_state().open_epoch, 1);
    let mut raw_w1 = [0u8; 64];
    let n_w1 = wrap_store1
        .read(kestrel_node::open_sos::OPEN_SOS_STORAGE_KEY, &mut raw_w1)
        .unwrap();
    let dec_w1 = kestrel_node::open_sos::PersistedOpenState::decode(&raw_w1[..n_w1]).unwrap();
    assert_eq!((dec_w1.open_id_gen, dec_w1.open_epoch), (8, 1));

    let mut wrap_store2 = MemSecureStorage::new();
    let wrap_st2 = kestrel_node::open_sos::PersistedOpenState {
        open_id_gen: 9,
        mint_cursor_gen: 10,
        open_epoch: u16::MAX,
        incident_active: false,
        incident_is_test: false,
        incident_id: [0u8; 8],
        secs_since_activation: 0,
        assumed_region: None,
        assumed_source: AssumedRegionSource::None,
        rotation_lock_remaining_s: 0,
    };
    wrap_store2
        .write(
            kestrel_node::open_sos::OPEN_SOS_STORAGE_KEY,
            &wrap_st2.encode(),
        )
        .unwrap();
    let mut wrap_eng2 =
        OpenSosEngine::boot_from_storage(&mut wrap_store2, &mut e06_rng, 1_000).unwrap();
    wrap_eng2
        .activate_incident([0xE8; 8], false, 2_000, &mut wrap_store2)
        .unwrap();
    assert_eq!(
        wrap_eng2.persisted_state().open_id_gen,
        10,
        "E07/E08: lazy u16::MAX wrap in activate_incident must increment open_id_gen"
    );
    assert_eq!(wrap_eng2.persisted_state().open_epoch, 1);

    // --- Option 2-A relay promotion: changed non-empty DISTRESS text promotes past the 270 s
    //     keep-alive thinning gate into `DistressChangedFixOrFirstKey`, identical repeated text
    //     remains thinned, and a second distinct text promotes again (same per-origin bucket). ---
    let mut txt_relay = OpenSosEngine::new();
    let txt_victim = derive_id(0xA4, 0);
    let txt_inc = [0xA4; 8];
    let same_pos = Some(OpenPosition {
        lat_e7: 377_749_000,
        lon_e7: -1_224_194_000,
        alt_m: 42,
        acc_m: 8,
        fix_age_s: 2,
        src: POS_SRC_GNSS,
        precision_flags: 0,
    });
    let send_to_relay = |eng: &mut OpenSosEngine, seq: u32, now_ms: u64, secs: u32, text: &str| {
        let f = build_simple_frame(
            &txt_victim,
            OPEN_KIND_DISTRESS,
            1,
            seq,
            7,
            txt_inc,
            secs,
            same_pos,
            None,
            text,
        );
        eng.on_rx_open_frame(
            &f,
            LORA_MAX_FRAME_LEN,
            now_ms,
            NodeRole::RouterBackbone,
            &[0x66; 8],
            true,
        )
    };
    // Frames 1 & 2: initial new-incident pair (both empty text, identical position).
    assert!(matches!(
        send_to_relay(&mut txt_relay, 1, 1_000, 0, ""),
        OpenRxOutcome::Verified {
            relay_queued: true,
            relay_tier: Some(OpenRelayTier::DistressNewIncident),
            ..
        }
    ));
    let _ = txt_relay.pop_next_relay();
    assert!(matches!(
        send_to_relay(&mut txt_relay, 2, 31_000, 30, ""),
        OpenRxOutcome::Verified {
            relay_queued: true,
            relay_tier: Some(OpenRelayTier::DistressNewIncident),
            ..
        }
    ));
    let _ = txt_relay.pop_next_relay();
    // Frame 3 (within 270 s thin window, unchanged pos, still empty text): thinned.
    assert!(matches!(
        send_to_relay(&mut txt_relay, 3, 40_000, 39, ""),
        OpenRxOutcome::Verified {
            relay_queued: false,
            relay_tier: None,
            ..
        }
    ));
    // Frame 4 (within 270 s thin window, unchanged pos, NEW non-empty text): PROMOTED!
    assert!(matches!(
        send_to_relay(&mut txt_relay, 4, 50_000, 49, "LEG BROKEN NEED EVAC"),
        OpenRxOutcome::Verified {
            relay_queued: true,
            relay_tier: Some(OpenRelayTier::DistressChangedFixOrFirstKey),
            ..
        }
    ));
    let _ = txt_relay.pop_next_relay();
    // Frame 5 (within 270 s thin window, unchanged pos, IDENTICAL text): thinned!
    assert!(matches!(
        send_to_relay(&mut txt_relay, 5, 60_000, 59, "LEG BROKEN NEED EVAC"),
        OpenRxOutcome::Verified {
            relay_queued: false,
            relay_tier: None,
            ..
        }
    ));
    // Frame 6 (within 270 s thin window, unchanged pos, SECOND distinct text): PROMOTED!
    assert!(matches!(
        send_to_relay(&mut txt_relay, 6, 70_000, 69, "MOVED TO NORTH RIDGE"),
        OpenRxOutcome::Verified {
            relay_queued: true,
            relay_tier: Some(OpenRelayTier::DistressChangedFixOrFirstKey),
            ..
        }
    ));

    // --- SF-17: active SOS on flash surviving brownout/reboot when boot epoch write FAILS
    //     MUST auto-resume immediately in RAM-only ephemeral mode under a fresh disjoint TRNG
    //     generation (`0x8000_0000 | rng`, `open_epoch = 1`), preserving `incident_id` & test flag,
    //     emitting steady DISTRESS beacons without ever writing or altering `open_sos.bin`! ---
    let mut sf17_store = FlakyStorage {
        inner: MemSecureStorage::new(),
        fail_writes: false,
    };
    let mut sf17_rng = StubRng::new(0x5F17_5F17);
    let mut sf17_b1 =
        OpenSosEngine::boot_from_storage(&mut sf17_store, &mut sf17_rng, 1_000).unwrap();
    sf17_b1
        .activate_incident([0x17; 8], false, 2_000, &mut sf17_store)
        .unwrap();
    let mut snap_before = [0u8; 64];
    let snap_n = sf17_store
        .read(
            kestrel_node::open_sos::OPEN_SOS_STORAGE_KEY,
            &mut snap_before,
        )
        .unwrap();
    sf17_store.fail_writes = true;
    let mut sf17_b2 =
        OpenSosEngine::boot_from_storage(&mut sf17_store, &mut sf17_rng, 50_000).unwrap();
    assert!(
        sf17_b2.is_distress_active(),
        "SF-17: active SOS must auto-resume on boot write failure"
    );
    assert!(
        sf17_b2.is_ephemeral_sos() && sf17_b2.is_restore_failed(),
        "SF-17: resumed SOS on write failure must enter RAM-only ephemeral + restore_failed mode"
    );
    assert!(!sf17_b2.was_persisted_on_boot());
    assert_ne!(
        sf17_b2.persisted_state().open_id_gen & 0x8000_0000,
        0,
        "SF-17: resumed ephemeral generation must live in disjoint high-bit TRNG space"
    );
    assert_eq!(sf17_b2.persisted_state().open_epoch, 1);
    assert_eq!(sf17_b2.persisted_state().incident_id, [0x17; 8]);
    assert!(!sf17_b2.persisted_state().incident_is_test);
    let sf17_eph_id = derive_id(0x71, sf17_b2.persisted_state().open_id_gen);
    let mut resume_frame_a = [0u8; LORA_MAX_FRAME_LEN];
    let mut resume_frame_b = [0u8; LORA_MAX_FRAME_LEN];
    assert!(
        sf17_b2
            .poll_scheduled_distress_tx(
                &sf17_eph_id,
                50_000,
                7,
                0xFF,
                [0, 0],
                None,
                None,
                "",
                &mut resume_frame_a,
                &mut resume_frame_b,
                &mut sf17_store,
            )
            .unwrap()
            .is_some(),
        "SF-17: resumed ephemeral SOS must immediately emit steady DISTRESS beacons"
    );
    sf17_store.fail_writes = false;
    let mut snap_after = [0u8; 64];
    let snap_n2 = sf17_store
        .read(
            kestrel_node::open_sos::OPEN_SOS_STORAGE_KEY,
            &mut snap_after,
        )
        .unwrap();
    assert_eq!(
        &snap_before[..snap_n],
        &snap_after[..snap_n2],
        "SF-17: ephemeral boot resume must NEVER modify open_sos.bin on flash"
    );

    // --- E07b killer: boot auto-resume (`incident_active == true`) at `open_epoch == u16::MAX`
    //     MUST increment `open_id_gen` by +1 and reset `open_epoch` to 1 both in RAM and on flash! ---
    let mut e07b_store = MemSecureStorage::new();
    let e07b_state = kestrel_node::open_sos::PersistedOpenState {
        open_id_gen: 14,
        mint_cursor_gen: 15,
        open_epoch: u16::MAX,
        incident_active: true,
        incident_is_test: false,
        incident_id: [0xE7; 8],
        secs_since_activation: 90,
        assumed_region: None,
        assumed_source: AssumedRegionSource::None,
        rotation_lock_remaining_s: 0,
    };
    e07b_store
        .write(
            kestrel_node::open_sos::OPEN_SOS_STORAGE_KEY,
            &e07b_state.encode(),
        )
        .unwrap();
    let e07b_eng = OpenSosEngine::boot_from_storage(&mut e07b_store, &mut e06_rng, 20_000).unwrap();
    assert!(e07b_eng.is_distress_active());
    assert!(e07b_eng.was_persisted_on_boot());
    assert_eq!(
        e07b_eng.persisted_state().open_id_gen,
        15,
        "E07b: boot auto-resume at u16::MAX MUST increment open_id_gen"
    );
    assert_eq!(e07b_eng.persisted_state().open_epoch, 1);
    let mut raw_e07b = [0u8; 64];
    let n_e07b = e07b_store
        .read(kestrel_node::open_sos::OPEN_SOS_STORAGE_KEY, &mut raw_e07b)
        .unwrap();
    let dec_e07b = kestrel_node::open_sos::PersistedOpenState::decode(&raw_e07b[..n_e07b]).unwrap();
    assert_eq!(
        (dec_e07b.open_id_gen, dec_e07b.open_epoch),
        (15, 1),
        "E07b: boot auto-resume u16::MAX wrap MUST persist (open_id_gen=15, open_epoch=1) to flash"
    );
}

#[test]
fn pr51_middle_way_node_write_trng_double_fault_interrogate_and_cancel() {
    struct FlakyStore {
        inner: MemSecureStorage,
        fail_writes: bool,
    }
    impl SecureStorage for FlakyStore {
        fn read(&self, key: &str, out: &mut [u8]) -> Result<usize, StorageError> {
            self.inner.read(key, out)
        }
        fn write(&mut self, key: &str, value: &[u8]) -> Result<(), StorageError> {
            if self.fail_writes {
                return Err(StorageError::Io);
            }
            self.inner.write(key, value)
        }
    }

    // MW01 literal constant pin: high-bit base MUST be exactly 0x8000_0000.
    assert_eq!(
        kestrel_node::open_sos::OPEN_TRNG_FAULT_SEQ_BASE,
        0x8000_0000
    );

    // Boot 1: persist an active SOS incident cleanly on flash.
    let mut store = FlakyStore {
        inner: MemSecureStorage::new(),
        fail_writes: false,
    };
    let mut good_rng = StubRng::new(0x5151_5151);
    let mut b1 = OpenSosEngine::boot_from_storage(&mut store, &mut good_rng, 1_000).unwrap();
    b1.activate_incident([0x99; 8], false, 2_000, &mut store)
        .unwrap();
    let gen = b1.persisted_state().open_id_gen;
    let id = derive_id(0x99, gen);

    // Boot 2 (MW11 / MW06): BOTH flash write AND hardware TRNG fail during boot auto-resume ->
    // enters deterministic beacon-only TRNG-fault mode with dm_window closed and seq=0x8000_0001..
    store.fail_writes = true;
    let mut bad_rng = StubRng::failing();
    let mut eng = OpenSosEngine::boot_from_storage(&mut store, &mut bad_rng, 50_000).unwrap();
    assert!(
        eng.is_distress_active()
            && eng.is_restore_failed()
            && eng.is_trng_failed()
            && !eng.is_ephemeral_sos()
            && !eng.was_persisted_on_boot(),
        "MW11: node write+TRNG double fault MUST enter TRNG-failed beacon-only mode"
    );
    assert!(
        !eng.dm_window().is_open(50_000),
        "MW06: boot_from_storage MUST NOT open dm_window when TRNG failed"
    );

    // Scheduled distress TX airs deterministically at literal seq=0x8000_0001, Single without DH,
    // keeping dm_window closed!
    let mut f1 = [0u8; LORA_MAX_FRAME_LEN];
    let mut f2 = [0u8; LORA_MAX_FRAME_LEN];
    let poll_out = eng
        .poll_scheduled_distress_tx(
            &id,
            50_000,
            7,
            0xFF,
            [0, 0],
            None,
            None,
            "Long distress payload that would normally split into DISTRESS_KEY if DH were enabled!",
            &mut f1,
            &mut f2,
            &mut store,
        )
        .unwrap()
        .expect("TRNG-fault beacon must emit immediately on boot");
    let DistressBuildOutcome::Single {
        frame1_len,
        dh_inline,
    } = poll_out
    else {
        panic!("MW14: TRNG-fault scheduled beacon must NEVER emit a DISTRESS_KEY pair");
    };
    assert!(!dh_inline);
    let p1 = parse_open_pre_verify(&f1[..frame1_len], LORA_MAX_FRAME_LEN).unwrap();
    assert_eq!(p1.kind, OPEN_KIND_DISTRESS);
    assert_eq!(p1.header.seq, 0x8000_0001);
    assert!(p1.open_x25519.is_none());
    assert!(verify_open_signature(&p1, &f1[..frame1_len]).is_ok());
    assert!(
        !eng.dm_window().is_open(50_100),
        "scheduled beacon in TRNG-fault mode must NOT open dm_window"
    );

    // MW08 / MW10: INTERROGATE answer in TRNG-fault mode MUST suppress open_x25519 (Single, no
    // DISTRESS_KEY pair) AND MUST keep dm_window closed!
    let interr_out = eng
        .build_interrogate_answer(
            &id,
            51_000,
            7,
            0xFF,
            [0, 0],
            None,
            None,
            0xCAFE_BABE,
            "Long interrogate answer payload that would split into DISTRESS_KEY if DH were enabled!",
            &mut f1,
            &mut f2,
        )
        .unwrap();
    let DistressBuildOutcome::Single {
        frame1_len: interr_len,
        dh_inline: interr_dh,
    } = interr_out
    else {
        panic!(
            "MW10/MW14: INTERROGATE answer in TRNG-fault mode must NEVER emit DISTRESS_KEY pair"
        );
    };
    assert!(!interr_dh);
    let p_interr = parse_open_pre_verify(&f1[..interr_len], LORA_MAX_FRAME_LEN).unwrap();
    assert_eq!(p_interr.kind, OPEN_KIND_DISTRESS);
    assert_eq!(p_interr.header.seq, 0x8000_0002);
    assert_eq!(p_interr.challenge_echo, Some(0xCAFE_BABE));
    assert!(
        p_interr.open_x25519.is_none(),
        "MW10: INTERROGATE answer in TRNG-fault mode must omit open_x25519"
    );
    assert!(verify_open_signature(&p_interr, &f1[..interr_len]).is_ok());
    assert!(
        !eng.dm_window().is_open(51_100),
        "MW08: INTERROGATE answer in TRNG-fault mode must NOT open dm_window"
    );

    // MW12: cancel_incident in TRNG-fault mode MUST skip flash persist (return Ok(true) despite
    // failing storage) and emit a valid signed DISTRESS_CANCEL at literal seq=0x8000_0003!
    assert_eq!(
        eng.cancel_incident(52_000, &mut store),
        Ok(true),
        "MW12: cancel_incident in TRNG-fault mode must skip flash persist and succeed"
    );
    assert!(!eng.is_distress_active());
    assert!(eng.has_pending_cancel());
    let cancel_len = eng
        .poll_cancel_tx(&id, 52_000, 7, 0xFF, "", &mut f1)
        .unwrap()
        .expect("cancel frame must emit immediately");
    let p_cancel = parse_open_pre_verify(&f1[..cancel_len], LORA_MAX_FRAME_LEN).unwrap();
    assert_eq!(p_cancel.kind, OPEN_KIND_DISTRESS_CANCEL);
    assert_eq!(p_cancel.header.seq, 0x8000_0003);
    assert!(verify_open_signature(&p_cancel, &f1[..cancel_len]).is_ok());
}

#[test]
fn p0_1_persist_retry_async_durability_pending_clean_fault_timeout_and_revert() {
    use kestrel_hal::WriteDurabilityState;
    use kestrel_node::open_sos::{
        CancelFlushOutcome, PersistRetryOutcome, PersistedOpenState, OPEN_SOS_STORAGE_KEY,
        PERSIST_RETRY_BACKOFFS_MS, PERSIST_RETRY_FLUSH_TIMEOUT_MS, PERSIST_RETRY_MAX_ATTEMPTS,
    };

    struct AsyncDurabilityStore {
        map: std::collections::HashMap<String, Vec<u8>>,
        durability: WriteDurabilityState,
        writes: usize,
        commits: usize,
    }

    impl AsyncDurabilityStore {
        fn new(durability: WriteDurabilityState) -> Self {
            Self {
                map: std::collections::HashMap::new(),
                durability,
                writes: 0,
                commits: 0,
            }
        }
    }

    impl SecureStorage for AsyncDurabilityStore {
        fn read(&self, key: &str, out: &mut [u8]) -> Result<usize, StorageError> {
            let v = self.map.get(key).ok_or(StorageError::NotFound)?;
            if v.len() > out.len() {
                return Err(StorageError::Io);
            }
            out[..v.len()].copy_from_slice(v);
            Ok(v.len())
        }

        fn write(&mut self, key: &str, value: &[u8]) -> Result<(), StorageError> {
            self.writes += 1;
            self.map.insert(key.to_string(), value.to_vec());
            Ok(())
        }

        fn write_durability_state(&self) -> WriteDurabilityState {
            self.durability
        }
    }

    let mut rng = StubRng::new(0x5A);
    let mut eng = OpenSosEngine::new();
    eng.activate_incident_ephemeral(
        [0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38],
        false,
        1_000,
        &mut rng,
    )
    .expect("ephemeral activate");
    assert!(eng.is_ephemeral_sos());
    assert!(!eng.is_persist_retry_awaiting_flush());
    assert_eq!(eng.persist_retry_attempts(), 0);
    assert_eq!(
        eng.persist_retry_next_ms(),
        1_000 + PERSIST_RETRY_BACKOFFS_MS[0]
    );

    let mut st = AsyncDurabilityStore::new(WriteDurabilityState::Pending);

    // 1. Due at t = 31_000: write + commit succeed into mirror, durability == Pending -> AwaitingFlush!
    let t1 = 1_000 + PERSIST_RETRY_BACKOFFS_MS[0];
    assert_eq!(
        eng.try_persist_retry_step(t1, &mut st, |s| {
            s.commits += 1;
            Ok(())
        }),
        PersistRetryOutcome::AwaitingFlush
    );
    assert!(
        eng.is_ephemeral_sos(),
        "Pending flush MUST keep EPHEMERAL latched"
    );
    assert!(eng.is_persist_retry_awaiting_flush());
    assert!(
        eng.has_active_on_disk(),
        "AU-01: write landed in mirror -> active_on_disk set"
    );
    assert_eq!(
        eng.persist_retry_attempts(),
        0,
        "Pending flush must not burn attempt count"
    );
    assert_eq!(st.writes, 1);
    assert_eq!(st.commits, 1);

    // Repeated polls while Pending (< timeout) MUST NOT re-write flash or clear EPHEMERAL.
    for dt in [100u64, 500, 2_000, PERSIST_RETRY_FLUSH_TIMEOUT_MS - 1] {
        assert_eq!(
            eng.try_persist_retry_step(t1 + dt, &mut st, |s| {
                s.commits += 1;
                Ok(())
            }),
            PersistRetryOutcome::AwaitingFlush
        );
        assert!(eng.is_ephemeral_sos());
        assert_eq!(st.writes, 1);
        assert_eq!(st.commits, 1);
    }

    // 2. Clean-time read-back mismatch (tamper open_epoch while Pending) MUST fail closed!
    let raw = st.map.get(OPEN_SOS_STORAGE_KEY).cloned().expect("record");
    let mut tampered = PersistedOpenState::decode(&raw).expect("decode");
    tampered.open_epoch = tampered.open_epoch.wrapping_add(1);
    st.map
        .insert(OPEN_SOS_STORAGE_KEY.to_string(), tampered.encode().to_vec());
    st.durability = WriteDurabilityState::Clean;
    let t2 = t1 + 500;
    assert_eq!(
        eng.try_persist_retry_step(t2, &mut st, |s| {
            s.commits += 1;
            Ok(())
        }),
        PersistRetryOutcome::Failed
    );
    assert!(
        eng.is_ephemeral_sos(),
        "Clean-time field mismatch MUST stay EPHEMERAL"
    );
    assert!(!eng.is_persist_retry_awaiting_flush());
    assert_eq!(eng.persist_retry_attempts(), 1);
    assert_eq!(
        eng.persist_retry_next_ms(),
        t2 + PERSIST_RETRY_BACKOFFS_MS[1]
    );

    // 3. Next due retry enters AwaitingFlush, then Pending -> Clean with exact match -> Persisted!
    st.durability = WriteDurabilityState::Pending;
    let t3 = t2 + PERSIST_RETRY_BACKOFFS_MS[1];
    assert_eq!(
        eng.try_persist_retry_step(t3, &mut st, |s| {
            s.commits += 1;
            Ok(())
        }),
        PersistRetryOutcome::AwaitingFlush
    );
    assert!(eng.is_ephemeral_sos());
    assert_eq!(st.writes, 2);
    st.durability = WriteDurabilityState::Clean;
    assert_eq!(
        eng.try_persist_retry_step(t3 + 250, &mut st, |s| {
            s.commits += 1;
            Ok(())
        }),
        PersistRetryOutcome::Persisted
    );
    assert!(
        !eng.is_ephemeral_sos(),
        "Clean + exact read-back clears EPHEMERAL"
    );
    assert!(!eng.is_restore_failed());
    assert!(!eng.is_persist_retry_awaiting_flush());
    assert_eq!(eng.persist_retry_next_ms(), 0);
    assert_eq!(st.writes, 2, "Clean check must not issue another write");

    // 4. Late flush fault on active non-ephemeral SOS reverts back to ephemeral + arms retry!
    let t4 = t3 + 1_000;
    st.durability = WriteDurabilityState::Faulted;
    assert_eq!(
        eng.try_persist_retry_step(t4, &mut st, |_| Ok(())),
        PersistRetryOutcome::RevertedToEphemeralOnFlushFault
    );
    assert!(
        eng.is_ephemeral_sos(),
        "Faulted on active SOS MUST revert to EPHEMERAL"
    );
    assert_eq!(
        eng.persist_retry_attempts(),
        1,
        "D2: monotonic attempt count preserved"
    );
    assert_eq!(
        eng.persist_retry_next_ms(),
        t4 + PERSIST_RETRY_BACKOFFS_MS[1]
    );
    // Next poll before backoff due is Idle (no repeated revert spam).
    assert_eq!(
        eng.try_persist_retry_step(t4 + 100, &mut st, |_| Ok(())),
        PersistRetryOutcome::Idle
    );

    // 5. Immediate Faulted right after mirror write fails closed (never AwaitingFlush or Persisted).
    let t5 = t4 + PERSIST_RETRY_BACKOFFS_MS[1];
    assert_eq!(
        eng.try_persist_retry_step(t5, &mut st, |s| {
            s.commits += 1;
            Ok(())
        }),
        PersistRetryOutcome::Failed
    );
    assert!(eng.is_ephemeral_sos());
    assert!(!eng.is_persist_retry_awaiting_flush());
    assert_eq!(eng.persist_retry_attempts(), 2);
    assert_eq!(
        eng.persist_retry_next_ms(),
        t5 + PERSIST_RETRY_BACKOFFS_MS[2]
    );

    // 6. Pending -> Faulted mid-flush fails cleanly and advances backoff.
    st.durability = WriteDurabilityState::Pending;
    let t6 = t5 + PERSIST_RETRY_BACKOFFS_MS[2];
    assert_eq!(
        eng.try_persist_retry_step(t6, &mut st, |s| {
            s.commits += 1;
            Ok(())
        }),
        PersistRetryOutcome::AwaitingFlush
    );
    st.durability = WriteDurabilityState::Faulted;
    let t6_fault = t6 + 200;
    assert_eq!(
        eng.try_persist_retry_step(t6_fault, &mut st, |_| Ok(())),
        PersistRetryOutcome::Failed
    );
    assert!(eng.is_ephemeral_sos());
    assert!(!eng.is_persist_retry_awaiting_flush());
    assert_eq!(eng.persist_retry_attempts(), 3);
    assert_eq!(
        eng.persist_retry_next_ms(),
        t6_fault + PERSIST_RETRY_BACKOFFS_MS[3]
    );

    // 7. Pending stuck past PERSIST_RETRY_FLUSH_TIMEOUT_MS times out cleanly & exhausts at 5.
    st.durability = WriteDurabilityState::Pending;
    let t7 = t6_fault + PERSIST_RETRY_BACKOFFS_MS[3];
    assert_eq!(
        eng.try_persist_retry_step(t7, &mut st, |s| {
            s.commits += 1;
            Ok(())
        }),
        PersistRetryOutcome::AwaitingFlush
    );
    assert_eq!(
        eng.try_persist_retry_step(t7 + PERSIST_RETRY_FLUSH_TIMEOUT_MS - 1, &mut st, |_| Ok(())),
        PersistRetryOutcome::AwaitingFlush
    );
    assert_eq!(
        eng.try_persist_retry_step(t7 + PERSIST_RETRY_FLUSH_TIMEOUT_MS, &mut st, |_| Ok(())),
        PersistRetryOutcome::Failed
    );
    assert!(!eng.is_persist_retry_awaiting_flush());
    assert_eq!(eng.persist_retry_attempts(), 4);
    let t8 = t7 + PERSIST_RETRY_FLUSH_TIMEOUT_MS + PERSIST_RETRY_BACKOFFS_MS[4];
    assert_eq!(
        eng.try_persist_retry_step(t8, &mut st, |s| {
            s.commits += 1;
            Ok(())
        }),
        PersistRetryOutcome::AwaitingFlush
    );
    assert_eq!(
        eng.try_persist_retry_step(t8 + PERSIST_RETRY_FLUSH_TIMEOUT_MS, &mut st, |_| Ok(())),
        PersistRetryOutcome::Failed
    );
    assert_eq!(eng.persist_retry_attempts(), PERSIST_RETRY_MAX_ATTEMPTS);
    assert_eq!(eng.persist_retry_next_ms(), 0);
    let writes_after_exhaust = st.writes;
    assert_eq!(
        eng.try_persist_retry_step(t8 + 1_000_000, &mut st, |_| Ok(())),
        PersistRetryOutcome::Idle
    );
    assert_eq!(st.writes, writes_after_exhaust);

    // 8. Cancel while AwaitingFlush clears awaiting flag AND writes incident_active=false (AU-01).
    let mut eng2 = OpenSosEngine::new();
    let mut st2 = AsyncDurabilityStore::new(WriteDurabilityState::Pending);
    eng2.activate_incident_ephemeral(
        [0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48],
        false,
        2_000,
        &mut rng,
    )
    .expect("ephemeral activate 2");
    let tc = 2_000 + PERSIST_RETRY_BACKOFFS_MS[0];
    assert_eq!(
        eng2.try_persist_retry_step(tc, &mut st2, |_| Ok(())),
        PersistRetryOutcome::AwaitingFlush
    );
    assert!(eng2.is_persist_retry_awaiting_flush());
    assert!(eng2.has_active_on_disk());
    assert_eq!(eng2.cancel_incident(tc + 100, &mut st2), Ok(true));
    assert!(!eng2.is_persist_retry_awaiting_flush());
    assert!(eng2.is_cancel_awaiting_flush());
    assert!(
        eng2.has_active_on_disk(),
        "Pending cancel flush must retain has_active_on_disk until Clean + read-back"
    );
    assert_eq!(
        eng2.poll_cancel_flush(tc + 150, &st2),
        CancelFlushOutcome::AwaitingFlush
    );
    st2.durability = WriteDurabilityState::Clean;
    assert_eq!(
        eng2.poll_cancel_flush(tc + 200, &st2),
        CancelFlushOutcome::Saved
    );
    assert!(!eng2.is_cancel_awaiting_flush());
    assert_eq!(eng2.persist_retry_next_ms(), 0);
    assert!(!eng2.has_active_on_disk());
    let rec2 =
        PersistedOpenState::decode(st2.map.get(OPEN_SOS_STORAGE_KEY).expect("cancel record"))
            .expect("decode cancel record");
    assert!(
        !rec2.incident_active,
        "AU-01: cancel during AwaitingFlush must clear incident_active"
    );
}

/// Honest cancel state (follow-on to PR #55): `OpenSosEngine::cancel_incident` keeps
/// `has_active_on_disk() == true` whenever the clear-write fails OR `write_durability_state()` is
/// `Faulted`, clears it on clean/pending write success, and leaves pure RAM-only ephemeral cancels
/// untouched (`has_active_on_disk() == false`).
#[test]
fn honest_cancel_state_keeps_active_on_disk_on_write_error_or_faulted_durability() {
    use kestrel_hal::WriteDurabilityState;
    use kestrel_node::open_sos::{CancelFlushOutcome, PERSIST_RETRY_FLUSH_TIMEOUT_MS};
    use std::collections::HashMap;

    struct CancelTestStore {
        map: HashMap<String, Vec<u8>>,
        fail_write: bool,
        durability: WriteDurabilityState,
        writes: u32,
    }
    impl CancelTestStore {
        fn new() -> Self {
            Self {
                map: HashMap::new(),
                fail_write: false,
                durability: WriteDurabilityState::Clean,
                writes: 0,
            }
        }
    }
    impl SecureStorage for CancelTestStore {
        fn read(&self, key: &str, out: &mut [u8]) -> Result<usize, StorageError> {
            let v = self.map.get(key).ok_or(StorageError::NotFound)?;
            if out.len() < v.len() {
                return Err(StorageError::Io);
            }
            out[..v.len()].copy_from_slice(v);
            Ok(v.len())
        }
        fn write(&mut self, key: &str, value: &[u8]) -> Result<(), StorageError> {
            self.writes += 1;
            if self.fail_write {
                return Err(StorageError::Io);
            }
            self.map.insert(key.to_string(), value.to_vec());
            Ok(())
        }
        fn write_durability_state(&self) -> WriteDurabilityState {
            self.durability
        }
    }

    let mut rng = StubRng::new(0x71);

    // 1. Healthy SOS -> write error at cancel time -> local cancel succeeds, has_active_on_disk stays true.
    let mut st1 = CancelTestStore::new();
    let mut eng1 = OpenSosEngine::new();
    eng1.activate_incident([0x11; 8], false, 1_000, &mut st1)
        .expect("activate 1");
    assert!(eng1.has_active_on_disk());
    st1.fail_write = true;
    assert_eq!(eng1.cancel_incident(2_000, &mut st1), Ok(true));
    assert!(!eng1.is_distress_active());
    assert!(eng1.has_pending_cancel());
    assert!(
        eng1.has_active_on_disk(),
        "failed cancel clear-write must keep has_active_on_disk() == true"
    );

    // 2. Healthy SOS -> write returns Ok into mirror, but durability is Faulted -> has_active_on_disk stays true.
    let mut st2 = CancelTestStore::new();
    let mut eng2 = OpenSosEngine::new();
    eng2.activate_incident([0x22; 8], false, 1_000, &mut st2)
        .expect("activate 2");
    st2.durability = WriteDurabilityState::Faulted;
    assert_eq!(eng2.cancel_incident(2_000, &mut st2), Ok(true));
    assert!(
        eng2.has_active_on_disk(),
        "Faulted durability at cancel time must keep has_active_on_disk() == true even if mirror write returned Ok"
    );

    // 3. Healthy SOS -> write Ok and Clean -> has_active_on_disk cleared immediately;
    //    Pending -> stays active_on_disk + awaiting flush until Clean/Faulted/timeout/read-back.
    let mut st3 = CancelTestStore::new();
    let mut eng3 = OpenSosEngine::new();
    eng3.activate_incident([0x33; 8], false, 1_000, &mut st3)
        .expect("activate 3");
    st3.durability = WriteDurabilityState::Clean;
    assert_eq!(eng3.cancel_incident(2_000, &mut st3), Ok(true));
    assert!(!eng3.is_cancel_awaiting_flush());
    assert!(!eng3.has_active_on_disk());
    eng3.mark_active_on_disk();
    assert!(eng3.has_active_on_disk());

    // 3b. Pending cancel -> Faulted resolves Failed and retains has_active_on_disk.
    let mut st_fault = CancelTestStore::new();
    let mut eng_fault = OpenSosEngine::new();
    eng_fault
        .activate_incident([0x34; 8], false, 1_000, &mut st_fault)
        .expect("activate 3b");
    st_fault.durability = WriteDurabilityState::Pending;
    assert_eq!(eng_fault.cancel_incident(2_000, &mut st_fault), Ok(true));
    assert!(eng_fault.is_cancel_awaiting_flush());
    assert!(eng_fault.has_active_on_disk());
    assert_eq!(
        eng_fault.poll_cancel_flush(2_500, &st_fault),
        CancelFlushOutcome::AwaitingFlush
    );
    st_fault.durability = WriteDurabilityState::Faulted;
    assert_eq!(
        eng_fault.poll_cancel_flush(3_000, &st_fault),
        CancelFlushOutcome::Failed
    );
    assert!(!eng_fault.is_cancel_awaiting_flush());
    assert!(eng_fault.has_active_on_disk());

    // 3c. Pending cancel stuck past PERSIST_RETRY_FLUSH_TIMEOUT_MS resolves Failed.
    let mut st_timeout = CancelTestStore::new();
    let mut eng_timeout = OpenSosEngine::new();
    eng_timeout
        .activate_incident([0x35; 8], false, 1_000, &mut st_timeout)
        .expect("activate 3c");
    st_timeout.durability = WriteDurabilityState::Pending;
    assert_eq!(
        eng_timeout.cancel_incident(2_000, &mut st_timeout),
        Ok(true)
    );
    assert_eq!(
        eng_timeout.poll_cancel_flush(2_000 + PERSIST_RETRY_FLUSH_TIMEOUT_MS - 1, &st_timeout),
        CancelFlushOutcome::AwaitingFlush
    );
    assert_eq!(
        eng_timeout.poll_cancel_flush(2_000 + PERSIST_RETRY_FLUSH_TIMEOUT_MS, &st_timeout),
        CancelFlushOutcome::Failed
    );
    assert!(!eng_timeout.is_cancel_awaiting_flush());
    assert!(eng_timeout.has_active_on_disk());

    // 3d. Pending cancel -> Clean but read-back still shows incident_active=true resolves Failed.
    let mut st_stale = CancelTestStore::new();
    let mut eng_stale = OpenSosEngine::new();
    eng_stale
        .activate_incident([0x36; 8], false, 1_000, &mut st_stale)
        .expect("activate 3d");
    let active_bytes = st_stale.map.get(OPEN_SOS_STORAGE_KEY).cloned().unwrap();
    st_stale.durability = WriteDurabilityState::Pending;
    assert_eq!(eng_stale.cancel_incident(2_000, &mut st_stale), Ok(true));
    st_stale
        .map
        .insert(OPEN_SOS_STORAGE_KEY.to_string(), active_bytes);
    st_stale.durability = WriteDurabilityState::Clean;
    assert_eq!(
        eng_stale.poll_cancel_flush(3_000, &st_stale),
        CancelFlushOutcome::Failed
    );
    assert!(eng_stale.has_active_on_disk());

    // 4. Pure RAM-only ephemeral SOS (never wrote active to flash) -> cancel on Faulted store leaves
    //    has_active_on_disk() == false and performs zero flash writes.
    let mut st4 = CancelTestStore::new();
    st4.fail_write = true;
    st4.durability = WriteDurabilityState::Faulted;
    let mut eng4 = OpenSosEngine::new();
    eng4.activate_incident_ephemeral([0x44; 8], false, 1_000, &mut rng)
        .expect("ephemeral activate 4");
    assert!(!eng4.has_active_on_disk());
    let writes_before = st4.writes;
    assert_eq!(eng4.cancel_incident(2_000, &mut st4), Ok(true));
    assert!(!eng4.has_active_on_disk());
    assert_eq!(st4.writes, writes_before);
}

/// Feed one Open frame to a receiver 1.1 s after the previous one (clear of the verify limiter).
fn feed_open(rx: &mut OpenSosEngine, frame: &[u8], t: &mut u64) -> OpenRxOutcome {
    *t += 1_100;
    rx.on_rx_open_frame(
        frame,
        LORA_MAX_FRAME_LEN,
        *t,
        NodeRole::Client,
        &[0x99; 8],
        true,
    )
}

/// Deep review a4-2: once a receiver has verified a cancel, a replay of one of that incident's
/// older DISTRESS frames MUST NOT re-raise it, even after cheap throwaway-key DISTRESS frames
/// (PoW floor 0) have pushed the old frame out of the 64-entry seen ring and 32-entry dedup.
#[test]
fn deep_review_a4_2_replayed_distress_does_not_reraise_a_cancelled_sos() {
    let victim = derive_id(0x41, 0);
    let inc = [0x11; 8];
    let d10 = build_simple_frame(
        &victim,
        OPEN_KIND_DISTRESS,
        1,
        10,
        7,
        inc,
        5,
        None,
        None,
        "",
    );
    let c20 = build_simple_frame(
        &victim,
        OPEN_KIND_DISTRESS_CANCEL,
        1,
        20,
        7,
        inc,
        6,
        None,
        None,
        "",
    );
    let mut rx = OpenSosEngine::new();
    let mut t = 1_000u64;
    assert!(matches!(
        feed_open(&mut rx, &d10, &mut t),
        OpenRxOutcome::Verified { .. }
    ));
    assert!(matches!(
        feed_open(&mut rx, &c20, &mut t),
        OpenRxOutcome::Verified { .. }
    ));
    for g in 0..100u32 {
        let junk_inc = [0x30, (g >> 8) as u8, g as u8, 1, 1, 1, 1, 1];
        let junk = build_simple_frame(
            &derive_id(0x60, g),
            OPEN_KIND_DISTRESS,
            1,
            1,
            7,
            junk_inc,
            1,
            None,
            None,
            "",
        );
        let _ = feed_open(&mut rx, &junk, &mut t);
    }
    let replay = feed_open(&mut rx, &d10, &mut t);
    assert!(
        !matches!(replay, OpenRxOutcome::Verified { .. }),
        "a4-2: a replayed pre-cancel DISTRESS MUST NOT re-raise the cancelled SOS (got {replay:?})"
    );
}

/// Deep review a4-2: the cancel marks survive a restart (saved and restored by the board), and
/// they never block the same incident resumed under a newer epoch, or a brand-new incident.
#[test]
fn deep_review_a4_2_cancel_marks_survive_restart_and_spare_new_or_resumed_sos() {
    let victim = derive_id(0x42, 0);
    let inc = [0x12; 8];
    let d10 = build_simple_frame(
        &victim,
        OPEN_KIND_DISTRESS,
        1,
        10,
        7,
        inc,
        5,
        None,
        None,
        "",
    );
    let c20 = build_simple_frame(
        &victim,
        OPEN_KIND_DISTRESS_CANCEL,
        1,
        20,
        7,
        inc,
        6,
        None,
        None,
        "",
    );
    let mut before = OpenSosEngine::new();
    let mut t = 1_000u64;
    assert!(matches!(
        feed_open(&mut before, &d10, &mut t),
        OpenRxOutcome::Verified { .. }
    ));
    assert!(matches!(
        feed_open(&mut before, &c20, &mut t),
        OpenRxOutcome::Verified { .. }
    ));
    assert!(
        before.cancel_marks_dirty(),
        "a verified cancel is owed a save"
    );
    let mut saved = [0u8; kestrel_node::open_sos::OPEN_CANCEL_MARKS_ENCODED_LEN];
    let n = before.encode_cancel_marks(&mut saved);

    // Restart: empty rings, marks restored from what the board saved.
    let mut after = OpenSosEngine::new();
    after.restore_cancel_marks(&saved[..n]);
    assert_eq!(
        feed_open(&mut after, &d10, &mut t),
        OpenRxOutcome::Dropped(OpenDropReason::CancelledIncident),
        "a4-2: after a restart the old frame is still refused"
    );
    let resumed = build_simple_frame(&victim, OPEN_KIND_DISTRESS, 2, 1, 7, inc, 9, None, None, "");
    assert!(
        matches!(
            feed_open(&mut after, &resumed, &mut t),
            OpenRxOutcome::Verified { .. }
        ),
        "a4-2: the same incident resumed under a newer epoch still goes through"
    );
    let fresh = build_simple_frame(
        &victim,
        OPEN_KIND_DISTRESS,
        2,
        5,
        7,
        [0x22; 8],
        1,
        None,
        None,
        "",
    );
    assert!(
        matches!(
            feed_open(&mut after, &fresh, &mut t),
            OpenRxOutcome::Verified { .. }
        ),
        "a4-2: a genuinely new SOS with its own incident id still goes through"
    );
}

/// duet-two 1798777317424: a beacon-only (TRNG-fault) seq restarts at `OPEN_TRNG_FAULT_SEQ_BASE`
/// after every boot, so it cannot be ordered against a cancel. A true double-fault boot 2 at
/// BASE+1, after a cancel at BASE+2, MUST NOT be dropped as a cancelled incident.
#[test]
fn deep_review_a4_2_beacon_only_seq_is_exempt_from_the_cancel_check() {
    use kestrel_node::open_sos::OPEN_TRNG_FAULT_SEQ_BASE as BASE;
    let victim = derive_id(0x44, 0);
    let inc = [0x14; 8];
    let frame = |kind, seq| build_simple_frame(&victim, kind, 1, seq, 7, inc, 5, None, None, "");
    let mut e = OpenSosEngine::new();
    let mut t = 1_000u64;
    assert!(matches!(
        feed_open(&mut e, &frame(OPEN_KIND_DISTRESS, BASE + 1), &mut t),
        OpenRxOutcome::Verified { .. }
    ));
    assert!(matches!(
        feed_open(&mut e, &frame(OPEN_KIND_DISTRESS_CANCEL, BASE + 2), &mut t),
        OpenRxOutcome::Verified { .. }
    ));
    // Boot 2 of the same double-faulted device: same key, same fixed incident id, BASE+1 again.
    // A fresh receiver holding only the restored mark, so no replay ring can drop it first.
    let mut saved = [0u8; kestrel_node::open_sos::OPEN_CANCEL_MARKS_ENCODED_LEN];
    let n = e.encode_cancel_marks(&mut saved);
    let mut after = OpenSosEngine::new();
    after.restore_cancel_marks(&saved[..n]);
    let boot2 = build_simple_frame(
        &victim,
        OPEN_KIND_DISTRESS,
        1,
        BASE + 1,
        7,
        inc,
        2,
        None,
        None,
        "go",
    );
    assert!(
        matches!(
            feed_open(&mut after, &boot2, &mut t),
            OpenRxOutcome::Verified { .. }
        ),
        "a beacon-only seq is never dropped by the cancel check"
    );
}

#[test]
fn double_fault_beacon_only_a_per_activation_incident_id_differs_within_boot() {
    let mut storage = MemSecureStorage::new();
    let mut eng = OpenSosEngine::new();
    let fallback_id = [0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44];
    let id = derive_id(0x88, 0);

    // 1. First TRNG-fault beacon-only activation in this boot.
    eng.activate_incident_trng_fault_beacon_only(fallback_id, false, 1_000)
        .expect("first beacon-only activation");
    let inc1 = eng.persisted_state().incident_id;
    let mut buf1 = [0u8; LORA_MAX_FRAME_LEN];
    let mut buf2 = [0u8; LORA_MAX_FRAME_LEN];
    let _ = eng
        .poll_scheduled_distress_tx(
            &id,
            1_000,
            7,
            90,
            [0, 0],
            None,
            None,
            "B1",
            &mut buf1,
            &mut buf2,
            &mut storage,
        )
        .expect("b1");
    assert_eq!(eng.cancel_incident(5_000, &mut storage), Ok(true));

    // 2. Second TRNG-fault beacon-only activation in the SAME boot with the SAME fallback seed ->
    //    MUST produce a distinct non-zero `incident_id` (`!= inc1`)!
    eng.activate_incident_trng_fault_beacon_only(fallback_id, false, 10_000)
        .expect("second beacon-only activation");
    let inc2 = eng.persisted_state().incident_id;
    assert_ne!(inc2, [0u8; 8]);
    assert_ne!(
        inc2, inc1,
        "Fix (a): cancel + re-arm within one boot on dead TRNG must produce a distinct incident_id"
    );
    let _ = eng
        .poll_scheduled_distress_tx(
            &id,
            10_000,
            7,
            90,
            [0, 0],
            None,
            None,
            "B2",
            &mut buf1,
            &mut buf2,
            &mut storage,
        )
        .expect("b2");
    assert_eq!(eng.cancel_incident(15_000, &mut storage), Ok(true));

    // 3. Third activation in the same boot -> distinct from both inc1 and inc2.
    eng.activate_incident_trng_fault_beacon_only(fallback_id, false, 20_000)
        .expect("third beacon-only activation");
    let inc3 = eng.persisted_state().incident_id;
    assert_ne!(inc3, [0u8; 8]);
    assert_ne!(inc3, inc2);
    assert_ne!(inc3, inc1);

    // 4. Across two fresh boots (both seq_offset == 0, same fixed fallback_id) triggered at
    //    different boot uptimes (`now_ms`), `incident_id` MUST also differ (DF v3).
    let mut boot2 = OpenSosEngine::new();
    boot2
        .activate_incident_trng_fault_beacon_only(fallback_id, false, 1_001)
        .expect("boot2 beacon-only activation");
    let inc_boot2 = boot2.persisted_state().incident_id;
    assert_ne!(inc_boot2, [0u8; 8]);
    assert_ne!(
        inc_boot2, inc1,
        "DF v3: fresh boot triggered at a different uptime ms must derive a distinct incident_id"
    );
}

/// claude 1798786195138 item 3b: after a failed commit on restart, one incident can span several
/// random `K_rec` epochs (`>= 0x8000`), which have no order across boots. A cancel heard at boot
/// B's epoch must refuse a pre-cancel copy from boot A, even when boot A's random epoch is higher.
#[test]
fn item_3b_a_higher_random_epoch_copy_of_a_cancelled_incident_is_refused() {
    let victim = derive_id(0x46, 0);
    let inc = [0x3b; 8];
    let boot_a = build_simple_frame(
        &victim,
        OPEN_KIND_DISTRESS,
        0x9abc,
        10,
        7,
        inc,
        5,
        None,
        None,
        "",
    );
    let cancel_b = build_simple_frame(
        &victim,
        OPEN_KIND_DISTRESS_CANCEL,
        0x8123,
        5,
        7,
        inc,
        9,
        None,
        None,
        "",
    );
    let mut rx = OpenSosEngine::new();
    let mut t = 1_000u64;
    assert!(matches!(
        feed_open(&mut rx, &cancel_b, &mut t),
        OpenRxOutcome::Verified { .. }
    ));
    assert_eq!(
        feed_open(&mut rx, &boot_a, &mut t),
        OpenRxOutcome::Dropped(OpenDropReason::CancelledIncident),
        "item 3b: a random-epoch copy of a cancelled incident MUST NOT pass or be relayed"
    );
}

/// Item 3b, the other side: the wider rule keys on the incident, so a new SOS from the same device
/// after the cancel (a fresh incident id, here at a lower random epoch) still goes through.
#[test]
fn item_3b_a_new_sos_from_the_same_device_after_the_cancel_still_shows() {
    let victim = derive_id(0x47, 0);
    let cancel = build_simple_frame(
        &victim,
        OPEN_KIND_DISTRESS_CANCEL,
        0x8123,
        5,
        7,
        [0x3c; 8],
        9,
        None,
        None,
        "",
    );
    let fresh = build_simple_frame(
        &victim,
        OPEN_KIND_DISTRESS,
        0x8001,
        1,
        7,
        [0x3d; 8],
        1,
        None,
        None,
        "",
    );
    let mut rx = OpenSosEngine::new();
    let mut t = 1_000u64;
    assert!(matches!(
        feed_open(&mut rx, &cancel, &mut t),
        OpenRxOutcome::Verified { .. }
    ));
    assert!(
        matches!(
            feed_open(&mut rx, &fresh, &mut t),
            OpenRxOutcome::Verified { .. }
        ),
        "item 3b: a new SOS (new incident id) from the same device MUST still show"
    );
}
