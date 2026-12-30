// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Cross-language deterministic conformance vectors & adversarial boundary tests
//! for Open / SOS (`frame_type = 0x6`, `RFC-0001 SG-9`, `RFC-0002 §2.4`, `RFC-0003 §6`, `RFC-0004 §4.3`).
//!
//! All pinned hex vectors below were generated independently by `reference/kestrel_ref/open.py`
//! and verified byte-for-byte here in `kestrel-core`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::too_many_lines
)]

use kestrel_core::crypto::CryptoError;
use kestrel_core::open::{
    compute_open_tag, derive_open_src_id, parse_open_pre_verify, verify_open_frame,
    DistressBuildOutcome, OpenFrameParams, OpenIdentity, OpenPosition, OPEN_FLAG_HAS_DH_KEY,
    OPEN_FLAG_HAS_POSITION, OPEN_KIND_DISTRESS, OPEN_KIND_DISTRESS_CANCEL, OPEN_KIND_DISTRESS_KEY,
    OPEN_KIND_DISTRESS_TEST, OPEN_KIND_INTERROGATE, OPEN_KIND_TEXT, OPEN_KIND_URGENT,
    OPEN_PREFIX_LEN, OPEN_TEXT_POW_MIN_BITS, POS_SRC_GNSS, POS_SRC_MANUAL, POS_SRC_NONE,
};
use kestrel_core::routing::{HwBand, RegionId, RegionProfile, SosRendezvousPreset};
use kestrel_core::wire::{
    immutable_header_slice, FrameHeader, FrameType, WireError, HEADER_LEN, LORA_MAX_FRAME_LEN,
    LORA_SYNC_WORD_SX126X, OPEN_TAG,
};

const ED_SEED: [u8; 32] = [0x11u8; 32];
const X_SEED: [u8; 32] = [0x22u8; 32];

// Independent Python-reference outputs for (ED_SEED, X_SEED):
const GEN0_OPEN_PUB_HEX: &str = "f3232348c925d61c60034598505b98abfcc6892ad641c086e85b7a2f42a8838e";
const GEN0_OPEN_X25519_HEX: &str =
    "e8f57eecc331bd9f2bf64c6601e19c56fb47d49f30ccaa484df69822e09a464b";
const GEN0_OPEN_SRC_ID_HEX: &str = "35ac6cd8c308f2f1";
const GEN0_POW_BITS: u8 = 5;

const POW12_GEN: u32 = 326;
const POW12_OPEN_PUB_HEX: &str = "ce1468214f376bc910700f4e0d9dc32ac6ed7e31c48469c143cfb0af4549e315";
const POW12_OPEN_X25519_HEX: &str =
    "23dc754d6d80a48d918433dfb775b8165856ae1b8e5e44f8054ed10368c06f45";
const POW12_OPEN_SRC_ID_HEX: &str = "567cec661d376cb1";

const VEC_TEXT_HEX: &str = concat!(
    "0300000000001623567cec661d376cb1756378420100010000000101000000000000000000000000005c000000",
    "547261696c6865616420636c656172",
    "ce1468214f376bc910700f4e0d9dc32ac6ed7e31c48469c143cfb0af4549e315",
    "ca00e846b365f331cfac44efc64192d10a87199667f91a42a22c39f8c132d97e",
    "5fc6c83fc3f28f90e7f3c3a82a70f0639226e5fd514f054d2011cd00b4173307",
);

const VEC_DISTRESS_HEX: &str = concat!(
    "07000000000016e735ac6cd8c308f2f17563784201000200000001811ba1a2a3a4a5a6a7a82c0100004e020104",
    "deadbeef2fff8316954708b7b004050003000100f8aa2d6b68245713",
    "416e6b6c6520696e6a757279207269646765",
    "e8f57eecc331bd9f2bf64c6601e19c56fb47d49f30ccaa484df69822e09a464b",
    "f3232348c925d61c60034598505b98abfcc6892ad641c086e85b7a2f42a8838e",
    "3e203c22d4074db0966495c876216d3b598565132c08a77a1435e7fac32784b9",
    "e97e709fefe0a01fe98ade95f41c401a61cef3a33c8ee9259cef81d1b205540b",
);

const VEC_CANCEL_HEX: &str = concat!(
    "07000000000016e735ac6cd8c308f2f175637842010003000000018300a1a2a3a4a5a6a7a8840300004b000000",
    "53616665207769746820534152",
    "f3232348c925d61c60034598505b98abfcc6892ad641c086e85b7a2f42a8838e",
    "d17cd071a872eed062a20702a48712cba00cb0000a0bbfbd70d39755f28a97e7",
    "61b452051473a01b2f15d36d734a97b676dd3f5ef393357a066a9d0950f9260a",
);

const VEC_INTERROGATE_HEX: &str = concat!(
    "0300000000001663567cec661d376cb175637842010004000000010308a1a2a3a4a5a6a7a80000000058000000",
    "bebafeca5341522d3120636f70793f",
    "ce1468214f376bc910700f4e0d9dc32ac6ed7e31c48469c143cfb0af4549e315",
    "7217d3229180fd3c9cb56102029c17698f77518c242d3974ed9f016a3db7c03f",
    "fcd6def250cceaf6a6e0f71e1e7ca55157dd3675eca0ae049dea9d55819fac07",
);

#[test]
fn python_rust_open_identity_and_pow_vectors_match_exact() {
    assert_eq!(compute_open_tag(), OPEN_TAG);

    let id0 = OpenIdentity::derive_from_seeds(&ED_SEED, &X_SEED, 0).unwrap();
    assert_eq!(hex::encode(id0.open_pub()), GEN0_OPEN_PUB_HEX);
    assert_eq!(hex::encode(id0.open_x25519()), GEN0_OPEN_X25519_HEX);
    assert_eq!(hex::encode(id0.open_src_id()), GEN0_OPEN_SRC_ID_HEX);
    assert_eq!(id0.pow_bits(), GEN0_POW_BITS);

    // Incremental checkpointed minter must hit exact same winning generation POW12_GEN = 326.
    let mut cursor = 0u32;
    let minted = loop {
        let (found, next_gen) =
            OpenIdentity::mint_step(&ED_SEED, &X_SEED, cursor, OPEN_TEXT_POW_MIN_BITS, 64).unwrap();
        cursor = next_gen;
        if let Some(id) = found {
            break id;
        }
        assert!(cursor <= 1024);
    };
    assert_eq!(minted.generation(), POW12_GEN);
    assert_eq!(minted.pow_bits(), 12);
    assert_eq!(hex::encode(minted.open_pub()), POW12_OPEN_PUB_HEX);
    assert_eq!(hex::encode(minted.open_x25519()), POW12_OPEN_X25519_HEX);
    assert_eq!(hex::encode(minted.open_src_id()), POW12_OPEN_SRC_ID_HEX);
}

#[test]
fn python_rust_open_wire_frames_match_byte_for_byte() {
    let id0 = OpenIdentity::derive_from_seeds(&ED_SEED, &X_SEED, 0).unwrap();
    let id12 = OpenIdentity::derive_from_seeds(&ED_SEED, &X_SEED, POW12_GEN).unwrap();
    let mut out = [0u8; LORA_MAX_FRAME_LEN];

    // 1. TEXT (with 12-bit PoW identity)
    let n_text = id12
        .build_frame(
            &OpenFrameParams {
                epoch: 1,
                seq: 1,
                hop_start: 3,
                kind: OPEN_KIND_TEXT,
                incident_id: [0; 8],
                secs_since_activation: 0,
                batt_pct: 92,
                battery_critical: false,
                triage: [0, 0],
                ext: &[],
                position: None,
                gps_utc: None,
                challenge_echo: None,
                text: "Trailhead clear",
                include_dh_key: false,
            },
            LORA_MAX_FRAME_LEN,
            &mut out,
        )
        .unwrap();
    assert_eq!(hex::encode(&out[..n_text]), VEC_TEXT_HEX);
    let vt = verify_open_frame(&out[..n_text], LORA_MAX_FRAME_LEN, OPEN_TEXT_POW_MIN_BITS).unwrap();
    assert_eq!(vt.parsed.text, "Trailhead clear");
    assert_eq!(vt.parsed.pow_bits, 12);

    // 2. DISTRESS (gen 0 has only 5 bits PoW — MUST still pass because DISTRESS floor == 0!)
    let pos = OpenPosition {
        lat_e7: 377_749_295,
        lon_e7: -1_224_194_155,
        alt_m: 1200,
        acc_m: 5,
        fix_age_s: 3,
        src: POS_SRC_GNSS,
        precision_flags: 0,
    };
    let inc_id = [0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8];
    let n_dist = id0
        .build_frame(
            &OpenFrameParams {
                epoch: 1,
                seq: 2,
                hop_start: 7,
                kind: OPEN_KIND_DISTRESS,
                incident_id: inc_id,
                secs_since_activation: 300,
                batt_pct: 78,
                battery_critical: false,
                triage: [2, 1],
                ext: &[0xDE, 0xAD, 0xBE, 0xEF],
                position: Some(pos),
                gps_utc: Some(1_798_155_000),
                challenge_echo: Some(0x1357_2468),
                text: "Ankle injury ridge",
                include_dh_key: true,
            },
            LORA_MAX_FRAME_LEN,
            &mut out,
        )
        .unwrap();
    assert_eq!(hex::encode(&out[..n_dist]), VEC_DISTRESS_HEX);
    let vd = verify_open_frame(&out[..n_dist], LORA_MAX_FRAME_LEN, OPEN_TEXT_POW_MIN_BITS).unwrap();
    assert_eq!(vd.parsed.position, Some(pos));
    assert_eq!(vd.parsed.gps_utc, Some(1_798_155_000));
    assert_eq!(vd.parsed.challenge_echo, Some(0x1357_2468));
    assert_eq!(vd.parsed.ext, &[0xDE, 0xAD, 0xBE, 0xEF]);
    assert_eq!(vd.parsed.open_x25519, Some(*id0.open_x25519()));

    // 3. DISTRESS_CANCEL
    let n_cancel = id0
        .build_frame(
            &OpenFrameParams {
                epoch: 1,
                seq: 3,
                hop_start: 7,
                kind: OPEN_KIND_DISTRESS_CANCEL,
                incident_id: inc_id,
                secs_since_activation: 900,
                batt_pct: 75,
                battery_critical: false,
                triage: [0, 0],
                ext: &[],
                position: None,
                gps_utc: None,
                challenge_echo: None,
                text: "Safe with SAR",
                include_dh_key: false,
            },
            LORA_MAX_FRAME_LEN,
            &mut out,
        )
        .unwrap();
    assert_eq!(hex::encode(&out[..n_cancel]), VEC_CANCEL_HEX);
    verify_open_frame(&out[..n_cancel], LORA_MAX_FRAME_LEN, OPEN_TEXT_POW_MIN_BITS).unwrap();

    // 4. INTERROGATE
    let n_interr = id12
        .build_frame(
            &OpenFrameParams {
                epoch: 1,
                seq: 4,
                hop_start: 3,
                kind: OPEN_KIND_INTERROGATE,
                incident_id: inc_id,
                secs_since_activation: 0,
                batt_pct: 88,
                battery_critical: false,
                triage: [0, 0],
                ext: &[],
                position: None,
                gps_utc: None,
                challenge_echo: Some(0xCAFE_BABE),
                text: "SAR-1 copy?",
                include_dh_key: false,
            },
            LORA_MAX_FRAME_LEN,
            &mut out,
        )
        .unwrap();
    assert_eq!(hex::encode(&out[..n_interr]), VEC_INTERROGATE_HEX);
    let vi =
        verify_open_frame(&out[..n_interr], LORA_MAX_FRAME_LEN, OPEN_TEXT_POW_MIN_BITS).unwrap();
    assert_eq!(vi.parsed.challenge_echo, Some(0xCAFE_BABE));
    assert_eq!(vi.parsed.header.qos_class, 1);
}

#[test]
fn adversarial_wire_gate_pow_and_crypto_rejections() {
    let id0 = OpenIdentity::derive_from_seeds(&ED_SEED, &X_SEED, 0).unwrap();
    let mut buf = [0u8; LORA_MAX_FRAME_LEN];

    // 1. Frame type 0x7..0xF must still be rejected as UnknownFrameType.
    for nibble in 0x7u8..=0xFu8 {
        assert_eq!(
            FrameType::from_nibble(nibble),
            Err(WireError::UnknownFrameType)
        );
    }

    // 2. Wire header invariants for FrameType::Open: must be broadcast, !want_ack, dst_tag == OPEN_TAG.
    let base_hdr = FrameHeader {
        hop_limit: 3,
        transit_flags: 0,
        next_hop: 0,
        relay_id: 0,
        frame_type: FrameType::Open,
        hop_start: 3,
        want_ack: false,
        ok_to_bridge: false,
        is_broadcast: true,
        qos_class: 0,
        src_id: *id0.open_src_id(),
        dst_tag: OPEN_TAG,
        epoch: 1,
        seq: 1,
    };
    assert!(base_hdr.validate().is_ok());

    let mut bad = base_hdr;
    bad.is_broadcast = false;
    assert_eq!(bad.validate(), Err(WireError::InvalidFieldCombination));

    let mut bad = base_hdr;
    bad.want_ack = true;
    assert_eq!(bad.validate(), Err(WireError::InvalidFieldCombination));

    let mut bad = base_hdr;
    bad.dst_tag = [0xFF; 4]; // Beacon dst_tag forbidden on OPEN
    assert_eq!(bad.validate(), Err(WireError::InvalidFieldCombination));

    // 3. TEXT built with gen 0 (only 5 PoW bits) MUST fail 12-bit non-urgent PoW floor,
    //    while passing when floor == 0.
    let n_text_low_pow = id0
        .build_frame(
            &OpenFrameParams {
                epoch: 1,
                seq: 1,
                hop_start: 3,
                kind: OPEN_KIND_TEXT,
                incident_id: [0; 8],
                secs_since_activation: 0,
                batt_pct: 90,
                battery_critical: false,
                triage: [0, 0],
                ext: &[],
                position: None,
                gps_utc: None,
                challenge_echo: None,
                text: "hi",
                include_dh_key: false,
            },
            LORA_MAX_FRAME_LEN,
            &mut buf,
        )
        .unwrap();
    assert_eq!(
        verify_open_frame(&buf[..n_text_low_pow], LORA_MAX_FRAME_LEN, 12),
        Err(CryptoError::InvalidSignature)
    );
    assert!(verify_open_frame(&buf[..n_text_low_pow], LORA_MAX_FRAME_LEN, 5).is_ok());

    // 4. Mutating qos_class, hop_start (> 3 for TEXT), reserved flags, or src_id fails pre-verify.
    let mut tampered = buf[..n_text_low_pow].to_vec();
    tampered[7] ^= 0xC0; // flip qos_class from 0 to 3
    assert_eq!(
        parse_open_pre_verify(&tampered, LORA_MAX_FRAME_LEN),
        Err(CryptoError::InvalidMetadata)
    );

    let mut tampered = buf[..n_text_low_pow].to_vec();
    tampered[HEADER_LEN + 2] |= 0x80; // reserved flag bit 7
    assert_eq!(
        parse_open_pre_verify(&tampered, LORA_MAX_FRAME_LEN),
        Err(CryptoError::InvalidMetadata)
    );

    let mut tampered = buf[..n_text_low_pow].to_vec();
    tampered[8] ^= 0x01; // flip src_id byte 0
    assert_eq!(
        parse_open_pre_verify(&tampered, LORA_MAX_FRAME_LEN),
        Err(CryptoError::NodeIdMismatch)
    );

    // 5. Small-order Ed25519 identity point MUST be rejected even with a matching src_id!
    let mut small_order_pub = [0u8; 32];
    small_order_pub[0] = 0x01; // Ed25519 identity point
    let forged_src = kestrel_core::open::derive_open_src_id(&small_order_pub).unwrap();
    let mut forged = buf[..n_text_low_pow].to_vec();
    forged[8..16].copy_from_slice(&forged_src);
    let pub_start = forged.len() - 96;
    forged[pub_start..pub_start + 32].copy_from_slice(&small_order_pub);
    forged[pub_start + 32..].fill(0x00);
    // Passes pre-verify src_id check, MUST fail verify_open_frame via verify_strict!
    assert!(parse_open_pre_verify(&forged, LORA_MAX_FRAME_LEN).is_ok());
    assert_eq!(
        verify_open_frame(&forged, LORA_MAX_FRAME_LEN, 0),
        Err(CryptoError::InvalidSignature)
    );

    // 6. Low-order X25519 key inside DISTRESS MUST fail pre-verify with WeakX25519Key.
    let n_dist = id0
        .build_frame(
            &OpenFrameParams {
                epoch: 1,
                seq: 5,
                hop_start: 7,
                kind: OPEN_KIND_DISTRESS,
                incident_id: [0x33; 8],
                secs_since_activation: 0,
                batt_pct: 80,
                battery_critical: false,
                triage: [0, 0],
                ext: &[],
                position: None,
                gps_utc: None,
                challenge_echo: None,
                text: "sos",
                include_dh_key: true,
            },
            LORA_MAX_FRAME_LEN,
            &mut buf,
        )
        .unwrap();
    let mut weak_x = buf[..n_dist].to_vec();
    let x_start = weak_x.len() - 128;
    weak_x[x_start..x_start + 32].fill(0x00); // RFC 7748 all-zero low-order point
    assert_eq!(
        parse_open_pre_verify(&weak_x, LORA_MAX_FRAME_LEN),
        Err(CryptoError::WeakX25519Key)
    );

    // 7. TEXT MUST reject position, DH key, or non-zero incident_id at build time.
    let valid_pos = OpenPosition {
        lat_e7: 0,
        lon_e7: 0,
        alt_m: 0,
        acc_m: 10,
        fix_age_s: 0,
        src: POS_SRC_MANUAL,
        precision_flags: 0,
    };
    assert_eq!(
        id0.build_frame(
            &OpenFrameParams {
                epoch: 1,
                seq: 6,
                hop_start: 3,
                kind: OPEN_KIND_TEXT,
                incident_id: [0; 8],
                secs_since_activation: 0,
                batt_pct: 90,
                battery_critical: false,
                triage: [0, 0],
                ext: &[],
                position: Some(valid_pos),
                gps_utc: None,
                challenge_echo: None,
                text: "nope",
                include_dh_key: false,
            },
            LORA_MAX_FRAME_LEN,
            &mut buf,
        ),
        Err(CryptoError::InvalidMetadata)
    );
    assert_eq!(
        id0.build_frame(
            &OpenFrameParams {
                epoch: 1,
                seq: 6,
                hop_start: 3,
                kind: OPEN_KIND_URGENT,
                incident_id: [1; 8], // URGENT must have zero incident_id
                secs_since_activation: 0,
                batt_pct: 90,
                battery_critical: false,
                triage: [0, 0],
                ext: &[],
                position: Some(valid_pos),
                gps_utc: None,
                challenge_echo: None,
                text: "nope",
                include_dh_key: false,
            },
            LORA_MAX_FRAME_LEN,
            &mut buf,
        ),
        Err(CryptoError::InvalidMetadata)
    );

    // 8. Battery-critical last-gasp long DISTRESS MUST stay single-frame (Line 5 sole exception).
    let mut f1 = [0u8; LORA_MAX_FRAME_LEN];
    let mut f2 = [0u8; LORA_MAX_FRAME_LEN];
    let long_text = "Last gasp long message that exceeds inline DH key budget at 255 byte MTU!!";
    let res = id0
        .build_distress_opportunistic(
            &OpenFrameParams {
                epoch: 1,
                seq: 9,
                hop_start: 7,
                kind: OPEN_KIND_DISTRESS_TEST,
                incident_id: [0x99; 8],
                secs_since_activation: 1800,
                batt_pct: 3,
                battery_critical: true,
                triage: [1, 0],
                ext: &[],
                position: Some(valid_pos),
                gps_utc: Some(1_798_155_999),
                challenge_echo: None,
                text: long_text,
                include_dh_key: true,
            },
            &mut f1,
            &mut f2,
        )
        .unwrap();
    match res {
        DistressBuildOutcome::Single {
            frame1_len,
            dh_inline,
        } => {
            assert!(!dh_inline);
            let v = verify_open_frame(&f1[..frame1_len], LORA_MAX_FRAME_LEN, 12).unwrap();
            assert_eq!(v.parsed.flags & OPEN_FLAG_HAS_DH_KEY, 0);
            assert_ne!(v.parsed.flags & OPEN_FLAG_HAS_POSITION, 0);
            assert_eq!(v.parsed.text, long_text);
        }
        DistressBuildOutcome::Pair { .. } => {
            panic!("battery_critical last-gasp must not split into a 2-frame pair");
        }
    }

    // 9. Out-of-bounds position lat/lon/src rejected.
    let bad_pos = OpenPosition {
        lat_e7: 900_000_001,
        lon_e7: 0,
        alt_m: 0,
        acc_m: 1,
        fix_age_s: 0,
        src: POS_SRC_GNSS,
        precision_flags: 0,
    };
    assert_eq!(bad_pos.validate(), Err(CryptoError::InvalidMetadata));

    // 10. Truncated frames rejected cleanly with zero panics.
    for len in 0..n_dist {
        assert!(verify_open_frame(&buf[..len], LORA_MAX_FRAME_LEN, 0).is_err());
    }

    // Unused import guard for DISTRESS_KEY constant check.
    assert_eq!(OPEN_KIND_DISTRESS_KEY, 0x82);
}

#[test]
fn immutable_sos_rendezvous_presets_and_hw_band_table() {
    let us = RegionProfile::for_region(RegionId::Us915Wide500k).sos_rendezvous();
    assert_eq!(us.frequency_hz, 917_250_000);
    assert_eq!(us.bandwidth_khz, 500.0);
    assert_eq!(us.spreading_factor, 9);
    assert_eq!(us.max_dwell_ms, 400);
    assert_eq!(us.sync_word_16, LORA_SYNC_WORD_SX126X);
    assert_eq!(us.hw_band, HwBand::SubGhz868_915);

    let au = RegionProfile::for_region(RegionId::Au915Wide500k).sos_rendezvous();
    assert_eq!(au.frequency_hz, 916_800_000);
    assert_eq!(au.bandwidth_khz, 500.0);
    assert_eq!(au.sync_word_16, LORA_SYNC_WORD_SX126X);
    assert_eq!(au.hw_band, HwBand::SubGhz868_915);

    // Both EU868_G3 and EU868_G1 MUST rendezvous on EU868_G3 (869.525 MHz, 10% duty).
    let eu3 = RegionProfile::for_region(RegionId::Eu868SubG3).sos_rendezvous();
    let eu1 = RegionProfile::for_region(RegionId::Eu868SubG1).sos_rendezvous();
    assert_eq!(eu3, eu1);
    assert_eq!(eu3.frequency_hz, 869_525_000);
    assert_eq!(eu3.bandwidth_khz, 125.0);
    assert_eq!(eu3.max_hourly_duty_permille, 100);
    assert_eq!(eu3.sync_word_16, LORA_SYNC_WORD_SX126X);

    let b433 = SosRendezvousPreset::for_433_native();
    assert_eq!(b433.frequency_hz, 434_475_000);
    assert_eq!(b433.bandwidth_khz, 125.0);
    assert_eq!(b433.spreading_factor, 10);
    assert_eq!(b433.max_hourly_duty_permille, 100);
    assert_eq!(b433.sync_word_16, LORA_SYNC_WORD_SX126X);
    assert_eq!(b433.hw_band, HwBand::SubGhz433);
    assert_eq!(
        RegionProfile::for_region(RegionId::BenchUnlicensed)
            .sos_rendezvous()
            .sync_word_16,
        LORA_SYNC_WORD_SX126X
    );
    assert_eq!(HwBand::SubGhz868_915.as_str(), "868_915");
    assert_eq!(HwBand::SubGhz433.as_str(), "433");
    assert_eq!(HwBand::SubGhz470.as_str(), "470");
    assert_eq!(HwBand::BleOnly.as_str(), "ble_only");
}

#[test]
fn pr1_b1_strict_ed25519_negative_vectors_and_spec_rulings() {
    let id0 = OpenIdentity::derive_from_seeds(&ED_SEED, &X_SEED, 0).unwrap();
    let id12 = OpenIdentity::derive_from_seeds(&ED_SEED, &X_SEED, POW12_GEN).unwrap();
    let mut buf = [0u8; LORA_MAX_FRAME_LEN];

    let n_base = id12
        .build_frame(
            &OpenFrameParams {
                epoch: 1,
                seq: 1,
                hop_start: 3,
                kind: OPEN_KIND_TEXT,
                incident_id: [0; 8],
                secs_since_activation: 0,
                batt_pct: 90,
                battery_critical: false,
                triage: [0, 0],
                ext: &[],
                position: None,
                gps_utc: None,
                challenge_echo: None,
                text: "b1-strict",
                include_dh_key: false,
            },
            LORA_MAX_FRAME_LEN,
            &mut buf,
        )
        .unwrap();
    let base = &buf[..n_base];
    assert!(verify_open_frame(base, LORA_MAX_FRAME_LEN, OPEN_TEXT_POW_MIN_BITS).is_ok());

    // B-1 vector 1: Order-2 small-order torsion point A = T2, R = T2, S = 0.
    // Loose cofactored verifiers (8*[S]B == 8*R + 8*[k]A == O) accept this; verify_strict MUST reject!
    let mut order2 = [0xFFu8; 32];
    order2[0] = 0xEC;
    order2[31] = 0x7F;
    let src_t2 = derive_open_src_id(&order2).unwrap();
    let mut forged_t2 = base.to_vec();
    forged_t2[8..16].copy_from_slice(&src_t2);
    let pub_off = forged_t2.len() - 96;
    forged_t2[pub_off..pub_off + 32].copy_from_slice(&order2);
    forged_t2[pub_off + 32..pub_off + 64].copy_from_slice(&order2);
    forged_t2[pub_off + 64..].fill(0);
    assert!(parse_open_pre_verify(&forged_t2, LORA_MAX_FRAME_LEN).is_ok());
    assert_eq!(
        verify_open_frame(&forged_t2, LORA_MAX_FRAME_LEN, 0),
        Err(CryptoError::InvalidSignature)
    );

    // B-1 vector 2: Valid open_pub with small-order R = order-2 torsion point.
    let mut bad_r_small = base.to_vec();
    bad_r_small[pub_off + 32..pub_off + 64].copy_from_slice(&order2);
    assert_eq!(
        verify_open_frame(&bad_r_small, LORA_MAX_FRAME_LEN, 0),
        Err(CryptoError::InvalidSignature)
    );

    // B-1 vector 3: Valid open_pub with non-canonical R (y == p = 2^255 - 19).
    let mut non_canon_y = [0xFFu8; 32];
    non_canon_y[0] = 0xED;
    non_canon_y[31] = 0x7F;
    let mut bad_r_canon = base.to_vec();
    bad_r_canon[pub_off + 32..pub_off + 64].copy_from_slice(&non_canon_y);
    assert_eq!(
        verify_open_frame(&bad_r_canon, LORA_MAX_FRAME_LEN, 0),
        Err(CryptoError::InvalidSignature)
    );

    // B-1 pinned downgrade vectors: verify BOTH directly against plain Ed25519 vs strict
    // (bypassing PoW floor so InvalidSignature is proven to come from verify_strict!).
    // Vector (a): honest id12 key (pow >= 12), R = identity (01 00..00), S = k * a mod L.
    let honest_r_id_pub_hex = "ce1468214f376bc910700f4e0d9dc32ac6ed7e31c48469c143cfb0af4549e315";
    let honest_r_id_sig_hex = "0100000000000000000000000000000000000000000000000000000000000000a87f176a2ba4c5365e38370bc39ac286af6555c33d3e0943b6e19cf258f8fa0f";
    // Vector (b): non-canonical small-order A = ee ff..ff 7f, R = B, S = 1.
    let noncanon_a_pub_hex = "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f";
    let noncanon_a_sig_hex = "58666666666666666666666666666666666666666666666666666666666666660100000000000000000000000000000000000000000000000000000000000000";

    let decode_hex = |s: &str| -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    };

    // Pin Vector (a): plain ed25519_dalek::VerifyingKey::verify() ACCEPTS it; strict REJECTS it!
    let honest_r_id_pub: [u8; 32] = decode_hex(honest_r_id_pub_hex).try_into().unwrap();
    let honest_r_id_sig: [u8; 64] = decode_hex(honest_r_id_sig_hex).try_into().unwrap();
    assert_eq!(id12.open_pub(), &honest_r_id_pub);
    let mut frame_a = base.to_vec();
    frame_a[pub_off + 32..].copy_from_slice(&honest_r_id_sig);
    let mut msg_a = Vec::new();
    msg_a.extend_from_slice(b"kestrel-v1-open-sig");
    msg_a.extend_from_slice(immutable_header_slice(&frame_a).unwrap());
    msg_a.extend_from_slice(&frame_a[HEADER_LEN..frame_a.len() - 64]);
    let vk_a = ed25519_dalek::VerifyingKey::from_bytes(&honest_r_id_pub).unwrap();
    let sig_a = ed25519_dalek::Signature::from_bytes(&honest_r_id_sig);
    assert!(
        <ed25519_dalek::VerifyingKey as ed25519_dalek::Verifier<_>>::verify(&vk_a, &msg_a, &sig_a)
            .is_ok(),
        "plain verify() MUST accept pinned Vector (a) so this test catches any downgrade from verify_strict"
    );
    let parsed_a = parse_open_pre_verify(&frame_a, LORA_MAX_FRAME_LEN).unwrap();
    assert_eq!(
        kestrel_core::open::verify_open_signature(&parsed_a, &frame_a),
        Err(CryptoError::InvalidSignature)
    );
    // Also route Vector (a) through verify_open_frame at the real text PoW floor (id12 has >= 12 bits).
    assert_eq!(
        verify_open_frame(&frame_a, LORA_MAX_FRAME_LEN, OPEN_TEXT_POW_MIN_BITS),
        Err(CryptoError::InvalidSignature)
    );

    // Pin Vector (b): non-canonical small-order A with R = B, S = 1; strict rejects directly!
    let noncanon_a_pub: [u8; 32] = decode_hex(noncanon_a_pub_hex).try_into().unwrap();
    let noncanon_a_sig: [u8; 64] = decode_hex(noncanon_a_sig_hex).try_into().unwrap();
    let mut frame_b = base.to_vec();
    let b_src = kestrel_core::open::derive_open_src_id(&noncanon_a_pub).unwrap();
    frame_b[8..16].copy_from_slice(&b_src);
    frame_b[pub_off..pub_off + 32].copy_from_slice(&noncanon_a_pub);
    frame_b[pub_off + 32..].copy_from_slice(&noncanon_a_sig);
    let mut msg_b = Vec::new();
    msg_b.extend_from_slice(b"kestrel-v1-open-sig");
    msg_b.extend_from_slice(immutable_header_slice(&frame_b).unwrap());
    msg_b.extend_from_slice(&frame_b[HEADER_LEN..frame_b.len() - 64]);
    let vk_b = ed25519_dalek::VerifyingKey::from_bytes(&noncanon_a_pub).unwrap();
    let sig_b = ed25519_dalek::Signature::from_bytes(&noncanon_a_sig);
    assert!(
        <ed25519_dalek::VerifyingKey as ed25519_dalek::Verifier<_>>::verify(&vk_b, &msg_b, &sig_b)
            .is_ok(),
        "plain verify() MUST accept pinned Vector (b) so this test catches any downgrade from verify_strict"
    );
    let parsed_b = parse_open_pre_verify(&frame_b, LORA_MAX_FRAME_LEN).unwrap();
    assert_eq!(
        kestrel_core::open::verify_open_signature(&parsed_b, &frame_b),
        Err(CryptoError::InvalidSignature)
    );
    // Also route Vector (b) inside a DISTRESS (0x81, PoW floor = 0) frame through verify_open_frame!
    let mut db_buf = [0u8; LORA_MAX_FRAME_LEN];
    let n_dist_b = id0
        .build_frame(
            &OpenFrameParams {
                epoch: 1,
                seq: 19,
                hop_start: 7,
                kind: OPEN_KIND_DISTRESS,
                incident_id: [0xB1; 8],
                secs_since_activation: 0,
                batt_pct: 50,
                battery_critical: false,
                triage: [0, 0],
                ext: &[],
                position: None,
                gps_utc: None,
                challenge_echo: None,
                text: "vec-b-distress",
                include_dh_key: false,
            },
            LORA_MAX_FRAME_LEN,
            &mut db_buf,
        )
        .unwrap();
    let mut distress_frame_b = db_buf[..n_dist_b].to_vec();
    let pub_off_db = distress_frame_b.len() - 96;
    distress_frame_b[8..16].copy_from_slice(&b_src);
    distress_frame_b[pub_off_db..pub_off_db + 32].copy_from_slice(&noncanon_a_pub);
    distress_frame_b[pub_off_db + 32..].copy_from_slice(&noncanon_a_sig);
    let mut distress_sig_msg = Vec::new();
    distress_sig_msg.extend_from_slice(b"kestrel-v1-open-sig");
    distress_sig_msg.extend_from_slice(immutable_header_slice(&distress_frame_b).unwrap());
    distress_sig_msg.extend_from_slice(&distress_frame_b[HEADER_LEN..distress_frame_b.len() - 64]);
    assert!(
        <ed25519_dalek::VerifyingKey as ed25519_dalek::Verifier<_>>::verify(
            &vk_b,
            &distress_sig_msg,
            &sig_b
        )
        .is_ok(),
        "plain verify() MUST accept Vector (b) inside DISTRESS frame"
    );
    assert_eq!(
        verify_open_frame(
            &distress_frame_b,
            LORA_MAX_FRAME_LEN,
            OPEN_TEXT_POW_MIN_BITS
        ),
        Err(CryptoError::InvalidSignature)
    );

    // B-1 vector 4: Non-canonical S >= L (both top-bits S > L and S_valid + L).
    let l_le: [u8; 32] = [
        0xED, 0xD3, 0xF5, 0x5C, 0x1A, 0x63, 0x12, 0x58, 0xD6, 0x9C, 0xF7, 0xA2, 0xDE, 0xF9, 0xDE,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];
    let mut bad_s = base.to_vec();
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = u16::from(bad_s[pub_off + 64 + i]) + u16::from(l_le[i]) + carry;
        bad_s[pub_off + 64 + i] = (sum & 0xFF) as u8;
        carry = sum >> 8;
    }
    assert_eq!(
        verify_open_frame(&bad_s, LORA_MAX_FRAME_LEN, 0),
        Err(CryptoError::InvalidSignature)
    );
    let mut bad_s_top = base.to_vec();
    bad_s_top[pub_off + 95] |= 0x80;
    assert_eq!(
        verify_open_frame(&bad_s_top, LORA_MAX_FRAME_LEN, 0),
        Err(CryptoError::InvalidSignature)
    );

    // Ruling: DISTRESS_TEST (0x84) NEVER emits a 2-frame DISTRESS_KEY pair even when
    // battery_critical == false and text exceeds the inline-DH budget!
    let mut f1 = [0u8; LORA_MAX_FRAME_LEN];
    let mut f2 = [0u8; LORA_MAX_FRAME_LEN];
    let drill_text = "Field drill long text exceeding inline DH budget on 255 byte LoRa MTU!!!";
    let valid_pos = OpenPosition {
        lat_e7: 377_749_295,
        lon_e7: -1_224_194_155,
        alt_m: 1200,
        acc_m: 5,
        fix_age_s: 3,
        src: POS_SRC_GNSS,
        precision_flags: 0,
    };
    let drill_out = id0
        .build_distress_opportunistic(
            &OpenFrameParams {
                epoch: 1,
                seq: 20,
                hop_start: 7,
                kind: OPEN_KIND_DISTRESS_TEST,
                incident_id: [0xD4; 8],
                secs_since_activation: 0,
                batt_pct: 95,
                battery_critical: false,
                triage: [0, 0],
                ext: &[],
                position: Some(valid_pos),
                gps_utc: Some(1_798_155_000),
                challenge_echo: None,
                text: drill_text,
                include_dh_key: true,
            },
            &mut f1,
            &mut f2,
        )
        .unwrap();
    match drill_out {
        DistressBuildOutcome::Single {
            frame1_len,
            dh_inline,
        } => {
            assert!(!dh_inline);
            let vd = verify_open_frame(&f1[..frame1_len], LORA_MAX_FRAME_LEN, 12).unwrap();
            assert_eq!(vd.parsed.kind, OPEN_KIND_DISTRESS_TEST);
            assert_eq!(vd.parsed.text, drill_text);
            assert!(vd.parsed.open_x25519.is_none());
        }
        DistressBuildOutcome::Pair { .. } => {
            panic!("DISTRESS_TEST drills must never emit a 2-frame DISTRESS_KEY pair");
        }
    }

    // Ruling: DISTRESS with 300-byte multibyte UTF-8 text MUST NOT fail to build; cleanly
    // truncates at a valid UTF-8 character boundary and verifies cleanly.
    let mut long_utf8 = String::new();
    for _ in 0..80 {
        long_utf8.push_str("🚨SOS");
    }
    assert!(long_utf8.len() > 300);
    let trunc_out = id0
        .build_distress_opportunistic(
            &OpenFrameParams {
                epoch: 1,
                seq: 21,
                hop_start: 7,
                kind: OPEN_KIND_DISTRESS,
                incident_id: [0xE5; 8],
                secs_since_activation: 60,
                batt_pct: 50,
                battery_critical: false,
                triage: [1, 1],
                ext: &[],
                position: Some(valid_pos),
                gps_utc: Some(1_798_155_060),
                challenge_echo: None,
                text: &long_utf8,
                include_dh_key: true,
            },
            &mut f1,
            &mut f2,
        )
        .unwrap();
    match trunc_out {
        DistressBuildOutcome::Pair {
            frame1_len,
            frame2_len,
        } => {
            assert!(frame1_len <= LORA_MAX_FRAME_LEN);
            assert_eq!(frame2_len, 173);
            let v1 = verify_open_frame(&f1[..frame1_len], LORA_MAX_FRAME_LEN, 12).unwrap();
            assert_ne!(v1.parsed.text, "");
            assert!(long_utf8.starts_with(v1.parsed.text));
        }
        DistressBuildOutcome::Single { .. } => {
            panic!("expected truncated Frame 1 + DISTRESS_KEY Frame 2 pair");
        }
    }

    // Helper to derive id0's Ed25519 signing key directly inside the test (since OpenIdentity::sign
    // is crate-internal to prevent external arbitrary-message signing oracle misuse).
    let sign_id0_msg = |msg: &[u8]| -> [u8; 64] {
        use ed25519_dalek::Signer as _;
        let mut ikm_in = [0u8; 64];
        ikm_in[..32].copy_from_slice(&[0x11u8; 32]);
        ikm_in[32..].copy_from_slice(&[0x22u8; 32]);
        let open_ikm = kestrel_core::crypto::hkdf_extract(b"kestrel-v1-open-ikm", &ikm_in);
        let gen0 = 0u32.to_le_bytes();
        let ed_priv =
            kestrel_core::crypto::hkdf_expand_32(&open_ikm, &[b"kestrel-v1-open-id", &gen0]);
        ed25519_dalek::SigningKey::from_bytes(&ed_priv)
            .sign(msg)
            .to_bytes()
    };

    // Ruling (sender half): for 0x81..=0x84, caller hop_start inputs 0..=7 (and 8, 255) MUST ALL emit hop_start=7!
    for kind in [
        OPEN_KIND_DISTRESS,
        OPEN_KIND_DISTRESS_KEY,
        OPEN_KIND_DISTRESS_CANCEL,
        OPEN_KIND_DISTRESS_TEST,
    ] {
        for caller_hop in [0u8, 1, 2, 3, 4, 5, 6, 7, 8, 255] {
            let n_h = id0
                .build_frame(
                    &OpenFrameParams {
                        epoch: 1,
                        seq: 22 + u32::from(caller_hop),
                        hop_start: caller_hop,
                        kind,
                        incident_id: [0xF6; 8],
                        secs_since_activation: 0,
                        batt_pct: 70,
                        battery_critical: false,
                        triage: [0, 0],
                        ext: &[],
                        position: None,
                        gps_utc: None,
                        challenge_echo: None,
                        text: if kind == OPEN_KIND_DISTRESS_KEY {
                            ""
                        } else {
                            "hop-force-7"
                        },
                        include_dh_key: kind == OPEN_KIND_DISTRESS_KEY,
                    },
                    LORA_MAX_FRAME_LEN,
                    &mut buf,
                )
                .unwrap();
            let vh = verify_open_frame(&buf[..n_h], LORA_MAX_FRAME_LEN, 12).unwrap();
            assert_eq!(vh.parsed.header.hop_start, 7);
            assert_eq!(vh.parsed.header.hop_limit, 7);
        }
    }

    // Ruling (sender half — opportunistic SOS pair builder): all 3 outcomes (Single inline-DH,
    // Pair Frame 1 + Frame 2, and Single battery-critical) force hop_start=7 across caller hops 0..=7 & 8, 255.
    for caller_hop in [0u8, 1, 2, 3, 4, 5, 6, 7, 8, 255] {
        let mut p_f1 = [0u8; LORA_MAX_FRAME_LEN];
        let mut p_f2 = [0u8; LORA_MAX_FRAME_LEN];
        // Outcome 1: Single with inline DH (short text).
        let out_inline = id0
            .build_distress_opportunistic(
                &OpenFrameParams {
                    epoch: 1,
                    seq: 200 + u32::from(caller_hop),
                    hop_start: caller_hop,
                    kind: OPEN_KIND_DISTRESS,
                    incident_id: [0xC1; 8],
                    secs_since_activation: 0,
                    batt_pct: 80,
                    battery_critical: false,
                    triage: [0, 0],
                    ext: &[],
                    position: None,
                    gps_utc: None,
                    challenge_echo: None,
                    text: "short",
                    include_dh_key: true,
                },
                &mut p_f1,
                &mut p_f2,
            )
            .unwrap();
        match out_inline {
            DistressBuildOutcome::Single {
                frame1_len,
                dh_inline: true,
            } => {
                let v = verify_open_frame(&p_f1[..frame1_len], LORA_MAX_FRAME_LEN, 12).unwrap();
                assert_eq!(v.parsed.header.hop_start, 7);
                assert_eq!(v.parsed.header.hop_limit, 7);
            }
            other => panic!("expected Single(dh_inline=true), got {other:?}"),
        }
        // Outcome 2: Pair (Frame 1 + DISTRESS_KEY Frame 2).
        let out_pair = id0
            .build_distress_opportunistic(
                &OpenFrameParams {
                    epoch: 1,
                    seq: 460 + u32::from(caller_hop),
                    hop_start: caller_hop,
                    kind: OPEN_KIND_DISTRESS,
                    incident_id: [0xC2; 8],
                    secs_since_activation: 0,
                    batt_pct: 80,
                    battery_critical: false,
                    triage: [0, 0],
                    ext: &[],
                    position: Some(valid_pos),
                    gps_utc: Some(1_798_155_000),
                    challenge_echo: None,
                    text: drill_text,
                    include_dh_key: true,
                },
                &mut p_f1,
                &mut p_f2,
            )
            .unwrap();
        match out_pair {
            DistressBuildOutcome::Pair {
                frame1_len,
                frame2_len,
            } => {
                let v1 = verify_open_frame(&p_f1[..frame1_len], LORA_MAX_FRAME_LEN, 12).unwrap();
                let v2 = verify_open_frame(&p_f2[..frame2_len], LORA_MAX_FRAME_LEN, 12).unwrap();
                assert_eq!(v1.parsed.header.hop_start, 7);
                assert_eq!(v1.parsed.header.hop_limit, 7);
                assert_eq!(v2.parsed.header.hop_start, 7);
                assert_eq!(v2.parsed.header.hop_limit, 7);
            }
            other @ DistressBuildOutcome::Single { .. } => {
                panic!("expected Pair, got {other:?}");
            }
        }
        // Outcome 3: Single last-gasp (battery_critical omits DH).
        let out_crit = id0
            .build_distress_opportunistic(
                &OpenFrameParams {
                    epoch: 1,
                    seq: 720 + u32::from(caller_hop),
                    hop_start: caller_hop,
                    kind: OPEN_KIND_DISTRESS,
                    incident_id: [0xC3; 8],
                    secs_since_activation: 0,
                    batt_pct: 5,
                    battery_critical: true,
                    triage: [0, 0],
                    ext: &[],
                    position: Some(valid_pos),
                    gps_utc: None,
                    challenge_echo: None,
                    text: drill_text,
                    include_dh_key: true,
                },
                &mut p_f1,
                &mut p_f2,
            )
            .unwrap();
        match out_crit {
            DistressBuildOutcome::Single {
                frame1_len,
                dh_inline: false,
            } => {
                let v = verify_open_frame(&p_f1[..frame1_len], LORA_MAX_FRAME_LEN, 12).unwrap();
                assert_eq!(v.parsed.header.hop_start, 7);
                assert_eq!(v.parsed.header.hop_limit, 7);
            }
            other => panic!("expected Single(dh_inline=false), got {other:?}"),
        }
    }

    // Non-urgent TEXT MUST still reject hop_start > 3 (including 8 and 255) and POS_SRC_NONE position.
    for bad_hop in [4u8, 8, 255] {
        assert_eq!(
            id12.build_frame(
                &OpenFrameParams {
                    epoch: 1,
                    seq: 90,
                    hop_start: bad_hop,
                    kind: OPEN_KIND_TEXT,
                    incident_id: [0u8; 8],
                    secs_since_activation: 0,
                    batt_pct: 0xFF,
                    battery_critical: false,
                    triage: [0, 0],
                    ext: &[],
                    position: None,
                    gps_utc: None,
                    challenge_echo: None,
                    text: "bad-hop",
                    include_dh_key: false,
                },
                LORA_MAX_FRAME_LEN,
                &mut buf,
            ),
            Err(CryptoError::InvalidMetadata)
        );
    }
    assert_eq!(
        id12.build_frame(
            &OpenFrameParams {
                epoch: 1,
                seq: 91,
                hop_start: 3,
                kind: OPEN_KIND_TEXT,
                incident_id: [0u8; 8],
                secs_since_activation: 0,
                batt_pct: 0xFF,
                battery_critical: false,
                triage: [0, 0],
                ext: &[],
                position: Some(OpenPosition {
                    lat_e7: 0,
                    lon_e7: 0,
                    alt_m: 0,
                    acc_m: 0,
                    fix_age_s: 0,
                    src: POS_SRC_NONE,
                    precision_flags: 0,
                }),
                gps_utc: None,
                challenge_echo: None,
                text: "no-pos-on-text",
                include_dh_key: false,
            },
            LORA_MAX_FRAME_LEN,
            &mut buf,
        ),
        Err(CryptoError::InvalidMetadata)
    );

    // Ruling (receiver half): DISTRESS receiver still accepts a validly signed frame with hop_start=5 <= 7.
    let n_hop7 = id0
        .build_frame(
            &OpenFrameParams {
                epoch: 1,
                seq: 35,
                hop_start: 7,
                kind: OPEN_KIND_DISTRESS,
                incident_id: [0xF6; 8],
                secs_since_activation: 0,
                batt_pct: 70,
                battery_critical: false,
                triage: [0, 0],
                ext: &[],
                position: None,
                gps_utc: None,
                challenge_echo: None,
                text: "hop5-rx",
                include_dh_key: false,
            },
            LORA_MAX_FRAME_LEN,
            &mut buf,
        )
        .unwrap();
    let mut hop5_frame = buf[..n_hop7].to_vec();
    let mut hdr5 = FrameHeader::decode(&hop5_frame, LORA_MAX_FRAME_LEN).unwrap();
    hdr5.hop_start = 5;
    hdr5.hop_limit = 5;
    hdr5.encode(&mut hop5_frame).unwrap();
    let sig_off5 = hop5_frame.len() - 64;
    let mut msg5 = Vec::new();
    msg5.extend_from_slice(b"kestrel-v1-open-sig");
    msg5.extend_from_slice(immutable_header_slice(&hop5_frame).unwrap());
    msg5.extend_from_slice(&hop5_frame[HEADER_LEN..sig_off5]);
    hop5_frame[sig_off5..].copy_from_slice(&sign_id0_msg(&msg5));
    assert_eq!(
        verify_open_frame(&hop5_frame, LORA_MAX_FRAME_LEN, 12)
            .unwrap()
            .parsed
            .header
            .hop_start,
        5
    );

    // Sender position hygiene: invalid or src=POS_SRC_NONE position on DISTRESS drops the position
    // (never fails the SOS build and never wastes a 16 B position block!).
    for bad_p in [
        OpenPosition {
            lat_e7: 900_000_001,
            lon_e7: 0,
            alt_m: 0,
            acc_m: 1,
            fix_age_s: 0,
            src: POS_SRC_GNSS,
            precision_flags: 0,
        },
        OpenPosition {
            lat_e7: 0,
            lon_e7: 0,
            alt_m: 0,
            acc_m: 0,
            fix_age_s: 0,
            src: POS_SRC_NONE,
            precision_flags: 0,
        },
    ] {
        let n_bp = id0
            .build_frame(
                &OpenFrameParams {
                    epoch: 1,
                    seq: 36,
                    hop_start: 7,
                    kind: OPEN_KIND_DISTRESS,
                    incident_id: [0xAC; 8],
                    secs_since_activation: 5,
                    batt_pct: 60,
                    battery_critical: false,
                    triage: [0, 0],
                    ext: &[],
                    position: Some(bad_p),
                    gps_utc: None,
                    challenge_echo: None,
                    text: "sos-still-builds",
                    include_dh_key: false,
                },
                LORA_MAX_FRAME_LEN,
                &mut buf,
            )
            .unwrap();
        let vbp = verify_open_frame(&buf[..n_bp], LORA_MAX_FRAME_LEN, 12).unwrap();
        assert_eq!(vbp.parsed.position, None);
        assert_eq!(vbp.parsed.flags & OPEN_FLAG_HAS_POSITION, 0);
        assert_eq!(vbp.parsed.text, "sos-still-builds");
    }

    // Ruling: Bad position block (src == POS_SRC_NONE, src == 9, or out-of-range lat_e7)
    // costs the position (position == None, never 0,0) and NEVER drops the signed frame!
    let n_pos_base = id0
        .build_frame(
            &OpenFrameParams {
                epoch: 1,
                seq: 23,
                hop_start: 7,
                kind: OPEN_KIND_DISTRESS,
                incident_id: [0xAB; 8],
                secs_since_activation: 10,
                batt_pct: 60,
                battery_critical: false,
                triage: [0, 0],
                ext: &[],
                position: Some(valid_pos),
                gps_utc: None,
                challenge_echo: None,
                text: "keep-frame",
                include_dh_key: false,
            },
            LORA_MAX_FRAME_LEN,
            &mut buf,
        )
        .unwrap();
    let pos_off = HEADER_LEN + OPEN_PREFIX_LEN;
    for (desc, mutate) in [
        (
            "src=NONE",
            Box::new(|p: &mut [u8]| {
                p[14] = POS_SRC_NONE;
            }) as Box<dyn Fn(&mut [u8])>,
        ),
        (
            "src=9",
            Box::new(|p: &mut [u8]| {
                p[14] = 9;
            }),
        ),
        (
            "lat>90deg",
            Box::new(|p: &mut [u8]| {
                p[0..4].copy_from_slice(&900_000_001i32.to_le_bytes());
            }),
        ),
    ] {
        let mut frame = buf[..n_pos_base].to_vec();
        mutate(&mut frame[pos_off..pos_off + 16]);
        // Re-sign the mutated frame legitimately with id0 to emulate a buggy sender.
        let sig_off = frame.len() - 64;
        let mut msg = Vec::new();
        msg.extend_from_slice(b"kestrel-v1-open-sig");
        msg.extend_from_slice(immutable_header_slice(&frame).unwrap());
        msg.extend_from_slice(&frame[HEADER_LEN..sig_off]);
        let sig = sign_id0_msg(&msg);
        frame[sig_off..].copy_from_slice(&sig);

        let v = verify_open_frame(&frame, LORA_MAX_FRAME_LEN, 12)
            .unwrap_or_else(|e| panic!("bad position ({desc}) must not drop frame: {e:?}"));
        assert_eq!(v.parsed.position, None, "case {desc} must yield None");
        assert_eq!(v.parsed.text, "keep-frame");
    }

    // A2 ruling: received DISTRESS with batt_pct in 101..=254 MUST be accepted (authenticity comes
    // from the signature, not a range check on an advisory field), preserving raw batt_pct.
    for raw_batt in [101u8, 150u8, 254u8] {
        let mut frame = buf[..n_pos_base].to_vec();
        frame[HEADER_LEN + 15] = raw_batt;
        let sig_off = frame.len() - 64;
        let mut msg = Vec::new();
        msg.extend_from_slice(b"kestrel-v1-open-sig");
        msg.extend_from_slice(immutable_header_slice(&frame).unwrap());
        msg.extend_from_slice(&frame[HEADER_LEN..sig_off]);
        let sig = sign_id0_msg(&msg);
        frame[sig_off..].copy_from_slice(&sig);

        let v = verify_open_frame(&frame, LORA_MAX_FRAME_LEN, 12)
            .unwrap_or_else(|e| panic!("A2: batt_pct={raw_batt} must be accepted: {e:?}"));
        assert_eq!(v.parsed.batt_pct, raw_batt);
        assert_eq!(v.parsed.text, "keep-frame");
    }
}

#[test]
fn open_rescue_handshake_vector_12_matches_python_byte_for_byte() {
    use kestrel_core::cbor::CborWriter;
    use kestrel_core::crypto::{CryptoError, NodeIdentity};
    use kestrel_core::noise::NoiseHandshake;
    use kestrel_core::wire::{FrameHeader, FrameType};

    let raw = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/vectors/12_open_rescue_handshake.json"
    ))
    .expect("tests/vectors/12_open_rescue_handshake.json must exist");
    let v: serde_json::Value = serde_json::from_str(&raw).expect("valid vector 12 json");

    let hex_bytes = |key: &str| -> Vec<u8> {
        let s = v[key].as_str().unwrap_or_else(|| panic!("missing {key}"));
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    };
    let hex_32 = |key: &str| -> [u8; 32] { hex_bytes(key).try_into().unwrap() };
    let hex_8 = |key: &str| -> [u8; 8] { hex_bytes(key).try_into().unwrap() };

    let victim_open = OpenIdentity::derive_from_seeds(
        &hex_32("victim_ed_seed_hex"),
        &hex_32("victim_x_seed_hex"),
        v["victim_open_gen"].as_u64().unwrap() as u32,
    )
    .unwrap();
    assert_eq!(
        victim_open.open_src_id(),
        &hex_8("expected_victim_open_src_id_hex")
    );
    assert_eq!(
        victim_open.open_pub(),
        &hex_32("expected_victim_open_pub_hex")
    );
    assert_eq!(
        victim_open.open_x25519(),
        &hex_32("expected_victim_open_x25519_hex")
    );

    let sar =
        NodeIdentity::from_seeds(hex_32("sar_ed_seed_hex"), hex_32("sar_x_seed_hex")).unwrap();
    assert_eq!(sar.node_id(), &hex_8("expected_sar_node_id_hex"));
    let incident_id = hex_8("incident_id_hex");
    let e_sar = hex_32("e_sar_hex");
    let e_victim = hex_32("e_victim_hex");

    let exp_m1 = hex_bytes("expected_msg1_frame_hex");
    let exp_m2 = hex_bytes("expected_msg2_frame_hex");
    assert_eq!(exp_m1.len(), 219);
    assert_eq!(exp_m2.len(), 75);

    let m1_hdr = FrameHeader {
        hop_limit: 3,
        transit_flags: 0,
        next_hop: 0,
        relay_id: 0,
        frame_type: FrameType::DmHandshake,
        hop_start: 3,
        want_ack: false,
        ok_to_bridge: false,
        is_broadcast: false,
        qos_class: 1,
        src_id: *sar.node_id(),
        dst_tag: [
            victim_open.open_src_id()[0],
            victim_open.open_src_id()[1],
            victim_open.open_src_id()[2],
            victim_open.open_src_id()[3],
        ],
        epoch: 1,
        seq: 1,
    };
    let mut m1_frame = [0u8; 219];
    m1_hdr.encode(&mut m1_frame).unwrap();
    let m1_imm = immutable_header_slice(&m1_frame).unwrap().to_vec();
    let mut hs_i = NoiseHandshake::new_open_rescue_initiator(
        &sar,
        *victim_open.open_src_id(),
        incident_id,
        *victim_open.open_pub(),
        *victim_open.open_x25519(),
        e_sar,
    )
    .unwrap();
    let mut m1_body = [0u8; 200];
    let m1_len = hs_i
        .write_open_rescue_msg1_bound(&sar, &m1_imm, &mut m1_body)
        .unwrap();
    m1_frame[HEADER_LEN] = 1;
    m1_frame[HEADER_LEN + 1..HEADER_LEN + 1 + m1_len].copy_from_slice(&m1_body[..m1_len]);
    assert_eq!(&m1_frame[..], exp_m1.as_slice(), "Msg1 wire parity");

    let mut hs_r = NoiseHandshake::new_open_rescue_responder(
        &victim_open,
        incident_id,
        *sar.node_id(),
        e_victim,
    )
    .unwrap();
    let (obs_ed, obs_x) = hs_r
        .read_open_rescue_msg1_bound(&m1_imm, &m1_body[..m1_len])
        .unwrap();
    assert_eq!(&obs_ed, sar.ed_pub());
    assert_eq!(&obs_x, sar.x_pub());

    let m2_hdr = FrameHeader {
        hop_limit: 3,
        transit_flags: 0,
        next_hop: 0,
        relay_id: 0,
        frame_type: FrameType::DmHandshake,
        hop_start: 3,
        want_ack: false,
        ok_to_bridge: false,
        is_broadcast: false,
        qos_class: 1,
        src_id: *victim_open.open_src_id(),
        dst_tag: [
            sar.node_id()[0],
            sar.node_id()[1],
            sar.node_id()[2],
            sar.node_id()[3],
        ],
        epoch: 1,
        seq: 1,
    };
    let mut m2_frame = [0u8; 75];
    m2_hdr.encode(&mut m2_frame).unwrap();
    let m2_imm = immutable_header_slice(&m2_frame).unwrap().to_vec();
    let mut m2_body = [0u8; 64];
    let (m2_len, mut sess_r) = hs_r.write_msg2_bound(&m2_imm, &[], &mut m2_body).unwrap();
    m2_frame[HEADER_LEN] = 2;
    m2_frame[HEADER_LEN + 1..HEADER_LEN + 1 + m2_len].copy_from_slice(&m2_body[..m2_len]);
    assert_eq!(&m2_frame[..], exp_m2.as_slice(), "Msg2 wire parity");

    let mut pt2 = [0u8; 16];
    let (pt2_len, mut sess_i) = hs_i
        .try_read_msg2_bound(&m2_imm, &m2_body[..m2_len], &mut pt2)
        .unwrap();
    assert_eq!(pt2_len, 0);
    assert_eq!(
        sess_i.sas_code(),
        v["expected_sas_code"].as_u64().unwrap() as u32
    );
    assert_eq!(sess_r.sas_code(), sess_i.sas_code());

    let mut cbor = [0u8; 64];
    let cbor_len = {
        let mut w = CborWriter::new(&mut cbor);
        w.write_map_header(2).unwrap();
        w.write_uint(0).unwrap();
        w.write_uint(0).unwrap();
        w.write_uint(1).unwrap();
        w.write_tstr("SAR inbound").unwrap();
        w.len()
    };
    let mut dm_frame = [0u8; LORA_MAX_FRAME_LEN];
    let dm_len = sess_i
        .encrypt_dm(1, 2, &cbor[..cbor_len], 3, true, false, None, &mut dm_frame)
        .unwrap();
    assert_eq!(
        &dm_frame[..dm_len],
        hex_bytes("expected_dm_frame_hex").as_slice(),
        "DM ciphertext wire parity"
    );
    let mut dm_pt = [0u8; 128];
    let (_hdr, dm_pt_len) = sess_r.decrypt_dm(&dm_frame[..dm_len], &mut dm_pt).unwrap();
    assert_eq!(&dm_pt[..dm_pt_len], &cbor[..cbor_len]);

    // Negative binding checks (corrupted sig, mismatched x_pub, wrong open_src_id, wrong incident_id, wrong ed_pub)
    #[allow(clippy::type_complexity)]
    let other = NodeIdentity::from_seeds([0x91; 32], [0x92; 32]).unwrap();
    #[allow(clippy::type_complexity)]
    let bad_cases: [([u8; 32], [u8; 32], [u8; 8], [u8; 8], bool, CryptoError); 5] = [
        (
            *sar.ed_pub(),
            *sar.x_pub(),
            *victim_open.open_src_id(),
            incident_id,
            true,
            CryptoError::InvalidSignature,
        ),
        (
            *sar.ed_pub(),
            *other.x_pub(),
            *victim_open.open_src_id(),
            incident_id,
            false,
            CryptoError::InvalidSignature,
        ),
        (
            *sar.ed_pub(),
            *sar.x_pub(),
            [0xDE; 8],
            incident_id,
            false,
            CryptoError::InvalidSignature,
        ),
        (
            *sar.ed_pub(),
            *sar.x_pub(),
            *victim_open.open_src_id(),
            [
                incident_id[0] ^ 0xFF,
                incident_id[1],
                incident_id[2],
                incident_id[3],
                incident_id[4],
                incident_id[5],
                incident_id[6],
                incident_id[7],
            ],
            false,
            CryptoError::InvalidSignature,
        ),
        (
            *other.ed_pub(),
            *sar.x_pub(),
            *victim_open.open_src_id(),
            incident_id,
            false,
            CryptoError::NodeIdMismatch,
        ),
    ];
    for (ed_p, x_p, open_id, inc_id, flip, exp_err) in bad_cases {
        let mut hi = NoiseHandshake::new_open_rescue_initiator(
            &sar,
            *victim_open.open_src_id(),
            incident_id,
            *victim_open.open_pub(),
            *victim_open.open_x25519(),
            e_sar,
        )
        .unwrap();
        let mut hr = NoiseHandshake::new_open_rescue_responder(
            &victim_open,
            incident_id,
            *sar.node_id(),
            e_victim,
        )
        .unwrap();
        let mut bm = [0u8; 67];
        bm[0..19].copy_from_slice(b"kestrel-v1-sos-bind");
        bm[19..51].copy_from_slice(&x_p);
        bm[51..59].copy_from_slice(&open_id);
        bm[59..67].copy_from_slice(&inc_id);
        let mut sig = sar.sign(&bm);
        if flip {
            sig[0] ^= 0x01;
        }
        let mut pl = [0u8; 96];
        pl[0..32].copy_from_slice(&ed_p);
        pl[32..96].copy_from_slice(&sig);
        let mut bad_m1 = [0u8; 200];
        let bad_len = hi.write_msg1_bound(&m1_imm, &pl, &mut bad_m1).unwrap();
        assert_eq!(
            hr.read_open_rescue_msg1_bound(&m1_imm, &bad_m1[..bad_len])
                .unwrap_err(),
            exp_err
        );
    }
}

#[test]
fn pr53_saved_recovery_key_record_encode_decode_verify_and_fail_closed() {
    use kestrel_core::open::{
        SavedRecoveryKeyRecord, OPEN_REC_FLAG_USED_ROTATE_PENDING, OPEN_REC_GEN_BASE, OPEN_REC_LEN,
        OPEN_TEXT_POW_MIN_BITS,
    };

    let ed = [0x31u8; 32];
    let xs = [0x42u8; 32];
    let mut minted: Option<SavedRecoveryKeyRecord> = None;
    for chunk in 0u32..16 {
        if let Some(rec) =
            SavedRecoveryKeyRecord::mint_slice_from_seeds(&ed, &xs, chunk * 4_096, 4_096).unwrap()
        {
            minted = Some(rec);
            break;
        }
    }
    let mut rec = minted.expect("must mint a 12-bit SavedRecoveryKeyRecord within 65,536 trials");
    assert_ne!(rec.rec_gen & OPEN_REC_GEN_BASE, 0);
    assert_eq!(rec.flags, 0);

    let enc = rec.encode();
    assert_eq!(enc.len(), OPEN_REC_LEN);
    let (dec, id) = SavedRecoveryKeyRecord::decode_and_verify(&enc).unwrap();
    assert_eq!(dec.rec_gen, rec.rec_gen);
    assert_eq!(dec.flags, 0);
    assert!(id.pow_bits() >= OPEN_TEXT_POW_MIN_BITS);

    // Round-trip `USED_ROTATE_PENDING`.
    rec.flags = OPEN_REC_FLAG_USED_ROTATE_PENDING;
    let enc_used = rec.encode();
    let (dec_used, id_used) = SavedRecoveryKeyRecord::decode_and_verify(&enc_used).unwrap();
    assert_eq!(dec_used.flags, OPEN_REC_FLAG_USED_ROTATE_PENDING);
    assert_eq!(id_used.open_pub(), id.open_pub());

    // Fail-closed checks: wrong length, bad magic, bad version, reserved flag bits,
    // bit-31 clear on rec_gen, seed reuse, and low PoW (< 12 bits).
    assert_eq!(
        SavedRecoveryKeyRecord::decode_and_verify(&enc[..OPEN_REC_LEN - 1]).err(),
        Some(CryptoError::TruncatedFrame)
    );
    let mut over = [0u8; OPEN_REC_LEN + 1];
    over[..OPEN_REC_LEN].copy_from_slice(&enc);
    assert_eq!(
        SavedRecoveryKeyRecord::decode_and_verify(&over).err(),
        Some(CryptoError::TruncatedFrame)
    );

    let mut bad_magic = enc;
    bad_magic[3] = b'2';
    assert_eq!(
        SavedRecoveryKeyRecord::decode_and_verify(&bad_magic).err(),
        Some(CryptoError::InvalidMetadata)
    );

    let mut bad_ver = enc;
    bad_ver[4] = 2;
    assert_eq!(
        SavedRecoveryKeyRecord::decode_and_verify(&bad_ver).err(),
        Some(CryptoError::InvalidMetadata)
    );

    let mut bad_flags = enc;
    bad_flags[5] = 0x02;
    assert_eq!(
        SavedRecoveryKeyRecord::decode_and_verify(&bad_flags).err(),
        Some(CryptoError::InvalidMetadata)
    );

    // Mint a real >= 12-bit generation in the LOW half (bit 31 == 0) so `decode_and_verify`
    // MUST reject strictly on the bit-31 recovery-half check (not accidentally via PoW < 12).
    let mut low_half_pow12_gen = None;
    for chunk in 0u32..16 {
        let (found, g) =
            OpenIdentity::mint_step(&ed, &xs, chunk * 4_096, OPEN_TEXT_POW_MIN_BITS, 4_096)
                .unwrap();
        if let Some(cand) = found {
            assert!(cand.pow_bits() >= OPEN_TEXT_POW_MIN_BITS);
            assert_eq!(g & OPEN_REC_GEN_BASE, 0);
            low_half_pow12_gen = Some(g);
            break;
        }
    }
    let mut bad_gen_half = enc;
    bad_gen_half[70..74].copy_from_slice(
        &low_half_pow12_gen
            .expect("must mint low-half 12-bit gen")
            .to_le_bytes(),
    );
    assert_eq!(
        SavedRecoveryKeyRecord::decode_and_verify(&bad_gen_half).err(),
        Some(CryptoError::InvalidMetadata)
    );

    let mut reused_seeds = enc;
    reused_seeds[38..70].copy_from_slice(&ed);
    assert_eq!(
        SavedRecoveryKeyRecord::decode_and_verify(&reused_seeds).err(),
        Some(CryptoError::KeyReuseForbidden)
    );

    // Find a generation in the high half with pow_bits < 12 -> must fail closed.
    let mut low_gen = OPEN_REC_GEN_BASE;
    loop {
        if let Ok(cand) = OpenIdentity::derive_from_seeds(&ed, &xs, low_gen) {
            if cand.pow_bits() < OPEN_TEXT_POW_MIN_BITS {
                break;
            }
        }
        low_gen += 1;
    }
    let mut low_pow = enc;
    low_pow[70..74].copy_from_slice(&low_gen.to_le_bytes());
    assert_eq!(
        SavedRecoveryKeyRecord::decode_and_verify(&low_pow).err(),
        Some(CryptoError::InvalidMetadata)
    );
}

#[test]
fn pr53_dm_session_is_open_rescue_handshake_flag_scoped_strictly() {
    use kestrel_core::crypto::NodeIdentity;
    use kestrel_core::noise::{NoiseHandshake, PendingDmSession};

    let init = NodeIdentity::from_seeds([0x11; 32], [0x12; 32]).unwrap();
    let resp = NodeIdentity::from_seeds([0x21; 32], [0x22; 32]).unwrap();

    // Normal Noise_IK handshake -> `is_open_rescue_handshake() == false` on both sides + PendingDmSession.
    let mut hi = NoiseHandshake::new(
        &init,
        *resp.node_id(),
        *resp.ed_pub(),
        *resp.x_pub(),
        true,
        [0x31; 32],
        None,
    )
    .unwrap();
    let mut hr = NoiseHandshake::new(
        &resp,
        *init.node_id(),
        *init.ed_pub(),
        *init.x_pub(),
        false,
        [0x32; 32],
        None,
    )
    .unwrap();
    let mut m1 = [0u8; 160];
    let n1 = hi.write_msg1(&[], &mut m1).unwrap();
    let mut pt = [0u8; 64];
    hr.read_msg1(&m1[..n1], &mut pt).unwrap();
    let mut m2 = [0u8; 160];
    let (n2, s_resp) = hr.write_msg2(&[], &mut m2).unwrap();
    let (_, s_init) = hi.read_msg2(&m2[..n2], &mut pt).unwrap();
    assert!(!s_init.is_open_rescue_handshake());
    assert!(!s_resp.is_open_rescue_handshake());
    assert!(!PendingDmSession::from_dm_session(&s_resp)
        .to_dm_session()
        .is_open_rescue_handshake());

    // Open-rescue Noise_IK handshake -> `is_open_rescue_handshake() == true` on both sides + PendingDmSession.
    let victim_open =
        OpenIdentity::derive_from_seeds(&[0x51; 32], &[0x52; 32], 0x8000_0007).unwrap();
    let inc = [0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44];
    let mut rescue_init = NoiseHandshake::new_open_rescue_initiator(
        &init,
        *victim_open.open_src_id(),
        inc,
        *victim_open.open_pub(),
        *victim_open.open_x25519(),
        [0x41; 32],
    )
    .unwrap();
    let mut rescue_resp =
        NoiseHandshake::new_open_rescue_responder(&victim_open, inc, *init.node_id(), [0x42; 32])
            .unwrap();
    let m1_imm = [0x11u8; 20];
    let m2_imm = [0x22u8; 20];
    let mut rm1 = [0u8; 255];
    let rn1 = rescue_init
        .write_open_rescue_msg1_bound(&init, &m1_imm, &mut rm1)
        .unwrap();
    let (ed_p, x_p) = rescue_resp
        .read_open_rescue_msg1_bound(&m1_imm, &rm1[..rn1])
        .unwrap();
    assert_eq!(ed_p, *init.ed_pub());
    assert_eq!(x_p, *init.x_pub());
    let mut rm2 = [0u8; 160];
    let (rn2, rs_resp) = rescue_resp
        .write_msg2_bound(&m2_imm, &[], &mut rm2)
        .unwrap();
    let (_, rs_init) = rescue_init
        .try_read_msg2_bound(&m2_imm, &rm2[..rn2], &mut pt)
        .unwrap();
    assert!(rs_init.is_open_rescue_handshake());
    assert!(rs_resp.is_open_rescue_handshake());
    assert!(PendingDmSession::from_dm_session(&rs_resp)
        .to_dm_session()
        .is_open_rescue_handshake());
}
