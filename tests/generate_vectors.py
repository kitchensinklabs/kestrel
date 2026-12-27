#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Generate deterministic Kestrel v1 conformance and adversarial test vectors."""

from __future__ import annotations

import json
import math
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "reference"))

from kestrel_ref import (  # noqa: E402
    APP_PORT_ADMIN,
    APP_PORT_POSITION,
    APP_PORT_SENDER_KEY_DIST,
    APP_PORT_TEXT,
    DutyCycleTracker,
    FrameHeader,
    FrameType,
    GroupChannel,
    GroupMode,
    HEADER_LEN,
    KeyStore,
    LORA_MAX_FRAME_LEN,
    OPEN_TAG,
    NextHopTable,
    NodeIdentity,
    NodeRole,
    NoiseHandshake,
    OpenIdentity,
    OpenRescueHandshake,
    OpaqueRateLimiter,
    OutboundEchoRing,
    RelaySeenRing,
    ReplayWindow,
    TxQueue,
    blake2s_256,
    build_aad_group,
    build_aad_unicast,
    build_nonce,
    cbor_encode,
    compute_ack_hop_budget,
    csma_rebroadcast_window,
    csma_tx_cw,
    derive_group_tag,
    derive_node_id,
    immutable_header_slice,
    lora_airtime_ms,
    node_handle,
    should_emit_error_or_ack,
)
from kestrel_ref.crypto import verify_beacon  # noqa: E402
from kestrel_ref.platform import (  # noqa: E402
    CompanionHandshake,
    CompanionHandshakeV2,
    build_signed_ota_manifest,
    kenc_open,
    kenc_seal,
    verify_signed_ota,
)
from kestrel_ref.wire import (  # noqa: E402
    DIR_INIT_TO_RESP,
    DOMAIN_DM_DATA,
    TRANSIT_VIA_BRIDGE,
)


def hx(b: bytes) -> str:
    return b.hex()


def gen_01_wire_headers() -> dict:
    dm_hdr = FrameHeader(
        hop_limit=3,
        transit_flags=0,
        next_hop=0x1234,
        relay_id=0,
        frame_type=FrameType.DM_DATA,
        hop_start=3,
        want_ack=True,
        ok_to_bridge=False,
        is_broadcast=False,
        qos_class=2,
        src_id=bytes.fromhex("0102030405060708"),
        dst_tag=bytes.fromhex("aabbccdd"),
        epoch=7,
        seq=42,
    )
    dm_raw = dm_hdr.encode()

    grp_hdr = FrameHeader(
        hop_limit=2,
        transit_flags=TRANSIT_VIA_BRIDGE,
        next_hop=0,
        relay_id=0x5678,
        frame_type=FrameType.GROUP_DATA,
        hop_start=3,
        want_ack=False,
        ok_to_bridge=True,
        is_broadcast=True,
        qos_class=1,
        src_id=bytes.fromhex("1122334455667788"),
        dst_tag=bytes.fromhex("deadbeef"),
        epoch=1,
        seq=1,
    )
    grp_raw = grp_hdr.encode()

    link_hdr = FrameHeader(
        hop_limit=0,
        transit_flags=0,
        next_hop=0x0042,
        relay_id=0,
        frame_type=FrameType.LINK_CONTROL,
        hop_start=0,
        want_ack=False,
        ok_to_bridge=False,
        is_broadcast=False,
        qos_class=3,
        src_id=bytes.fromhex("abcdef0123456789"),
        dst_tag=bytes.fromhex("01020304"),
        epoch=5,
        seq=99,
    )
    link_raw = link_hdr.encode()

    open_hdr = FrameHeader(
        hop_limit=7,
        transit_flags=0,
        next_hop=0,
        relay_id=0,
        frame_type=FrameType.OPEN,
        hop_start=7,
        want_ack=False,
        ok_to_bridge=False,
        is_broadcast=True,
        qos_class=3,
        src_id=bytes.fromhex("35ac6cd8c308f2f1"),
        dst_tag=OPEN_TAG,
        epoch=1,
        seq=2,
    )
    open_raw = open_hdr.encode()

    # Construct malformed wire buffers explicitly
    bad_hop_gt_start = bytearray(dm_raw)
    bad_hop_gt_start[0] = 4  # hop_limit=4 > hop_start=3

    bad_reserved_hop_hi = bytearray(dm_raw)
    bad_reserved_hop_hi[0] = 0x13

    bad_reserved_transit = bytearray(dm_raw)
    bad_reserved_transit[1] = 0x04

    bad_version = bytearray(dm_raw)
    bad_version[6] = (0x2 << 4) | int(FrameType.DM_DATA)

    bad_type = bytearray(dm_raw)
    bad_type[6] = (0x1 << 4) | 0x07

    bad_open_non_broadcast = bytearray(open_raw)
    bad_open_non_broadcast[7] &= ~0x20

    bad_open_want_ack = bytearray(open_raw)
    bad_open_want_ack[7] |= 0x08

    bad_open_ok_to_bridge = bytearray(open_raw)
    bad_open_ok_to_bridge[7] |= 0x10

    bad_open_dst_tag = bytearray(open_raw)
    bad_open_dst_tag[16:20] = b"\xff\xff\xff\xff"

    bad_zero_src = bytearray(dm_raw)
    bad_zero_src[8:16] = b"\x00" * 8

    bad_zero_epoch = bytearray(dm_raw)
    bad_zero_epoch[20:22] = b"\x00\x00"

    bad_zero_seq = bytearray(dm_raw)
    bad_zero_seq[22:26] = b"\x00\x00\x00\x00"

    bad_ack_want_ack = bytearray(dm_raw)
    bad_ack_want_ack[6] = (0x1 << 4) | int(FrameType.ACK_RECEIPT)  # want_ack is still 1

    bad_broadcast_dm = bytearray(dm_raw)
    bad_broadcast_dm[7] |= 0x20  # is_broadcast=1 on DM_DATA

    bad_multihop_link = bytearray(link_raw)
    bad_multihop_link[0] = 1
    bad_multihop_link[7] = (bad_multihop_link[7] & ~0x07) | 1

    full_dst = bytes.fromhex("aabbccdd11223344")
    return {
        "suite": "01_wire_headers",
        "valid_headers": [
            {
                "name": "dm_data_unicast",
                "encoded_hex": hx(dm_raw),
                "expected_immutable_aad_prefix_hex": hx(immutable_header_slice(dm_raw)),
                "expected_nonce_hex": hx(build_nonce(DOMAIN_DM_DATA, DIR_INIT_TO_RESP, 7, 42)),
                "expected_full_aad_hex": hx(build_aad_unicast(dm_raw, full_dst)),
                "full_dst_hex": hx(full_dst),
                "expected_frame_type": int(FrameType.DM_DATA),
                "expected_hop_limit": 3,
                "expected_hop_start": 3,
                "expected_want_ack": True,
                "expected_ok_to_bridge": False,
                "expected_epoch": 7,
                "expected_seq": 42,
            },
            {
                "name": "group_data_via_bridge",
                "encoded_hex": hx(grp_raw),
                "expected_immutable_aad_prefix_hex": hx(immutable_header_slice(grp_raw)),
                "expected_frame_type": int(FrameType.GROUP_DATA),
                "expected_hop_limit": 2,
                "expected_hop_start": 3,
                "expected_want_ack": False,
                "expected_ok_to_bridge": True,
                "expected_epoch": 1,
                "expected_seq": 1,
            },
            {
                "name": "link_control_zero_hop",
                "encoded_hex": hx(link_raw),
                "expected_immutable_aad_prefix_hex": hx(immutable_header_slice(link_raw)),
                "expected_frame_type": int(FrameType.LINK_CONTROL),
                "expected_hop_limit": 0,
                "expected_hop_start": 0,
                "expected_want_ack": False,
                "expected_ok_to_bridge": False,
                "expected_epoch": 5,
                "expected_seq": 99,
            },
            {
                "name": "open_sos_broadcast",
                "encoded_hex": hx(open_raw),
                "expected_immutable_aad_prefix_hex": hx(immutable_header_slice(open_raw)),
                "expected_frame_type": int(FrameType.OPEN),
                "expected_hop_limit": 7,
                "expected_hop_start": 7,
                "expected_want_ack": False,
                "expected_ok_to_bridge": False,
                "expected_epoch": 1,
                "expected_seq": 2,
            },
        ],
        "node_handles": [
            {
                "name": "zero_low_bytes_remapped_to_one",
                "node_id_hex": "0000112233445566",
                "expected_handle": node_handle(bytes.fromhex("0000112233445566")),
            },
            {
                "name": "little_endian_handle",
                "node_id_hex": "341256789abcdef0",
                "expected_handle": node_handle(bytes.fromhex("341256789abcdef0")),
            },
        ],
        "invalid_headers": [
            {"name": "truncated_25_bytes", "frame_hex": hx(dm_raw[:25]), "expected_error": "InvalidLength"},
            {"name": "oversize_256_bytes", "frame_hex": hx(dm_raw + b"\x00" * (256 - HEADER_LEN)), "expected_error": "InvalidLength"},
            {"name": "hop_limit_gt_hop_start", "frame_hex": hx(bytes(bad_hop_gt_start)), "expected_error": "InvalidHopCounts"},
            {"name": "reserved_hop_high_nibble", "frame_hex": hx(bytes(bad_reserved_hop_hi)), "expected_error": "ReservedBitsSet"},
            {"name": "reserved_transit_bits", "frame_hex": hx(bytes(bad_reserved_transit)), "expected_error": "ReservedBitsSet"},
            {"name": "unsupported_version_2", "frame_hex": hx(bytes(bad_version)), "expected_error": "UnsupportedVersion"},
            {"name": "unknown_frame_type_7", "frame_hex": hx(bytes(bad_type)), "expected_error": "UnknownFrameType"},
            {"name": "open_non_broadcast", "frame_hex": hx(bytes(bad_open_non_broadcast)), "expected_error": "InvalidFieldCombination"},
            {"name": "open_want_ack", "frame_hex": hx(bytes(bad_open_want_ack)), "expected_error": "InvalidFieldCombination"},
            {"name": "open_ok_to_bridge", "frame_hex": hx(bytes(bad_open_ok_to_bridge)), "expected_error": "InvalidFieldCombination"},
            {"name": "open_wrong_dst_tag", "frame_hex": hx(bytes(bad_open_dst_tag)), "expected_error": "InvalidFieldCombination"},
            {"name": "zero_src_id", "frame_hex": hx(bytes(bad_zero_src)), "expected_error": "InvalidSourceId"},
            {"name": "zero_epoch", "frame_hex": hx(bytes(bad_zero_epoch)), "expected_error": "ZeroReplayCounter"},
            {"name": "zero_seq", "frame_hex": hx(bytes(bad_zero_seq)), "expected_error": "ZeroReplayCounter"},
            {"name": "ack_receipt_with_want_ack", "frame_hex": hx(bytes(bad_ack_want_ack)), "expected_error": "InvalidFieldCombination"},
            {"name": "broadcast_dm_data", "frame_hex": hx(bytes(bad_broadcast_dm)), "expected_error": "InvalidFieldCombination"},
            {"name": "multihop_link_control", "frame_hex": hx(bytes(bad_multihop_link)), "expected_error": "InvalidFieldCombination"},
        ],
    }


def gen_02_deterministic_cbor() -> dict:
    text_msg = {0: APP_PORT_TEXT, 1: "Hello Kestrel!", 3: 1765137600}
    pos_msg = {0: APP_PORT_POSITION, 1: {0: 377749000, 1: -1224194000, 2: 16, 3: 50}}
    return {
        "suite": "02_deterministic_cbor",
        "valid_items": [
            {
                "name": "text_payload",
                "expected_hex": hx(cbor_encode(text_msg)),
                "expected_app_port": APP_PORT_TEXT,
                "expected_text": "Hello Kestrel!",
                "expected_timestamp": 1765137600,
            },
            {
                "name": "position_payload_sf",
                "expected_hex": hx(cbor_encode(pos_msg)),
                "expected_app_port": APP_PORT_POSITION,
                "expected_lat_e7": 377749000,
                "expected_lon_e7": -1224194000,
                "expected_alt_m": 16,
            },
        ],
        "invalid_items": [
            {"name": "non_minimal_uint_5", "raw_hex": "1805", "expected_error": "NonMinimalInteger"},
            {"name": "non_minimal_uint16_255", "raw_hex": "1900ff", "expected_error": "NonMinimalInteger"},
            {"name": "indefinite_map", "raw_hex": "bfff", "expected_error": "IndefiniteLengthForbidden"},
            {"name": "indefinite_array", "raw_hex": "9fff", "expected_error": "IndefiniteLengthForbidden"},
            {"name": "unsorted_map_keys", "raw_hex": "a201020001", "expected_error": "UnsortedMapKeys"},
            {"name": "duplicate_map_keys", "raw_hex": "a200010002", "expected_error": "DuplicateMapKey"},
            {"name": "non_uint_map_key", "raw_hex": "a1616101", "expected_error": "NonUintMapKey"},
            {"name": "invalid_utf8_text", "raw_hex": "62c328", "expected_error": "InvalidUtf8"},
            {"name": "trailing_byte", "raw_hex": "0000", "expected_error": "TrailingBytes"},
            {"name": "depth_5_exceeds_limit", "raw_hex": "818181818100", "expected_error": "DepthExceeded"},
            {"name": "truncated_bstr", "raw_hex": "450102", "expected_error": "Truncated"},
        ],
    }


def gen_03_identity_beacons() -> dict:
    alice = NodeIdentity.from_seeds(blake2s_256(b"vec-alice-ed"), blake2s_256(b"vec-alice-x"))
    bob = NodeIdentity.from_seeds(blake2s_256(b"vec-bob-ed"), blake2s_256(b"vec-bob-x"))

    beacon_frame = alice.build_beacon(epoch=1, seq=1, meta={0: "Alice", 1: 1}, hop_start=3)
    verified = verify_beacon(beacon_frame)
    assert verified.header.src_id == alice.node_id

    # Tampered immutable header bit (ok_to_bridge flipped)
    tampered_hdr = bytearray(beacon_frame)
    tampered_hdr[7] ^= 0x10

    # Tampered src_id (breaks self-certifying NodeId check before sig)
    mismatched_src = bytearray(beacon_frame)
    mismatched_src[8] ^= 0x01

    # Low-order X25519 pubkey (all-zero) signed by Alice
    low_order_x = b"\x00" * 32
    bad_hdr = FrameHeader(
        hop_limit=3,
        transit_flags=0,
        next_hop=0,
        relay_id=0,
        frame_type=FrameType.BEACON_IDENTITY,
        hop_start=3,
        want_ack=False,
        ok_to_bridge=False,
        is_broadcast=True,
        qos_class=0,
        src_id=alice.node_id,
        dst_tag=b"\xFF\xFF\xFF\xFF",
        epoch=1,
        seq=2,
    ).encode()
    bad_meta = cbor_encode({0: "BadX"})
    bad_sig = alice.sign(b"kestrel-v1-beacon" + immutable_header_slice(bad_hdr) + alice.ed_pub + low_order_x + bad_meta)
    low_order_beacon = bad_hdr + alice.ed_pub + low_order_x + bad_meta + bad_sig

    # Verify KeyStore Pinned non-eviction under Observed flood
    ks = KeyStore(max_pinned=4, max_observed=4)
    ks.pin_peer(bob.node_id, bob.ed_pub, bob.x_pub)
    for i in range(10):
        sybil = NodeIdentity.from_seeds(blake2s_256(f"sybil-ed-{i}".encode()), blake2s_256(f"sybil-x-{i}".encode()))
        ks.observe_beacon(verify_beacon(sybil.build_beacon(1, 1, {0: f"S{i}"})))
    assert ks.get(bob.node_id) is not None and ks.get(bob.node_id).pinned

    return {
        "suite": "03_identity_beacons",
        "alice": {
            "ed_seed_hex": hx(alice.ed_priv),
            "x_seed_hex": hx(alice.x_priv),
            "expected_ed_pub_hex": hx(alice.ed_pub),
            "expected_x_pub_hex": hx(alice.x_pub),
            "expected_node_id_hex": hx(alice.node_id),
        },
        "bob": {
            "ed_seed_hex": hx(bob.ed_priv),
            "x_seed_hex": hx(bob.x_priv),
            "expected_ed_pub_hex": hx(bob.ed_pub),
            "expected_x_pub_hex": hx(bob.x_pub),
            "expected_node_id_hex": hx(bob.node_id),
        },
        "valid_beacon": {
            "frame_hex": hx(beacon_frame),
            "expected_len": len(beacon_frame),
            "expected_src_id_hex": hx(alice.node_id),
            "expected_name": "Alice",
        },
        "invalid_beacons": [
            {"name": "tampered_immutable_flags", "frame_hex": hx(bytes(tampered_hdr)), "expected_error": "InvalidSignature"},
            {"name": "mismatched_src_id", "frame_hex": hx(bytes(mismatched_src)), "expected_error": "NodeIdMismatch"},
            {"name": "low_order_x25519_pub", "frame_hex": hx(low_order_beacon), "expected_error": "WeakX25519Key"},
        ],
    }


def gen_04_noise_ik_and_ratchet() -> dict:
    alice = NodeIdentity.from_seeds(blake2s_256(b"vec-alice-ed"), blake2s_256(b"vec-alice-x"))
    bob = NodeIdentity.from_seeds(blake2s_256(b"vec-bob-ed"), blake2s_256(b"vec-bob-x"))

    e_alice = blake2s_256(b"vec-ephemeral-alice-1")
    e_bob = blake2s_256(b"vec-ephemeral-bob-1")
    dh_alice_2 = blake2s_256(b"vec-dh-ratchet-alice-2")
    psk = blake2s_256(b"vec-pq-symmetric-psk")

    # Standard Noise_IK_25519_ChaChaPoly_BLAKE2s
    hs_a = NoiseHandshake(alice, bob.node_id, bob.ed_pub, bob.x_pub, True, e_alice)
    hs_b = NoiseHandshake(bob, alice.node_id, alice.ed_pub, alice.x_pub, False, e_bob)
    msg1 = hs_a.write_msg1(b"init-hello")
    assert hs_b.read_msg1(msg1) == b"init-hello"
    msg2, sess_b = hs_b.write_msg2(b"resp-ready")
    pt2, sess_a = hs_a.read_msg2(msg2)
    assert pt2 == b"resp-ready"
    assert sess_a.sas_code == sess_b.sas_code
    assert sess_a.handshake_hash == sess_b.handshake_hash

    # Out-of-order symmetric chain ratchet: Alice sends m1, m2; Bob receives m2 then m1!
    m1_cbor = cbor_encode({0: APP_PORT_TEXT, 1: "First DM"})
    m2_cbor = cbor_encode({0: APP_PORT_TEXT, 1: "Second DM (arrives early)"})
    f1 = sess_a.encrypt_dm(epoch=1, seq=1, payload_cbor=m1_cbor)
    f2 = sess_a.encrypt_dm(epoch=1, seq=2, payload_cbor=m2_cbor)
    _, dec2 = sess_b.decrypt_dm(f2)
    _, dec1 = sess_b.decrypt_dm(f1)
    assert dec2 == m2_cbor and dec1 == m1_cbor

    # DH ratchet step (Post-Compromise Security)
    m3_cbor = cbor_encode({0: APP_PORT_TEXT, 1: "Post-DH-ratchet DM"})
    f3 = sess_a.encrypt_dm(epoch=1, seq=3, payload_cbor=m3_cbor, new_dh_priv=dh_alice_2)
    _, dec3 = sess_b.decrypt_dm(f3)
    assert dec3 == m3_cbor

    # Authenticated ACK_RECEIPT (Bob -> Alice): zero-SACK legacy-compatible vector + high-byte SACK vector
    ack_frame = sess_b.build_ack_receipt(
        epoch=1, seq=1, acked_epoch=1, acked_seq=3, status_code=0, hops_observed=2, ack_hop_budget=2
    )
    _, ack_ep, ack_seq, ack_status, ack_hops, ack_sack = sess_a.verify_ack_receipt(ack_frame)
    assert (ack_ep, ack_seq, ack_status, ack_hops, ack_sack) == (1, 3, 0, 2, 0)

    # Compute high-byte SACK bitmap (0x8003) via ReplayWindow: commits (1, 1), (1, 15), (1, 16), (1, 17)
    # -> relative to acked_seq=17: bit 0 (16), bit 1 (15), bit 15 (1) => 0x8003 (LE bytes 03 80).
    sack_rw = ReplayWindow()
    for committed_seq in (1, 15, 16, 17):
        assert sack_rw.commit(1, committed_seq)
    sack_bm = sack_rw.sack_bitmap_16(1, 17)
    assert sack_bm == 0x8003
    ack_sack_frame = sess_b.build_ack_receipt(
        epoch=1,
        seq=2,
        acked_epoch=1,
        acked_seq=17,
        status_code=0,
        hops_observed=2,
        ack_hop_budget=2,
        sack_bitmap=sack_bm,
    )
    _, s_ep, s_seq, s_status, s_hops, s_sack = sess_a.verify_ack_receipt(ack_sack_frame)
    assert (s_ep, s_seq, s_status, s_hops, s_sack) == (1, 17, 0, 2, 0x8003)

    # Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s
    hs_a_psk = NoiseHandshake(alice, bob.node_id, bob.ed_pub, bob.x_pub, True, e_alice, psk=psk)
    hs_b_psk = NoiseHandshake(bob, alice.node_id, alice.ed_pub, alice.x_pub, False, e_bob, psk=psk)
    psk_msg1 = hs_a_psk.write_msg1(b"pq-init")
    assert hs_b_psk.read_msg1(psk_msg1) == b"pq-init"
    psk_msg2, psk_sb = hs_b_psk.write_msg2(b"pq-resp")
    psk_pt2, psk_sa = hs_a_psk.read_msg2(psk_msg2)
    assert psk_pt2 == b"pq-resp" and psk_sa.sas_code == psk_sb.sas_code

    return {
        "suite": "04_noise_ik_and_ratchet",
        "alice_ed_seed_hex": hx(alice.ed_priv),
        "alice_x_seed_hex": hx(alice.x_priv),
        "bob_ed_seed_hex": hx(bob.ed_priv),
        "bob_x_seed_hex": hx(bob.x_priv),
        "e_alice_hex": hx(e_alice),
        "e_bob_hex": hx(e_bob),
        "dh_alice_2_hex": hx(dh_alice_2),
        "psk_hex": hx(psk),
        "noise_ik": {
            "expected_msg1_hex": hx(msg1),
            "expected_msg2_hex": hx(msg2),
            "expected_handshake_hash_hex": hx(sess_a.handshake_hash),
            "expected_sas_code": sess_a.sas_code,
            "expected_dm1_hex": hx(f1),
            "expected_dm2_hex": hx(f2),
            "expected_dm3_dh_ratchet_hex": hx(f3),
            "expected_ack_receipt_hex": hx(ack_frame),
            "expected_ack_acked_seq": 3,
            "expected_ack_sack_acked_seq": 17,
            "expected_ack_sack_committed_seqs": [1, 15, 16, 17],
            "expected_ack_sack_receipt_hex": hx(ack_sack_frame),
            "expected_ack_sack_bitmap": 0x8003,
        },
        "noise_ikpsk2": {
            "expected_msg1_hex": hx(psk_msg1),
            "expected_msg2_hex": hx(psk_msg2),
            "expected_sas_code": psk_sa.sas_code,
        },
    }


def gen_05_sender_key_groups() -> dict:
    alice = NodeIdentity.from_seeds(blake2s_256(b"vec-alice-ed"), blake2s_256(b"vec-alice-x"))
    bob = NodeIdentity.from_seeds(blake2s_256(b"vec-bob-ed"), blake2s_256(b"vec-bob-x"))

    group_id = blake2s_256(b"vec-group-alpha")
    other_group_id = blake2s_256(b"vec-group-beta")
    alice_chain = blake2s_256(b"vec-alice-sender-chain-0")

    ks = KeyStore()
    ks.pin_peer(alice.node_id, alice.ed_pub, alice.x_pub)
    ks.pin_peer(bob.node_id, bob.ed_pub, bob.x_pub)

    grp_tx = GroupChannel(group_id, GroupMode.SIGNED_SENDER_KEYS)
    grp_rx = GroupChannel(group_id, GroupMode.SIGNED_SENDER_KEYS)
    grp_tx.set_sender_chain(alice.node_id, alice_chain)
    grp_rx.set_sender_chain(alice.node_id, alice_chain)

    frame_a = grp_tx.encrypt_group(alice, epoch=1, seq=1, payload_map={0: APP_PORT_TEXT, 1: "Team check-in"})
    _, dec_a, signed_a = grp_rx.decrypt_group(frame_a, ks)
    assert signed_a is True and dec_a[1] == "Team check-in"

    # Adversary A3 test: Bob (group member holding Alice's sender chain key) tries to forge a message from Alice!
    # Bob encrypts with Alice's next chain key, sets src_id = Alice, but can only sign with Bob's Ed25519 key.
    bob_fake_grp = GroupChannel(group_id, GroupMode.SIGNED_SENDER_KEYS)
    bob_fake_grp.set_sender_chain(alice.node_id, blake2s_256(b"vec-alice-sender-chain-0"))
    # Build ciphertext claiming src_id = alice, signed by bob
    forged_raw = bytearray(frame_a)
    forged_ct = bytes(forged_raw[HEADER_LEN:-64])
    forged_sig = bob.sign(b"kestrel-v1-grp-sig" + immutable_header_slice(bytes(forged_raw)) + group_id + forged_ct)
    forged_frame = bytes(forged_raw[:-64]) + forged_sig

    # Mode B symmetric group test
    sym_secret = blake2s_256(b"vec-sym-group-secret")
    sym_tx = GroupChannel(other_group_id, GroupMode.SYMMETRIC_GROUP, group_secret=sym_secret)
    sym_rx = GroupChannel(other_group_id, GroupMode.SYMMETRIC_GROUP, group_secret=sym_secret)
    sym_frame = sym_tx.encrypt_group(alice, epoch=2, seq=5, payload_map={0: APP_PORT_TEXT, 1: "Sensor 42"})
    _, dec_sym, signed_sym = sym_rx.decrypt_group(sym_frame, ks)
    assert signed_sym is False and dec_sym[1] == "Sensor 42"

    # Mode A SenderKeyReq (app_port = 3, DM-only 2-entry Deterministic CBOR map)
    skd_req_cbor = cbor_encode({0: APP_PORT_SENDER_KEY_DIST, 1: group_id})

    return {
        "suite": "05_sender_key_groups",
        "alice_ed_seed_hex": hx(alice.ed_priv),
        "alice_x_seed_hex": hx(alice.x_priv),
        "bob_ed_seed_hex": hx(bob.ed_priv),
        "bob_x_seed_hex": hx(bob.x_priv),
        "group_id_hex": hx(group_id),
        "expected_group_tag_hex": hx(derive_group_tag(group_id)),
        "alice_chain_hex": hx(alice_chain),
        "expected_mode_a_frame_hex": hx(frame_a),
        "expected_mode_a_len": len(frame_a),
        "forged_by_member_b_frame_hex": hx(forged_frame),
        "other_group_id_hex": hx(other_group_id),
        "sym_secret_hex": hx(sym_secret),
        "expected_mode_b_frame_hex": hx(sym_frame),
        "expected_sender_key_req_cbor_hex": hx(skd_req_cbor),
        "expected_sender_key_req_len": len(skd_req_cbor),
        "expected_dm_only_ports": [APP_PORT_SENDER_KEY_DIST, APP_PORT_ADMIN],
    }


def gen_06_replay_and_routing() -> dict:
    # Build two frames with identical (src_id, epoch, seq): one garbage hop=0, one genuine hop=3
    src = bytes.fromhex("1020304050607080")
    dst_tag = bytes.fromhex("a1b2c3d4")
    genuine_hop3 = FrameHeader(
        hop_limit=3, transit_flags=0, next_hop=0, relay_id=0,
        frame_type=FrameType.DM_DATA, hop_start=3, want_ack=True, ok_to_bridge=False,
        is_broadcast=False, qos_class=2, src_id=src, dst_tag=dst_tag, epoch=1, seq=1,
    ).encode() + b"\xAA" * 40
    # Same ciphertext raced with hop_limit = 0 (keyless eclipse attempt)
    eclipse_hop0 = bytearray(genuine_hop3)
    eclipse_hop0[0] = 0
    # Forged garbage ciphertext with same (src, epoch, seq) and hop_limit = 0
    forged_garbage = bytearray(genuine_hop3)
    forged_garbage[0] = 0
    forged_garbage[HEADER_LEN] ^= 0xFF

    # Verify RelaySeenRing beats both eclipse vectors
    ring = RelaySeenRing()
    assert ring.evaluate_relay(bytes(forged_garbage), 1000) is False
    assert ring.evaluate_relay(genuine_hop3, 1005) is True  # Different body digest -> NOT suppressed!

    ring2 = RelaySeenRing()
    assert ring2.evaluate_relay(bytes(eclipse_hop0), 1000) is False  # hop_limit=0 recorded, relayed=False
    assert ring2.evaluate_relay(genuine_hop3, 1005) is True         # Upgraded hop_limit -> allowed ONCE!
    assert ring2.evaluate_relay(genuine_hop3, 1010) is False        # Duplicate after relay -> suppressed!

    # Airtime & CSMA/CA vectors
    airtime_60 = lora_airtime_ms(60, sf=11, bw_khz=250.0, cr_denom=5, preamble_syms=16)
    airtime_255 = lora_airtime_ms(255, sf=11, bw_khz=250.0, cr_denom=5, preamble_syms=16)

    return {
        "suite": "06_replay_and_routing",
        "genuine_hop3_hex": hx(genuine_hop3),
        "eclipse_hop0_hex": hx(bytes(eclipse_hop0)),
        "forged_garbage_hex": hx(bytes(forged_garbage)),
        "expected_genuine_digest_hex": hx(RelaySeenRing.frame_digest(genuine_hop3)),
        "expected_forged_digest_hex": hx(RelaySeenRing.frame_digest(bytes(forged_garbage))),
        "csma_expected": {
            "tx_cw_nan": csma_tx_cw(math.nan),
            "tx_cw_neg": csma_tx_cw(-50.0),
            "tx_cw_over100": csma_tx_cw(250.0),
            "backbone_snr_m20": list(csma_rebroadcast_window(NodeRole.ROUTER_BACKBONE, -20.0)),
            "client_snr_10": list(csma_rebroadcast_window(NodeRole.CLIENT, 10.0)),
            "fill_snr_m20": list(csma_rebroadcast_window(NodeRole.ROUTER_FILL, -20.0)),
            "client_snr_nan": list(csma_rebroadcast_window(NodeRole.CLIENT, math.nan)),
        },
        "airtime_expected": {
            "sf11_bw250_60b_ms": airtime_60,
            "sf11_bw250_255b_ms": airtime_255,
        },
    }


def gen_07_kenc_and_ota() -> dict:
    dek = blake2s_256(b"vec-kenc-dek")
    nonce = blake2s_256(b"vec-kenc-nonce")[:12]
    pt = b"kestrel-secret-state-v1"
    env = kenc_seal(dek, "identity.cbor", nonce, pt)
    assert kenc_open(dek, "identity.cbor", env) == pt

    signer = NodeIdentity.from_seeds(blake2s_256(b"vec-ota-rel-ed"), blake2s_256(b"vec-ota-rel-x"))
    image = b"KESTREL_FW_IMAGE_ESP32P4_v1.0.0" * 4
    ota_env = build_signed_ota_manifest(
        signer=signer,
        target_board_id=0x3204_0001,
        firmware_version="1.0.0",
        security_version=5,
        image=image,
    )
    verify_signed_ota(ota_env, [signer.ed_pub], 0x3204_0001, 5, image)
    return {
        "suite": "07_kenc_and_ota",
        "dek_hex": hx(dek),
        "nonce_hex": hx(nonce),
        "filename": "identity.cbor",
        "plaintext_hex": hx(pt),
        "expected_kenc_envelope_hex": hx(env),
        "ota_signer_ed_seed_hex": hx(signer.ed_priv),
        "ota_signer_x_seed_hex": hx(signer.x_priv),
        "expected_ota_signer_ed_pub_hex": hx(signer.ed_pub),
        "board_id": 0x3204_0001,
        "firmware_version": "1.0.0",
        "security_version": 5,
        "image_hex": hx(image),
        "expected_ota_envelope_hex": hx(ota_env),
    }


def gen_08_companion_noise_xx() -> dict:
    s_cli = blake2s_256(b"vec-comp-cli-s")
    e_cli = blake2s_256(b"vec-comp-cli-e")
    s_node = blake2s_256(b"vec-comp-node-s")
    e_node = blake2s_256(b"vec-comp-node-e")

    h_cli = CompanionHandshake(s_cli, e_cli, initiator=True)
    h_node = CompanionHandshake(s_node, e_node, initiator=False)
    m1 = h_cli.write_msg1(b"cli-hi")
    assert h_node.read_msg1(m1) == b"cli-hi"
    m2 = h_node.write_msg2(b"node-hi")
    assert h_cli.read_msg2(m2) == b"node-hi"
    m3, s_c = h_cli.write_msg3(b"cli-auth")
    pt3, s_n = h_node.read_msg3(m3)
    assert pt3 == b"cli-auth" and s_c.sas_code == s_n.sas_code
    api_ct = s_c.encrypt_message(b"get_status")
    assert s_n.decrypt_message(api_ct) == b"get_status"

    return {
        "suite": "08_companion_noise_xx",
        "s_cli_hex": hx(s_cli),
        "e_cli_hex": hx(e_cli),
        "s_node_hex": hx(s_node),
        "e_node_hex": hx(e_node),
        "expected_msg1_hex": hx(m1),
        "expected_msg2_hex": hx(m2),
        "expected_msg3_hex": hx(m3),
        "expected_handshake_hash_hex": hx(s_c.handshake_hash),
        "expected_sas_code": s_c.sas_code,
        "expected_api_ct_hex": hx(api_ct),
    }


def gen_10_companion_noise_xx_v2() -> dict:
    s_cli = blake2s_256(b"vec-comp-v2-cli-s")
    e_cli = blake2s_256(b"vec-comp-v2-cli-e")
    nonce_c = blake2s_256(b"vec-comp-v2-cli-nonce")[:16]
    s_node = blake2s_256(b"vec-comp-v2-node-s")
    e_node = blake2s_256(b"vec-comp-v2-node-e")
    nonce_r = blake2s_256(b"vec-comp-v2-node-nonce")[:16]

    h_cli = CompanionHandshakeV2(s_cli, e_cli, nonce_c, initiator=True)
    h_node = CompanionHandshakeV2(s_node, e_node, nonce_r, initiator=False)
    m1 = h_cli.write_msg1()
    h_node.read_msg1(m1)
    m2 = h_node.write_msg2()
    h_cli.read_msg2(m2)
    m3, pending = h_cli.write_msg3()
    s_n, reveal = h_node.read_msg3(m3)
    assert reveal == nonce_r
    s_c = pending.verify_reveal(reveal)
    assert s_c.sas_code == s_n.sas_code
    assert s_c.handshake_hash == s_n.handshake_hash
    api_ct = s_c.encrypt_message(b"status")
    assert s_n.decrypt_message(api_ct) == b"status"

    return {
        "suite": "10_companion_noise_xx_v2",
        "s_cli_hex": hx(s_cli),
        "e_cli_hex": hx(e_cli),
        "nonce_c_hex": hx(nonce_c),
        "s_node_hex": hx(s_node),
        "e_node_hex": hx(e_node),
        "nonce_r_hex": hx(nonce_r),
        "expected_msg1_hex": hx(m1),
        "expected_msg2_hex": hx(m2),
        "expected_msg3_hex": hx(m3),
        "expected_h_commit_hex": hx(h_node.h_commit),
        "expected_commit_r_hex": hx(h_node.commit_r),
        "expected_handshake_hash_hex": hx(s_c.handshake_hash),
        "expected_sas_code": s_c.sas_code,
        "expected_api_ct_hex": hx(api_ct),
    }


def gen_12_open_rescue_handshake() -> dict:
    victim_ed_seed = blake2s_256(b"vec12-victim-ed")
    victim_x_seed = blake2s_256(b"vec12-victim-x")
    victim_open = OpenIdentity.derive_from_seeds(victim_ed_seed, victim_x_seed, generation=0)

    sar = NodeIdentity.from_seeds(blake2s_256(b"vec12-sar-ed"), blake2s_256(b"vec12-sar-x"))
    incident_id = blake2s_256(b"vec12-incident")[:8]
    e_sar = blake2s_256(b"vec12-e-sar")
    e_victim = blake2s_256(b"vec12-e-victim")

    m1_hdr = FrameHeader(
        hop_limit=3,
        transit_flags=0,
        next_hop=0,
        relay_id=0,
        frame_type=FrameType.DM_HANDSHAKE,
        hop_start=3,
        want_ack=False,
        ok_to_bridge=False,
        is_broadcast=False,
        qos_class=1,
        src_id=sar.node_id,
        dst_tag=victim_open.open_src_id[:4],
        epoch=1,
        seq=1,
    ).encode()
    m1_imm = immutable_header_slice(m1_hdr)

    hs_i = OpenRescueHandshake.new_initiator(
        sar,
        victim_open.open_src_id,
        incident_id,
        victim_open.open_pub,
        victim_open.open_x25519,
        e_sar,
    )
    hs_r = OpenRescueHandshake.new_responder(
        victim_open,
        incident_id,
        sar.node_id,
        e_victim,
    )
    m1_body = hs_i.write_open_rescue_msg1_bound(sar, m1_imm)
    m1_frame = m1_hdr + b"\x01" + m1_body
    assert len(m1_frame) == 219

    obs_ed, obs_x = hs_r.read_open_rescue_msg1_bound(m1_imm, m1_body)
    assert obs_ed == sar.ed_pub and obs_x == sar.x_pub

    m2_hdr = FrameHeader(
        hop_limit=3,
        transit_flags=0,
        next_hop=0,
        relay_id=0,
        frame_type=FrameType.DM_HANDSHAKE,
        hop_start=3,
        want_ack=False,
        ok_to_bridge=False,
        is_broadcast=False,
        qos_class=1,
        src_id=victim_open.open_src_id,
        dst_tag=sar.node_id[:4],
        epoch=1,
        seq=1,
    ).encode()
    m2_imm = immutable_header_slice(m2_hdr)
    m2_body, sess_r = hs_r.write_msg2_bound(m2_imm, b"")
    m2_frame = m2_hdr + b"\x02" + m2_body
    assert len(m2_frame) == 75

    pt2, sess_i = hs_i.read_msg2_bound(m2_imm, m2_body)
    assert pt2 == b"" and sess_i.sas_code == sess_r.sas_code
    assert sess_i.handshake_hash == sess_r.handshake_hash
    init_ck_i2r = sess_i.ck_send
    init_ck_r2i = sess_i.ck_recv

    dm_cbor = cbor_encode({0: APP_PORT_TEXT, 1: "SAR inbound"})
    dm_frame = sess_i.encrypt_dm(epoch=1, seq=2, payload_cbor=dm_cbor, want_ack=True)
    _, dm_pt = sess_r.decrypt_dm(dm_frame)
    assert dm_pt == dm_cbor

    return {
        "suite": "12_open_rescue_handshake",
        "victim_ed_seed_hex": hx(victim_ed_seed),
        "victim_x_seed_hex": hx(victim_x_seed),
        "victim_open_gen": 0,
        "expected_victim_open_src_id_hex": hx(victim_open.open_src_id),
        "expected_victim_open_pub_hex": hx(victim_open.open_pub),
        "expected_victim_open_x25519_hex": hx(victim_open.open_x25519),
        "sar_ed_seed_hex": hx(sar.ed_priv),
        "sar_x_seed_hex": hx(sar.x_priv),
        "expected_sar_node_id_hex": hx(sar.node_id),
        "incident_id_hex": hx(incident_id),
        "e_sar_hex": hx(e_sar),
        "e_victim_hex": hx(e_victim),
        "expected_msg1_frame_hex": hx(m1_frame),
        "expected_msg1_frame_len": len(m1_frame),
        "expected_msg2_frame_hex": hx(m2_frame),
        "expected_msg2_frame_len": len(m2_frame),
        "expected_handshake_hash_hex": hx(sess_i.handshake_hash),
        "expected_sas_code": sess_i.sas_code,
        "expected_ck_i2r_hex": hx(init_ck_i2r),
        "expected_ck_r2i_hex": hx(init_ck_r2i),
        "expected_dm_frame_hex": hx(dm_frame),
    }


def main() -> None:
    out_dir = ROOT / "tests" / "vectors"
    out_dir.mkdir(parents=True, exist_ok=True)
    suites = [
        gen_01_wire_headers(),
        gen_02_deterministic_cbor(),
        gen_03_identity_beacons(),
        gen_04_noise_ik_and_ratchet(),
        gen_05_sender_key_groups(),
        gen_06_replay_and_routing(),
        gen_07_kenc_and_ota(),
        gen_08_companion_noise_xx(),
        gen_10_companion_noise_xx_v2(),
        gen_12_open_rescue_handshake(),
    ]
    for s in suites:
        path = out_dir / f"{s['suite']}.json"
        path.write_text(json.dumps(s, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"Wrote {path.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
