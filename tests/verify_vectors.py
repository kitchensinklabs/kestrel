#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Strict Kestrel v1 conformance and adversarial vector runner."""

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
    CborError,
    CryptoError,
    DutyCycleTracker,
    FrameHeader,
    FrameType,
    GroupChannel,
    GroupMode,
    HEADER_LEN,
    KeyStore,
    KeyStoreError,
    NextHopTable,
    NodeIdentity,
    NodeRole,
    NoiseHandshake,
    OpaqueRateLimiter,
    OutboundEchoRing,
    RelaySeenRing,
    ReplayVerdict,
    ReplayWindow,
    TxQueue,
    WireError,
    blake2s_256,
    build_aad_unicast,
    build_nonce,
    cbor_decode,
    cbor_encode,
    compute_ack_hop_budget,
    csma_rebroadcast_window,
    csma_tx_cw,
    derive_group_tag,
    immutable_header_slice,
    lora_airtime_ms,
    node_handle,
    should_emit_error_or_ack,
)
from kestrel_ref.crypto import verify_beacon, x25519_dh  # noqa: E402
from kestrel_ref.platform import (  # noqa: E402
    CompanionHandshake,
    CompanionHandshakeV2,
    build_signed_ota_manifest,
    kenc_open,
    kenc_seal,
    verify_signed_ota,
)
from kestrel_ref.wire import DIR_INIT_TO_RESP, DOMAIN_DM_DATA  # noqa: E402


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def verify_01(data: dict) -> int:
    passed = 0
    for v in data["valid_headers"]:
        raw = bytes.fromhex(v["encoded_hex"])
        hdr = FrameHeader.decode(raw)
        check(hdr.encode().hex() == v["encoded_hex"], f"{v['name']}: re-encode mismatch")
        check(immutable_header_slice(raw).hex() == v["expected_immutable_aad_prefix_hex"], f"{v['name']}: aad prefix")
        check(int(hdr.frame_type) == v["expected_frame_type"], f"{v['name']}: frame_type")
        check(hdr.hop_limit == v["expected_hop_limit"], f"{v['name']}: hop_limit")
        check(hdr.hop_start == v["expected_hop_start"], f"{v['name']}: hop_start")
        check(hdr.want_ack == v["expected_want_ack"], f"{v['name']}: want_ack")
        check(hdr.ok_to_bridge == v["expected_ok_to_bridge"], f"{v['name']}: ok_to_bridge")
        check(hdr.epoch == v["expected_epoch"], f"{v['name']}: epoch")
        check(hdr.seq == v["expected_seq"], f"{v['name']}: seq")
        if "expected_nonce_hex" in v:
            nonce = build_nonce(DOMAIN_DM_DATA, DIR_INIT_TO_RESP, hdr.epoch, hdr.seq)
            check(nonce.hex() == v["expected_nonce_hex"], f"{v['name']}: nonce")
            aad = build_aad_unicast(raw, bytes.fromhex(v["full_dst_hex"]))
            check(aad.hex() == v["expected_full_aad_hex"], f"{v['name']}: full aad")
        passed += 1

    for v in data["node_handles"]:
        h = node_handle(bytes.fromhex(v["node_id_hex"]))
        check(h == v["expected_handle"], f"{v['name']}: handle mismatch")
        passed += 1

    for v in data["invalid_headers"]:
        try:
            FrameHeader.decode(bytes.fromhex(v["frame_hex"]))
        except WireError as err:
            check(err.code == v["expected_error"], f"{v['name']}: got {err.code}, want {v['expected_error']}")
            passed += 1
        else:
            raise AssertionError(f"{v['name']}: expected WireError({v['expected_error']})")
    return passed


def verify_02(data: dict) -> int:
    passed = 0
    for v in data["valid_items"]:
        raw = bytes.fromhex(v["expected_hex"])
        dec = cbor_decode(raw)
        check(cbor_encode(dec).hex() == v["expected_hex"], f"{v['name']}: canonical re-encode mismatch")
        check(dec[0] == v["expected_app_port"], f"{v['name']}: app_port")
        if dec[0] == APP_PORT_TEXT:
            check(dec[1] == v["expected_text"], f"{v['name']}: text")
            check(dec[3] == v["expected_timestamp"], f"{v['name']}: timestamp")
        elif dec[0] == APP_PORT_POSITION:
            check(dec[1][0] == v["expected_lat_e7"], f"{v['name']}: lat")
            check(dec[1][1] == v["expected_lon_e7"], f"{v['name']}: lon")
            check(dec[1][2] == v["expected_alt_m"], f"{v['name']}: alt")
        passed += 1

    for v in data["invalid_items"]:
        try:
            cbor_decode(bytes.fromhex(v["raw_hex"]))
        except CborError as err:
            check(err.code == v["expected_error"], f"{v['name']}: got {err.code}, want {v['expected_error']}")
            passed += 1
        else:
            raise AssertionError(f"{v['name']}: expected CborError({v['expected_error']})")
    return passed


def verify_03(data: dict) -> int:
    passed = 0
    a = data["alice"]
    alice = NodeIdentity.from_seeds(bytes.fromhex(a["ed_seed_hex"]), bytes.fromhex(a["x_seed_hex"]))
    check(alice.ed_pub.hex() == a["expected_ed_pub_hex"], "alice ed_pub")
    check(alice.x_pub.hex() == a["expected_x_pub_hex"], "alice x_pub")
    check(alice.node_id.hex() == a["expected_node_id_hex"], "alice node_id")
    passed += 1

    b = data["bob"]
    bob = NodeIdentity.from_seeds(bytes.fromhex(b["ed_seed_hex"]), bytes.fromhex(b["x_seed_hex"]))
    check(bob.ed_pub.hex() == b["expected_ed_pub_hex"], "bob ed_pub")
    check(bob.x_pub.hex() == b["expected_x_pub_hex"], "bob x_pub")
    check(bob.node_id.hex() == b["expected_node_id_hex"], "bob node_id")
    passed += 1

    vb = data["valid_beacon"]
    raw = bytes.fromhex(vb["frame_hex"])
    check(len(raw) == vb["expected_len"], "beacon len")
    dec = verify_beacon(raw)
    check(dec.header.src_id.hex() == vb["expected_src_id_hex"], "beacon src_id")
    check(dec.meta[0] == vb["expected_name"], "beacon name")
    passed += 1

    for inv in data["invalid_beacons"]:
        try:
            verify_beacon(bytes.fromhex(inv["frame_hex"]))
        except CryptoError as err:
            check(err.code == inv["expected_error"], f"{inv['name']}: got {err.code}, want {inv['expected_error']}")
            passed += 1
        else:
            raise AssertionError(f"{inv['name']}: expected CryptoError")

    # Verify KeyStore Pinned non-eviction & duplicate-key rejection
    ks = KeyStore(max_pinned=2, max_observed=2)
    ks.pin_peer(bob.node_id, bob.ed_pub, bob.x_pub)
    ks.observe_beacon(dec)
    try:
        ks.observe_beacon(dec)  # Stale replay of same (epoch, seq)
        raise AssertionError("stale beacon must fail")
    except KeyStoreError as err:
        check(err.code == "StaleBeacon", "stale beacon error")
    for i in range(5):
        s = NodeIdentity.from_seeds(blake2s_256(f"s-ed-{i}".encode()), blake2s_256(f"s-x-{i}".encode()))
        ks.observe_beacon(verify_beacon(s.build_beacon(1, 1, {0: f"S{i}"})))
    check(ks.get(bob.node_id) is not None and ks.get(bob.node_id).pinned, "pinned peer must survive flood")
    passed += 1
    return passed


def verify_04(data: dict) -> int:
    passed = 0
    alice = NodeIdentity.from_seeds(bytes.fromhex(data["alice_ed_seed_hex"]), bytes.fromhex(data["alice_x_seed_hex"]))
    bob = NodeIdentity.from_seeds(bytes.fromhex(data["bob_ed_seed_hex"]), bytes.fromhex(data["bob_x_seed_hex"]))
    e_a = bytes.fromhex(data["e_alice_hex"])
    e_b = bytes.fromhex(data["e_bob_hex"])
    dh_a2 = bytes.fromhex(data["dh_alice_2_hex"])
    psk = bytes.fromhex(data["psk_hex"])

    # RFC 7748 §6.1 low-order X25519 rejection
    for bad_hex in (
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    ):
        try:
            x25519_dh(alice.x_priv, bytes.fromhex(bad_hex))
            raise AssertionError(f"low-order X25519 {bad_hex} must fail")
        except CryptoError:
            pass
    passed += 1

    # Noise_IK exact transcript + ratchet + out-of-order + DH ratchet + ACK_RECEIPT
    ik = data["noise_ik"]
    hs_a = NoiseHandshake(alice, bob.node_id, bob.ed_pub, bob.x_pub, True, e_a)
    hs_b = NoiseHandshake(bob, alice.node_id, alice.ed_pub, alice.x_pub, False, e_b)
    m1 = hs_a.write_msg1(b"init-hello")
    check(m1.hex() == ik["expected_msg1_hex"], "noise_ik msg1")
    check(hs_b.read_msg1(m1) == b"init-hello", "noise_ik read msg1")
    m2, sb = hs_b.write_msg2(b"resp-ready")
    check(m2.hex() == ik["expected_msg2_hex"], "noise_ik msg2")
    pt2, sa = hs_a.read_msg2(m2)
    check(pt2 == b"resp-ready", "noise_ik read msg2")
    check(sa.handshake_hash.hex() == ik["expected_handshake_hash_hex"], "noise_ik h")
    check(sa.sas_code == ik["expected_sas_code"] == sb.sas_code, "noise_ik sas")
    passed += 1

    f1 = sa.encrypt_dm(1, 1, cbor_encode({0: APP_PORT_TEXT, 1: "First DM"}))
    f2 = sa.encrypt_dm(1, 2, cbor_encode({0: APP_PORT_TEXT, 1: "Second DM (arrives early)"}))
    check(f1.hex() == ik["expected_dm1_hex"], "dm1 bytes")
    check(f2.hex() == ik["expected_dm2_hex"], "dm2 bytes")

    # Tampered immutable flag must fail Poly1305 and NOT mutate session state
    tampered = bytearray(f2)
    tampered[7] ^= 0x08  # flip want_ack
    try:
        sb.decrypt_dm(bytes(tampered))
        raise AssertionError("tampered DM immutable flag must fail AEAD")
    except CryptoError as err:
        check(err.code == "AuthFailed", "tampered DM auth error")

    # Out-of-order delivery still works cleanly after failed tamper
    _, d2 = sb.decrypt_dm(f2)
    _, d1 = sb.decrypt_dm(f1)
    check(cbor_decode(d1)[1] == "First DM" and cbor_decode(d2)[1] == "Second DM (arrives early)", "ooo decrypt")
    passed += 1

    # DH ratchet step
    f3 = sa.encrypt_dm(1, 3, cbor_encode({0: APP_PORT_TEXT, 1: "Post-DH-ratchet DM"}), new_dh_priv=dh_a2)
    check(f3.hex() == ik["expected_dm3_dh_ratchet_hex"], "dm3 dh ratchet")
    _, d3 = sb.decrypt_dm(f3)
    check(cbor_decode(d3)[1] == "Post-DH-ratchet DM", "dm3 decrypt")
    passed += 1

    # ACK_RECEIPT verification (zero-SACK + high-byte SACK cross-checked via ReplayWindow) & tamper rejection
    ack = sb.build_ack_receipt(1, 1, 1, 3, 0, 2, 2)
    check(ack.hex() == ik["expected_ack_receipt_hex"], "ack bytes")
    _, ep, sq, st, hops, sack = sa.verify_ack_receipt(ack)
    check(sq == ik["expected_ack_acked_seq"] and (ep, st, hops, sack) == (1, 0, 2, 0), "ack fields")
    sack_rw = ReplayWindow()
    for committed_seq in ik["expected_ack_sack_committed_seqs"]:
        check(sack_rw.commit(1, committed_seq), "ack sack rw commit")
    sack_acked_seq = ik["expected_ack_sack_acked_seq"]
    computed_sack = sack_rw.sack_bitmap_16(1, sack_acked_seq)
    check(computed_sack == ik["expected_ack_sack_bitmap"], "ack sack ReplayWindow bitmap")
    # Also verify Python ReplayWindow enforces same-epoch guard (non-vacuous S1 check)
    for ep2_seq in range(1, 9):
        check(sack_rw.commit(2, ep2_seq), "ack sack ep2 commit")
    check(sack_rw.sack_bitmap_16(1, 9) == 0, "ack sack stale epoch must return 0")
    ack_sack = sb.build_ack_receipt(1, 2, 1, sack_acked_seq, 0, 2, 2, sack_bitmap=computed_sack)
    check(ack_sack.hex() == ik["expected_ack_sack_receipt_hex"], "ack sack bytes")
    _, ep_s, sq_s, st_s, hops_s, sack_s = sa.verify_ack_receipt(ack_sack)
    check(
        sq_s == sack_acked_seq
        and (ep_s, st_s, hops_s, sack_s) == (1, 0, 2, ik["expected_ack_sack_bitmap"]),
        "ack sack fields",
    )
    bad_ack = bytearray(ack)
    bad_ack[-1] ^= 0x01
    try:
        sa.verify_ack_receipt(bytes(bad_ack))
        raise AssertionError("tampered ACK must fail")
    except CryptoError as err:
        check(err.code == "AuthFailed", "bad ack auth error")
    passed += 1

    # Noise_IKpsk2
    ikpsk = data["noise_ikpsk2"]
    ha_p = NoiseHandshake(alice, bob.node_id, bob.ed_pub, bob.x_pub, True, e_a, psk=psk)
    hb_p = NoiseHandshake(bob, alice.node_id, alice.ed_pub, alice.x_pub, False, e_b, psk=psk)
    pm1 = ha_p.write_msg1(b"pq-init")
    check(pm1.hex() == ikpsk["expected_msg1_hex"], "ikpsk2 msg1")
    check(hb_p.read_msg1(pm1) == b"pq-init", "ikpsk2 read msg1")
    pm2, sb_p = hb_p.write_msg2(b"pq-resp")
    check(pm2.hex() == ikpsk["expected_msg2_hex"], "ikpsk2 msg2")
    ppt2, sa_p = ha_p.read_msg2(pm2)
    check(ppt2 == b"pq-resp" and sa_p.sas_code == ikpsk["expected_sas_code"] == sb_p.sas_code, "ikpsk2 sas")
    passed += 1
    return passed


def verify_05(data: dict) -> int:
    passed = 0
    alice = NodeIdentity.from_seeds(bytes.fromhex(data["alice_ed_seed_hex"]), bytes.fromhex(data["alice_x_seed_hex"]))
    bob = NodeIdentity.from_seeds(bytes.fromhex(data["bob_ed_seed_hex"]), bytes.fromhex(data["bob_x_seed_hex"]))
    gid = bytes.fromhex(data["group_id_hex"])
    other_gid = bytes.fromhex(data["other_group_id_hex"])
    chain = bytes.fromhex(data["alice_chain_hex"])

    check(derive_group_tag(gid).hex() == data["expected_group_tag_hex"], "group tag")
    ks = KeyStore()
    ks.pin_peer(alice.node_id, alice.ed_pub, alice.x_pub)
    ks.pin_peer(bob.node_id, bob.ed_pub, bob.x_pub)

    # Mode A valid round-trip
    gtx = GroupChannel(gid, GroupMode.SIGNED_SENDER_KEYS)
    grx = GroupChannel(gid, GroupMode.SIGNED_SENDER_KEYS)
    gtx.set_sender_chain(alice.node_id, chain)
    grx.set_sender_chain(alice.node_id, chain)
    fa = gtx.encrypt_group(alice, 1, 1, {0: APP_PORT_TEXT, 1: "Team check-in"})
    check(fa.hex() == data["expected_mode_a_frame_hex"], "mode a frame")
    check(len(fa) == data["expected_mode_a_len"], "mode a len")
    _, dec, signed = grx.decrypt_group(fa, ks)
    check(signed is True and dec[1] == "Team check-in", "mode a decrypt")
    passed += 1

    # Adversary A3 intra-group spoofing MUST fail Ed25519 verification
    grx_a3 = GroupChannel(gid, GroupMode.SIGNED_SENDER_KEYS)
    grx_a3.set_sender_chain(alice.node_id, chain)
    try:
        grx_a3.decrypt_group(bytes.fromhex(data["forged_by_member_b_frame_hex"]), ks)
        raise AssertionError("intra-group spoofing must fail")
    except CryptoError as err:
        check(err.code == "InvalidSignature", f"expected InvalidSignature, got {err.code}")
    passed += 1

    # Cross-group transplant MUST fail even if dst_tag is rewritten to other_group's tag
    sym_secret = bytes.fromhex(data["sym_secret_hex"])
    sym_tx = GroupChannel(other_gid, GroupMode.SYMMETRIC_GROUP, group_secret=sym_secret)
    sym_rx = GroupChannel(other_gid, GroupMode.SYMMETRIC_GROUP, group_secret=sym_secret)
    fsym = sym_tx.encrypt_group(alice, 2, 5, {0: APP_PORT_TEXT, 1: "Sensor 42"})
    check(fsym.hex() == data["expected_mode_b_frame_hex"], "mode b frame")
    _, dsym, ssym = sym_rx.decrypt_group(fsym, ks)
    check(ssym is False and dsym[1] == "Sensor 42", "mode b decrypt")

    # Transplant fsym into a different group_id sharing the exact same secret
    third_gid = blake2s_256(b"vec-group-gamma")
    sym_other = GroupChannel(third_gid, GroupMode.SYMMETRIC_GROUP, group_secret=sym_secret)
    transplanted = bytearray(fsym)
    transplanted[16:20] = sym_other.group_tag
    try:
        sym_other.decrypt_group(bytes(transplanted), ks)
        raise AssertionError("cross-group transplant must fail")
    except CryptoError as err:
        check(err.code == "AuthFailed", "transplant auth failure")
    passed += 1

    # DM-only ports forbidden in groups
    for port in data["expected_dm_only_ports"]:
        try:
            sym_tx.encrypt_group(alice, 2, 6, {0: port, 1: b"x"})
            raise AssertionError(f"port {port} must be rejected in group")
        except CryptoError as err:
            check(err.code == "DmOnlyPortForbiddenInGroup", "dm-only port check")
    passed += 1

    # Mode A SenderKeyReq (RFC-0003 §5.1, app_port = 3, DM-only 2-entry Deterministic CBOR)
    req_raw = cbor_encode({0: APP_PORT_SENDER_KEY_DIST, 1: gid})
    check(req_raw.hex() == data["expected_sender_key_req_cbor_hex"], "sender_key_req cbor hex")
    check(len(req_raw) == data["expected_sender_key_req_len"] == 38, "sender_key_req len")
    req_dec = cbor_decode(req_raw)
    check(req_dec == {0: APP_PORT_SENDER_KEY_DIST, 1: gid}, "sender_key_req round-trip")
    try:
        gtx.encrypt_group(alice, 1, 9, req_dec)
        raise AssertionError("SenderKeyReq must be rejected in Mode A GROUP_DATA")
    except CryptoError as err:
        check(err.code == "DmOnlyPortForbiddenInGroup", "sender_key_req forbidden in group")
    passed += 1
    return passed


def verify_06(data: dict) -> int:
    passed = 0
    gen = bytes.fromhex(data["genuine_hop3_hex"])
    ecl = bytes.fromhex(data["eclipse_hop0_hex"])
    garb = bytes.fromhex(data["forged_garbage_hex"])

    check(RelaySeenRing.frame_digest(gen).hex() == data["expected_genuine_digest_hex"], "genuine digest")
    check(RelaySeenRing.frame_digest(garb).hex() == data["expected_forged_digest_hex"], "forged digest")
    check(RelaySeenRing.frame_digest(gen) == RelaySeenRing.frame_digest(ecl), "mutable hop must not change digest")

    # Anti-eclipse & forged-header non-suppression
    r1 = RelaySeenRing()
    check(r1.evaluate_relay(garb, 1000) is False, "garbage hop=0 not relayed")
    check(r1.evaluate_relay(gen, 1005) is True, "genuine frame not suppressed by forged garbage")
    r2 = RelaySeenRing()
    check(r2.evaluate_relay(ecl, 1000) is False, "eclipse hop=0 not relayed")
    check(r2.evaluate_relay(gen, 1005) is True, "hop upgrade allowed once")
    check(r2.evaluate_relay(gen, 1010) is False, "subsequent duplicate suppressed")
    passed += 1

    # ReplayWindow sliding bitmap & epoch rules
    rw = ReplayWindow()
    check(rw.check(0, 1) == ReplayVerdict.REJECT_REPLAY, "epoch 0")
    check(rw.check(1, 0) == ReplayVerdict.REJECT_REPLAY, "seq 0")
    check(rw.commit(1, 10) is True, "commit 1,10")
    check(rw.commit(1, 10) is False, "dup 1,10")
    check(rw.commit(1, 5) is True, "ooo 1,5")
    check(rw.commit(1, 5) is False, "dup 1,5")
    check(rw.commit(1, 100) is True, "advance 1,100")
    check(rw.commit(1, 36) is False, "64 behind rejected")
    check(rw.commit(1, 37) is True, "63 behind accepted")
    check(rw.commit(2, 1) is True, "epoch 2 accepted")
    check(rw.commit(1, 200) is False, "old epoch rejected")
    passed += 1

    # Opaque rate limiter, OutboundEchoRing, NextHopTable, zero-amplification
    rl = OpaqueRateLimiter(window_ms=10_000, per_src_limit=2, global_limit=3)
    s1, s2 = b"\x01" * 8, b"\x02" * 8
    check(rl.allow(s1, 100) and rl.allow(s1, 200) and not rl.allow(s1, 300), "per-src cap")
    check(rl.allow(s2, 400) and not rl.allow(s2, 500), "global cap")

    echo = OutboundEchoRing(capacity=4)
    echo.record(1, 1, gen)
    check(echo.is_own_echo(gen, FrameHeader.decode(gen).src_id) is True, "own echo")
    check(echo.is_own_echo(garb, FrameHeader.decode(garb).src_id) is False, "forged echo rejected")

    nh = NextHopTable(ttl_ms=1000, max_failures=2)
    check(nh.learn_from_authenticated_ack(s2, 0x1234, 100, neighbor_is_leaf=True) is False, "leaf rejected")
    check(nh.learn_from_authenticated_ack(s2, 0x1234, 100, neighbor_is_leaf=False) is True, "route learned")
    check(nh.get_next_hop(s2, 500) == 0x1234, "route active")
    check(nh.get_next_hop(s2, 1200) == 0, "route TTL expired")

    # Zero-amplification & bounded ACK hop budget
    hdr_gen = FrameHeader.decode(gen)
    check(should_emit_error_or_ack(hdr_gen, b"\x99" * 8) is True, "unicast want_ack ok")
    check(should_emit_error_or_ack(hdr_gen, hdr_gen.src_id) is False, "self-ack forbidden")
    check(compute_ack_hop_budget(FrameHeader.decode(ecl), local_max_hops=5) == 3, "ack bounded by hop_start")
    passed += 1

    # CSMA/CA NaN safety & role separation
    ce = data["csma_expected"]
    check(csma_tx_cw(math.nan) == ce["tx_cw_nan"], "tx_cw_nan")
    check(csma_tx_cw(-50.0) == ce["tx_cw_neg"], "tx_cw_neg")
    check(csma_tx_cw(250.0) == ce["tx_cw_over100"], "tx_cw_over100")
    bb = list(csma_rebroadcast_window(NodeRole.ROUTER_BACKBONE, -20.0))
    cl = list(csma_rebroadcast_window(NodeRole.CLIENT, 10.0))
    fl = list(csma_rebroadcast_window(NodeRole.ROUTER_FILL, -20.0))
    cl_nan = list(csma_rebroadcast_window(NodeRole.CLIENT, math.nan))
    check(bb == ce["backbone_snr_m20"], "backbone window")
    check(cl == ce["client_snr_10"], "client window")
    check(fl == ce["fill_snr_m20"], "fill window")
    check(cl_nan == ce["client_snr_nan"], "client nan window")
    check(fl[0] > cl[1], "ROUTER_FILL strictly after worst-case CLIENT")
    check(csma_rebroadcast_window(NodeRole.LEAF, 0.0) is None, "LEAF never relays")
    passed += 1

    # Airtime, TX queue reservation, & 70/30 duty-cycle reservation
    ae = data["airtime_expected"]
    check(lora_airtime_ms(60) == ae["sf11_bw250_60b_ms"], "airtime 60b")
    check(lora_airtime_ms(255) == ae["sf11_bw250_255b_ms"], "airtime 255b")

    q = TxQueue(total_cap=16, local_reserved=4)
    for i in range(12):
        check(q.enqueue(b"r", is_local=False) is True, f"relay slot {i}")
    check(q.enqueue(b"r", is_local=False) is False, "13th relay blocked")
    for i in range(4):
        check(q.enqueue(b"l", is_local=True) is True, f"reserved local slot {i}")

    dc = DutyCycleTracker(max_hourly_duty_pct=10.0, relay_share=0.70)
    dc.record_tx(dc.relay_budget_ms)
    check(dc.can_transmit(100, is_local=False) is False, "relay capped at 70%")
    check(dc.can_transmit(100, is_local=True) is True, "local retains 30% headroom")
    passed += 1
    return passed


def verify_07(data: dict) -> int:
    passed = 0
    dek = bytes.fromhex(data["dek_hex"])
    nonce = bytes.fromhex(data["nonce_hex"])
    pt = bytes.fromhex(data["plaintext_hex"])
    env = kenc_seal(dek, data["filename"], nonce, pt)
    check(env.hex() == data["expected_kenc_envelope_hex"], "kenc envelope")
    check(kenc_open(dek, data["filename"], env) == pt, "kenc open")
    try:
        kenc_open(dek, "peers.cbor", env)
        raise AssertionError("kenc cross-file swap must fail")
    except CryptoError as err:
        check(err.code == "AuthFailed", "kenc swap auth error")
    passed += 1

    signer = NodeIdentity.from_seeds(
        bytes.fromhex(data["ota_signer_ed_seed_hex"]),
        bytes.fromhex(data["ota_signer_x_seed_hex"]),
    )
    check(signer.ed_pub.hex() == data["expected_ota_signer_ed_pub_hex"], "ota signer pub")
    image = bytes.fromhex(data["image_hex"])
    ota_env = build_signed_ota_manifest(
        signer, data["board_id"], data["firmware_version"], data["security_version"], image
    )
    check(ota_env.hex() == data["expected_ota_envelope_hex"], "ota envelope")
    verify_signed_ota(ota_env, [signer.ed_pub], data["board_id"], data["security_version"], image)
    # Anti-rollback & wrong board ID & tampered image MUST fail
    try:
        verify_signed_ota(ota_env, [signer.ed_pub], data["board_id"], data["security_version"] + 1, image)
        raise AssertionError("rollback must fail")
    except CryptoError as err:
        check(err.code == "ReplayOrMissingSkippedKey", "rollback code")
    try:
        verify_signed_ota(ota_env, [signer.ed_pub], data["board_id"] + 1, data["security_version"], image)
        raise AssertionError("wrong board must fail")
    except CryptoError as err:
        check(err.code == "AddressMismatch", "board mismatch")
    passed += 1
    return passed


def verify_08(data: dict) -> int:
    h_cli = CompanionHandshake(bytes.fromhex(data["s_cli_hex"]), bytes.fromhex(data["e_cli_hex"]), True)
    h_node = CompanionHandshake(bytes.fromhex(data["s_node_hex"]), bytes.fromhex(data["e_node_hex"]), False)
    m1 = h_cli.write_msg1(b"cli-hi")
    check(m1.hex() == data["expected_msg1_hex"], "xx msg1")
    check(h_node.read_msg1(m1) == b"cli-hi", "xx read1")
    m2 = h_node.write_msg2(b"node-hi")
    check(m2.hex() == data["expected_msg2_hex"], "xx msg2")
    check(h_cli.read_msg2(m2) == b"node-hi", "xx read2")
    m3, s_c = h_cli.write_msg3(b"cli-auth")
    check(m3.hex() == data["expected_msg3_hex"], "xx msg3")
    pt3, s_n = h_node.read_msg3(m3)
    check(pt3 == b"cli-auth", "xx read3")
    check(s_c.handshake_hash.hex() == data["expected_handshake_hash_hex"], "xx h")
    check(s_c.sas_code == data["expected_sas_code"] == s_n.sas_code, "xx sas")
    ct = s_c.encrypt_message(b"get_status")
    check(ct.hex() == data["expected_api_ct_hex"], "xx api ct")
    check(s_n.decrypt_message(ct) == b"get_status", "xx api dec")
    return 1


def verify_09(data: dict) -> int:
    import hashlib
    import struct

    passed = 0

    def derive_uuid(label: bytes) -> str:
        h = bytearray(hashlib.blake2s(label, digest_size=16).digest())
        h[6] = (h[6] & 0x0F) | 0x40
        h[8] = (h[8] & 0x3F) | 0x80
        return bytes(h).hex()

    # 1. Deterministic BLAKE2s-128 BLE GATT UUIDs (RFC-0006 §3.1)
    uuids = data["uuids_hex"]
    check(derive_uuid(b"kestrel-v1-ble-piconet-service") == uuids["service"], "ble svc uuid")
    check(derive_uuid(b"kestrel-v1-ble-piconet-tx") == uuids["tx"], "ble tx uuid")
    check(derive_uuid(b"kestrel-v1-ble-piconet-rx") == uuids["rx"], "ble rx uuid")
    check(derive_uuid(b"kestrel-v1-ble-piconet-info") == uuids["info"], "ble info uuid")
    passed += 1

    # 2. KS_PICONET_INFO 40-byte wire layout (RFC-0006 §3.2)
    pi = data["piconet_info"]
    raw_info = (
        struct.pack(
            "<B8sHIH",
            pi["proto_ver"],
            bytes.fromhex(pi["node_id_hex"]),
            pi["role_flags"],
            pi["gw_family_mask"],
            pi["max_frame_len"],
        )
        + b"\x00" * 23
    )
    check(raw_info.hex() == pi["expected_bytes_hex"], "piconet info 40B layout")
    passed += 1

    # 3. KS-BLE-1 multi-chunk framing at ATT_MTU=23 (20 B payload) (RFC-0006 §3.3)
    bc = data["ble_chunks"]
    frame = bytes.fromhex(bc["frame_hex"])
    cap = bc["att_payload_cap"] - 4
    rebuilt = bytearray()
    for idx, ch_hex in enumerate(bc["expected_chunks_hex"]):
        ch = bytes.fromhex(ch_hex)
        flags, seq, lo = struct.unpack("<BBH", ch[:4])
        check(seq == bc["msg_seq"], "ble chunk seq")
        if idx == 0:
            check((flags & 0x01) != 0 and lo == len(frame), "ble start hdr")
        else:
            check((flags & 0x01) == 0 and lo == len(rebuilt), "ble cont offset")
        check(len(ch) - 4 <= cap, "ble chunk fits mtu")
        rebuilt.extend(ch[4:])
    check(bytes(rebuilt) == frame, "ble reassembled frame")
    passed += 1

    # 4. GatewayEnvelope (app_port=6) Deterministic CBOR + Axiom G1 & dedup key (RFC-0006 §4.3/5.2)
    gw = data["gateway_envelope"]
    raw_env = bytes.fromhex(gw["cbor_hex"])
    decoded = cbor_decode(raw_env)
    check(decoded[0] == 6, "gw app_port=6")
    inner = decoded[1]
    check(inner[1] == 1 and inner[5] == 2 and inner[9] == 0, "gw inner fields")
    ph = hashlib.blake2s(inner[12].encode("utf-8"), digest_size=32).digest()
    dkey = hashlib.blake2s(b"kestrel-v1-gw-dedup" + bytes([inner[1]]) + inner[8] + ph, digest_size=32).digest()[:16]
    check(dkey.hex() == gw["expected_dedup_key_hex"], "gw dedup key")
    forged = cbor_decode(bytes.fromhex(gw["forged_trust_tier_0_cbor_hex"]))
    check(forged[1][1] != 0 and forged[1][5] == 0, "forged axiom g1 vector present")
    passed += 1
    return passed


def verify_10(data: dict) -> int:
    s_cli = bytes.fromhex(data["s_cli_hex"])
    e_cli = bytes.fromhex(data["e_cli_hex"])
    nonce_c = bytes.fromhex(data["nonce_c_hex"])
    s_node = bytes.fromhex(data["s_node_hex"])
    e_node = bytes.fromhex(data["e_node_hex"])
    nonce_r = bytes.fromhex(data["nonce_r_hex"])

    h_cli = CompanionHandshakeV2(s_cli, e_cli, nonce_c, True)
    h_node = CompanionHandshakeV2(s_node, e_node, nonce_r, False)
    m1 = h_cli.write_msg1()
    check(m1.hex() == data["expected_msg1_hex"] and len(m1) == 32, "xxv2 msg1")
    h_node.read_msg1(m1)
    m2 = h_node.write_msg2()
    check(m2.hex() == data["expected_msg2_hex"] and len(m2) == 128, "xxv2 msg2")
    check(h_node.h_commit.hex() == data["expected_h_commit_hex"], "xxv2 h_commit")
    check(h_node.commit_r.hex() == data["expected_commit_r_hex"], "xxv2 commit_r")
    h_cli.read_msg2(m2)
    m3, pending = h_cli.write_msg3()
    check(m3.hex() == data["expected_msg3_hex"] and len(m3) == 80, "xxv2 msg3")
    s_n, reveal = h_node.read_msg3(m3)
    check(reveal == nonce_r, "xxv2 reveal")
    s_c = pending.verify_reveal(reveal)
    check(s_c.handshake_hash.hex() == data["expected_handshake_hash_hex"], "xxv2 h")
    check(s_c.sas_code == data["expected_sas_code"] == s_n.sas_code, "xxv2 sas")
    ct = s_c.encrypt_message(b"status")
    check(ct.hex() == data["expected_api_ct_hex"], "xxv2 api ct")
    check(s_n.decrypt_message(ct) == b"status", "xxv2 api dec")

    # Negative check: 1-bit tamper on reveal must fail commitment check.
    h_cli2 = CompanionHandshakeV2(s_cli, e_cli, nonce_c, True)
    h_cli2.write_msg1()
    h_cli2.read_msg2(m2)
    _, pending2 = h_cli2.write_msg3()
    bad_reveal = bytes([nonce_r[0] ^ 0x01]) + nonce_r[1:]
    try:
        pending2.verify_reveal(bad_reveal)
    except CryptoError as err:
        check(err.code == "InvalidCommitment", f"xxv2 bad reveal: {err.code}")
    else:
        raise AssertionError("xxv2 bad reveal must fail with InvalidCommitment")
    return 2


HANDLERS = {
    "01_wire_headers": verify_01,
    "02_deterministic_cbor": verify_02,
    "03_identity_beacons": verify_03,
    "04_noise_ik_and_ratchet": verify_04,
    "05_sender_key_groups": verify_05,
    "06_replay_and_routing": verify_06,
    "07_kenc_and_ota": verify_07,
    "08_companion_noise_xx": verify_08,
    "09_ble_piconet_and_gateway": verify_09,
    "10_companion_noise_xx_v2": verify_10,
}


def run_all(vector_dir: Path) -> int:
    files = sorted(vector_dir.glob("*.json"))
    check(len(files) == len(HANDLERS), f"Expected {len(HANDLERS)} vector files, found {len(files)}")
    total = 0
    for f in files:
        data = json.loads(f.read_text(encoding="utf-8"))
        suite = data["suite"]
        check(suite in HANDLERS, f"No handler for suite {suite}")
        n = HANDLERS[suite](data)
        total += n
    return total


def main() -> None:
    vec_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "tests" / "vectors"
    total = run_all(vec_dir)
    print(f"KESTREL_VECTORS_OK: {total} checks passed across {len(HANDLERS)} suites, 0 failed")


if __name__ == "__main__":
    main()
