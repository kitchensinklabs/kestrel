# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Unit tests for the Python reference implementation (`reference/kestrel_ref`) — CI baseline C8.

Covers Draft 3.3 `NeighborTable`, `WatermarkStore`, R2 tenure spacing, 570 s graduation gap,
retain-45/count-30 freshness split, E1 protected split, K1 16-bit handle collisions,
and `ReplayWindow` / `RelaySeenRing` core invariants.
"""

from __future__ import annotations

import pathlib
import sys
import unittest

_REPO_ROOT = str(pathlib.Path(__file__).resolve().parents[1])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from reference.kestrel_ref.routing import (
    NEIGHBOR_FRESH_MS,
    NEIGHBOR_GRADUATION_MIN_GAP_S,
    NEIGHBOR_ROUTE_TTL_MS,
    NEIGHBOR_WARMUP_MS,
    NeighborOutcome,
    NeighborRole,
    NeighborTable,
    ReplayVerdict,
    ReplayWindow,
    WatermarkStore,
)
from reference.kestrel_ref.wire import node_handle


def nid(n: int) -> bytes:
    return n.to_bytes(8, "big")


class TestNeighborTableReference(unittest.TestCase):
    def test_graduation_requires_570s_gap_and_probes_never_graduate(self) -> None:
        tbl = NeighborTable(capacity=8)
        wm = WatermarkStore(capacity=8)
        p = nid(1)

        # Probe-created entry (`counts_toward_graduation=False`) starts at hop0_count=0.
        self.assertEqual(
            tbl.admit_new(p, 1, 1, NeighborRole.RELAY, False, 1_000, wm, counts_toward_graduation=False),
            NeighborOutcome.ADMITTED_PROBATIONARY,
        )
        # First hop-0 beacon 600 s later only sets hop0_count=1 and resets anchor (must NOT graduate).
        self.assertEqual(
            tbl.refresh_existing(p, 1, 2, None, 601_000, can_graduate=True),
            NeighborOutcome.REFRESHED,
        )
        self.assertFalse(tbl.is_live_established(p, 601_000))

        # Pin literal 570 s protocol constant so a 570 -> 600 mutant cannot move the test (C-S6).
        self.assertEqual(NEIGHBOR_GRADUATION_MIN_GAP_S, 570)

        # Second beacon at literal +569 s (601 s + 569 s = 1,170 s < 570 s) must NOT graduate.
        self.assertEqual(
            tbl.refresh_existing(p, 1, 3, None, 1_170_000, can_graduate=True),
            NeighborOutcome.REFRESHED,
        )
        self.assertFalse(tbl.is_live_established(p, 1_170_000))

        # Probe at literal +570 s (1,171 s, `can_graduate=False`) must NOT graduate.
        self.assertEqual(
            tbl.refresh_existing(p, 1, 4, NeighborRole.RELAY, 1_171_000, can_graduate=False),
            NeighborOutcome.REFRESHED,
        )
        self.assertFalse(tbl.is_live_established(p, 1_171_000))

        # Beacon at literal +570 s from anchor (601 s + 570 s = 1,171 s) DOES graduate!
        # Kills `>=` -> `>` and `570` -> `600` mutants (C-S6).
        self.assertEqual(
            tbl.refresh_existing(p, 1, 5, None, 1_171_000, can_graduate=True),
            NeighborOutcome.GRADUATED,
        )
        self.assertTrue(tbl.is_live_established(p, 1_171_000))

    def test_r2_rapid_beacons_cannot_inflate_tenure_or_displace_honest_tombstones(self) -> None:
        tbl = NeighborTable(capacity=4)
        wm = WatermarkStore(capacity=2)

        # Two long-lived honest neighbors: 5 sightings spaced 600 s apart -> tenure_min = 50.
        for pid in (nid(1), nid(2)):
            self.assertEqual(tbl.admit_new(pid, 1, 1, NeighborRole.UNKNOWN, False, 10_000, wm), NeighborOutcome.ADMITTED_PROBATIONARY)
            for k in range(2, 6):
                tbl.refresh_existing(pid, 1, k, None, 10_000 + (k - 1) * 600_000)

        # Rapid attacker graduates (2 sightings -> tenure_min = 20), then blasts 200 beacons 1 s apart.
        att = nid(9)
        tbl.admit_new(att, 1, 1, NeighborRole.UNKNOWN, False, 10_000, wm)
        self.assertEqual(tbl.refresh_existing(att, 1, 2, None, 610_000), NeighborOutcome.GRADUATED)
        for seq in range(3, 203):
            self.assertEqual(tbl.refresh_existing(att, 1, seq, None, 610_000 + (seq - 2) * 1_000), NeighborOutcome.REFRESHED)
        # Attacker tenure must stay 20 min (hop0_count == 2), NOT 2020 min!
        self.assertEqual(tbl._entries[att].hop0_count, 2)
        self.assertEqual(tbl._entries[att].tenure_min(), 20)

        # Advance past 45 min so all 3 expire; evict them into WatermarkStore(capacity=2).
        t_evict = 3_000_000 + NEIGHBOR_FRESH_MS + 60_000
        for filler in (nid(10), nid(11), nid(12), nid(13)):
            tbl.admit_new(filler, 1, 1, NeighborRole.UNKNOWN, False, t_evict, wm)
            t_evict += 1_000

        # Both 50-min honest tombstones survive; 20-min rapid attacker tombstone was dropped!
        self.assertTrue(wm.is_stale(nid(1), 1, 5))
        self.assertTrue(wm.is_stale(nid(2), 1, 5))
        self.assertFalse(wm.is_stale(att, 1, 202))

    def test_e3_retain_45_count_30_warmup_and_stale_watermarks(self) -> None:
        tbl = NeighborTable(capacity=4)
        wm = WatermarkStore(capacity=4)
        p = nid(42)

        # Warm-up (< 45 min): lora_neighbor_count returns None.
        self.assertIsNone(tbl.lora_neighbor_count(NEIGHBOR_WARMUP_MS - 1))
        self.assertEqual(tbl.lora_neighbor_count(NEIGHBOR_WARMUP_MS), 0)

        t0 = NEIGHBOR_WARMUP_MS
        tbl.admit_new(p, 1, 1, NeighborRole.RELAY, False, t0, wm)
        self.assertEqual(tbl.refresh_existing(p, 1, 2, None, t0 + 600_000), NeighborOutcome.GRADUATED)
        # Stale watermark rejected.
        self.assertEqual(tbl.refresh_existing(p, 1, 2, None, t0 + 601_000), NeighborOutcome.STALE_WATERMARK)

        # At 29 min after graduation: counted in N AND live established.
        t_29m = t0 + 600_000 + NEIGHBOR_ROUTE_TTL_MS - 60_000
        self.assertEqual(tbl.lora_neighbor_count(t_29m), 1)
        self.assertTrue(tbl.is_live_established(p, t_29m))

        # At 35 min after graduation (>= 30 min, < 45 min): NOT counted in N, STILL live established!
        t_35m = t0 + 600_000 + NEIGHBOR_ROUTE_TTL_MS + 300_000
        self.assertEqual(tbl.lora_neighbor_count(t_35m), 0)
        self.assertTrue(tbl.is_live_established(p, t_35m))

        # At 45 min: lapsed!
        t_45m = t0 + 600_000 + NEIGHBOR_FRESH_MS
        self.assertFalse(tbl.is_live_established(p, t_45m))

    def test_e1_protected_split_and_k1_handle_collision(self) -> None:
        tbl = NeighborTable(capacity=8)
        wm = WatermarkStore(capacity=8)
        p1 = nid(100)
        h = node_handle(p1)
        # Find a distinct node_id sharing the exact same 16-bit handle.
        p2 = next(nid(x) for x in range(101, 200_000) if node_handle(nid(x)) == h)

        # Unprotected probationary p1 is NOT KA-36 eligible, but protected p1 IS immediately eligible.
        tbl.admit_new(p1, 1, 1, NeighborRole.RELAY, False, 10_000, wm)
        self.assertEqual(tbl.check_fresh_relay_handle(h, 20_000), (False, False))
        self.assertEqual(tbl.check_fresh_relay_handle(h, 20_000, lambda x: x == p1), (True, False))

        # Graduate p1; now eligible unprotected.
        self.assertEqual(tbl.refresh_existing(p1, 1, 2, None, 610_000), NeighborOutcome.GRADUATED)
        self.assertEqual(tbl.check_fresh_relay_handle(h, 620_000), (True, False))

        # Admit colliding probationary p2: blocks unprotected KA-36 (collision=True),
        # while unique live protected p1 wins the collision!
        tbl.admit_new(p2, 1, 1, NeighborRole.UNKNOWN, False, 615_000, wm)
        self.assertEqual(tbl.check_fresh_relay_handle(h, 620_000), (False, True))
        self.assertEqual(tbl.check_fresh_relay_handle(h, 620_000, lambda x: x == p1), (True, True))

    def test_replay_window_and_sack_bitmap_16(self) -> None:
        rw = ReplayWindow()
        for s in (1, 2, 4, 6):
            self.assertTrue(rw.commit(1, s))
        self.assertEqual(rw.check(1, 4), ReplayVerdict.REJECT_REPLAY)
        self.assertEqual(rw.check(1, 3), ReplayVerdict.ACCEPT_CANDIDATE)
        # Exact 64-entry replay window boundary on BOTH check and commit sides (C-S6):
        # kills window 64 -> 63 and commit `delta >= 64` mutants.
        rw_edge = ReplayWindow()
        self.assertTrue(rw_edge.commit(1, 65))
        self.assertEqual(rw_edge.check(1, 2), ReplayVerdict.ACCEPT_CANDIDATE)
        self.assertEqual(rw_edge.check(1, 1), ReplayVerdict.REJECT_REPLAY)
        self.assertFalse(rw_edge.commit(1, 1))
        self.assertTrue(rw_edge.commit(1, 2))
        self.assertFalse(rw_edge.commit(1, 2))
        # Forward-shift 63-entry boundary (C-S6): kills `delta >= 64` -> `delta >= 63` shift mutant.
        rw_shift = ReplayWindow()
        self.assertTrue(rw_shift.commit(1, 1))
        self.assertTrue(rw_shift.commit(1, 64))
        self.assertEqual(rw_shift.check(1, 1), ReplayVerdict.REJECT_REPLAY)
        self.assertFalse(rw_shift.commit(1, 1))
        self.assertEqual(rw_shift.bitmap, (1 << 63) | 1)
        # Forward-shift 64-entry boundary: delta == 64 clears all prior bits cleanly (Rust parity).
        rw_shift64 = ReplayWindow()
        self.assertTrue(rw_shift64.commit(1, 1))
        self.assertTrue(rw_shift64.commit(1, 2))
        self.assertTrue(rw_shift64.commit(1, 66))
        self.assertEqual(rw_shift64.bitmap, 1)
        self.assertEqual(rw_shift64.check(1, 65), ReplayVerdict.ACCEPT_CANDIDATE)
        self.assertEqual(rw_shift64.check(1, 2), ReplayVerdict.REJECT_REPLAY)
        # Anchor at seq=6: seq 5 missing (bit0=0), seq 4 present (bit1=1), seq 3 missing (bit2=0),
        # seq 2 present (bit3=1), seq 1 present (bit4=1) -> 0b11010 = 0x1A.
        self.assertEqual(rw.sack_bitmap_16(1, 6), 0x001A)
        # SACK 63-behind boundary: kills `diff < 64` -> `diff < 63` mutant (Rust parity).
        rw_sack_edge = ReplayWindow()
        self.assertTrue(rw_sack_edge.commit(1, 100))
        self.assertTrue(rw_sack_edge.commit(1, 37))
        self.assertTrue(rw_sack_edge.commit(1, 38))
        self.assertEqual(rw_sack_edge.sack_bitmap_16(1, 37), 0)
        self.assertEqual(rw_sack_edge.sack_bitmap_16(1, 38), 0x0001)
        # Same-epoch SACK anchored above max_seq must still include max_seq itself
        # (kills `target_seq <= self.max_seq` -> `< self.max_seq`).
        rw_sack_above = ReplayWindow()
        self.assertTrue(rw_sack_above.commit(1, 1))
        self.assertTrue(rw_sack_above.commit(1, 3))
        self.assertEqual(rw_sack_above.sack_bitmap_16(1, 4), 0b0000_0101)


class TestProbeLoraConfirmToken(unittest.TestCase):
    def _admit(
        self,
        tbl: NeighborTable,
        wm: WatermarkStore,
        nid: bytes,
        seq: int,
        now_ms: int,
        protected: bool = False,
    ) -> object:
        return tbl.admit_new(nid, 1, seq, NeighborRole.UNKNOWN, protected, now_ms, wm)

    def test_probe_generation_binding_rejects_replaced_entry(self) -> None:
        tbl, wm = NeighborTable(capacity=1), WatermarkStore()
        p, o = b"\x47" * 8, b"\x48" * 8
        self._admit(tbl, wm, p, 5, 10_000)
        self.assertTrue(tbl.mark_awaiting_lora_confirm(p, 1, 6))
        tok = tbl.take_awaiting_lora_confirm(p, 1, 6)
        self.assertIsNotNone(tok)
        self._admit(tbl, wm, o, 1, 3_000_000)
        self._admit(tbl, wm, p, 6, 6_000_000)
        self.assertFalse(tbl.apply_lora_confirm(tok, 7_500_000))

    def test_probe_stale_epoch_seq_token_refused(self) -> None:
        tbl, wm = NeighborTable(capacity=1), WatermarkStore()
        p = b"\x51" * 8
        self._admit(tbl, wm, p, 5, 10_000)
        self.assertTrue(tbl.mark_awaiting_lora_confirm(p, 1, 6))
        tok = tbl.take_awaiting_lora_confirm(p, 1, 6)
        self.assertTrue(tbl.mark_awaiting_lora_confirm(p, 1, 7))
        self.assertFalse(tbl.apply_lora_confirm(tok, 20_000))
        self.assertIsNotNone(tbl.take_awaiting_lora_confirm(p, 1, 7))

    def test_probe_one_arming_one_use_same_second(self) -> None:
        tbl, wm = NeighborTable(capacity=1), WatermarkStore()
        x, y = b"\x61" * 8, b"\x62" * 8
        self._admit(tbl, wm, x, 5, 50_000)
        self.assertTrue(tbl.mark_awaiting_lora_confirm(x, 1, 6))
        tok = tbl.take_awaiting_lora_confirm(x, 1, 6)
        self._admit(tbl, wm, y, 1, 50_100, protected=True)
        self._admit(tbl, wm, x, 5, 50_200, protected=True)
        self.assertTrue(tbl.mark_awaiting_lora_confirm(x, 1, 6))
        applied = tbl.apply_lora_confirm(tok, 50_300)
        second = tbl.take_awaiting_lora_confirm(x, 1, 6)
        self.assertFalse(applied and second is not None)


class TestOpenSosReference(unittest.TestCase):
    def test_pinned_open_sos_vectors_and_rejections(self) -> None:
        from reference.kestrel_ref.crypto import CryptoError
        from reference.kestrel_ref.open import (
            OPEN_KIND_DISTRESS,
            OPEN_KIND_DISTRESS_CANCEL,
            OPEN_KIND_INTERROGATE,
            OPEN_KIND_TEXT,
            POS_SRC_GNSS,
            OpenIdentity,
            OpenPosition,
            verify_open_frame,
        )
        from reference.kestrel_ref.wire import OPEN_TAG, FrameType

        self.assertEqual(int(FrameType.OPEN), 0x6)
        self.assertEqual(OPEN_TAG.hex(), "75637842")

        ed = bytes([0x11] * 32)
        x = bytes([0x22] * 32)
        id0 = OpenIdentity.derive_from_seeds(ed, x, 0)
        self.assertEqual(
            id0.open_pub.hex(),
            "f3232348c925d61c60034598505b98abfcc6892ad641c086e85b7a2f42a8838e",
        )
        self.assertEqual(id0.open_src_id.hex(), "35ac6cd8c308f2f1")
        self.assertEqual(id0.pow_bits, 5)

        id12 = OpenIdentity.derive_from_seeds(ed, x, 326)
        self.assertEqual(id12.pow_bits, 12)
        self.assertEqual(id12.open_src_id.hex(), "567cec661d376cb1")

        # DISTRESS (gen 0, 5 PoW bits) passes 12-bit non-urgent floor because DISTRESS floor is 0.
        pos = OpenPosition(377749295, -1224194155, 1200, 5, 3, POS_SRC_GNSS, 0)
        fr = id0.build_frame(
            epoch=1,
            seq=2,
            hop_start=7,
            kind=OPEN_KIND_DISTRESS,
            incident_id=bytes.fromhex("a1a2a3a4a5a6a7a8"),
            secs_since_activation=300,
            batt_pct=78,
            triage=bytes([2, 1]),
            ext=bytes.fromhex("deadbeef"),
            position=pos,
            gps_utc=1798155000,
            challenge_echo=0x13572468,
            text="Ankle injury ridge",
            include_dh_key=True,
        )
        v = verify_open_frame(fr, non_urgent_pow_floor=12)
        self.assertEqual(v.text, "Ankle injury ridge")
        self.assertEqual(v.ext, bytes.fromhex("deadbeef"))

        # Low-PoW TEXT rejected under 12-bit floor.
        low_text = id0.build_frame(
            epoch=1, seq=1, hop_start=3, kind=OPEN_KIND_TEXT, batt_pct=90, text="hi"
        )
        with self.assertRaises(CryptoError):
            verify_open_frame(low_text, non_urgent_pow_floor=12)

        # High-PoW TEXT and INTERROGATE pass, CANCEL passes.
        ok_text = id12.build_frame(
            epoch=1, seq=1, hop_start=3, kind=OPEN_KIND_TEXT, batt_pct=92, text="Trailhead clear"
        )
        self.assertEqual(verify_open_frame(ok_text, non_urgent_pow_floor=12).text, "Trailhead clear")

        ok_interr = id12.build_frame(
            epoch=1,
            seq=4,
            hop_start=3,
            kind=OPEN_KIND_INTERROGATE,
            incident_id=bytes.fromhex("a1a2a3a4a5a6a7a8"),
            batt_pct=88,
            challenge_echo=0xCAFEBABE,
            text="SAR-1 copy?",
        )
        self.assertEqual(verify_open_frame(ok_interr, non_urgent_pow_floor=12).challenge_echo, 0xCAFEBABE)

        ok_cancel = id0.build_frame(
            epoch=1,
            seq=3,
            hop_start=7,
            kind=OPEN_KIND_DISTRESS_CANCEL,
            incident_id=bytes.fromhex("a1a2a3a4a5a6a7a8"),
            secs_since_activation=900,
            batt_pct=75,
            text="Safe with SAR",
        )
        self.assertEqual(verify_open_frame(ok_cancel, non_urgent_pow_floor=12).text, "Safe with SAR")

        # SG-8: ok_to_bridge bit on FrameType.OPEN MUST be rejected at header validation.
        from reference.kestrel_ref.wire import WireError

        bad_bridge = bytearray(ok_cancel)
        bad_bridge[7] |= 0x10
        with self.assertRaises(WireError):
            verify_open_frame(bytes(bad_bridge), non_urgent_pow_floor=0)

        # MTU parity: > 255 B OPEN frames MUST be rejected even if caller passes max_mtu=512.
        oversize = ok_cancel + b"\x00" * (260 - len(ok_cancel))
        with self.assertRaises(WireError):
            verify_open_frame(oversize, max_mtu=512, non_urgent_pow_floor=0)

    def test_pr1_b1_strict_ed25519_and_rulings(self) -> None:
        import struct
        from reference.kestrel_ref.crypto import CryptoError
        from reference.kestrel_ref.open import (
            DOMAIN_OPEN_SIG,
            OPEN_KIND_DISTRESS,
            OPEN_KIND_TEXT,
            OPEN_PREFIX_LEN,
            POS_SRC_GNSS,
            POS_SRC_NONE,
            OpenIdentity,
            OpenPosition,
            _ED25519_L,
            derive_open_src_id,
            verify_open_frame,
        )
        from reference.kestrel_ref.wire import HEADER_LEN, LORA_MAX_FRAME_LEN, immutable_header_slice

        ed = bytes([0x11] * 32)
        x = bytes([0x22] * 32)
        id0 = OpenIdentity.derive_from_seeds(ed, x, 0)
        id12 = OpenIdentity.derive_from_seeds(ed, x, 326)
        base = id12.build_frame(
            epoch=1, seq=1, hop_start=3, kind=OPEN_KIND_TEXT, batt_pct=90, text="b1-strict"
        )
        self.assertEqual(verify_open_frame(base, non_urgent_pow_floor=12).text, "b1-strict")

        pub_off = len(base) - 96

        # B-1 vector 1: Small-order identity point A = I, R = I, S = 0.
        ident = b"\x01" + b"\x00" * 31
        forged_id = bytearray(base)
        forged_id[8:16] = derive_open_src_id(ident)
        forged_id[pub_off : pub_off + 32] = ident
        forged_id[pub_off + 32 : pub_off + 64] = ident
        forged_id[pub_off + 64 :] = b"\x00" * 32
        with self.assertRaises(CryptoError):
            verify_open_frame(bytes(forged_id), non_urgent_pow_floor=0)

        # B-1 vector 2: Small-order torsion point A = T2, R = T2, S = 0 (cofactored verifier accepts!).
        order2 = bytes([0xEC] + [0xFF] * 30 + [0x7F])
        forged_t2 = bytearray(base)
        forged_t2[8:16] = derive_open_src_id(order2)
        forged_t2[pub_off : pub_off + 32] = order2
        forged_t2[pub_off + 32 : pub_off + 64] = order2
        forged_t2[pub_off + 64 :] = b"\x00" * 32
        with self.assertRaises(CryptoError):
            verify_open_frame(bytes(forged_t2), non_urgent_pow_floor=0)

        # B-1 vector 3: Valid open_pub with small-order R = T2.
        bad_r_small = bytearray(base)
        bad_r_small[pub_off + 32 : pub_off + 64] = order2
        with self.assertRaises(CryptoError):
            verify_open_frame(bytes(bad_r_small), non_urgent_pow_floor=0)

        # B-1 vector 4: Valid open_pub with non-canonical R (y == p = 2^255 - 19).
        non_canon_y = bytes([0xED] + [0xFF] * 30 + [0x7F])
        bad_r_canon = bytearray(base)
        bad_r_canon[pub_off + 32 : pub_off + 64] = non_canon_y
        with self.assertRaises(CryptoError):
            verify_open_frame(bytes(bad_r_canon), non_urgent_pow_floor=0)

        # B-1 vector 5: Valid signature with non-canonical S = S + L (S >= L).
        bad_s = bytearray(base)
        s_val = int.from_bytes(bad_s[pub_off + 64 :], "little")
        bad_s[pub_off + 64 :] = (s_val + _ED25519_L).to_bytes(32, "little")
        with self.assertRaises(CryptoError):
            verify_open_frame(bytes(bad_s), non_urgent_pow_floor=0)

        # B-1 pinned downgrade vectors: plain Ed25519 (OpenSSL/cryptography) ACCEPTS both;
        # verify_ed25519_strict MUST REJECT both directly (not masked by PoW floor).
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from reference.kestrel_ref.open import (
            OPEN_FLAG_HAS_POSITION,
            OPEN_KIND_DISTRESS_CANCEL,
            OPEN_KIND_DISTRESS_KEY,
            OPEN_KIND_DISTRESS_TEST,
            verify_ed25519_strict,
        )

        vec_a_pub = bytes.fromhex(
            "ce1468214f376bc910700f4e0d9dc32ac6ed7e31c48469c143cfb0af4549e315"
        )
        vec_a_sig = bytes.fromhex(
            "0100000000000000000000000000000000000000000000000000000000000000"
            "a87f176a2ba4c5365e38370bc39ac286af6555c33d3e0943b6e19cf258f8fa0f"
        )
        self.assertEqual(id12.open_pub, vec_a_pub)
        msg_a = DOMAIN_OPEN_SIG + immutable_header_slice(base) + base[HEADER_LEN : len(base) - 64]
        Ed25519PublicKey.from_public_bytes(vec_a_pub).verify(vec_a_sig, msg_a)
        with self.assertRaises(CryptoError):
            verify_ed25519_strict(vec_a_pub, msg_a, vec_a_sig)

        vec_b_pub = bytes.fromhex(
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
        )
        vec_b_sig = bytes.fromhex(
            "5866666666666666666666666666666666666666666666666666666666666666"
            "0100000000000000000000000000000000000000000000000000000000000000"
        )
        frame_b = bytearray(base)
        frame_b[8:16] = derive_open_src_id(vec_b_pub)
        frame_b[pub_off : pub_off + 32] = vec_b_pub
        frame_b[pub_off + 32 :] = vec_b_sig
        msg_b = (
            DOMAIN_OPEN_SIG
            + immutable_header_slice(bytes(frame_b))
            + bytes(frame_b[HEADER_LEN : len(frame_b) - 64])
        )
        Ed25519PublicKey.from_public_bytes(vec_b_pub).verify(vec_b_sig, msg_b)
        with self.assertRaises(CryptoError):
            verify_ed25519_strict(vec_b_pub, msg_b, vec_b_sig)

        # Pin verify_open_frame call site itself (catches downgrade at open.py verify_open_frame).
        frame_a = base[: len(base) - 64] + vec_a_sig
        for forged in (frame_a, bytes(frame_b)):
            with self.assertRaises(CryptoError) as cm:
                verify_open_frame(forged, non_urgent_pow_floor=0)
            self.assertEqual(cm.exception.code, "InvalidSignature")

        # B-1 Vector (c): canonical small-order identity A = 01 00..00, R = B, S = 1.
        # Passes canonical-encoding check on A; pins the small-order check on A alone.
        vec_c_pub = b"\x01" + b"\x00" * 31
        vec_c_sig = vec_b_sig
        frame_c = bytearray(base)
        frame_c[8:16] = derive_open_src_id(vec_c_pub)
        frame_c[pub_off : pub_off + 32] = vec_c_pub
        frame_c[pub_off + 32 :] = vec_c_sig
        msg_c = (
            DOMAIN_OPEN_SIG
            + immutable_header_slice(bytes(frame_c))
            + bytes(frame_c[HEADER_LEN : len(frame_c) - 64])
        )
        with self.assertRaises(CryptoError) as cm:
            verify_ed25519_strict(vec_c_pub, msg_c, vec_c_sig)
        self.assertEqual(cm.exception.code, "InvalidSignature")
        with self.assertRaises(CryptoError) as cm:
            verify_open_frame(bytes(frame_c), non_urgent_pow_floor=0)
        self.assertEqual(cm.exception.code, "InvalidSignature")

        # Ruling (sender half): for 0x81..=0x84, caller hop_start 0..=7 (and 8, 255) all produce hop_start=7!
        for knd in (
            OPEN_KIND_DISTRESS,
            OPEN_KIND_DISTRESS_KEY,
            OPEN_KIND_DISTRESS_CANCEL,
            OPEN_KIND_DISTRESS_TEST,
        ):
            for caller_hop in (0, 1, 2, 3, 4, 5, 6, 7, 8, 255):
                fr_h = id0.build_frame(
                    epoch=1,
                    seq=22 + (caller_hop & 0xFF),
                    hop_start=caller_hop,
                    kind=knd,
                    incident_id=bytes([0xF6] * 8),
                    batt_pct=70,
                    text="" if knd == OPEN_KIND_DISTRESS_KEY else "hop-force-7",
                    include_dh_key=(knd == OPEN_KIND_DISTRESS_KEY),
                )
                vh = verify_open_frame(fr_h, non_urgent_pow_floor=12)
                self.assertEqual(vh.header.hop_start, 7)
                self.assertEqual(vh.header.hop_limit, 7)

        # Non-urgent kinds MUST still reject hop_start > 3 (including 8 and 255).
        for bad_hop in (4, 8, 255):
            with self.assertRaises(CryptoError) as cm:
                id12.build_frame(
                    epoch=1,
                    seq=90,
                    hop_start=bad_hop,
                    kind=OPEN_KIND_TEXT,
                    text="bad-hop",
                )
            self.assertEqual(cm.exception.code, "InvalidMetadata")

        # Ruling (receiver half): DISTRESS receiver still accepts validly signed frame with hop_start=5 <= 7.
        fr_hop7 = id0.build_frame(
            epoch=1,
            seq=35,
            hop_start=7,
            kind=OPEN_KIND_DISTRESS,
            incident_id=bytes([0xF6] * 8),
            batt_pct=70,
            text="hop5-rx",
        )
        from dataclasses import replace as dc_replace
        from reference.kestrel_ref.wire import FrameHeader

        hop5_frame = bytearray(fr_hop7)
        hdr5 = dc_replace(FrameHeader.decode(bytes(hop5_frame)), hop_start=5, hop_limit=5)
        hop5_frame[:HEADER_LEN] = hdr5.encode()
        msg5 = (
            DOMAIN_OPEN_SIG
            + immutable_header_slice(bytes(hop5_frame))
            + bytes(hop5_frame[HEADER_LEN : len(hop5_frame) - 64])
        )
        hop5_frame[len(hop5_frame) - 64 :] = id0.sign(msg5)
        self.assertEqual(
            verify_open_frame(bytes(hop5_frame), non_urgent_pow_floor=12).header.hop_start,
            5,
        )

        # Non-DISTRESS TEXT with POS_SRC_NONE position MUST fail with InvalidMetadata (not silently drop).
        with self.assertRaises(CryptoError) as cm:
            id12.build_frame(
                epoch=1,
                seq=37,
                hop_start=3,
                kind=OPEN_KIND_TEXT,
                position=OpenPosition(0, 0, 0, 0, 0, POS_SRC_NONE, 0),
                text="no-pos-on-text",
            )
        self.assertEqual(cm.exception.code, "InvalidMetadata")

        # Sender position hygiene: invalid or src=NONE position on DISTRESS drops position (never fails).
        for bad_pos in (
            OpenPosition(900_000_001, 0, 0, 1, 0, POS_SRC_GNSS, 0),
            OpenPosition(0, 0, 0, 0, 0, POS_SRC_NONE, 0),
        ):
            fr_bp = id0.build_frame(
                epoch=1,
                seq=36,
                hop_start=7,
                kind=OPEN_KIND_DISTRESS,
                incident_id=bytes([0xAC] * 8),
                batt_pct=60,
                position=bad_pos,
                text="sos-still-builds",
            )
            vbp = verify_open_frame(fr_bp, non_urgent_pow_floor=12)
            self.assertIsNone(vbp.position)
            self.assertEqual(vbp.flags & OPEN_FLAG_HAS_POSITION, 0)
            self.assertEqual(vbp.text, "sos-still-builds")

        # Ruling: DISTRESS with 300+ B multibyte UTF-8 text truncates cleanly on char boundary.
        long_utf8 = "🚨SOS" * 80
        fr_trunc = id0.build_frame(
            epoch=1,
            seq=21,
            hop_start=7,
            kind=OPEN_KIND_DISTRESS,
            incident_id=bytes([0xE5] * 8),
            batt_pct=50,
            text=long_utf8,
        )
        self.assertLessEqual(len(fr_trunc), LORA_MAX_FRAME_LEN)
        vt = verify_open_frame(fr_trunc, non_urgent_pow_floor=12)
        self.assertTrue(len(vt.text) > 0 and long_utf8.startswith(vt.text))

        # Ruling: Bad position block (src=NONE, src=9, lat>90deg) costs position (None), never frame.
        pos = OpenPosition(377749295, -1224194155, 1200, 5, 3, POS_SRC_GNSS, 0)
        fr_pos = id0.build_frame(
            epoch=1,
            seq=23,
            hop_start=7,
            kind=OPEN_KIND_DISTRESS,
            incident_id=bytes([0xAB] * 8),
            batt_pct=60,
            position=pos,
            text="keep-frame",
        )
        pos_off = HEADER_LEN + OPEN_PREFIX_LEN
        for mut in (
            lambda b: b.__setitem__(pos_off + 14, POS_SRC_NONE),
            lambda b: b.__setitem__(pos_off + 14, 9),
            lambda b: b.__setitem__(slice(pos_off, pos_off + 4), struct.pack("<i", 900_000_001)),
        ):
            m = bytearray(fr_pos)
            mut(m)
            sig_off = len(m) - 64
            sig_msg = DOMAIN_OPEN_SIG + immutable_header_slice(bytes(m)) + bytes(m[HEADER_LEN:sig_off])
            m[sig_off:] = id0.sign(sig_msg)
            v = verify_open_frame(bytes(m), non_urgent_pow_floor=12)
            self.assertIsNone(v.position)
            self.assertEqual(v.text, "keep-frame")

        # A2 ruling: received DISTRESS with batt_pct in 101..=254 MUST be accepted and record raw value.
        for raw_batt in (101, 150, 254):
            m = bytearray(fr_pos)
            m[HEADER_LEN + 15] = raw_batt
            sig_off = len(m) - 64
            sig_msg = DOMAIN_OPEN_SIG + immutable_header_slice(bytes(m)) + bytes(m[HEADER_LEN:sig_off])
            m[sig_off:] = id0.sign(sig_msg)
            v = verify_open_frame(bytes(m), non_urgent_pow_floor=12)
            self.assertEqual(v.batt_pct, raw_batt)
            self.assertEqual(v.text, "keep-frame")


if __name__ == "__main__":
    unittest.main()
