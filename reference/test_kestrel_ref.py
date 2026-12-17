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


if __name__ == "__main__":
    unittest.main()
