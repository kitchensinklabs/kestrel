# SPDX-License-Identifier: Apache-2.0 OR MIT
"""RFC-0004 anti-replay, body-hashed relay dedup, authenticated next-hop routing,
NaN-safe CSMA/CA backoff, AN1200.13 airtime, and 70/30 duty-cycle reservation.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
from enum import Enum
import math

from .crypto import blake2s_256
from .wire import (
    HEADER_LEN,
    LORA_MAX_HOPS,
    TRANSIT_FALLBACK_FLOOD,
    FrameHeader,
    FrameType,
    node_handle,
)

CW_MIN = 3
CW_MAX = 8
MAX_NEIGHBORS = 128
MAX_WATERMARK_TOMBSTONES = 128
NEIGHBOR_FRESH_MS = 45 * 60 * 1_000
NEIGHBOR_ROUTE_TTL_MS = 30 * 60 * 1_000
NEIGHBOR_GRADUATION_MIN_GAP_S = 570
NEIGHBOR_RESERVOIR_PERIOD_S = 600
NEIGHBOR_WARMUP_MS = 45 * 60 * 1_000


class ReplayVerdict(Enum):
    ACCEPT_CANDIDATE = "accept_candidate"
    REJECT_REPLAY = "reject_replay"


class ReplayWindow:
    """RFC-0004 §1.1 64-packet per-peer sliding replay window with epoch monotonicity."""

    def __init__(self, max_epoch: int = 0, max_seq: int = 0, bitmap: int = 0) -> None:
        self.max_epoch = max_epoch
        self.max_seq = max_seq
        self.bitmap = bitmap

    def check(self, epoch: int, seq: int) -> ReplayVerdict:
        if epoch <= 0 or seq <= 0:
            return ReplayVerdict.REJECT_REPLAY
        if self.max_epoch == 0:
            return ReplayVerdict.ACCEPT_CANDIDATE
        if epoch < self.max_epoch:
            return ReplayVerdict.REJECT_REPLAY
        if epoch > self.max_epoch:
            return ReplayVerdict.ACCEPT_CANDIDATE
        if seq > self.max_seq:
            return ReplayVerdict.ACCEPT_CANDIDATE
        diff = self.max_seq - seq
        if diff >= 64 or ((self.bitmap >> diff) & 1) != 0:
            return ReplayVerdict.REJECT_REPLAY
        return ReplayVerdict.ACCEPT_CANDIDATE

    def commit(self, epoch: int, seq: int) -> bool:
        if self.check(epoch, seq) != ReplayVerdict.ACCEPT_CANDIDATE:
            return False
        if self.max_epoch == 0 or epoch > self.max_epoch:
            self.max_epoch = epoch
            self.max_seq = seq
            self.bitmap = 1
            return True
        if seq > self.max_seq:
            delta = seq - self.max_seq
            self.bitmap = 1 if delta >= 64 else (((self.bitmap << delta) & ((1 << 64) - 1)) | 1)
            self.max_seq = seq
            return True
        diff = self.max_seq - seq
        self.bitmap |= 1 << diff
        return True

    def sack_bitmap_16(self, acked_epoch: int, acked_seq: int) -> int:
        """RFC-0003 §4 16-bit same-epoch SACK bitmap anchored below `(acked_epoch, acked_seq)`."""
        if (
            self.max_epoch == 0
            or acked_epoch <= 0
            or self.max_epoch != acked_epoch
            or acked_seq <= 1
        ):
            return 0
        out = 0
        for i in range(16):
            offset = i + 1
            if acked_seq > offset:
                target_seq = acked_seq - offset
                if target_seq <= self.max_seq:
                    diff = self.max_seq - target_seq
                    if diff < 64 and ((self.bitmap >> diff) & 1) != 0:
                        out |= 1 << i
        return out


@dataclass
class RelaySeenEntry:
    best_hop_limit: int
    relayed: bool
    last_ms: int
    fallback_relayed: bool = False
    retry_relays: int = 0
    last_relay_ms: int = 0


RETRY_RELAY_COOLDOWN_MS = 1_500
MAX_RETRY_RELAYS = 2


class RelaySeenRing:
    """RFC-0004 §1.2 full-frame body-hashed relay dedup with anti-eclipse & retry support."""

    def __init__(self, capacity: int = 256, ttl_ms: int = 600_000) -> None:
        self.capacity = capacity
        self.ttl_ms = ttl_ms
        self._entries: OrderedDict[bytes, RelaySeenEntry] = OrderedDict()

    @staticmethod
    def frame_digest(frame: bytes) -> bytes:
        if len(frame) < HEADER_LEN:
            raise ValueError("frame shorter than header")
        return blake2s_256(frame[6:])[:12]

    def evaluate_relay(self, frame: bytes, now_ms: int) -> bool:
        """Returns True iff this frame should be relayed (new, anti-eclipse, or bounded retry/fallback)."""
        hdr = FrameHeader.decode(frame)
        if hdr.frame_type == FrameType.LINK_CONTROL:
            return False
        digest = self.frame_digest(frame)
        is_fallback = (hdr.transit_flags & TRANSIT_FALLBACK_FLOOD) != 0

        # Prune expired entries lazily
        entry = self._entries.get(digest)
        if entry is not None and (now_ms - entry.last_ms) >= self.ttl_ms:
            del self._entries[digest]
            entry = None

        if entry is None:
            can_relay = hdr.hop_limit > 0
            if len(self._entries) >= self.capacity:
                self._entries.popitem(last=False)
            self._entries[digest] = RelaySeenEntry(
                best_hop_limit=hdr.hop_limit,
                relayed=can_relay,
                last_ms=now_ms,
                fallback_relayed=can_relay and is_fallback,
                retry_relays=0,
                last_relay_ms=now_ms if can_relay else 0,
            )
            return can_relay

        # Anti-eclipse: an earlier hop_limit=0 copy never relayed; allow ONE relay on upgrade.
        if hdr.hop_limit > entry.best_hop_limit and not entry.relayed and hdr.hop_limit > 0:
            entry.best_hop_limit = hdr.hop_limit
            entry.relayed = True
            entry.fallback_relayed = entry.fallback_relayed or is_fallback
            entry.last_ms = now_ms
            entry.last_relay_ms = now_ms
            self._entries.move_to_end(digest)
            return True

        # Fallback-flood transition (KA-04): allow exactly ONE relay when FALLBACK_FLOOD is newly set.
        if is_fallback and not entry.fallback_relayed and hdr.hop_limit > 0:
            entry.fallback_relayed = True
            entry.relayed = True
            entry.last_ms = now_ms
            entry.last_relay_ms = now_ms
            self._entries.move_to_end(digest)
            return True

        # Timed reliable-DM retry (KA-04): allow up to MAX_RETRY_RELAYS after cooldown.
        if (
            hdr.frame_type == FrameType.DM_DATA
            and hdr.want_ack
            and hdr.hop_limit > 0
            and entry.retry_relays < MAX_RETRY_RELAYS
            and (now_ms - entry.last_relay_ms) >= RETRY_RELAY_COOLDOWN_MS
        ):
            entry.retry_relays += 1
            entry.relayed = True
            entry.last_ms = now_ms
            entry.last_relay_ms = now_ms
            self._entries.move_to_end(digest)
            return True

        entry.last_ms = now_ms
        return False


class OutboundEchoRing:
    """Isolated ring of frames originated locally so RX floods cannot evict echo state."""

    def __init__(self, capacity: int = 32) -> None:
        self.capacity = capacity
        self._entries: OrderedDict[tuple[int, int], bytes] = OrderedDict()

    def record(self, epoch: int, seq: int, frame: bytes) -> None:
        if len(self._entries) >= self.capacity:
            self._entries.popitem(last=False)
        self._entries[(epoch, seq)] = RelaySeenRing.frame_digest(frame)[:8]

    def is_own_echo(self, frame: bytes, our_node_id: bytes) -> bool:
        hdr = FrameHeader.decode(frame)
        if hdr.src_id != our_node_id:
            return False
        expected = self._entries.get((hdr.epoch, hdr.seq))
        return expected is not None and expected == RelaySeenRing.frame_digest(frame)[:8]


class OpaqueRateLimiter:
    """RFC-0004 §2.2 per-source & global opaque relay token buckets."""

    def __init__(
        self,
        window_ms: int = 10_000,
        per_src_limit: int = 4,
        global_limit: int = 20,
    ) -> None:
        self.window_ms = window_ms
        self.per_src_limit = per_src_limit
        self.global_limit = global_limit
        self._global_ts: list[int] = []
        self._per_src: dict[bytes, list[int]] = {}

    def allow(self, src_id: bytes, now_ms: int) -> bool:
        cutoff = now_ms - self.window_ms
        self._global_ts = [t for t in self._global_ts if t > cutoff]
        if len(self._global_ts) >= self.global_limit:
            return False
        src_ts = [t for t in self._per_src.get(src_id, []) if t > cutoff]
        if len(src_ts) >= self.per_src_limit:
            self._per_src[src_id] = src_ts
            return False
        src_ts.append(now_ms)
        self._per_src[src_id] = src_ts
        self._global_ts.append(now_ms)
        return True


class NeighborRole(Enum):
    """RFC-0004 §2.3 three-valued 1-hop neighbor role (Unknown/Leaf/Relay)."""

    UNKNOWN = "unknown"
    LEAF = "leaf"
    RELAY = "relay"


class NeighborOutcome(Enum):
    """Outcome of NeighborTable processing on an inbound hop-0 frame."""

    NONE = "none"
    ADMITTED_PROBATIONARY = "admitted_probationary"
    REFRESHED = "refreshed"
    GRADUATED = "graduated"
    CONFIRMED_LORA = "confirmed_lora"
    STALE_WATERMARK = "stale_watermark"
    REJECTED_TOMBSTONE = "rejected_tombstone"
    REFUSED_FULL = "refused_full"
    IGNORED_NON_LORA = "ignored_non_lora"


@dataclass
class _WatermarkTombstone:
    node_id: bytes
    last_epoch: int
    last_seq: int
    tenure_min: int
    insert_order: int


class WatermarkStore:
    """RFC-0004 §2.3 tenure-evicted departed-neighbor replay tombstones (`MAX = 128`)."""

    def __init__(self, capacity: int = MAX_WATERMARK_TOMBSTONES) -> None:
        self.capacity = capacity
        self._entries: dict[bytes, _WatermarkTombstone] = {}
        self._insert_counter = 0

    def is_stale(self, node_id: bytes, epoch: int, seq: int) -> bool:
        entry = self._entries.get(node_id)
        if entry is None:
            return False
        return (epoch, seq) <= (entry.last_epoch, entry.last_seq)

    def record(self, node_id: bytes, epoch: int, seq: int, tenure_min: int) -> None:
        if self.capacity <= 0 or epoch <= 0:
            return
        clamped_tenure = max(0, min(0xFFFF, tenure_min))
        existing = self._entries.get(node_id)
        if existing is not None:
            if (epoch, seq) > (existing.last_epoch, existing.last_seq):
                existing.last_epoch = epoch
                existing.last_seq = seq
            existing.tenure_min = max(existing.tenure_min, clamped_tenure)
            return
        if len(self._entries) >= self.capacity:
            victim_id = min(
                self._entries.keys(),
                key=lambda k: (self._entries[k].tenure_min, self._entries[k].insert_order),
            )
            if clamped_tenure < self._entries[victim_id].tenure_min:
                return
            del self._entries[victim_id]
        self._insert_counter += 1
        self._entries[node_id] = _WatermarkTombstone(
            node_id=node_id,
            last_epoch=epoch,
            last_seq=seq,
            tenure_min=clamped_tenure,
            insert_order=self._insert_counter,
        )


@dataclass
class _NeighborEntry:
    node_id: bytes
    first_seen_s: int
    last_lora_s: int
    last_epoch: int
    last_seq: int
    role: NeighborRole = NeighborRole.UNKNOWN
    established: bool = False
    hop0_count: int = 1
    awaiting_lora_confirm: bool = False

    def tenure_min(self) -> int:
        return min(0xFFFF, self.hop0_count * 10)


@dataclass(frozen=True)
class LoraConfirmToken:
    """Single-use capability token from `take_awaiting_lora_confirm` (`ADM-3`, `R4-d`, `R4-g`)."""

    node_id: bytes
    epoch: int
    seq: int
    entry_first_seen_s: int


class NeighborTable:
    """RFC-0004 §2.3 LoRa-only two-tier 1-hop neighbor table with keyed reservoir eviction."""

    def __init__(
        self,
        capacity: int = MAX_NEIGHBORS,
        fresh_ms: int = NEIGHBOR_FRESH_MS,
        route_ttl_ms: int = NEIGHBOR_ROUTE_TTL_MS,
        reservoir_key: bytes = b"\x00" * 32,
    ) -> None:
        self.capacity = capacity
        self.fresh_s = fresh_ms // 1_000
        self.route_ttl_s = min(self.fresh_s, route_ttl_ms // 1_000)
        self.reservoir_key = reservoir_key
        self._entries: dict[bytes, _NeighborEntry] = {}

    def _reservoir_rank(self, first_seen_s: int, node_id: bytes) -> bytes:
        """Exact match to Rust `NeighborTable::reservoir_rank`: full 32-byte BLAKE2s over
        `reservoir_key || (first_seen_s // 600).to_le_bytes(4) || node_id`."""
        period = first_seen_s // NEIGHBOR_RESERVOIR_PERIOD_S
        return blake2s_256(self.reservoir_key + period.to_bytes(4, "little") + node_id)

    def contains(self, node_id: bytes) -> bool:
        return node_id in self._entries

    def is_live_established(self, node_id: bytes, now_ms: int) -> bool:
        entry = self._entries.get(node_id)
        if entry is None or not entry.established:
            return False
        now_s = now_ms // 1_000
        return (now_s - entry.last_lora_s) < self.fresh_s

    def mark_awaiting_lora_confirm(self, node_id: bytes, epoch: int, seq: int) -> bool:
        entry = self._entries.get(node_id)
        if entry is None or (epoch, seq) <= (entry.last_epoch, entry.last_seq):
            return False
        entry.last_epoch = epoch
        entry.last_seq = seq
        entry.awaiting_lora_confirm = True
        return True

    def take_awaiting_lora_confirm(
        self, node_id: bytes, epoch: int, seq: int
    ) -> LoraConfirmToken | None:
        entry = self._entries.get(node_id)
        if (
            entry is not None
            and entry.awaiting_lora_confirm
            and entry.last_epoch == epoch
            and entry.last_seq == seq
        ):
            entry.awaiting_lora_confirm = False
            return LoraConfirmToken(
                node_id=node_id,
                epoch=epoch,
                seq=seq,
                entry_first_seen_s=entry.first_seen_s,
            )
        return None

    def apply_lora_confirm(self, token: LoraConfirmToken, now_ms: int) -> bool:
        entry = self._entries.get(token.node_id)
        if (
            entry is not None
            and entry.last_epoch == token.epoch
            and entry.last_seq == token.seq
            and entry.first_seen_s == token.entry_first_seen_s
        ):
            entry.last_lora_s = now_ms // 1_000
            entry.awaiting_lora_confirm = False
            return True
        return False

    def refresh_existing(
        self,
        node_id: bytes,
        epoch: int,
        seq: int,
        role_update: NeighborRole | None,
        now_ms: int,
        can_graduate: bool = True,
    ) -> NeighborOutcome | None:
        entry = self._entries.get(node_id)
        if entry is None:
            return None
        if (epoch, seq) <= (entry.last_epoch, entry.last_seq):
            return NeighborOutcome.STALE_WATERMARK
        now_s = now_ms // 1_000
        entry.last_epoch = epoch
        entry.last_seq = seq
        entry.last_lora_s = now_s
        entry.awaiting_lora_confirm = False
        if role_update is not None:
            entry.role = role_update
        if can_graduate:
            if entry.hop0_count == 0:
                entry.first_seen_s = now_s
                entry.hop0_count = 1
            elif (now_s - entry.first_seen_s) >= NEIGHBOR_GRADUATION_MIN_GAP_S:
                entry.hop0_count = min(0xFF, entry.hop0_count + 1)
                entry.first_seen_s = now_s
                if not entry.established and entry.hop0_count >= 2:
                    entry.established = True
                    return NeighborOutcome.GRADUATED
        return NeighborOutcome.REFRESHED

    def admit_new(
        self,
        node_id: bytes,
        epoch: int,
        seq: int,
        role: NeighborRole,
        is_protected: bool,
        now_ms: int,
        tombstones: WatermarkStore,
        is_peer_protected=lambda _nid: False,
        counts_toward_graduation: bool = True,
    ) -> NeighborOutcome:
        if tombstones.is_stale(node_id, epoch, seq):
            return NeighborOutcome.REJECTED_TOMBSTONE
        now_s = now_ms // 1_000
        if len(self._entries) >= self.capacity:
            # 1. Evict expired (>= fresh_s, 45 min retention).
            expired = [
                k for k, e in self._entries.items() if (now_s - e.last_lora_s) >= self.fresh_s
            ]
            if expired:
                victim = min(expired, key=lambda k: self._entries[k].last_lora_s)
                ev = self._entries.pop(victim)
                if ev.established:
                    tombstones.record(ev.node_id, ev.last_epoch, ev.last_seq, ev.tenure_min())
            else:
                # 2. Evict unprotected probationary via keyed reservoir hashed on first_seen_s.
                prob = [
                    k
                    for k, e in self._entries.items()
                    if not e.established and not is_peer_protected(k)
                ]
                if prob:
                    worst = max(
                        prob, key=lambda k: self._reservoir_rank(self._entries[k].first_seen_s, k)
                    )
                    if is_protected or self._reservoir_rank(now_s, node_id) < self._reservoir_rank(
                        self._entries[worst].first_seen_s, worst
                    ):
                        del self._entries[worst]
                    else:
                        return NeighborOutcome.REFUSED_FULL
                elif is_protected:
                    # 3. Protected peer displaces oldest unprotected established entry.
                    unprot = [
                        k
                        for k, e in self._entries.items()
                        if e.established and not is_peer_protected(k)
                    ]
                    if not unprot:
                        return NeighborOutcome.REFUSED_FULL
                    victim = min(unprot, key=lambda k: self._entries[k].last_lora_s)
                    ev = self._entries.pop(victim)
                    tombstones.record(ev.node_id, ev.last_epoch, ev.last_seq, ev.tenure_min())
                else:
                    return NeighborOutcome.REFUSED_FULL
        self._entries[node_id] = _NeighborEntry(
            node_id=node_id,
            first_seen_s=now_s,
            last_lora_s=now_s,
            last_epoch=epoch,
            last_seq=seq,
            role=role,
            established=False,
            hop0_count=1 if counts_toward_graduation else 0,
        )
        return NeighborOutcome.ADMITTED_PROBATIONARY

    def lora_neighbor_count(self, now_ms: int) -> int | None:
        """Draft 3.2 E3: retain 45 min, count N at 30 min (`route_ttl_s`), None during 45 min warm-up."""
        if now_ms < NEIGHBOR_WARMUP_MS:
            return None
        now_s = now_ms // 1_000
        return sum(
            1
            for e in self._entries.values()
            if e.established and (now_s - e.last_lora_s) < self.route_ttl_s
        )

    def check_fresh_relay_handle(
        self, handle: int, now_ms: int, is_peer_protected=lambda _nid: False
    ) -> tuple[bool, bool]:
        """Returns `(allowed, collision_detected)` applying Draft 3.2 E1 protected split + K1."""
        if handle == 0:
            return (False, False)
        now_s = now_ms // 1_000
        matches = [
            e
            for e in self._entries.values()
            if node_handle(e.node_id) == handle and (now_s - e.last_lora_s) < self.fresh_s
        ]
        if not matches:
            return (False, False)
        prot_eligible = [
            e
            for e in matches
            if (now_s - e.last_lora_s) < self.route_ttl_s
            and e.role != NeighborRole.LEAF
            and is_peer_protected(e.node_id)
        ]
        unprot_eligible = [
            e
            for e in matches
            if (now_s - e.last_lora_s) < self.route_ttl_s
            and e.role != NeighborRole.LEAF
            and not is_peer_protected(e.node_id)
            and e.established
        ]
        if len(matches) > 1:
            return (len(prot_eligible) == 1, True)
        return (len(prot_eligible) == 1 or len(unprot_eligible) == 1, False)


@dataclass
class RouteEntry:
    next_hop_handle: int
    learned_ms: int
    failures: int = 0


class NextHopTable:
    """RFC-0004 §2.3 authenticated-only next-hop table with TTL & failure decay."""

    def __init__(self, ttl_ms: int = 1_800_000, max_failures: int = 2) -> None:
        self.ttl_ms = ttl_ms
        self.max_failures = max_failures
        self._routes: dict[bytes, RouteEntry] = {}

    def learn_from_authenticated_ack(
        self, dst_node_id: bytes, relay_handle: int, now_ms: int, neighbor_is_leaf: bool = False
    ) -> bool:
        if relay_handle == 0 or neighbor_is_leaf:
            return False
        self._routes[dst_node_id] = RouteEntry(next_hop_handle=relay_handle, learned_ms=now_ms)
        return True

    def get_next_hop(self, dst_node_id: bytes, now_ms: int) -> int:
        entry = self._routes.get(dst_node_id)
        if entry is None:
            return 0
        if (now_ms - entry.learned_ms) >= self.ttl_ms or entry.failures >= self.max_failures:
            del self._routes[dst_node_id]
            return 0
        return entry.next_hop_handle

    def note_failure(self, dst_node_id: bytes) -> None:
        entry = self._routes.get(dst_node_id)
        if entry is not None:
            entry.failures += 1
            if entry.failures >= self.max_failures:
                del self._routes[dst_node_id]


class NodeRole(Enum):
    LEAF = "leaf"
    CLIENT = "client"
    ROUTER_BACKBONE = "router_backbone"
    ROUTER_FILL = "router_fill"


def should_emit_error_or_ack(hdr: FrameHeader, our_node_id: bytes) -> bool:
    """RFC-0004 §2.4 zero-amplification: broadcasts NEVER elicit ACKs or errors."""
    if hdr.is_broadcast or not hdr.want_ack:
        return False
    if hdr.frame_type == FrameType.ACK_RECEIPT:
        return False
    if hdr.src_id == our_node_id:
        return False
    return True


def compute_ack_hop_budget(hdr: FrameHeader, local_max_hops: int = LORA_MAX_HOPS) -> int:
    """RFC-0004 §2.4 ACK hop budget bounded by authenticated hop_start."""
    hops_taken = max(0, hdr.hop_start - hdr.hop_limit)
    return min(hops_taken, local_max_hops, LORA_MAX_HOPS)


def csma_tx_cw(channel_util_pct: float) -> int:
    """NaN-proof clamped contention window exponent [CW_MIN, CW_MAX]."""
    util = channel_util_pct if math.isfinite(channel_util_pct) else 100.0
    util = max(0.0, min(100.0, util))
    cw = int(CW_MIN + (CW_MAX - CW_MIN) * (util / 100.0))
    return max(CW_MIN, min(CW_MAX, cw))


def csma_snr_cw(snr_db: float) -> int:
    """NaN-proof clamped SNR contention window exponent [CW_MIN, CW_MAX]."""
    snr = snr_db if math.isfinite(snr_db) else -20.0
    snr = max(-20.0, min(10.0, snr))
    cw = int(CW_MIN + (CW_MAX - CW_MIN) * ((snr + 20.0) / 30.0))
    return max(CW_MIN, min(CW_MAX, cw))


def csma_rebroadcast_window(role: NodeRole, snr_db: float) -> tuple[int, int] | None:
    """Returns inclusive (min_slots, max_slots) or None for LEAF."""
    if role == NodeRole.LEAF:
        return None
    cw = csma_snr_cw(snr_db)
    if role == NodeRole.ROUTER_BACKBONE:
        return (0, (2 * cw) - 1)
    if role == NodeRole.CLIENT:
        base = 2 * CW_MAX
        return (base, base + (1 << cw) - 1)
    # ROUTER_FILL starts strictly past worst-case CLIENT ceiling.
    base = (2 * CW_MAX) + (1 << CW_MAX)
    return (base, base + (1 << cw) - 1)


def lora_airtime_ms(
    payload_bytes: int,
    sf: int = 11,
    bw_khz: float = 250.0,
    cr_denom: int = 5,
    preamble_syms: int = 16,
) -> int:
    """Semtech AN1200.13 explicit-header + CRC LoRa airtime in milliseconds."""
    if payload_bytes < 0 or payload_bytes > 255:
        raise ValueError("payload_bytes must be in 0..255")
    t_sym_ms = (1 << sf) / bw_khz
    de = 1 if t_sym_ms >= 16.38 else 0
    num = 8 * payload_bytes - 4 * sf + 28 + 16
    denom = 4 * (sf - 2 * de)
    payload_syms = 8 if num <= 0 else 8 + ((num + denom - 1) // denom) * cr_denom
    return round((preamble_syms + 4.25 + payload_syms) * t_sym_ms)


class TxQueue:
    """RFC-0004 §3.2 TX queue reserving >=4 of 16 slots exclusively for local TX."""

    def __init__(self, total_cap: int = 16, local_reserved: int = 4) -> None:
        self.total_cap = total_cap
        self.local_reserved = local_reserved
        self.relay_cap = total_cap - local_reserved
        self.local_items: list[bytes] = []
        self.relay_items: list[bytes] = []

    def enqueue(self, frame: bytes, is_local: bool) -> bool:
        if is_local:
            if len(self.local_items) + len(self.relay_items) >= self.total_cap:
                if self.relay_items:
                    self.relay_items.pop(0)  # Local TX may evict relay, never vice versa.
                else:
                    return False
            self.local_items.append(frame)
            return True
        if len(self.relay_items) >= self.relay_cap:
            return False
        if len(self.local_items) + len(self.relay_items) >= self.total_cap:
            return False
        self.relay_items.append(frame)
        return True


class DutyCycleTracker:
    """RFC-0004 §3.2 60-minute hourly TX budget reserving 30% for local origination."""

    def __init__(self, max_hourly_duty_pct: float = 10.0, relay_share: float = 0.70) -> None:
        self.max_hourly_ms = int(3_600_000 * (max_hourly_duty_pct / 100.0))
        self.relay_budget_ms = int(self.max_hourly_ms * relay_share)
        self.minutes_tx_ms = [0] * 60
        self.current_minute = 0

    def total_tx_ms(self) -> int:
        return sum(self.minutes_tx_ms)

    def can_transmit(self, airtime_ms: int, is_local: bool) -> bool:
        projected = self.total_tx_ms() + airtime_ms
        if is_local:
            return projected <= self.max_hourly_ms
        return projected <= self.relay_budget_ms

    def record_tx(self, airtime_ms: int) -> None:
        self.minutes_tx_ms[self.current_minute] += airtime_ms

    def advance_minute(self) -> None:
        self.current_minute = (self.current_minute + 1) % 60
        self.minutes_tx_ms[self.current_minute] = 0

    def silent_minutes_until_budget(self, needed_ms: int) -> int:
        """Walk ring strictly from oldest minute (current_minute + 1) % 60."""
        total = self.total_tx_ms()
        if total + needed_ms <= self.max_hourly_ms:
            return 0
        freed = 0
        for step in range(1, 61):
            idx = (self.current_minute + step) % 60
            freed += self.minutes_tx_ms[idx]
            if (total - freed) + needed_ms <= self.max_hourly_ms:
                return step
        return 60
