# SPDX-License-Identifier: Apache-2.0 OR MIT
"""RFC-0002 wire framing, strict validation, nonces, and implicit full-width AAD."""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum
import struct

PROTOCOL_VERSION = 0x1
MUTABLE_PREFIX_LEN = 6
IMMUTABLE_HEADER_LEN = 20
HEADER_LEN = MUTABLE_PREFIX_LEN + IMMUTABLE_HEADER_LEN
AEAD_TAG_LEN = 16
LORA_MAX_FRAME_LEN = 255
LORA_MAX_HOPS = 7
LORA_SYNC_WORD_BYTE = 0x56
LORA_SYNC_WORD_SX126X = 0x5464

TRANSIT_VIA_BRIDGE = 0x01
TRANSIT_FALLBACK_FLOOD = 0x02
TRANSIT_VALID_MASK = TRANSIT_VIA_BRIDGE | TRANSIT_FALLBACK_FLOOD

IMM_HOP_START_MASK = 0x07
IMM_WANT_ACK = 0x08
IMM_OK_TO_BRIDGE = 0x10
IMM_IS_BROADCAST = 0x20

DOMAIN_DM_DATA = 0x0001
DOMAIN_GROUP_DATA = 0x0002
DOMAIN_ACK_RECEIPT = 0x0003
DOMAIN_LINK_CONTROL = 0x0004

DIR_GROUP_OR_LINK = 0x0000
DIR_INIT_TO_RESP = 0x0001
DIR_RESP_TO_INIT = 0x0002

# Canonical 32-bit dst_tag for OPEN frames (RFC-0002 §2.2):
# BLAKE2s-256("kestrel-v1-open-tag")[0..4]
OPEN_TAG = bytes((0x75, 0x63, 0x78, 0x42))


class FrameType(IntEnum):
    GROUP_DATA = 0x0
    DM_HANDSHAKE = 0x1
    DM_DATA = 0x2
    BEACON_IDENTITY = 0x3
    ACK_RECEIPT = 0x4
    LINK_CONTROL = 0x5
    OPEN = 0x6


class WireError(ValueError):
    """Raised on any RFC-0002 wire validation failure."""

    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(message or code)
        self.code = code


def node_handle(node_id: bytes) -> int:
    """Derive the non-zero 16-bit wire routing handle for an 8-byte NodeId."""
    if len(node_id) != 8:
        raise WireError("InvalidSourceId", "node_id must be 8 bytes")
    raw = struct.unpack("<H", node_id[:2])[0]
    return 1 if raw == 0 else raw


@dataclass(frozen=True)
class FrameHeader:
    hop_limit: int
    transit_flags: int
    next_hop: int
    relay_id: int
    frame_type: FrameType
    hop_start: int
    want_ack: bool
    ok_to_bridge: bool
    is_broadcast: bool
    qos_class: int
    src_id: bytes
    dst_tag: bytes
    epoch: int
    seq: int

    def validate(self) -> None:
        if not (0 <= self.hop_limit <= LORA_MAX_HOPS and 0 <= self.hop_start <= LORA_MAX_HOPS):
            raise WireError("InvalidHopCounts")
        if self.hop_limit > self.hop_start:
            raise WireError("InvalidHopCounts")
        if self.transit_flags < 0 or self.transit_flags > 0xFF or (self.transit_flags & ~TRANSIT_VALID_MASK) != 0:
            raise WireError("ReservedBitsSet")
        if not (0 <= self.next_hop <= 0xFFFF and 0 <= self.relay_id <= 0xFFFF):
            raise WireError("InvalidFieldCombination")
        if not (0 <= self.qos_class <= 3):
            raise WireError("ReservedBitsSet")
        if len(self.src_id) != 8 or self.src_id in (b"\x00" * 8, b"\xFF" * 8):
            raise WireError("InvalidSourceId")
        if len(self.dst_tag) != 4:
            raise WireError("InvalidFieldCombination")
        if not (1 <= self.epoch <= 0xFFFF) or not (1 <= self.seq <= 0xFFFFFFFF):
            raise WireError("ZeroReplayCounter")

        if self.frame_type in (FrameType.GROUP_DATA, FrameType.BEACON_IDENTITY):
            if not self.is_broadcast:
                raise WireError("InvalidFieldCombination")
        elif self.frame_type in (FrameType.DM_HANDSHAKE, FrameType.DM_DATA):
            if self.is_broadcast:
                raise WireError("InvalidFieldCombination")
        elif self.frame_type == FrameType.ACK_RECEIPT:
            if self.is_broadcast or self.want_ack:
                raise WireError("InvalidFieldCombination")
        elif self.frame_type == FrameType.LINK_CONTROL:
            if self.hop_start != 0 or self.hop_limit != 0:
                raise WireError("InvalidFieldCombination")
        elif self.frame_type == FrameType.OPEN:
            if not self.is_broadcast or self.want_ack or self.ok_to_bridge or self.dst_tag != OPEN_TAG:
                raise WireError("InvalidFieldCombination")

    def encode(self) -> bytes:
        self.validate()
        ver_type = (PROTOCOL_VERSION << 4) | int(self.frame_type)
        imm = (
            (self.hop_start & IMM_HOP_START_MASK)
            | (IMM_WANT_ACK if self.want_ack else 0)
            | (IMM_OK_TO_BRIDGE if self.ok_to_bridge else 0)
            | (IMM_IS_BROADCAST if self.is_broadcast else 0)
            | ((self.qos_class & 0x03) << 6)
        )
        return struct.pack(
            "<BBHHBB8s4sHI",
            self.hop_limit,
            self.transit_flags,
            self.next_hop,
            self.relay_id,
            ver_type,
            imm,
            self.src_id,
            self.dst_tag,
            self.epoch,
            self.seq,
        )

    @classmethod
    def decode(cls, frame: bytes, max_mtu: int = LORA_MAX_FRAME_LEN) -> FrameHeader:
        if len(frame) < HEADER_LEN or len(frame) > max_mtu:
            raise WireError("InvalidLength")
        (
            raw_hop,
            transit_flags,
            next_hop,
            relay_id,
            ver_type,
            imm,
            src_id,
            dst_tag,
            epoch,
            seq,
        ) = struct.unpack("<BBHHBB8s4sHI", frame[:HEADER_LEN])
        if (raw_hop & 0xF0) != 0:
            raise WireError("ReservedBitsSet")
        if (ver_type >> 4) != PROTOCOL_VERSION:
            raise WireError("UnsupportedVersion")
        try:
            frame_type = FrameType(ver_type & 0x0F)
        except ValueError as exc:
            raise WireError("UnknownFrameType") from exc

        hdr = cls(
            hop_limit=raw_hop,
            transit_flags=transit_flags,
            next_hop=next_hop,
            relay_id=relay_id,
            frame_type=frame_type,
            hop_start=imm & IMM_HOP_START_MASK,
            want_ack=bool(imm & IMM_WANT_ACK),
            ok_to_bridge=bool(imm & IMM_OK_TO_BRIDGE),
            is_broadcast=bool(imm & IMM_IS_BROADCAST),
            qos_class=(imm >> 6) & 0x03,
            src_id=src_id,
            dst_tag=dst_tag,
            epoch=epoch,
            seq=seq,
        )
        hdr.validate()
        return hdr


def immutable_header_slice(frame: bytes) -> bytes:
    if len(frame) < HEADER_LEN:
        raise WireError("InvalidLength")
    return frame[MUTABLE_PREFIX_LEN:HEADER_LEN]


def build_nonce(domain_id: int, sub_key_dir: int, epoch: int, seq: int) -> bytes:
    """RFC-0002 §3.1 12-byte ChaCha20-Poly1305 nonce."""
    if not (1 <= epoch <= 0xFFFF and 1 <= seq <= 0xFFFFFFFF):
        raise WireError("ZeroReplayCounter")
    return struct.pack("<HHHIH", domain_id, sub_key_dir, epoch, seq, 0)


def build_aad_unicast(
    frame_or_header: bytes, full_dst_id: bytes, ratchet_hdr: bytes = b""
) -> bytes:
    """RFC-0002 §3.2 unicast AAD binding immutable header + full 8-byte dst_id."""
    if len(full_dst_id) != 8:
        raise WireError("InvalidFieldCombination", "full_dst_id must be 8 bytes")
    return b"kestrel-v1-uni" + immutable_header_slice(frame_or_header) + full_dst_id + ratchet_hdr


def build_aad_group(frame_or_header: bytes, full_group_id: bytes) -> bytes:
    """RFC-0002 §3.2 group AAD binding immutable header + full 32-byte group_id."""
    if len(full_group_id) != 32:
        raise WireError("InvalidFieldCombination", "full_group_id must be 32 bytes")
    return b"kestrel-v1-grp" + immutable_header_slice(frame_or_header) + full_group_id
