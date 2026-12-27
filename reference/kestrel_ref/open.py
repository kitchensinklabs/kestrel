# SPDX-License-Identifier: Apache-2.0 OR MIT
"""RFC-0001 SG-9, RFC-0002 §2.4, and RFC-0003 §6 Open/SOS class (`frame_type = 0x6`) reference."""

from __future__ import annotations

from dataclasses import dataclass
import struct
from typing import Optional

from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)

from .crypto import (
    CryptoError,
    DmSession,
    NodeIdentity,
    _SymmetricState,
    blake2s_256,
    derive_node_id,
    hkdf_expand,
    hkdf_extract,
    is_low_order_x25519,
    x25519_dh,
)
from .wire import (
    HEADER_LEN,
    LORA_MAX_FRAME_LEN,
    LORA_MAX_HOPS,
    OPEN_TAG,
    FrameHeader,
    FrameType,
    immutable_header_slice,
)

OPEN_PROTOCOL_VERSION = 0x01

DOMAIN_OPEN_TAG = b"kestrel-v1-open-tag"
DOMAIN_OPEN_IKM = b"kestrel-v1-open-ikm"
DOMAIN_OPEN_ID = b"kestrel-v1-open-id"
DOMAIN_OPEN_DH = b"kestrel-v1-open-dh"
DOMAIN_OPEN_NODEID = b"kestrel-v1-open-nodeid"
DOMAIN_OPEN_POW = b"kestrel-v1-open-pow"
DOMAIN_OPEN_SIG = b"kestrel-v1-open-sig"
DOMAIN_SOS_HS_PROLOGUE = b"kestrel-v1-sos-h"
DOMAIN_SOS_BIND = b"kestrel-v1-sos-bind"

OPEN_PREFIX_LEN = 19
OPEN_POSITION_LEN = 16
OPEN_GPS_UTC_LEN = 4
OPEN_CHALLENGE_ECHO_LEN = 4
OPEN_DH_KEY_LEN = 32
OPEN_PUB_LEN = 32
OPEN_SIG_LEN = 64
OPEN_MIN_FRAME_LEN = HEADER_LEN + OPEN_PREFIX_LEN + OPEN_PUB_LEN + OPEN_SIG_LEN

OPEN_NON_URGENT_MAX_HOPS = 3
OPEN_TEXT_POW_MIN_BITS = 12
OPEN_DISTRESS_POW_MIN_BITS = 0

OPEN_FLAG_HAS_POSITION = 0x01
OPEN_FLAG_HAS_GPS_TIME = 0x02
OPEN_FLAG_BATTERY_CRITICAL = 0x04
OPEN_FLAG_HAS_CHALLENGE_ECHO = 0x08
OPEN_FLAG_HAS_DH_KEY = 0x10
OPEN_FLAGS_RESERVED_MASK = 0xE0

OPEN_KIND_URGENT_BIT = 0x80
OPEN_KIND_TEXT = 0x01
OPEN_KIND_URGENT = 0x02
OPEN_KIND_INTERROGATE = 0x03
OPEN_KIND_RESPONDER_ATTESTED = 0x04
OPEN_KIND_DISTRESS = 0x81
OPEN_KIND_DISTRESS_KEY = 0x82
OPEN_KIND_DISTRESS_CANCEL = 0x83
OPEN_KIND_DISTRESS_TEST = 0x84

POS_SRC_NONE = 0
POS_SRC_GNSS = 1
POS_SRC_MANUAL = 2

MIN_LAT_E7 = -900_000_000
MAX_LAT_E7 = 900_000_000
MIN_LON_E7 = -1_800_000_000
MAX_LON_E7 = 1_800_000_000

# Strict Ed25519 (RFC 8032 cofactorless + canonical A/R/S + small-order A/R rejection)
# matching `ed25519_dalek::VerifyingKey::verify_strict` (B-1).
_ED25519_P = (1 << 255) - 19
_ED25519_L = (1 << 252) + 27742317777372353535851937790883648493
_ED25519_D = (-121665 * pow(121666, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
_ED25519_I = pow(2, (_ED25519_P - 1) // 4, _ED25519_P)
_ED25519_BY = (4 * pow(5, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
_ED25519_BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202
_ED25519_BASE = (_ED25519_BX, _ED25519_BY, 1, (_ED25519_BX * _ED25519_BY) % _ED25519_P)
_ED25519_IDENT = (0, 1, 1, 0)


def _ed_point_add(
    p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    p = _ED25519_P
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % p
    b = ((y1 + x1) * (y2 + x2)) % p
    c = (t1 * 2 * _ED25519_D * t2) % p
    d = (z1 * 2 * z2) % p
    e = (b - a) % p
    f = (d - c) % p
    g = (d + c) % p
    h = (b + a) % p
    return ((e * f) % p, (g * h) % p, (f * g) % p, (e * h) % p)


def _ed_point_mul(k: int, pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    res = _ED25519_IDENT
    addend = pt
    while k > 0:
        if k & 1:
            res = _ed_point_add(res, addend)
        addend = _ed_point_add(addend, addend)
        k >>= 1
    return res


def _ed_point_eq(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> bool:
    p = _ED25519_P
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return (x1 * z2 - x2 * z1) % p == 0 and (y1 * z2 - y2 * z1) % p == 0


def _ed_decode_point_strict(enc: bytes) -> tuple[int, int, int, int]:
    """Strictly decode a 32-byte Ed25519 point: canonical y < p, on curve, canonical x==0 sign,
    and NOT small-order ([8]P != O)."""
    if len(enc) != 32:
        raise CryptoError("InvalidSignature")
    p = _ED25519_P
    y = int.from_bytes(enc, "little") & ((1 << 255) - 1)
    x_sign = (enc[31] >> 7) & 1
    if y >= p:
        raise CryptoError("InvalidSignature")
    y2 = (y * y) % p
    u = (y2 - 1) % p
    v = (_ED25519_D * y2 + 1) % p
    v_inv = pow(v, p - 2, p)
    x2 = (u * v_inv) % p
    x = pow(x2, (p + 3) // 8, p)
    if (x * x - x2) % p != 0:
        x = (x * _ED25519_I) % p
        if (x * x - x2) % p != 0:
            raise CryptoError("InvalidSignature")
    if x == 0 and x_sign == 1:
        raise CryptoError("InvalidSignature")
    if (x & 1) != x_sign:
        x = p - x
    pt = (x, y, 1, (x * y) % p)
    # Reject all small-order points (order dividing 8), matching verify_strict.
    if _ed_point_eq(_ed_point_mul(8, pt), _ED25519_IDENT):
        raise CryptoError("InvalidSignature")
    return pt


def verify_ed25519_strict(open_pub: bytes, msg: bytes, sig: bytes) -> None:
    """Strict Ed25519 verification matching `ed25519_dalek::VerifyingKey::verify_strict`:
    canonical non-small-order A & R, canonical S < L, and exact cofactorless [S]B == R + [k]A."""
    import hashlib

    if len(open_pub) != 32 or len(sig) != 64:
        raise CryptoError("InvalidSignature")
    r_bytes = sig[:32]
    s = int.from_bytes(sig[32:64], "little")
    if s >= _ED25519_L:
        raise CryptoError("InvalidSignature")
    pt_a = _ed_decode_point_strict(open_pub)
    pt_r = _ed_decode_point_strict(r_bytes)
    k = int.from_bytes(hashlib.sha512(r_bytes + open_pub + msg).digest(), "little") % _ED25519_L
    lhs = _ed_point_mul(s, _ED25519_BASE)
    rhs = _ed_point_add(pt_r, _ed_point_mul(k, pt_a))
    if not _ed_point_eq(lhs, rhs):
        raise CryptoError("InvalidSignature")


def _truncate_utf8_to_bytes(text: str, max_bytes: int) -> bytes:
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return raw
    end = max_bytes
    while end > 0 and (raw[end] & 0xC0) == 0x80:
        end -= 1
    return raw[:end]


def is_distress_kind(kind: int) -> bool:
    return (kind & OPEN_KIND_URGENT_BIT) != 0


def is_valid_open_kind(kind: int) -> bool:
    return 0 <= kind <= 0xFF and kind not in (0x00, OPEN_KIND_URGENT_BIT)


def canonical_qos_for_kind(kind: int) -> int:
    if is_distress_kind(kind):
        return 3
    if kind in (OPEN_KIND_URGENT, OPEN_KIND_INTERROGATE):
        return 1
    return 0


def qos_matches_open_kind(kind: int, qos_class: int) -> bool:
    if not is_valid_open_kind(kind):
        return False
    if is_distress_kind(kind):
        return qos_class == 3
    if kind in (OPEN_KIND_TEXT, OPEN_KIND_RESPONDER_ATTESTED):
        return qos_class == 0
    if kind in (OPEN_KIND_URGENT, OPEN_KIND_INTERROGATE):
        return qos_class == 1
    return qos_class <= 1


def derive_open_src_id(open_pub: bytes) -> bytes:
    if len(open_pub) != 32:
        raise CryptoError("InvalidKeyLength")
    nid = blake2s_256(DOMAIN_OPEN_NODEID + open_pub)[:8]
    if nid in (b"\x00" * 8, b"\xFF" * 8):
        raise CryptoError("DegenerateNodeId")
    return nid


def open_pow_leading_zeros(open_pub: bytes) -> int:
    if len(open_pub) != 32:
        raise CryptoError("InvalidKeyLength")
    digest = blake2s_256(DOMAIN_OPEN_POW + open_pub)
    bits = 0
    for byte in digest:
        if byte == 0:
            bits += 8
        else:
            bits += 8 - byte.bit_length()
            break
    return min(bits, 255)


@dataclass(frozen=True)
class OpenPosition:
    lat_e7: int
    lon_e7: int
    alt_m: int
    acc_m: int
    fix_age_s: int
    src: int
    precision_flags: int = 0

    def validate(self) -> None:
        if not (MIN_LAT_E7 <= self.lat_e7 <= MAX_LAT_E7 and MIN_LON_E7 <= self.lon_e7 <= MAX_LON_E7):
            raise CryptoError("InvalidMetadata")
        if not (0 <= self.src <= POS_SRC_MANUAL):
            raise CryptoError("InvalidMetadata")

    def encode(self) -> bytes:
        self.validate()
        return struct.pack(
            "<iihHHBB",
            self.lat_e7,
            self.lon_e7,
            self.alt_m,
            self.acc_m,
            self.fix_age_s,
            self.src,
            self.precision_flags,
        )

    @classmethod
    def decode(cls, data: bytes) -> OpenPosition:
        if len(data) < OPEN_POSITION_LEN:
            raise CryptoError("TruncatedFrame")
        lat_e7, lon_e7, alt_m, acc_m, fix_age_s, src, precision_flags = struct.unpack(
            "<iihHHBB", data[:OPEN_POSITION_LEN]
        )
        pos = cls(lat_e7, lon_e7, alt_m, acc_m, fix_age_s, src, precision_flags)
        pos.validate()
        return pos


@dataclass(frozen=True)
class OpenIdentity:
    generation: int
    open_ed_priv: bytes
    open_pub: bytes
    open_x_priv: bytes
    open_x25519: bytes
    open_src_id: bytes
    pow_bits: int

    @classmethod
    def derive_from_seeds(cls, ed_seed: bytes, x_seed: bytes, generation: int) -> OpenIdentity:
        if len(ed_seed) != 32 or len(x_seed) != 32:
            raise CryptoError("InvalidKeyLength")
        if ed_seed == x_seed:
            raise CryptoError("KeyReuseForbidden")
        open_ikm = hkdf_extract(DOMAIN_OPEN_IKM, ed_seed + x_seed)
        gen_le = struct.pack("<I", generation)
        open_ed_priv = hkdf_expand(open_ikm, DOMAIN_OPEN_ID + gen_le, 32)
        open_x_priv = hkdf_expand(open_ikm, DOMAIN_OPEN_DH + gen_le, 32)
        if open_ed_priv == open_x_priv:
            raise CryptoError("KeyReuseForbidden")
        ed_sk = ed25519.Ed25519PrivateKey.from_private_bytes(open_ed_priv)
        open_pub = ed_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        x_sk = x25519.X25519PrivateKey.from_private_bytes(open_x_priv)
        open_x25519 = x_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        if is_low_order_x25519(open_x25519):
            raise CryptoError("WeakX25519Key")
        open_src_id = derive_open_src_id(open_pub)
        pow_bits = open_pow_leading_zeros(open_pub)
        return cls(
            generation=generation,
            open_ed_priv=open_ed_priv,
            open_pub=open_pub,
            open_x_priv=open_x_priv,
            open_x25519=open_x25519,
            open_src_id=open_src_id,
            pow_bits=pow_bits,
        )

    def sign(self, msg: bytes) -> bytes:
        return ed25519.Ed25519PrivateKey.from_private_bytes(self.open_ed_priv).sign(msg)

    def build_frame(
        self,
        *,
        epoch: int,
        seq: int,
        hop_start: int,
        kind: int,
        incident_id: bytes = b"\x00" * 8,
        secs_since_activation: int = 0,
        batt_pct: int = 0xFF,
        battery_critical: bool = False,
        triage: bytes = b"\x00\x00",
        ext: bytes = b"",
        position: Optional[OpenPosition] = None,
        gps_utc: Optional[int] = None,
        challenge_echo: Optional[int] = None,
        text: str = "",
        include_dh_key: bool = False,
        max_mtu: int = LORA_MAX_FRAME_LEN,
    ) -> bytes:
        if not is_valid_open_kind(kind):
            raise CryptoError("InvalidMetadata")
        urgent = is_distress_kind(kind)
        is_defined_distress = kind in (
            OPEN_KIND_DISTRESS,
            OPEN_KIND_DISTRESS_KEY,
            OPEN_KIND_DISTRESS_CANCEL,
            OPEN_KIND_DISTRESS_TEST,
        )
        if is_defined_distress:
            hop_start = LORA_MAX_HOPS
        if (not urgent and hop_start > OPEN_NON_URGENT_MAX_HOPS) or hop_start > LORA_MAX_HOPS:
            raise CryptoError("InvalidMetadata")
        if position is not None and is_defined_distress:
            if position.src == POS_SRC_NONE:
                position = None
            else:
                try:
                    position.validate()
                except CryptoError:
                    position = None
        if len(incident_id) != 8 or len(triage) != 2 or len(ext) > 255:
            raise CryptoError("InvalidMetadata")
        if batt_pct > 100 and batt_pct != 0xFF:
            raise CryptoError("InvalidMetadata")

        zero_inc = incident_id == b"\x00" * 8
        if kind == OPEN_KIND_TEXT:
            if position is not None or include_dh_key or not zero_inc:
                raise CryptoError("InvalidMetadata")
        elif kind == OPEN_KIND_URGENT:
            if include_dh_key or not zero_inc:
                raise CryptoError("InvalidMetadata")
        elif kind == OPEN_KIND_INTERROGATE:
            if challenge_echo is None or include_dh_key or zero_inc:
                raise CryptoError("InvalidMetadata")
        elif kind == OPEN_KIND_DISTRESS_KEY:
            if not include_dh_key or zero_inc:
                raise CryptoError("InvalidMetadata")
        elif urgent:
            if zero_inc:
                raise CryptoError("InvalidMetadata")
        elif include_dh_key:
            raise CryptoError("InvalidMetadata")

        flags = 0
        if position is not None:
            flags |= OPEN_FLAG_HAS_POSITION
        if gps_utc is not None:
            flags |= OPEN_FLAG_HAS_GPS_TIME
        if battery_critical:
            flags |= OPEN_FLAG_BATTERY_CRITICAL
        if challenge_echo is not None:
            flags |= OPEN_FLAG_HAS_CHALLENGE_ECHO
        if include_dh_key:
            flags |= OPEN_FLAG_HAS_DH_KEY

        hdr = FrameHeader(
            hop_limit=hop_start,
            transit_flags=0,
            next_hop=0,
            relay_id=0,
            frame_type=FrameType.OPEN,
            hop_start=hop_start,
            want_ack=False,
            ok_to_bridge=False,
            is_broadcast=True,
            qos_class=canonical_qos_for_kind(kind),
            src_id=self.open_src_id,
            dst_tag=OPEN_TAG,
            epoch=epoch,
            seq=seq,
        ).encode()

        body = bytearray()
        body.extend(
            struct.pack(
                "<BBB8sIB2sB",
                OPEN_PROTOCOL_VERSION,
                kind,
                flags,
                incident_id,
                secs_since_activation,
                batt_pct,
                triage,
                len(ext),
            )
        )
        body.extend(ext)
        if position is not None:
            body.extend(position.encode())
        if gps_utc is not None:
            body.extend(struct.pack("<I", gps_utc))
        if challenge_echo is not None:
            body.extend(struct.pack("<I", challenge_echo))
        text_bytes = text.encode("utf-8")
        fixed_overhead = (
            len(hdr)
            + len(body)
            + (OPEN_DH_KEY_LEN if include_dh_key else 0)
            + OPEN_PUB_LEN
            + OPEN_SIG_LEN
        )
        eff_mtu = min(max_mtu, LORA_MAX_FRAME_LEN)
        if fixed_overhead > eff_mtu:
            raise CryptoError("FrameTooLarge")
        max_text_len = eff_mtu - fixed_overhead
        if len(text_bytes) > max_text_len:
            if not urgent:
                raise CryptoError("FrameTooLarge")
            text_bytes = _truncate_utf8_to_bytes(text, max_text_len)
        body.extend(text_bytes)
        if include_dh_key:
            body.extend(self.open_x25519)
        body.extend(self.open_pub)

        total = len(hdr) + len(body) + OPEN_SIG_LEN
        if total > eff_mtu:
            raise CryptoError("FrameTooLarge")

        sig_msg = DOMAIN_OPEN_SIG + immutable_header_slice(hdr) + bytes(body)
        sig = self.sign(sig_msg)
        return hdr + bytes(body) + sig


@dataclass(frozen=True)
class VerifiedOpenFrame:
    header: FrameHeader
    open_ver: int
    kind: int
    flags: int
    incident_id: bytes
    secs_since_activation: int
    batt_pct: int
    triage: bytes
    ext: bytes
    position: Optional[OpenPosition]
    gps_utc: Optional[int]
    challenge_echo: Optional[int]
    text: str
    open_x25519: Optional[bytes]
    open_pub: bytes
    sig: bytes
    pow_bits: int


def verify_open_frame(
    frame: bytes,
    *,
    max_mtu: int = LORA_MAX_FRAME_LEN,
    non_urgent_pow_floor: int = OPEN_TEXT_POW_MIN_BITS,
) -> VerifiedOpenFrame:
    eff_mtu = min(max_mtu, LORA_MAX_FRAME_LEN)
    hdr = FrameHeader.decode(frame, max_mtu=eff_mtu)
    if hdr.frame_type != FrameType.OPEN:
        raise CryptoError("WrongFrameType")
    if len(frame) < OPEN_MIN_FRAME_LEN:
        raise CryptoError("TruncatedFrame")
    body = frame[HEADER_LEN:]
    open_ver, kind, flags = body[0], body[1], body[2]
    if open_ver != OPEN_PROTOCOL_VERSION:
        raise CryptoError("InvalidMetadata")
    if not qos_matches_open_kind(kind, hdr.qos_class):
        raise CryptoError("InvalidMetadata")
    urgent = is_distress_kind(kind)
    if not urgent and hdr.hop_start > OPEN_NON_URGENT_MAX_HOPS:
        raise CryptoError("InvalidMetadata")
    if (flags & OPEN_FLAGS_RESERVED_MASK) != 0:
        raise CryptoError("InvalidMetadata")

    incident_id = body[3:11]
    secs_since_activation = struct.unpack("<I", body[11:15])[0]
    batt_pct = body[15]
    # A2 ruling: batt_pct in 101..=254 is accepted on receive (signature authenticates the frame);
    # record raw value and clamp to 100 for display.
    triage = body[16:18]
    ext_len = body[18]

    has_pos = bool(flags & OPEN_FLAG_HAS_POSITION)
    has_gps = bool(flags & OPEN_FLAG_HAS_GPS_TIME)
    has_echo = bool(flags & OPEN_FLAG_HAS_CHALLENGE_ECHO)
    has_dh = bool(flags & OPEN_FLAG_HAS_DH_KEY)

    zero_inc = incident_id == b"\x00" * 8
    if kind == OPEN_KIND_TEXT:
        if has_pos or has_dh or not zero_inc:
            raise CryptoError("InvalidMetadata")
    elif kind == OPEN_KIND_URGENT:
        if has_dh or not zero_inc:
            raise CryptoError("InvalidMetadata")
    elif kind == OPEN_KIND_INTERROGATE:
        if not has_echo or has_dh or zero_inc:
            raise CryptoError("InvalidMetadata")
    elif kind == OPEN_KIND_DISTRESS_KEY:
        if not has_dh or zero_inc:
            raise CryptoError("InvalidMetadata")
    elif urgent:
        if zero_inc:
            raise CryptoError("InvalidMetadata")
    elif has_dh:
        raise CryptoError("InvalidMetadata")

    trailer_len = OPEN_PUB_LEN + OPEN_SIG_LEN + (OPEN_DH_KEY_LEN if has_dh else 0)
    if len(body) < OPEN_PREFIX_LEN + trailer_len:
        raise CryptoError("TruncatedFrame")
    content_end = len(body) - trailer_len

    pos = OPEN_PREFIX_LEN
    if content_end - pos < ext_len:
        raise CryptoError("TruncatedFrame")
    ext = body[pos : pos + ext_len]
    pos += ext_len

    position = None
    if has_pos:
        if content_end - pos < OPEN_POSITION_LEN:
            raise CryptoError("TruncatedFrame")
        # @nobody PR 1 ruling: a bad or `src == POS_SRC_NONE` position block costs the position
        # (`position = None`, never rendered as 0,0), NEVER the whole frame!
        try:
            cand = OpenPosition.decode(body[pos : pos + OPEN_POSITION_LEN])
            if cand.src != POS_SRC_NONE:
                position = cand
        except CryptoError:
            position = None
        pos += OPEN_POSITION_LEN

    gps_utc = None
    if has_gps:
        if content_end - pos < OPEN_GPS_UTC_LEN:
            raise CryptoError("TruncatedFrame")
        gps_utc = struct.unpack("<I", body[pos : pos + OPEN_GPS_UTC_LEN])[0]
        pos += OPEN_GPS_UTC_LEN

    challenge_echo = None
    if has_echo:
        if content_end - pos < OPEN_CHALLENGE_ECHO_LEN:
            raise CryptoError("TruncatedFrame")
        challenge_echo = struct.unpack("<I", body[pos : pos + OPEN_CHALLENGE_ECHO_LEN])[0]
        pos += OPEN_CHALLENGE_ECHO_LEN

    try:
        text = body[pos:content_end].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CryptoError("InvalidMetadata") from exc

    tpos = content_end
    open_x25519 = None
    if has_dh:
        open_x25519 = body[tpos : tpos + OPEN_DH_KEY_LEN]
        if is_low_order_x25519(open_x25519):
            raise CryptoError("WeakX25519Key")
        tpos += OPEN_DH_KEY_LEN

    open_pub = body[tpos : tpos + OPEN_PUB_LEN]
    sig = body[tpos + OPEN_PUB_LEN : tpos + OPEN_PUB_LEN + OPEN_SIG_LEN]

    if derive_open_src_id(open_pub) != hdr.src_id:
        raise CryptoError("NodeIdMismatch")

    pow_bits = open_pow_leading_zeros(open_pub)
    min_pow = OPEN_DISTRESS_POW_MIN_BITS if urgent else non_urgent_pow_floor
    if pow_bits < min_pow:
        raise CryptoError("InvalidSignature")

    sig_msg = DOMAIN_OPEN_SIG + immutable_header_slice(frame) + frame[HEADER_LEN : len(frame) - OPEN_SIG_LEN]
    verify_ed25519_strict(open_pub, sig_msg, sig)

    return VerifiedOpenFrame(
        header=hdr,
        open_ver=open_ver,
        kind=kind,
        flags=flags,
        incident_id=incident_id,
        secs_since_activation=secs_since_activation,
        batt_pct=batt_pct,
        triage=triage,
        ext=ext,
        position=position,
        gps_utc=gps_utc,
        challenge_echo=challenge_echo,
        text=text,
        open_x25519=open_x25519,
        open_pub=open_pub,
        sig=sig,
        pow_bits=pow_bits,
    )


class OpenRescueHandshake:
    """RFC-0003 §6.4 (`R-01`) post-SOS `open_x25519` Noise_IK rescue handshake.

    Matches `kestrel_core::noise::NoiseHandshake::new_open_rescue_{initiator,responder}` byte-for-byte.
    """

    def __init__(
        self,
        *,
        local_node_id: bytes,
        remote_node_id: bytes,
        incident_id: bytes,
        local_x_priv: bytes,
        local_x_pub: bytes,
        remote_x_pub: bytes,
        victim_open_ed_pub: bytes,
        victim_open_x_pub: bytes,
        initiator: bool,
        ephemeral_priv: bytes,
    ) -> None:
        if len(incident_id) != 8:
            raise CryptoError("InvalidMetadata")
        if is_low_order_x25519(victim_open_x_pub):
            raise CryptoError("WeakX25519Key")
        self.local_node_id = local_node_id
        self.remote_node_id = remote_node_id
        self.incident_id = incident_id
        self.local_x_priv = local_x_priv
        self.local_x_pub = local_x_pub
        self.remote_x_pub = remote_x_pub
        self.initiator = initiator
        self.e_priv = ephemeral_priv
        self.e_pub = (
            x25519.X25519PrivateKey.from_private_bytes(ephemeral_priv)
            .public_key()
            .public_bytes(Encoding.Raw, PublicFormat.Raw)
        )
        self.re_pub: bytes | None = None
        self.ss = _SymmetricState(b"Noise_IK_25519_ChaChaPoly_BLAKE2s")
        init_id = local_node_id if initiator else remote_node_id
        resp_id = remote_node_id if initiator else local_node_id
        prologue = DOMAIN_SOS_HS_PROLOGUE + init_id + resp_id + incident_id + victim_open_ed_pub
        assert len(prologue) == 72
        self.ss.mix_hash(prologue)
        self.ss.mix_hash(victim_open_x_pub)

    @classmethod
    def new_initiator(
        cls,
        local: NodeIdentity,
        victim_open_src_id: bytes,
        incident_id: bytes,
        victim_open_ed_pub: bytes,
        victim_open_x_pub: bytes,
        ephemeral_priv: bytes,
    ) -> OpenRescueHandshake:
        return cls(
            local_node_id=local.node_id,
            remote_node_id=victim_open_src_id,
            incident_id=incident_id,
            local_x_priv=local.x_priv,
            local_x_pub=local.x_pub,
            remote_x_pub=victim_open_x_pub,
            victim_open_ed_pub=victim_open_ed_pub,
            victim_open_x_pub=victim_open_x_pub,
            initiator=True,
            ephemeral_priv=ephemeral_priv,
        )

    @classmethod
    def new_responder(
        cls,
        victim_open: OpenIdentity,
        incident_id: bytes,
        remote_node_id: bytes,
        ephemeral_priv: bytes,
    ) -> OpenRescueHandshake:
        return cls(
            local_node_id=victim_open.open_src_id,
            remote_node_id=remote_node_id,
            incident_id=incident_id,
            local_x_priv=victim_open.open_x_priv,
            local_x_pub=victim_open.open_x25519,
            remote_x_pub=b"\x00" * 32,
            victim_open_ed_pub=victim_open.open_pub,
            victim_open_x_pub=victim_open.open_x25519,
            initiator=False,
            ephemeral_priv=ephemeral_priv,
        )

    def write_msg1_bound_raw(self, imm_hdr_20: bytes, payload: bytes) -> bytes:
        if not self.initiator or len(imm_hdr_20) != 20:
            raise CryptoError("InvalidState")
        self.ss.mix_hash(imm_hdr_20)
        out = bytearray()
        out.extend(self.e_pub)
        self.ss.mix_hash(self.e_pub)
        self.ss.mix_key(x25519_dh(self.e_priv, self.remote_x_pub))
        out.extend(self.ss.encrypt_and_hash(self.local_x_pub))
        self.ss.mix_key(x25519_dh(self.local_x_priv, self.remote_x_pub))
        out.extend(self.ss.encrypt_and_hash(payload))
        return bytes(out)

    def write_open_rescue_msg1_bound(self, local: NodeIdentity, imm_hdr_20: bytes) -> bytes:
        bind_msg = DOMAIN_SOS_BIND + local.x_pub + self.remote_node_id + self.incident_id
        assert len(bind_msg) == 67
        sig = local.sign(bind_msg)
        return self.write_msg1_bound_raw(imm_hdr_20, local.ed_pub + sig)

    def read_open_rescue_msg1_bound(self, imm_hdr_20: bytes, msg: bytes) -> tuple[bytes, bytes]:
        if self.initiator or len(imm_hdr_20) != 20 or len(msg) < 32 + 48 + 96 + 16:
            raise CryptoError("InvalidHandshakeMessage")
        re = msg[:32]
        if is_low_order_x25519(re):
            raise CryptoError("WeakX25519Key")
        cand = _SymmetricState(b"Noise_IK_25519_ChaChaPoly_BLAKE2s")
        cand.h = self.ss.h
        cand.ck = self.ss.ck
        cand.cs.k = self.ss.cs.k
        cand.cs.n = self.ss.cs.n

        cand.mix_hash(imm_hdr_20)
        cand.mix_hash(re)
        cand.mix_key(x25519_dh(self.local_x_priv, re))
        rs_dec = cand.decrypt_and_hash(msg[32:80])
        if len(rs_dec) != 32 or is_low_order_x25519(rs_dec):
            raise CryptoError("WeakX25519Key")
        cand.mix_key(x25519_dh(self.local_x_priv, rs_dec))
        payload = cand.decrypt_and_hash(msg[80:])
        if len(payload) != 96:
            raise CryptoError("TruncatedFrame")
        remote_ed_pub = payload[:32]
        sig_bytes = payload[32:96]
        if derive_node_id(remote_ed_pub) != self.remote_node_id:
            raise CryptoError("NodeIdMismatch")
        bind_msg = DOMAIN_SOS_BIND + rs_dec + self.local_node_id + self.incident_id
        verify_ed25519_strict(remote_ed_pub, bind_msg, sig_bytes)
        self.remote_x_pub = rs_dec
        self.re_pub = re
        self.ss = cand
        return remote_ed_pub, rs_dec

    def write_msg2_bound(self, imm_hdr_20: bytes, payload: bytes = b"") -> tuple[bytes, DmSession]:
        if self.initiator or self.re_pub is None or len(imm_hdr_20) != 20:
            raise CryptoError("InvalidState")
        self.ss.mix_hash(imm_hdr_20)
        out = bytearray()
        out.extend(self.e_pub)
        self.ss.mix_hash(self.e_pub)
        self.ss.mix_key(x25519_dh(self.e_priv, self.re_pub))
        self.ss.mix_key(x25519_dh(self.e_priv, self.remote_x_pub))
        out.extend(self.ss.encrypt_and_hash(payload))
        return bytes(out), self._split()

    def read_msg2_bound(self, imm_hdr_20: bytes, msg: bytes) -> tuple[bytes, DmSession]:
        if not self.initiator or len(imm_hdr_20) != 20 or len(msg) < 32 + 16:
            raise CryptoError("InvalidHandshakeMessage")
        re = msg[:32]
        if is_low_order_x25519(re):
            raise CryptoError("WeakX25519Key")
        self.ss.mix_hash(imm_hdr_20)
        self.re_pub = re
        self.ss.mix_hash(re)
        self.ss.mix_key(x25519_dh(self.e_priv, re))
        self.ss.mix_key(x25519_dh(self.local_x_priv, re))
        pt = self.ss.decrypt_and_hash(msg[32:])
        return pt, self._split()

    def _split(self) -> DmSession:
        ck_hs = self.ss.ck
        h = self.ss.h
        root_key = hkdf_expand(ck_hs, b"kestrel-v1-rk" + h, 32)
        ck_i2r = hkdf_expand(ck_hs, b"kestrel-v1-i2r" + h, 32)
        ck_r2i = hkdf_expand(ck_hs, b"kestrel-v1-r2i" + h, 32)
        ack_i2r = hkdf_expand(ck_hs, b"kestrel-v1-ack-i2r" + h, 32)
        ack_r2i = hkdf_expand(ck_hs, b"kestrel-v1-ack-r2i" + h, 32)
        sas_bytes = hkdf_expand(ck_hs, b"kestrel-v1-sas" + h, 4)
        sas_code = struct.unpack("<I", sas_bytes)[0] % 1_000_000
        return DmSession(
            local_node_id=self.local_node_id,
            remote_node_id=self.remote_node_id,
            is_initiator=self.initiator,
            root_key=root_key,
            ck_send=ck_i2r if self.initiator else ck_r2i,
            ck_recv=ck_r2i if self.initiator else ck_i2r,
            ack_key_send=ack_i2r if self.initiator else ack_r2i,
            ack_key_recv=ack_r2i if self.initiator else ack_i2r,
            sas_code=sas_code,
            handshake_hash=h,
            dh_priv=self.e_priv,
            dh_pub=self.e_pub,
            peer_dh_pub=self.re_pub or self.remote_x_pub,
        )
