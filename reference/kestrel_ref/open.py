# SPDX-License-Identifier: Apache-2.0 OR MIT
"""RFC-0001 SG-9, RFC-0002 §2.4, and RFC-0003 §6 Open/SOS class (`frame_type = 0x6`) reference."""

from __future__ import annotations

from dataclasses import dataclass
import struct
from typing import Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)

from .crypto import (
    CryptoError,
    blake2s_256,
    hkdf_expand,
    hkdf_extract,
    is_low_order_x25519,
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

# Canonical small-order Ed25519 points (order 1, 2, 4, 8) rejected by verify_strict.
_SMALL_ORDER_ED25519: frozenset[bytes] = frozenset(
    bytes.fromhex(h)
    for h in (
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    )
)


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
        if (not urgent and hop_start > OPEN_NON_URGENT_MAX_HOPS) or hop_start > LORA_MAX_HOPS:
            raise CryptoError("InvalidMetadata")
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
        body.extend(text.encode("utf-8"))
        if include_dh_key:
            body.extend(self.open_x25519)
        body.extend(self.open_pub)

        total = len(hdr) + len(body) + OPEN_SIG_LEN
        if total > max_mtu or total > LORA_MAX_FRAME_LEN:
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
    if batt_pct > 100 and batt_pct != 0xFF:
        raise CryptoError("InvalidMetadata")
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
        position = OpenPosition.decode(body[pos : pos + OPEN_POSITION_LEN])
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

    if open_pub in _SMALL_ORDER_ED25519:
        raise CryptoError("InvalidSignature")

    sig_msg = DOMAIN_OPEN_SIG + immutable_header_slice(frame) + frame[HEADER_LEN : len(frame) - OPEN_SIG_LEN]
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(open_pub).verify(sig, sig_msg)
    except (InvalidSignature, ValueError) as exc:
        raise CryptoError("InvalidSignature") from exc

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
