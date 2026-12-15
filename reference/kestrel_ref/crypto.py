# SPDX-License-Identifier: Apache-2.0 OR MIT
"""RFC-0003 cryptography: BLAKE2s, HKDF, X25519 (RFC 7748 §6.1), Ed25519,
self-certifying beacons, KeyStore, Noise_IK / IKpsk2 + ratchet, ACK_RECEIPT,
and Ed25519-Signed Sender-Key groups.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
from enum import Enum
import hashlib
import hmac
import struct
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from .cbor import cbor_decode, cbor_encode
from .wire import (
    AEAD_TAG_LEN,
    DIR_GROUP_OR_LINK,
    DIR_INIT_TO_RESP,
    DIR_RESP_TO_INIT,
    DOMAIN_ACK_RECEIPT,
    DOMAIN_DM_DATA,
    DOMAIN_GROUP_DATA,
    HEADER_LEN,
    LORA_MAX_FRAME_LEN,
    FrameHeader,
    FrameType,
    build_aad_group,
    build_aad_unicast,
    build_nonce,
    immutable_header_slice,
)

# Canonical RFC 7748 Curve25519 low-order u-coordinates (mod 2^255 - 19).
_LOW_ORDER_X25519_POINTS: frozenset[bytes] = frozenset(
    bytes.fromhex(h)
    for h in (
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "cd eb a3 65 92 22 0a 5e 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00".replace(" ", ""),
    )
)
_P25519 = (1 << 255) - 19
_LOW_ORDER_INTS: frozenset[int] = frozenset(
    int.from_bytes(p, "little") % _P25519
    for p in (
        bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000000"),
        bytes.fromhex("0100000000000000000000000000000000000000000000000000000000000000"),
        bytes.fromhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
        bytes.fromhex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
        bytes.fromhex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        bytes.fromhex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        bytes.fromhex("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    )
)

APP_PORT_TEXT = 0
APP_PORT_POSITION = 1
APP_PORT_TELEMETRY = 2
APP_PORT_SENDER_KEY_DIST = 3
APP_PORT_ADMIN = 4

MAX_SKIPPED_KEYS = 16
MAX_SKIP_ADVANCE = 32


class CryptoError(ValueError):
    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(message or code)
        self.code = code


class KeyStoreError(ValueError):
    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(message or code)
        self.code = code


def blake2s_256(data: bytes) -> bytes:
    return hashlib.blake2s(data, digest_size=32).digest()


def hmac_blake2s(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, lambda d=b"": hashlib.blake2s(d, digest_size=32)).digest()


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac_blake2s(salt, ikm)


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    if length <= 0 or length > 255 * 32:
        raise CryptoError("InvalidKdfLength")
    out = bytearray()
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac_blake2s(prk, t + info + bytes([counter]))
        out.extend(t)
        counter += 1
    return bytes(out[:length])


def noise_hkdf(chaining_key: bytes, ikm: bytes, num_outputs: int) -> tuple[bytes, ...]:
    temp_key = hmac_blake2s(chaining_key, ikm)
    o1 = hmac_blake2s(temp_key, b"\x01")
    o2 = hmac_blake2s(temp_key, o1 + b"\x02")
    if num_outputs == 2:
        return (o1, o2)
    o3 = hmac_blake2s(temp_key, o2 + b"\x03")
    return (o1, o2, o3)


def is_low_order_x25519(pub: bytes) -> bool:
    if len(pub) != 32:
        return True
    if pub in _LOW_ORDER_X25519_POINTS:
        return True
    # RFC 7748 §5: mask bit 255 before reducing mod p = 2^255 - 19.
    masked = bytearray(pub)
    masked[31] &= 0x7F
    u = int.from_bytes(masked, "little") % _P25519
    return u in _LOW_ORDER_INTS


def x25519_dh(priv_bytes: bytes, peer_pub_bytes: bytes) -> bytes:
    if len(priv_bytes) != 32 or is_low_order_x25519(peer_pub_bytes):
        raise CryptoError("WeakX25519Key")
    priv = x25519.X25519PrivateKey.from_private_bytes(priv_bytes)
    pub = x25519.X25519PublicKey.from_public_bytes(peer_pub_bytes)
    shared = priv.exchange(pub)
    # RFC 7748 §6.1: mandatory constant-time all-zero check.
    if hmac.compare_digest(shared, b"\x00" * 32):
        raise CryptoError("AllZeroSharedSecret")
    return shared


def derive_node_id(ed25519_pub: bytes) -> bytes:
    if len(ed25519_pub) != 32:
        raise CryptoError("InvalidPublicKey")
    nid = blake2s_256(b"kestrel-v1-nodeid" + ed25519_pub)[:8]
    if nid in (b"\x00" * 8, b"\xFF" * 8):
        raise CryptoError("DegenerateNodeId")
    return nid


def derive_group_tag(group_id: bytes) -> bytes:
    if len(group_id) != 32:
        raise CryptoError("InvalidGroupId")
    return blake2s_256(b"kestrel-v1-group-tag" + group_id)[:4]


@dataclass(frozen=True)
class NodeIdentity:
    """Independent Ed25519 (signing) and X25519 (DH) static identity keys."""

    ed_priv: bytes
    ed_pub: bytes
    x_priv: bytes
    x_pub: bytes
    node_id: bytes

    @classmethod
    def from_seeds(cls, ed_seed: bytes, x_seed: bytes) -> NodeIdentity:
        if len(ed_seed) != 32 or len(x_seed) != 32:
            raise CryptoError("InvalidSeedLength")
        if ed_seed == x_seed:
            raise CryptoError("KeyReuseForbidden")
        ed_k = ed25519.Ed25519PrivateKey.from_private_bytes(ed_seed)
        ed_pub = ed_k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        x_k = x25519.X25519PrivateKey.from_private_bytes(x_seed)
        x_pub = x_k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        if is_low_order_x25519(x_pub):
            raise CryptoError("WeakX25519Key")
        return cls(
            ed_priv=ed_seed,
            ed_pub=ed_pub,
            x_priv=x_seed,
            x_pub=x_pub,
            node_id=derive_node_id(ed_pub),
        )

    def sign(self, msg: bytes) -> bytes:
        k = ed25519.Ed25519PrivateKey.from_private_bytes(self.ed_priv)
        return k.sign(msg)

    def build_beacon(
        self,
        epoch: int,
        seq: int,
        meta: dict[int, Any],
        hop_start: int = 3,
        ok_to_bridge: bool = False,
    ) -> bytes:
        meta_cbor = cbor_encode(meta)
        hdr = FrameHeader(
            hop_limit=hop_start,
            transit_flags=0,
            next_hop=0,
            relay_id=0,
            frame_type=FrameType.BEACON_IDENTITY,
            hop_start=hop_start,
            want_ack=False,
            ok_to_bridge=ok_to_bridge,
            is_broadcast=True,
            qos_class=0,
            src_id=self.node_id,
            dst_tag=b"\xFF\xFF\xFF\xFF",
            epoch=epoch,
            seq=seq,
        ).encode()
        sig_input = b"kestrel-v1-beacon" + immutable_header_slice(hdr) + self.ed_pub + self.x_pub + meta_cbor
        sig = self.sign(sig_input)
        frame = hdr + self.ed_pub + self.x_pub + meta_cbor + sig
        if len(frame) > LORA_MAX_FRAME_LEN:
            raise CryptoError("FrameTooLarge")
        return frame


@dataclass(frozen=True)
class VerifiedBeacon:
    header: FrameHeader
    ed_pub: bytes
    x_pub: bytes
    meta: dict[int, Any]


def verify_beacon(frame: bytes) -> VerifiedBeacon:
    hdr = FrameHeader.decode(frame)
    if hdr.frame_type != FrameType.BEACON_IDENTITY:
        raise CryptoError("WrongFrameType")
    body = frame[HEADER_LEN:]
    if len(body) < 32 + 32 + 64:
        raise CryptoError("TruncatedBeacon")
    ed_pub = body[:32]
    x_pub = body[32:64]
    meta_cbor = body[64:-64]
    sig = body[-64:]

    # 1. Cryptographic NodeId binding
    if derive_node_id(ed_pub) != hdr.src_id:
        raise CryptoError("NodeIdMismatch")
    # 2. Low-order X25519 check
    if is_low_order_x25519(x_pub):
        raise CryptoError("WeakX25519Key")
    # 3. Ed25519 signature verification
    sig_input = b"kestrel-v1-beacon" + immutable_header_slice(frame) + ed_pub + x_pub + meta_cbor
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(ed_pub).verify(sig, sig_input)
    except InvalidSignature as exc:
        raise CryptoError("InvalidSignature") from exc
    # 4. Deterministic CBOR metadata validation
    meta = cbor_decode(meta_cbor) if meta_cbor else {}
    if not isinstance(meta, dict):
        raise CryptoError("InvalidMetadata")
    return VerifiedBeacon(header=hdr, ed_pub=ed_pub, x_pub=x_pub, meta=meta)


@dataclass
class PeerRecord:
    node_id: bytes
    ed_pub: bytes
    x_pub: bytes
    pinned: bool
    last_beacon_epoch: int = 0
    last_beacon_seq: int = 0


class KeyStore:
    """RFC-0003 §2.3 partitioned key store (non-evictable Pinned vs LRU Observed)."""

    def __init__(self, max_pinned: int = 32, max_observed: int = 64) -> None:
        self.max_pinned = max_pinned
        self.max_observed = max_observed
        self._pinned: dict[bytes, PeerRecord] = {}
        self._observed: OrderedDict[bytes, PeerRecord] = OrderedDict()

    def _check_duplicate_keys(self, node_id: bytes, ed_pub: bytes, x_pub: bytes) -> None:
        for rec in list(self._pinned.values()) + list(self._observed.values()):
            if rec.node_id != node_id and (rec.ed_pub == ed_pub or rec.x_pub == x_pub):
                raise KeyStoreError("DuplicatePublicKey")

    def pin_peer(self, node_id: bytes, ed_pub: bytes, x_pub: bytes) -> None:
        if derive_node_id(ed_pub) != node_id:
            raise KeyStoreError("NodeIdMismatch")
        if is_low_order_x25519(x_pub):
            raise KeyStoreError("WeakX25519Key")
        self._check_duplicate_keys(node_id, ed_pub, x_pub)
        if node_id in self._pinned:
            existing = self._pinned[node_id]
            if existing.ed_pub != ed_pub or existing.x_pub != x_pub:
                raise KeyStoreError("KeyConflict")
            return
        if len(self._pinned) >= self.max_pinned:
            raise KeyStoreError("PinnedStoreFull")
        self._observed.pop(node_id, None)
        self._pinned[node_id] = PeerRecord(node_id=node_id, ed_pub=ed_pub, x_pub=x_pub, pinned=True)

    def observe_beacon(self, beacon: VerifiedBeacon) -> PeerRecord:
        nid = beacon.header.src_id
        self._check_duplicate_keys(nid, beacon.ed_pub, beacon.x_pub)
        existing = self._pinned.get(nid) or self._observed.get(nid)
        if existing is not None:
            if existing.ed_pub != beacon.ed_pub or existing.x_pub != beacon.x_pub:
                raise KeyStoreError("KeyConflict")
            if (beacon.header.epoch, beacon.header.seq) <= (
                existing.last_beacon_epoch,
                existing.last_beacon_seq,
            ):
                raise KeyStoreError("StaleBeacon")
            existing.last_beacon_epoch = beacon.header.epoch
            existing.last_beacon_seq = beacon.header.seq
            if nid in self._observed:
                self._observed.move_to_end(nid)
            return existing

        if len(self._observed) >= self.max_observed:
            self._observed.popitem(last=False)  # Evict LRU observed only; Pinned untouched.
        rec = PeerRecord(
            node_id=nid,
            ed_pub=beacon.ed_pub,
            x_pub=beacon.x_pub,
            pinned=False,
            last_beacon_epoch=beacon.header.epoch,
            last_beacon_seq=beacon.header.seq,
        )
        self._observed[nid] = rec
        return rec

    def get(self, node_id: bytes) -> PeerRecord | None:
        return self._pinned.get(node_id) or self._observed.get(node_id)


# ---------- Noise_IK / Noise_IKpsk2 (Noise Rev. 34) --------------------------


class _CipherState:
    def __init__(self) -> None:
        self.k: bytes | None = None
        self.n: int = 0

    def initialize_key(self, key: bytes | None) -> None:
        self.k = key
        self.n = 0

    def has_key(self) -> bool:
        return self.k is not None

    def encrypt_with_ad(self, ad: bytes, plaintext: bytes) -> bytes:
        if self.k is None:
            return plaintext
        nonce = b"\x00\x00\x00\x00" + struct.pack("<Q", self.n)
        ct = ChaCha20Poly1305(self.k).encrypt(nonce, plaintext, ad)
        self.n += 1
        return ct

    def decrypt_with_ad(self, ad: bytes, ciphertext: bytes) -> bytes:
        if self.k is None:
            return ciphertext
        nonce = b"\x00\x00\x00\x00" + struct.pack("<Q", self.n)
        try:
            pt = ChaCha20Poly1305(self.k).decrypt(nonce, ciphertext, ad)
        except InvalidTag as exc:
            raise CryptoError("AuthFailed") from exc
        self.n += 1
        return pt


class _SymmetricState:
    def __init__(self, protocol_name: bytes) -> None:
        self.cs = _CipherState()
        if len(protocol_name) <= 32:
            self.h = protocol_name + b"\x00" * (32 - len(protocol_name))
        else:
            self.h = blake2s_256(protocol_name)
        self.ck = self.h

    def mix_key(self, ikm: bytes) -> None:
        self.ck, temp_k = noise_hkdf(self.ck, ikm, 2)
        self.cs.initialize_key(temp_k)

    def mix_hash(self, data: bytes) -> None:
        self.h = blake2s_256(self.h + data)

    def mix_key_and_hash(self, ikm: bytes) -> None:
        self.ck, temp_h, temp_k = noise_hkdf(self.ck, ikm, 3)
        self.mix_hash(temp_h)
        self.cs.initialize_key(temp_k)

    def encrypt_and_hash(self, plaintext: bytes) -> bytes:
        ct = self.cs.encrypt_with_ad(self.h, plaintext)
        self.mix_hash(ct)
        return ct

    def decrypt_and_hash(self, ciphertext: bytes) -> bytes:
        pt = self.cs.decrypt_with_ad(self.h, ciphertext)
        self.mix_hash(ciphertext)
        return pt


def build_dm_handshake_prologue(
    init_node_id: bytes, resp_node_id: bytes, init_ed_pub: bytes, resp_ed_pub: bytes
) -> bytes:
    return b"kestrel-v1-dm-hs" + init_node_id + resp_node_id + init_ed_pub + resp_ed_pub


class NoiseHandshake:
    """RFC-0003 §3.1 Noise_IK_25519_ChaChaPoly_BLAKE2s (+ optional IKpsk2)."""

    def __init__(
        self,
        local_id: NodeIdentity,
        remote_node_id: bytes,
        remote_ed_pub: bytes,
        remote_x_pub: bytes,
        initiator: bool,
        ephemeral_priv: bytes,
        psk: bytes | None = None,
    ) -> None:
        if is_low_order_x25519(remote_x_pub):
            raise CryptoError("WeakX25519Key")
        if psk is not None and len(psk) != 32:
            raise CryptoError("InvalidPskLength")
        self.local_id = local_id
        self.remote_node_id = remote_node_id
        self.remote_ed_pub = remote_ed_pub
        self.remote_x_pub = remote_x_pub
        self.initiator = initiator
        self.e_priv = ephemeral_priv
        self.e_pub = (
            x25519.X25519PrivateKey.from_private_bytes(ephemeral_priv)
            .public_key()
            .public_bytes(Encoding.Raw, PublicFormat.Raw)
        )
        self.re_pub: bytes | None = None
        self.psk = psk

        proto = (
            b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
            if psk is not None
            else b"Noise_IK_25519_ChaChaPoly_BLAKE2s"
        )
        self.ss = _SymmetricState(proto)
        if initiator:
            prologue = build_dm_handshake_prologue(
                local_id.node_id, remote_node_id, local_id.ed_pub, remote_ed_pub
            )
            self.ss.mix_hash(prologue)
            self.ss.mix_hash(remote_x_pub)  # pre-message <- s
        else:
            prologue = build_dm_handshake_prologue(
                remote_node_id, local_id.node_id, remote_ed_pub, local_id.ed_pub
            )
            self.ss.mix_hash(prologue)
            self.ss.mix_hash(local_id.x_pub)  # pre-message <- s

    def write_msg1(self, payload: bytes = b"") -> bytes:
        if not self.initiator:
            raise CryptoError("InvalidState")
        out = bytearray()
        # e
        out.extend(self.e_pub)
        self.ss.mix_hash(self.e_pub)
        if self.psk is not None:
            self.ss.mix_key(self.e_pub)
        # es
        self.ss.mix_key(x25519_dh(self.e_priv, self.remote_x_pub))
        # s
        out.extend(self.ss.encrypt_and_hash(self.local_id.x_pub))
        # ss
        self.ss.mix_key(x25519_dh(self.local_id.x_priv, self.remote_x_pub))
        # payload
        out.extend(self.ss.encrypt_and_hash(payload))
        return bytes(out)

    def read_msg1(self, msg: bytes) -> bytes:
        if self.initiator or len(msg) < 32 + 48 + 16:
            raise CryptoError("InvalidHandshakeMessage")
        re = msg[:32]
        if is_low_order_x25519(re):
            raise CryptoError("WeakX25519Key")
        self.re_pub = re
        self.ss.mix_hash(re)
        if self.psk is not None:
            self.ss.mix_key(re)
        # es
        self.ss.mix_key(x25519_dh(self.local_id.x_priv, re))
        # s
        rs_dec = self.ss.decrypt_and_hash(msg[32:80])
        if not hmac.compare_digest(rs_dec, self.remote_x_pub):
            raise CryptoError("StaticKeyMismatch")
        # ss
        self.ss.mix_key(x25519_dh(self.local_id.x_priv, rs_dec))
        # payload
        return self.ss.decrypt_and_hash(msg[80:])

    def write_msg2(self, payload: bytes = b"") -> tuple[bytes, DmSession]:
        if self.initiator or self.re_pub is None:
            raise CryptoError("InvalidState")
        out = bytearray()
        # e
        out.extend(self.e_pub)
        self.ss.mix_hash(self.e_pub)
        if self.psk is not None:
            self.ss.mix_key(self.e_pub)
        # ee
        self.ss.mix_key(x25519_dh(self.e_priv, self.re_pub))
        # se
        self.ss.mix_key(x25519_dh(self.e_priv, self.remote_x_pub))
        # psk2
        if self.psk is not None:
            self.ss.mix_key_and_hash(self.psk)
        # payload
        out.extend(self.ss.encrypt_and_hash(payload))
        return bytes(out), self._split()

    def read_msg2(self, msg: bytes) -> tuple[bytes, DmSession]:
        if not self.initiator or len(msg) < 32 + 16:
            raise CryptoError("InvalidHandshakeMessage")
        re = msg[:32]
        if is_low_order_x25519(re):
            raise CryptoError("WeakX25519Key")
        self.re_pub = re
        self.ss.mix_hash(re)
        if self.psk is not None:
            self.ss.mix_key(re)
        # ee
        self.ss.mix_key(x25519_dh(self.e_priv, re))
        # se
        self.ss.mix_key(x25519_dh(self.local_id.x_priv, re))
        # psk2
        if self.psk is not None:
            self.ss.mix_key_and_hash(self.psk)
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
            local_node_id=self.local_id.node_id,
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


@dataclass
class DmSession:
    """Forward-secret ratcheted DM session with separated ACK_RECEIPT keys."""

    local_node_id: bytes
    remote_node_id: bytes
    is_initiator: bool
    root_key: bytes
    ck_send: bytes
    ck_recv: bytes
    ack_key_send: bytes
    ack_key_recv: bytes
    sas_code: int
    handshake_hash: bytes
    dh_priv: bytes
    dh_pub: bytes
    peer_dh_pub: bytes
    dh_gen_send: int = 0
    dh_gen_recv: int = 0
    send_step: int = 0
    recv_step: int = 0
    skipped_keys: OrderedDict[tuple[int, int], bytes] = field(default_factory=OrderedDict)

    def _send_dir(self) -> int:
        return DIR_INIT_TO_RESP if self.is_initiator else DIR_RESP_TO_INIT

    def _recv_dir(self) -> int:
        return DIR_RESP_TO_INIT if self.is_initiator else DIR_INIT_TO_RESP

    @staticmethod
    def _step_chain(ck: bytes) -> tuple[bytes, bytes]:
        mk = hkdf_expand(ck, b"kestrel-v1-mk", 32)
        ck_next = hkdf_expand(ck, b"kestrel-v1-ck", 32)
        return ck_next, mk

    def dh_ratchet_send(self, new_dh_priv: bytes) -> bytes:
        """Advance local DH ratchet key for Post-Compromise Security."""
        if len(new_dh_priv) != 32:
            raise CryptoError("InvalidSeedLength")
        new_pub = (
            x25519.X25519PrivateKey.from_private_bytes(new_dh_priv)
            .public_key()
            .public_bytes(Encoding.Raw, PublicFormat.Raw)
        )
        dh_out = x25519_dh(new_dh_priv, self.peer_dh_pub)
        prk = hkdf_extract(self.root_key, dh_out)
        self.root_key = hkdf_expand(prk, b"kestrel-v1-dhrk", 32)
        self.ck_send = hkdf_expand(prk, b"kestrel-v1-dhck", 32)
        self.dh_priv = new_dh_priv
        self.dh_pub = new_pub
        self.dh_gen_send = (self.dh_gen_send + 1) & 0xFF
        self.send_step = 0
        return new_pub

    def _dh_ratchet_recv(self, peer_new_dh_pub: bytes, dh_gen: int) -> None:
        dh_out = x25519_dh(self.dh_priv, peer_new_dh_pub)
        prk = hkdf_extract(self.root_key, dh_out)
        self.root_key = hkdf_expand(prk, b"kestrel-v1-dhrk", 32)
        self.ck_recv = hkdf_expand(prk, b"kestrel-v1-dhck", 32)
        self.peer_dh_pub = peer_new_dh_pub
        self.dh_gen_recv = dh_gen
        self.recv_step = 0

    def encrypt_dm(
        self,
        epoch: int,
        seq: int,
        payload_cbor: bytes,
        hop_start: int = 3,
        want_ack: bool = True,
        ok_to_bridge: bool = False,
        new_dh_priv: bytes | None = None,
    ) -> bytes:
        if new_dh_priv is not None:
            new_pub = self.dh_ratchet_send(new_dh_priv)
            ratchet_hdr = struct.pack("<BBH", 0x01, self.dh_gen_send, self.send_step) + new_pub
        else:
            ratchet_hdr = struct.pack("<BBH", 0x00, self.dh_gen_send, self.send_step)

        self.ck_send, mk = self._step_chain(self.ck_send)
        self.send_step += 1

        hdr = FrameHeader(
            hop_limit=hop_start,
            transit_flags=0,
            next_hop=0,
            relay_id=0,
            frame_type=FrameType.DM_DATA,
            hop_start=hop_start,
            want_ack=want_ack,
            ok_to_bridge=ok_to_bridge,
            is_broadcast=False,
            qos_class=2,
            src_id=self.local_node_id,
            dst_tag=self.remote_node_id[:4],
            epoch=epoch,
            seq=seq,
        ).encode()

        nonce = build_nonce(DOMAIN_DM_DATA, self._send_dir(), epoch, seq)
        aad = build_aad_unicast(hdr, self.remote_node_id, ratchet_hdr)
        ct = ChaCha20Poly1305(mk).encrypt(nonce, payload_cbor, aad)
        frame = hdr + ratchet_hdr + ct
        if len(frame) > LORA_MAX_FRAME_LEN:
            raise CryptoError("FrameTooLarge")
        return frame

    def decrypt_dm(self, frame: bytes) -> tuple[FrameHeader, bytes]:
        hdr = FrameHeader.decode(frame)
        if hdr.frame_type != FrameType.DM_DATA:
            raise CryptoError("WrongFrameType")
        if hdr.src_id != self.remote_node_id or hdr.dst_tag != self.local_node_id[:4]:
            raise CryptoError("AddressMismatch")

        body = frame[HEADER_LEN:]
        if len(body) < 4 + AEAD_TAG_LEN + 1:
            raise CryptoError("TruncatedFrame")
        r_flags, dh_gen, msg_step = struct.unpack("<BBH", body[:4])
        has_dh = bool(r_flags & 0x01)
        if (r_flags & ~0x01) != 0:
            raise CryptoError("InvalidRatchetHeader")

        if has_dh:
            if len(body) < 36 + AEAD_TAG_LEN + 1:
                raise CryptoError("TruncatedFrame")
            ratchet_hdr = body[:36]
            peer_new_pub = body[4:36]
            ct = body[36:]
        else:
            ratchet_hdr = body[:4]
            peer_new_pub = None
            ct = body[4:]

        nonce = build_nonce(DOMAIN_DM_DATA, self._recv_dir(), hdr.epoch, hdr.seq)
        aad = build_aad_unicast(frame, self.local_node_id, ratchet_hdr)

        # Check skipped-key cache first (out-of-order delivery)
        cache_key = (dh_gen, msg_step)
        if cache_key in self.skipped_keys:
            mk = self.skipped_keys[cache_key]
            try:
                pt = ChaCha20Poly1305(mk).decrypt(nonce, ct, aad)
            except InvalidTag as exc:
                raise CryptoError("AuthFailed") from exc
            del self.skipped_keys[cache_key]
            return hdr, pt

        # Work on candidate copies so failed authentication never mutates session state!
        cand_root = self.root_key
        cand_ck = self.ck_recv
        cand_peer_pub = self.peer_dh_pub
        cand_dh_gen = self.dh_gen_recv
        cand_recv_step = self.recv_step

        if has_dh and dh_gen != self.dh_gen_recv:
            assert peer_new_pub is not None
            dh_out = x25519_dh(self.dh_priv, peer_new_pub)
            prk = hkdf_extract(cand_root, dh_out)
            cand_root = hkdf_expand(prk, b"kestrel-v1-dhrk", 32)
            cand_ck = hkdf_expand(prk, b"kestrel-v1-dhck", 32)
            cand_peer_pub = peer_new_pub
            cand_dh_gen = dh_gen
            cand_recv_step = 0
        elif dh_gen != self.dh_gen_recv:
            raise CryptoError("UnknownDhGeneration")

        if msg_step < cand_recv_step:
            raise CryptoError("ReplayOrMissingSkippedKey")
        skip = msg_step - cand_recv_step
        if skip > MAX_SKIP_ADVANCE:
            raise CryptoError("SkipLimitExceeded")

        new_skipped: list[tuple[tuple[int, int], bytes]] = []
        for step in range(cand_recv_step, msg_step):
            cand_ck, skipped_mk = self._step_chain(cand_ck)
            new_skipped.append(((cand_dh_gen, step), skipped_mk))
        cand_ck, mk = self._step_chain(cand_ck)

        try:
            pt = ChaCha20Poly1305(mk).decrypt(nonce, ct, aad)
        except InvalidTag as exc:
            raise CryptoError("AuthFailed") from exc

        # Commit state ONLY after Poly1305 succeeds.
        self.root_key = cand_root
        self.ck_recv = cand_ck
        self.peer_dh_pub = cand_peer_pub
        self.dh_gen_recv = cand_dh_gen
        self.recv_step = msg_step + 1
        for k, v in new_skipped:
            self.skipped_keys[k] = v
            while len(self.skipped_keys) > MAX_SKIPPED_KEYS:
                self.skipped_keys.popitem(last=False)
        return hdr, pt

    def build_ack_receipt(
        self,
        epoch: int,
        seq: int,
        acked_epoch: int,
        acked_seq: int,
        status_code: int,
        hops_observed: int,
        ack_hop_budget: int,
        sack_bitmap: int = 0,
    ) -> bytes:
        ack_pt = struct.pack(
            "<HIBBH", acked_epoch, acked_seq, status_code, hops_observed, sack_bitmap
        )
        hdr = FrameHeader(
            hop_limit=ack_hop_budget,
            transit_flags=0,
            next_hop=0,
            relay_id=0,
            frame_type=FrameType.ACK_RECEIPT,
            hop_start=ack_hop_budget,
            want_ack=False,
            ok_to_bridge=False,
            is_broadcast=False,
            qos_class=3,
            src_id=self.local_node_id,
            dst_tag=self.remote_node_id[:4],
            epoch=epoch,
            seq=seq,
        ).encode()
        nonce = build_nonce(DOMAIN_ACK_RECEIPT, self._send_dir(), epoch, seq)
        aad = build_aad_unicast(hdr, self.remote_node_id)
        ct = ChaCha20Poly1305(self.ack_key_send).encrypt(nonce, ack_pt, aad)
        return hdr + ct

    def verify_ack_receipt(self, frame: bytes) -> tuple[FrameHeader, int, int, int, int, int]:
        hdr = FrameHeader.decode(frame)
        if hdr.frame_type != FrameType.ACK_RECEIPT:
            raise CryptoError("WrongFrameType")
        if hdr.src_id != self.remote_node_id or hdr.dst_tag != self.local_node_id[:4]:
            raise CryptoError("AddressMismatch")
        nonce = build_nonce(DOMAIN_ACK_RECEIPT, self._recv_dir(), hdr.epoch, hdr.seq)
        aad = build_aad_unicast(frame, self.local_node_id)
        try:
            pt = ChaCha20Poly1305(self.ack_key_recv).decrypt(nonce, frame[HEADER_LEN:], aad)
        except InvalidTag as exc:
            raise CryptoError("AuthFailed") from exc
        if len(pt) != 10:
            raise CryptoError("InvalidAckPayload")
        acked_epoch, acked_seq, status_code, hops_obs, sack_bitmap = struct.unpack("<HIBBH", pt)
        return hdr, acked_epoch, acked_seq, status_code, hops_obs, sack_bitmap


# ---------- Authenticated Group Channels (RFC-0003 §5) -----------------------


class GroupMode(Enum):
    SIGNED_SENDER_KEYS = "mode_a_signed_sender_keys"
    SYMMETRIC_GROUP = "mode_b_symmetric_group"


class GroupChannel:
    """RFC-0003 §5 Group Channel supporting Mode A (Signed Sender Keys) and Mode B."""

    def __init__(self, group_id: bytes, mode: GroupMode, group_secret: bytes | None = None) -> None:
        if len(group_id) != 32:
            raise CryptoError("InvalidGroupId")
        if mode == GroupMode.SYMMETRIC_GROUP and (group_secret is None or len(group_secret) != 32):
            raise CryptoError("HighEntropyGroupSecretRequired")
        self.group_id = group_id
        self.group_tag = derive_group_tag(group_id)
        self.mode = mode
        self.group_secret = group_secret
        self._sender_chains: dict[bytes, bytes] = {}

    def set_sender_chain(self, sender_node_id: bytes, chain_key: bytes) -> None:
        if len(sender_node_id) != 8 or len(chain_key) != 32:
            raise CryptoError("InvalidSenderChain")
        self._sender_chains[sender_node_id] = chain_key

    def encrypt_group(
        self,
        sender: NodeIdentity,
        epoch: int,
        seq: int,
        payload_map: dict[int, Any],
        hop_start: int = 3,
        ok_to_bridge: bool = False,
    ) -> bytes:
        port = payload_map.get(0)
        if port in (APP_PORT_ADMIN, APP_PORT_SENDER_KEY_DIST):
            raise CryptoError("DmOnlyPortForbiddenInGroup")
        plaintext = cbor_encode(payload_map)

        hdr = FrameHeader(
            hop_limit=hop_start,
            transit_flags=0,
            next_hop=0,
            relay_id=0,
            frame_type=FrameType.GROUP_DATA,
            hop_start=hop_start,
            want_ack=False,
            ok_to_bridge=ok_to_bridge,
            is_broadcast=True,
            qos_class=1,
            src_id=sender.node_id,
            dst_tag=self.group_tag,
            epoch=epoch,
            seq=seq,
        ).encode()

        nonce = build_nonce(DOMAIN_GROUP_DATA, DIR_GROUP_OR_LINK, epoch, seq)
        aad = build_aad_group(hdr, self.group_id)

        if self.mode == GroupMode.SIGNED_SENDER_KEYS:
            ck = self._sender_chains.get(sender.node_id)
            if ck is None:
                raise CryptoError("MissingSenderChain")
            mk = hkdf_expand(ck, b"kestrel-v1-grp-mk" + struct.pack("<HI", epoch, seq), 32)
            self._sender_chains[sender.node_id] = hkdf_expand(ck, b"kestrel-v1-grp-ck", 32)
            ct = ChaCha20Poly1305(mk).encrypt(nonce, plaintext, aad)
            sig_msg = b"kestrel-v1-grp-sig" + immutable_header_slice(hdr) + self.group_id + ct
            sig = sender.sign(sig_msg)
            frame = hdr + ct + sig
        else:
            assert self.group_secret is not None
            k_sender = hkdf_expand(
                self.group_secret, b"kestrel-v1-symgrp" + self.group_id + sender.node_id, 32
            )
            ct = ChaCha20Poly1305(k_sender).encrypt(nonce, plaintext, aad)
            frame = hdr + ct

        if len(frame) > LORA_MAX_FRAME_LEN:
            raise CryptoError("FrameTooLarge")
        return frame

    def decrypt_group(
        self, frame: bytes, keystore: KeyStore
    ) -> tuple[FrameHeader, dict[int, Any], bool]:
        """Returns (header, decoded_cbor_map, individually_signed)."""
        hdr = FrameHeader.decode(frame)
        if hdr.frame_type != FrameType.GROUP_DATA or hdr.dst_tag != self.group_tag:
            raise CryptoError("GroupMismatch")

        nonce = build_nonce(DOMAIN_GROUP_DATA, DIR_GROUP_OR_LINK, hdr.epoch, hdr.seq)
        aad = build_aad_group(frame, self.group_id)
        body = frame[HEADER_LEN:]

        if self.mode == GroupMode.SIGNED_SENDER_KEYS:
            if len(body) < AEAD_TAG_LEN + 64 + 1:
                raise CryptoError("TruncatedFrame")
            ct = body[:-64]
            sig = body[-64:]
            peer = keystore.get(hdr.src_id)
            if peer is None:
                raise CryptoError("UnknownSenderIdentity")
            # Mandate valid Ed25519 signature by claimed src_id (blocks A3 intra-group spoofing).
            sig_msg = b"kestrel-v1-grp-sig" + immutable_header_slice(frame) + self.group_id + ct
            try:
                ed25519.Ed25519PublicKey.from_public_bytes(peer.ed_pub).verify(sig, sig_msg)
            except InvalidSignature as exc:
                raise CryptoError("InvalidSignature") from exc

            ck = self._sender_chains.get(hdr.src_id)
            if ck is None:
                raise CryptoError("MissingSenderChain")
            mk = hkdf_expand(ck, b"kestrel-v1-grp-mk" + struct.pack("<HI", hdr.epoch, hdr.seq), 32)
            try:
                pt = ChaCha20Poly1305(mk).decrypt(nonce, ct, aad)
            except InvalidTag as exc:
                raise CryptoError("AuthFailed") from exc
            self._sender_chains[hdr.src_id] = hkdf_expand(ck, b"kestrel-v1-grp-ck", 32)
            individually_signed = True
        else:
            assert self.group_secret is not None
            k_sender = hkdf_expand(
                self.group_secret, b"kestrel-v1-symgrp" + self.group_id + hdr.src_id, 32
            )
            try:
                pt = ChaCha20Poly1305(k_sender).decrypt(nonce, body, aad)
            except InvalidTag as exc:
                raise CryptoError("AuthFailed") from exc
            individually_signed = False

        decoded = cbor_decode(pt)
        if not isinstance(decoded, dict):
            raise CryptoError("InvalidPayload")
        if decoded.get(0) in (APP_PORT_ADMIN, APP_PORT_SENDER_KEY_DIST):
            raise CryptoError("DmOnlyPortForbiddenInGroup")
        return hdr, decoded, individually_signed
