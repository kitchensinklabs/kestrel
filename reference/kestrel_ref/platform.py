# SPDX-License-Identifier: Apache-2.0 OR MIT
"""RFC-0005 Python reference: KENC v1 storage, Ed25519 signed OTA, and Noise_XX companion."""

from __future__ import annotations

from dataclasses import dataclass
import hmac
import struct

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .cbor import cbor_decode, cbor_encode
from .crypto import (
    CryptoError,
    NodeIdentity,
    _CipherState,
    _SymmetricState,
    blake2s_256,
    hkdf_expand,
    is_low_order_x25519,
    noise_hkdf,
    x25519_dh,
)

KENC_MAGIC = b"KENC"
KENC_VERSION = 1
OTA_SIGN_DOMAIN = b"kestrel-v1-ota-manifest"
COMPANION_PROLOGUE = b"kestrel-v1-companion-xx"
COMPANION_V2_PROLOGUE = b"kestrel-v2-companion-xx"
COMPANION_V2_COMMIT_LABEL = b"kestrel-v2-sas-commit"
COMPANION_V2_SAS_LABEL = b"kestrel-v2-companion-sas"


def _validate_filename(name: str) -> bytes:
    raw = name.encode("utf-8")
    if not raw or len(raw) > 64 or raw.startswith(b"/") or b"\x00" in raw or ".." in name or b"\\" in raw:
        raise CryptoError("InvalidMetadata")
    return raw


def kenc_seal(dek: bytes, canonical_filename: str, nonce: bytes, plaintext: bytes) -> bytes:
    if len(dek) != 32 or len(nonce) != 12:
        raise CryptoError("InvalidKeyLength")
    fname = _validate_filename(canonical_filename)
    file_key = hkdf_expand(dek, b"kestrel-v1-file" + fname, 32)
    aad = b"kestrel-v1-kenc" + struct.pack("<H", KENC_VERSION) + fname
    ct = ChaCha20Poly1305(file_key).encrypt(nonce, plaintext, aad)
    return KENC_MAGIC + struct.pack("<H", KENC_VERSION) + nonce + ct


def kenc_open(dek: bytes, canonical_filename: str, envelope: bytes) -> bytes:
    if len(dek) != 32:
        raise CryptoError("InvalidKeyLength")
    fname = _validate_filename(canonical_filename)
    if len(envelope) < 34:
        raise CryptoError("TruncatedFrame")
    if envelope[:4] != KENC_MAGIC:
        raise CryptoError("InvalidMetadata")
    ver = struct.unpack("<H", envelope[4:6])[0]
    if ver != KENC_VERSION:
        raise CryptoError("InvalidMetadata")
    nonce = envelope[6:18]
    ct = envelope[18:]
    file_key = hkdf_expand(dek, b"kestrel-v1-file" + fname, 32)
    aad = b"kestrel-v1-kenc" + struct.pack("<H", ver) + fname
    try:
        return ChaCha20Poly1305(file_key).decrypt(nonce, ct, aad)
    except InvalidTag as exc:
        raise CryptoError("AuthFailed") from exc


def build_signed_ota_manifest(
    signer: NodeIdentity,
    target_board_id: int,
    firmware_version: str,
    security_version: int,
    image: bytes,
) -> bytes:
    manifest_cbor = cbor_encode(
        {
            0: target_board_id,
            1: firmware_version,
            2: security_version,
            3: len(image),
            4: blake2s_256(image),
        }
    )
    sig = signer.sign(OTA_SIGN_DOMAIN + manifest_cbor)
    return manifest_cbor + sig


def verify_signed_ota(
    signed_envelope: bytes,
    trusted_pubkeys: list[bytes],
    local_board_id: int,
    current_security_version: int,
    image: bytes,
) -> dict:
    if not trusted_pubkeys or len(signed_envelope) <= 64:
        raise CryptoError("InvalidSignature")
    manifest_cbor = signed_envelope[:-64]
    sig = signed_envelope[-64:]
    msg = OTA_SIGN_DOMAIN + manifest_cbor
    sig_ok = False
    for pk in trusted_pubkeys:
        try:
            ed25519.Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg)
            sig_ok = True
            break
        except InvalidSignature:
            continue
    if not sig_ok:
        raise CryptoError("InvalidSignature")

    m = cbor_decode(manifest_cbor)
    if not isinstance(m, dict) or set(m.keys()) != {0, 1, 2, 3, 4}:
        raise CryptoError("InvalidMetadata")
    if m[0] != local_board_id:
        raise CryptoError("AddressMismatch")
    if m[2] < current_security_version:
        raise CryptoError("ReplayOrMissingSkippedKey")
    if len(image) != m[3]:
        raise CryptoError("TruncatedFrame")
    if not hmac.compare_digest(blake2s_256(image), m[4]):
        raise CryptoError("AuthFailed")
    return m


@dataclass
class CompanionSession:
    remote_static_pub: bytes
    handshake_hash: bytes
    sas_code: int
    send_cs: _CipherState
    recv_cs: _CipherState

    def encrypt_message(self, pt: bytes) -> bytes:
        return self.send_cs.encrypt_with_ad(b"", pt)

    def decrypt_message(self, ct: bytes) -> bytes:
        return self.recv_cs.decrypt_with_ad(b"", ct)


class CompanionHandshake:
    """RFC-0005 §2 Noise_XX_25519_ChaChaPoly_BLAKE2s companion handshake."""

    def __init__(self, s_priv: bytes, e_priv: bytes, initiator: bool) -> None:
        self.s_priv = s_priv
        self.s_pub = (
            x25519.X25519PrivateKey.from_private_bytes(s_priv)
            .public_key()
            .public_bytes(Encoding.Raw, PublicFormat.Raw)
        )
        self.e_priv = e_priv
        self.e_pub = (
            x25519.X25519PrivateKey.from_private_bytes(e_priv)
            .public_key()
            .public_bytes(Encoding.Raw, PublicFormat.Raw)
        )
        self.rs_pub: bytes | None = None
        self.re_pub: bytes | None = None
        self.initiator = initiator
        self.ss = _SymmetricState(b"Noise_XX_25519_ChaChaPoly_BLAKE2s")
        self.ss.mix_hash(COMPANION_PROLOGUE)

    def write_msg1(self, payload: bytes = b"") -> bytes:
        self.ss.mix_hash(self.e_pub)
        return self.e_pub + self.ss.encrypt_and_hash(payload)

    def read_msg1(self, msg: bytes) -> bytes:
        re = msg[:32]
        if is_low_order_x25519(re):
            raise CryptoError("WeakX25519Key")
        self.re_pub = re
        self.ss.mix_hash(re)
        return self.ss.decrypt_and_hash(msg[32:])

    def write_msg2(self, payload: bytes = b"") -> bytes:
        assert self.re_pub is not None
        out = bytearray(self.e_pub)
        self.ss.mix_hash(self.e_pub)
        self.ss.mix_key(x25519_dh(self.e_priv, self.re_pub))
        out.extend(self.ss.encrypt_and_hash(self.s_pub))
        self.ss.mix_key(x25519_dh(self.s_priv, self.re_pub))
        out.extend(self.ss.encrypt_and_hash(payload))
        return bytes(out)

    def read_msg2(self, msg: bytes) -> bytes:
        re = msg[:32]
        if is_low_order_x25519(re):
            raise CryptoError("WeakX25519Key")
        self.re_pub = re
        self.ss.mix_hash(re)
        self.ss.mix_key(x25519_dh(self.e_priv, re))
        rs = self.ss.decrypt_and_hash(msg[32:80])
        if is_low_order_x25519(rs):
            raise CryptoError("WeakX25519Key")
        self.rs_pub = rs
        self.ss.mix_key(x25519_dh(self.e_priv, rs))
        return self.ss.decrypt_and_hash(msg[80:])

    def write_msg3(self, payload: bytes = b"") -> tuple[bytes, CompanionSession]:
        assert self.re_pub is not None
        out = bytearray()
        out.extend(self.ss.encrypt_and_hash(self.s_pub))
        self.ss.mix_key(x25519_dh(self.s_priv, self.re_pub))
        out.extend(self.ss.encrypt_and_hash(payload))
        return bytes(out), self._split()

    def read_msg3(self, msg: bytes) -> tuple[bytes, CompanionSession]:
        assert self.re_pub is not None
        rs = self.ss.decrypt_and_hash(msg[:48])
        if is_low_order_x25519(rs):
            raise CryptoError("WeakX25519Key")
        self.rs_pub = rs
        self.ss.mix_key(x25519_dh(self.e_priv, rs))
        pt = self.ss.decrypt_and_hash(msg[48:])
        return pt, self._split()

    def _split(self) -> CompanionSession:
        assert self.rs_pub is not None
        k_i2r, k_r2i = noise_hkdf(self.ss.ck, b"", 2)
        sas_bytes = hkdf_expand(self.ss.ck, b"kestrel-v1-companion-sas" + self.ss.h, 4)
        sas_code = struct.unpack("<I", sas_bytes)[0] % 1_000_000
        send_cs = _CipherState()
        recv_cs = _CipherState()
        send_cs.initialize_key(k_i2r if self.initiator else k_r2i)
        recv_cs.initialize_key(k_r2i if self.initiator else k_i2r)
        return CompanionSession(
            remote_static_pub=self.rs_pub,
            handshake_hash=self.ss.h,
            sas_code=sas_code,
            send_cs=send_cs,
            recv_cs=recv_cs,
        )


class CompanionPendingReveal:
    """Opaque initiator handle returned by `CompanionHandshakeV2.write_msg3` (`RFC-0005 §2.2`).

    Exposes NO `sas_code` and NO transport cipher until `verify_reveal(nonce_r)` passes.
    """

    def __init__(
        self,
        rs_pub: bytes,
        ck: bytes,
        h: bytes,
        h_commit: bytes,
        commit_r: bytes,
        nonce_c: bytes,
        k_i2r: bytes,
        k_r2i: bytes,
    ) -> None:
        self._rs_pub = rs_pub
        self._ck = ck
        self._h = h
        self._h_commit = h_commit
        self._commit_r = commit_r
        self._nonce_c = nonce_c
        self._k_i2r = k_i2r
        self._k_r2i = k_r2i
        self._consumed = False

    def verify_reveal(self, nonce_r: bytes) -> CompanionSession:
        if self._consumed:
            raise CryptoError("InvalidCommitment")
        self._consumed = True
        if len(nonce_r) != 16:
            raise CryptoError("InvalidCommitment")
        expected = blake2s_256(COMPANION_V2_COMMIT_LABEL + self._h_commit + nonce_r)
        if not hmac.compare_digest(expected, self._commit_r):
            raise CryptoError("InvalidCommitment")
        sas_bytes = hkdf_expand(
            self._ck,
            COMPANION_V2_SAS_LABEL + self._h + nonce_r + self._nonce_c,
            4,
        )
        sas_code = struct.unpack("<I", sas_bytes)[0] % 1_000_000
        send_cs = _CipherState()
        recv_cs = _CipherState()
        send_cs.initialize_key(self._k_i2r)
        recv_cs.initialize_key(self._k_r2i)
        return CompanionSession(
            remote_static_pub=self._rs_pub,
            handshake_hash=self._h,
            sas_code=sas_code,
            send_cs=send_cs,
            recv_cs=recv_cs,
        )


class CompanionHandshakeV2:
    """RFC-0005 §2.2 Noise_XX v2 commit-reveal companion handshake."""

    def __init__(self, s_priv: bytes, e_priv: bytes, nonce: bytes, initiator: bool) -> None:
        if len(nonce) != 16:
            raise CryptoError("InvalidKeyLength")
        self.s_priv = s_priv
        self.s_pub = (
            x25519.X25519PrivateKey.from_private_bytes(s_priv)
            .public_key()
            .public_bytes(Encoding.Raw, PublicFormat.Raw)
        )
        self.e_priv = e_priv
        self.e_pub = (
            x25519.X25519PrivateKey.from_private_bytes(e_priv)
            .public_key()
            .public_bytes(Encoding.Raw, PublicFormat.Raw)
        )
        self.nonce = nonce
        self.rs_pub: bytes | None = None
        self.re_pub: bytes | None = None
        self.h_commit: bytes | None = None
        self.commit_r: bytes | None = None
        self.initiator = initiator
        self.ss = _SymmetricState(b"Noise_XX_25519_ChaChaPoly_BLAKE2s")
        self.ss.mix_hash(COMPANION_V2_PROLOGUE)

    def write_msg1(self) -> bytes:
        assert self.initiator
        self.ss.mix_hash(self.e_pub)
        return self.e_pub + self.ss.encrypt_and_hash(b"")

    def read_msg1(self, msg: bytes) -> None:
        assert not self.initiator
        if len(msg) != 32:
            raise CryptoError("TruncatedFrame")
        re = msg[:32]
        if is_low_order_x25519(re):
            raise CryptoError("WeakX25519Key")
        self.re_pub = re
        self.ss.mix_hash(re)
        self.ss.decrypt_and_hash(b"")

    def write_msg2(self) -> bytes:
        assert not self.initiator and self.re_pub is not None
        out = bytearray(self.e_pub)
        self.ss.mix_hash(self.e_pub)
        self.ss.mix_key(x25519_dh(self.e_priv, self.re_pub))
        out.extend(self.ss.encrypt_and_hash(self.s_pub))
        self.ss.mix_key(x25519_dh(self.s_priv, self.re_pub))
        self.h_commit = self.ss.h
        self.commit_r = blake2s_256(COMPANION_V2_COMMIT_LABEL + self.h_commit + self.nonce)
        out.extend(self.ss.encrypt_and_hash(self.commit_r))
        return bytes(out)

    def read_msg2(self, msg: bytes) -> None:
        assert self.initiator
        if len(msg) != 128:
            raise CryptoError("TruncatedFrame")
        re = msg[:32]
        if is_low_order_x25519(re):
            raise CryptoError("WeakX25519Key")
        self.re_pub = re
        self.ss.mix_hash(re)
        self.ss.mix_key(x25519_dh(self.e_priv, re))
        rs = self.ss.decrypt_and_hash(msg[32:80])
        if is_low_order_x25519(rs):
            raise CryptoError("WeakX25519Key")
        self.rs_pub = rs
        self.ss.mix_key(x25519_dh(self.e_priv, rs))
        self.h_commit = self.ss.h
        self.commit_r = self.ss.decrypt_and_hash(msg[80:])
        if len(self.commit_r) != 32:
            raise CryptoError("InvalidMetadata")

    def write_msg3(self) -> tuple[bytes, CompanionPendingReveal]:
        assert self.initiator and self.re_pub is not None and self.rs_pub is not None
        assert self.h_commit is not None and self.commit_r is not None
        out = bytearray()
        out.extend(self.ss.encrypt_and_hash(self.s_pub))
        self.ss.mix_key(x25519_dh(self.s_priv, self.re_pub))
        out.extend(self.ss.encrypt_and_hash(self.nonce))
        k_i2r, k_r2i = noise_hkdf(self.ss.ck, b"", 2)
        pending = CompanionPendingReveal(
            rs_pub=self.rs_pub,
            ck=self.ss.ck,
            h=self.ss.h,
            h_commit=self.h_commit,
            commit_r=self.commit_r,
            nonce_c=self.nonce,
            k_i2r=k_i2r,
            k_r2i=k_r2i,
        )
        return bytes(out), pending

    def read_msg3(self, msg: bytes) -> tuple[CompanionSession, bytes]:
        assert not self.initiator and self.re_pub is not None
        if len(msg) != 80:
            raise CryptoError("TruncatedFrame")
        rs = self.ss.decrypt_and_hash(msg[:48])
        if is_low_order_x25519(rs):
            raise CryptoError("WeakX25519Key")
        self.rs_pub = rs
        self.ss.mix_key(x25519_dh(self.e_priv, rs))
        nonce_c = self.ss.decrypt_and_hash(msg[48:])
        if len(nonce_c) != 16:
            raise CryptoError("InvalidMetadata")
        k_i2r, k_r2i = noise_hkdf(self.ss.ck, b"", 2)
        sas_bytes = hkdf_expand(
            self.ss.ck,
            COMPANION_V2_SAS_LABEL + self.ss.h + self.nonce + nonce_c,
            4,
        )
        sas_code = struct.unpack("<I", sas_bytes)[0] % 1_000_000
        send_cs = _CipherState()
        recv_cs = _CipherState()
        send_cs.initialize_key(k_r2i)
        recv_cs.initialize_key(k_i2r)
        sess = CompanionSession(
            remote_static_pub=self.rs_pub,
            handshake_hash=self.ss.h,
            sas_code=sas_code,
            send_cs=send_cs,
            recv_cs=recv_cs,
        )
        return sess, self.nonce
