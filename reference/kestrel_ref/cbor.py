# SPDX-License-Identifier: Apache-2.0 OR MIT
"""RFC 8949 §4.2 strict Deterministic CBOR encoder and decoder for Kestrel v1."""

from __future__ import annotations

import struct
from typing import Any

MAX_DEPTH = 4


class CborError(ValueError):
    """Raised on any Deterministic CBOR violation."""

    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(message or code)
        self.code = code


def _encode_head(major: int, val: int) -> bytes:
    if val < 0:
        raise CborError("InvalidValue")
    prefix = major << 5
    if val <= 23:
        return bytes([prefix | val])
    if val <= 0xFF:
        return bytes([prefix | 24, val])
    if val <= 0xFFFF:
        return bytes([prefix | 25]) + struct.pack(">H", val)
    if val <= 0xFFFFFFFF:
        return bytes([prefix | 26]) + struct.pack(">I", val)
    if val <= 0xFFFFFFFFFFFFFFFF:
        return bytes([prefix | 27]) + struct.pack(">Q", val)
    raise CborError("IntegerOverflow")


def cbor_encode(obj: Any, _depth: int = 0) -> bytes:
    """Encode a supported Python object into strict Deterministic CBOR (RFC 8949 §4.2)."""
    if _depth > MAX_DEPTH:
        raise CborError("DepthExceeded")

    if isinstance(obj, bool):
        return bytes([0xF5 if obj else 0xF4])
    if obj is None:
        return bytes([0xF6])
    if isinstance(obj, int):
        if obj >= 0:
            return _encode_head(0, obj)
        return _encode_head(1, -1 - obj)
    if isinstance(obj, bytes):
        return _encode_head(2, len(obj)) + obj
    if isinstance(obj, str):
        raw = obj.encode("utf-8")
        return _encode_head(3, len(raw)) + raw
    if isinstance(obj, list):
        if _depth + 1 > MAX_DEPTH:
            raise CborError("DepthExceeded")
        out = bytearray(_encode_head(4, len(obj)))
        for item in obj:
            out.extend(cbor_encode(item, _depth + 1))
        return bytes(out)
    if isinstance(obj, dict):
        if _depth + 1 > MAX_DEPTH:
            raise CborError("DepthExceeded")
        # RFC-0002 §4: maps use strictly increasing unsigned integer keys.
        keys: list[int] = []
        for k in obj.keys():
            if isinstance(k, bool) or not isinstance(k, int) or k < 0:
                raise CborError("NonUintMapKey")
            keys.append(k)
        keys.sort()
        out = bytearray(_encode_head(5, len(keys)))
        for k in keys:
            out.extend(_encode_head(0, k))
            out.extend(cbor_encode(obj[k], _depth + 1))
        return bytes(out)
    raise CborError("UnsupportedType")


class _Decoder:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def remaining(self) -> int:
        return len(self.data) - self.pos

    def read_bytes(self, n: int) -> bytes:
        if n < 0 or n > self.remaining():
            raise CborError("Truncated")
        out = self.data[self.pos : self.pos + n]
        self.pos += n
        return out

    def read_uint_arg(self, ai: int) -> int:
        if ai <= 23:
            return ai
        if ai == 24:
            v = self.read_bytes(1)[0]
            if v < 24:
                raise CborError("NonMinimalInteger")
            return v
        if ai == 25:
            v = struct.unpack(">H", self.read_bytes(2))[0]
            if v <= 0xFF:
                raise CborError("NonMinimalInteger")
            return v
        if ai == 26:
            v = struct.unpack(">I", self.read_bytes(4))[0]
            if v <= 0xFFFF:
                raise CborError("NonMinimalInteger")
            return v
        if ai == 27:
            v = struct.unpack(">Q", self.read_bytes(8))[0]
            if v <= 0xFFFFFFFF:
                raise CborError("NonMinimalInteger")
            return v
        if ai == 31:
            raise CborError("IndefiniteLengthForbidden")
        raise CborError("InvalidAdditionalInfo")

    def decode_item(self, depth: int) -> Any:
        if depth > MAX_DEPTH:
            raise CborError("DepthExceeded")
        b = self.read_bytes(1)[0]
        major = b >> 5
        ai = b & 0x1F

        if major == 0:
            return self.read_uint_arg(ai)
        if major == 1:
            n = self.read_uint_arg(ai)
            return -1 - n
        if major == 2:
            length = self.read_uint_arg(ai)
            return self.read_bytes(length)
        if major == 3:
            length = self.read_uint_arg(ai)
            raw = self.read_bytes(length)
            try:
                return raw.decode("utf-8", errors="strict")
            except UnicodeDecodeError as exc:
                raise CborError("InvalidUtf8") from exc
        if major == 4:
            if depth + 1 > MAX_DEPTH:
                raise CborError("DepthExceeded")
            count = self.read_uint_arg(ai)
            if count > self.remaining():
                raise CborError("Truncated")
            return [self.decode_item(depth + 1) for _ in range(count)]
        if major == 5:
            if depth + 1 > MAX_DEPTH:
                raise CborError("DepthExceeded")
            count = self.read_uint_arg(ai)
            if count * 2 > self.remaining():
                raise CborError("Truncated")
            result: dict[int, Any] = {}
            prev_key: int | None = None
            for _ in range(count):
                kb = self.read_bytes(1)[0]
                if (kb >> 5) != 0:
                    raise CborError("NonUintMapKey")
                k = self.read_uint_arg(kb & 0x1F)
                if prev_key is not None:
                    if k == prev_key:
                        raise CborError("DuplicateMapKey")
                    if k < prev_key:
                        raise CborError("UnsortedMapKeys")
                prev_key = k
                result[k] = self.decode_item(depth + 1)
            return result
        if major == 7:
            if ai == 20:
                return False
            if ai == 21:
                return True
            if ai == 22:
                return None
            raise CborError("UnsupportedSimpleOrFloat")
        raise CborError("UnsupportedMajorType")


def cbor_decode(data: bytes) -> Any:
    """Decode strict Deterministic CBOR, rejecting trailing bytes."""
    dec = _Decoder(data)
    val = dec.decode_item(0)
    if dec.remaining() != 0:
        raise CborError("TrailingBytes")
    return val
