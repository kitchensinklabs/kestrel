# RFC-0002: Wire Framing, Deterministic CBOR, and AEAD Envelope

- **Status:** Draft v0.1
- **License:** `Apache-2.0 OR MIT` / `CC-BY-4.0`
- **Normative References:** RFC 8439 (ChaCha20-Poly1305), RFC 8949 §4.2 (Deterministic CBOR), Semtech AN1200.13

---

## 1. Physical Layer Framing Constants

### 1.1 LoRa PHY Profile
- **Frame MTU (`LORA_MAX_FRAME_LEN`):** `255` bytes (explicit header mode, hardware PHY CRC enabled).
- **Private Sync Word:** `0x56` (encoded on SX126x/LR11xx 16-bit sync register `0x0740..0x0741` as `0x5464`: `((0x5 << 4) | 0x4)` and `((0x6 << 4) | 0x4)`, preserving Semtech's recommended `0x4` low nibbles for cross-chip demodulator margin).
- **Preamble Length:** `16` symbols (sub-GHz) / `12` symbols (2.4 GHz).
- **Byte Order:** All multi-byte integers in Kestrel wire headers are explicitly **little-endian** (serialized byte-by-byte; never host-struct `memcpy`).

---

## 2. Unified Wire Frame Format

Every Kestrel frame consists of three contiguous regions:

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   hop_limit   | transit_flags |          next_hop (LE)        |  Mutable Prefix
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  (6 bytes, NOT in AAD)
|          relay_id (LE)        |   ver | type  |   imm_flags   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                         src_id [0..3]                         |  Immutable Header
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  (20 bytes, bytes 6..26,
|                         src_id [4..7]                         |   VERBATIM in AAD)
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                         dst_tag [0..3]                        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          epoch (LE)           |          seq [0..1] (LE)      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          seq [2..3] (LE)      |                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+                               |
|                Body (Ciphertext / Handshake / Beacon)         |  Variable
|                               +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                               |    16-byte Poly1305 Tag (or   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+    64-byte Ed25519 Sig)       |
```

### 2.1 Region A — Mutable Per-Hop Prefix (`bytes 0..6`, 6 bytes)
Excluded from AEAD AAD because legitimate relays update these fields hop-by-hop. Receivers MUST strictly validate all invariants below before forwarding:

| Offset | Field | Type | Encoding & Validation Rules |
|---:|---|---|---|
| `0` | `hop_limit` | `u8` | Bits `0..3`: remaining hops (`0..15`, capped to `7` on LoRa). Bits `4..7`: MUST be `0` (non-zero reserved bits -> DROP). Receivers MUST DROP if `hop_limit > imm_flags.hop_start`. |
| `1` | `transit_flags` | `u8` | Bit `0`: `VIA_BRIDGE` (`0x01`, set by IP/MQTT gateways on downlink). Bit `1`: `FALLBACK_FLOOD` (`0x02`, set when sender switches a failed directed retry to flood). Bits `2..7`: reserved, MUST be `0` (non-zero -> DROP). |
| `2..3` | `next_hop` | `u16` LE | `0x0000` = managed flood. `0x0001..0xFFFF` = directed 16-bit neighbor handle. |
| `4..5` | `relay_id` | `u16` LE | `0x0000` = direct transmission from originator. `0x0001..0xFFFF` = 16-bit handle of immediate previous relayer. |

**16-bit Neighbor Handle Derivation:**
For any 64-bit `NodeId`, its 16-bit wire handle is:
```text
raw    = u16::from_le_bytes([node_id[0], node_id[1]])
handle = if raw == 0x0000 { 0x0001 } else { raw }
```
This guarantees `0x0000` is unambiguously reserved for "unset / flood / originator", with 65,535 distinct handle values (>50% birthday collision occurs only at ~300 simultaneous 1-hop neighbors).

### 2.2 Region B — Immutable Authenticated Header (`bytes 6..26`, 20 bytes)
This exact 20-byte slice (`&frame[6..26]`) is authenticated verbatim as part of the AEAD AAD or Ed25519 signing transcript. Zero bitmasking or field copying is needed to authenticate it.

| Offset | Field | Type | Encoding & Invariants |
|---:|---|---|---|
| `6` | `ver_type` | `u8` | Bits `7..4`: protocol `version` (`0x1` for Kestrel v1; any other value -> DROP). Bits `3..0`: `frame_type` (see §2.3). |
| `7` | `imm_flags` | `u8` | Bits `0..2`: `hop_start` (`0..7`). Bit `3`: `want_ack` (`0x08`). Bit `4`: `ok_to_bridge` (`0x10`). Bit `5`: `is_broadcast` (`0x20`). Bits `6..7`: `qos_class` (`0`=Background, `1`=Normal, `2`=High, `3`=Urgent). |
| `8..15` | `src_id` | `[u8; 8]` | 64-bit cryptographic `NodeId` of originator (`RFC-0003 §2`). MUST NOT be `0x00*8` or `0xFF*8` (else DROP). |
| `16..19` | `dst_tag` | `[u8; 4]` | Unicast (`DM_*`, `ACK_RECEIPT`, `LINK_CONTROL`): `dst_id[0..4]`. Group (`GROUP_DATA`): `BLAKE2s-256("kestrel-v1-group-tag" \|\| group_id)[0..4]`. Broadcast Beacon: `0xFFFFFFFF`. |
| `20..21` | `epoch` | `u16` LE | Originator's persisted monotonic epoch counter (`1..65535`). `epoch == 0` is INVALID and MUST be dropped on RX. |
| `22..25` | `seq` | `u32` LE | Originator's monotonic per-epoch sequence counter (`1..2^32-1`). `seq == 0` is INVALID and MUST be dropped on RX. |

### 2.3 Frame Types (`ver_type & 0x0F`)

| Code | Name | Broadcast Flag | Body Format | LoRa Payload Capacity |
|---:|---|---|---|---|
| `0x0` | `GROUP_DATA` | `1` (required) | `ciphertext \|\| tag(16)` | 1..213 B plaintext |
| `0x1` | `DM_HANDSHAKE` | `0` (required) | Noise handshake message (`Noise_IK` / `Noise_XX`) | Up to 229 B Noise frame |
| `0x2` | `DM_DATA` | `0` (required) | `ratchet_hdr(4 or 36) \|\| ciphertext \|\| tag(16)` | 1..209 B (sym) / 1..177 B (DH) |
| `0x3` | `BEACON_IDENTITY` | `1` (required) | `ed25519_pub(32) \|\| x25519_pub(32) \|\| meta_cbor(0..101) \|\| ed25519_sig(64)` | 0..101 B metadata |
| `0x4` | `ACK_RECEIPT` | `0` (required) | `ciphertext(ack_body) \|\| tag(16)` | Fixed 10–24 B plaintext |
| `0x5` | `LINK_CONTROL` | `0` or `1` | `probe_body(1) \|\| ed25519_sig(64)` (91 B total; `hop_start == 0, hop_limit == 0` required) | 1 B probe type (`0x01`) + 64 B Ed25519 sig |
| `0x6..0xF` | Reserved | — | MUST be dropped by v1 nodes | — |

**Strict Header Cross-Field Validation (Pre-Crypto Gate):**
Receivers MUST reject frames before allocating crypto or dedup state if any of the following fail:
1. `frame.len() < 26` or `frame.len() > profile_mtu`.
2. `(frame[0] & 0xF0) != 0` or `(frame[1] & 0xFC) != 0`.
3. `(frame[6] >> 4) != 0x1` or `(frame[6] & 0x0F) > 0x5`.
4. `hop_limit > hop_start`.
5. `src_id == [0; 8]` or `src_id == [0xFF; 8]`.
6. `epoch == 0` or `seq == 0`.
7. `frame_type == LINK_CONTROL` and (`hop_start != 0` or `hop_limit != 0`).
8. `is_broadcast` bit does not match the frame type's requirement in §2.3 (e.g., `DM_DATA` or `ACK_RECEIPT` with `is_broadcast == 1` -> DROP).
9. `frame_type == ACK_RECEIPT` and `want_ack == 1` -> DROP (prevents ACK-to-ACK loops at wire validation).

---

## 3. AEAD Construction & Implicit Full-Width AAD

All AEAD frames use **RFC 8439 `ChaCha20-Poly1305`** with a **32-byte key**, **12-byte (96-bit) nonce**, and **full 16-byte (128-bit) Poly1305 tag** (no tag truncation).

### 3.1 Nonce Construction (12 Bytes)
```text
nonce[0..2]   = domain_id (u16 LE: 0x0001 = DM_DATA, 0x0002 = GROUP_DATA, 0x0003 = ACK_RECEIPT; 0x0004 reserved)
nonce[2..4]   = sub_key_dir (u16 LE: 0x0000 = group/link, 0x0001 = initiator->responder, 0x0002 = responder->initiator)
nonce[4..6]   = epoch (u16 LE, exact copy of frame[20..22])
nonce[6..10]  = seq   (u32 LE, exact copy of frame[22..26])
nonce[10..12] = 0x0000 (reserved)
```
Because every sender uses a **unique per-sender key** (directional Noise/ratchet key for DMs, or per-sender Sender Key chain for groups) and strictly monotonic `(epoch, seq)` where `epoch` is persisted across reboots, a `(key, nonce)` pair is **mathematically guaranteed never to repeat**.

### 3.2 Implicit Full-Width AAD
To bind full recipient/group identifiers without spending 8–32 extra bytes on the wire:
- **Unicast (`DM_DATA`, `ACK_RECEIPT`, `LINK_CONTROL`):**
  ```text
  AAD = "kestrel-v1-uni" (14 B) || frame[6..26] (20 B) || full_dst_id (8 B) || optional_ratchet_hdr
  ```
- **Group (`GROUP_DATA`):**
  ```text
  AAD = "kestrel-v1-grp" (14 B) || frame[6..26] (20 B) || full_group_id (32 B)
  ```

**Security Consequence:** Any attempt to transplant a valid ciphertext onto another group (even one colliding on 32-bit `dst_tag`), retarget it to another recipient, flip `want_ack`/`ok_to_bridge`/`hop_start`/`qos_class`, or alter `epoch`/`seq` fails Poly1305 verification immediately. On tag mismatch, the decryptor MUST zero the output buffer before returning `Err(Error::AuthFailed)`.

---

## 4. Application Payload Encoding (Deterministic CBOR — RFC 8949 §4.2)

Decrypted application payloads (`GROUP_DATA`, `DM_DATA`) carry a compact **Deterministic CBOR** map using **small unsigned integer keys** (1 byte per key) for minimal LoRa byte cost and canonical representation:

```text
{
  0: uint,   // app_port (0=Text, 1=Position, 2=Telemetry, 3=SenderKeyDist, 4=Admin, 5=FileChunk, 6=GatewayEnvelope, 7=GatewayControl, 128..65535=Private)
  1: bstr / tstr / map, // payload body (schema defined by app_port)
  2: uint,   // OPTIONAL reply_to_seq (when replying to a prior message)
  3: uint,   // OPTIONAL timestamp_sec (UTC Unix seconds, coarse advisory)
}
```

### Mandatory Deterministic CBOR Decoder Rules (`kestrel-core`)
1. **No Indefinite-Length Items:** Indefinite arrays, maps, byte strings, and text strings (`additional_info == 31`) MUST be rejected.
2. **Preferred Shortest Encoding:** Non-minimal integer lengths (e.g., encoding `5` as a 2-byte `u16`) MUST be rejected.
3. **Strict Map Key Ordering & Uniqueness:** Map keys MUST be strictly increasing unsigned integers with no duplicates.
4. **Hard Nesting & Length Limits:** Max container depth `<= 4`; every byte/text length MUST be checked against `remaining()` using subtraction (`len <= buf.len() - pos`), never `pos + len`.
5. **Valid UTF-8 Only:** All `tstr` items MUST pass strict UTF-8 validation (`core::str::from_utf8`).
6. **Trailing Bytes Forbidden:** A valid CBOR payload MUST consume 100% of the decrypted plaintext buffer (`cursor.remaining() == 0`).

### Example Core `app_port` Schemas
- **`app_port = 0` (`Text`):** Key `1` is UTF-8 `tstr` (max 192 bytes on LoRa).
- **`app_port = 1` (`Position`):** Key `1` is CBOR map `{ 0: lat_e7 (int), 1: lon_e7 (int), 2: alt_m (opt int), 3: precision_m (opt uint) }`.
- **`app_port = 2` (`Telemetry`):** Key `1` is CBOR map `{ 0: batt_mv (opt uint), 1: uptime_s (opt uint), 2: ch_util_pct (opt uint), 3: tx_util_pct (opt uint) }`.
- **`app_port = 3` (`SenderKeyDist` / `SenderKeyReq`, DM-only):** Carries Mode A group sender-key distribution (`0xA5`/`0xA6` map `{0: 3, 1: group_id, 2: sender_epoch, 3: chain_key, 4: chain_seq[, 5: next_epoch_root]}`) and sender-key recovery requests (`0xA2` map `{0: 3, 1: group_id}`, 38 bytes exact) strictly over authenticated forward-secret `DM_DATA` (`RFC-0003 §5.1`). MUST be rejected if received on `GROUP_DATA`.
- **`app_port = 4` (`Admin`, DM-only):** Remote administration commands (`RFC-0005 §3`). MUST be rejected if received on `GROUP_DATA` or without an authorized admin identity key.
- **`app_port = 6` (`GatewayEnvelope`):** Carries external-network payloads with mandatory provenance and non-downgrade `trust_tier` (`RFC-0006 §4.3`).
- **`app_port = 7` (`GatewayControl`, DM-only):** Piconet gateway capability discovery and admin-challenge-authenticated bridge policy management (`RFC-0006 §4.4`). MUST be rejected if received on `GROUP_DATA`.
