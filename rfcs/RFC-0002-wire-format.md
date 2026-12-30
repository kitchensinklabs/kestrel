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
| `16..19` | `dst_tag` | `[u8; 4]` | Unicast (`DM_*`, `ACK_RECEIPT`): `dst_id[0..4]`. Group (`GROUP_DATA`): `BLAKE2s-256("kestrel-v1-group-tag" \|\| group_id)[0..4]`. Broadcast (`BEACON_IDENTITY`, `LINK_CONTROL`): `0xFFFFFFFF`. Open/SOS (`OPEN`): `OPEN_TAG = BLAKE2s-256("kestrel-v1-open-tag")[0..4] = [0x75, 0x63, 0x78, 0x42]`. |
| `20..21` | `epoch` | `u16` LE | Originator's persisted monotonic epoch counter (`1..65535`). `epoch == 0` is INVALID and MUST be dropped on RX. |
| `22..25` | `seq` | `u32` LE | Originator's monotonic per-epoch sequence counter (`1..2^32-1`). `seq == 0` is INVALID and MUST be dropped on RX. |

### 2.3 Frame Types (`ver_type & 0x0F`)

| Code | Name | Broadcast Flag | Body Format | LoRa Payload Capacity |
|---:|---|---|---|---|
| `0x0` | `GROUP_DATA` | `1` (required) | `ciphertext \|\| tag(16)` | 1..213 B plaintext |
| `0x1` | `DM_HANDSHAKE` | `0` (required) | `stage(1)` (`1`=Msg1, `2`=Msg2) \|\| Noise_IK body. Standard node-identity: `123 B` Msg1 (`96 B` body) / `75 B` Msg2 (`48 B` body). Post-SOS `open_x25519` rescue (`RFC-0003 §6.4`): `dst_tag = victim_open_src_id[0..4]`, `219 B` Msg1 (`192 B` body: `e(32) \|\| enc(s)(48) \|\| enc(ed_pub \|\| bind_sig)(112)`) / `75 B` Msg2 (`src_id = victim_open_src_id`, `48 B` body) | Up to 229 B Noise frame (`123 B` std / `219 B` rescue Msg1) |
| `0x2` | `DM_DATA` | `0` (required) | `ratchet_hdr(4 or 36) \|\| ciphertext \|\| tag(16)` | 1..209 B (sym) / 1..177 B (DH) |
| `0x3` | `BEACON_IDENTITY` | `1` (required) | `ed25519_pub(32) \|\| x25519_pub(32) \|\| meta_cbor(0..101) \|\| ed25519_sig(64)` | 0..101 B metadata |
| `0x4` | `ACK_RECEIPT` | `0` (required) | `ciphertext(ack_body) \|\| tag(16)` | Fixed 10 B plaintext (52 B frame; layout in `RFC-0003 §4`) |
| `0x5` | `LINK_CONTROL` | `1` | `role_byte(1) \|\| ed25519_sig(64)` (91 B total; `hop_start == 0, hop_limit == 0` required; signed, not AEAD-encrypted) | 1 B role byte + 64 B Ed25519 sig (§2.3.1) |
| `0x6` | `OPEN` | `1` (required) | Fixed-layout v1 Open/SOS core + optional blocks + `ext` + UTF-8 `text` + `[open_x25519(32)] \|\| open_pub(32) \|\| ed25519_sig(64)` (§2.4) | Up to 255 B LoRa MTU (`DISTRESS`); 141..255 B total |
| `0x7..0xF` | Reserved | — | MUST be dropped by v1 nodes | — |

#### 2.3.1 `LINK_CONTROL` encoding
`LINK_CONTROL` is a 1-hop link probe signed with the sender's Ed25519 identity key. It carries no AEAD tag and has no `domain_id` (§3.1).
- **Header (as sent):** `is_broadcast = 1`, `dst_tag = 0xFFFFFFFF`, `hop_start = 0`, `hop_limit = 0`, `qos_class = 0`, `want_ack = 0`, `ok_to_bridge = 0`. Receivers MUST drop a `LINK_CONTROL` frame unless `hop_start == 0 && hop_limit == 0` and the body is exactly 65 B.
- **Body:** `role_byte(1) || ed25519_sig(64)`. `role_byte` is the sender's role: `0` Leaf, `1` Client, `2` RouterBackbone, `3` RouterFill. Receivers map `0` to `Leaf` and any non-zero value to `Relay` (`RFC-0004 §2.3`).
- **Signed transcript:** `ed25519_sig = Sign(ed_priv, "kestrel-v1-link" (15 B) || frame[6..26] (20 B) || role_byte (1 B))`, verified with `verify_strict` against the sender's known `ed_pub`.

**Strict Header Cross-Field Validation (Pre-Crypto Gate):**
Receivers MUST reject frames before allocating crypto or dedup state if any of the following fail:
1. `frame.len() < 26` or `frame.len() > profile_mtu`.
2. `(frame[0] & 0xF0) != 0` or `(frame[1] & 0xFC) != 0`.
3. `(frame[6] >> 4) != 0x1` or `(frame[6] & 0x0F) > 0x6`.
4. `hop_limit > hop_start`.
5. `src_id == [0; 8]` or `src_id == [0xFF; 8]`.
6. `epoch == 0` or `seq == 0`.
7. `frame_type == LINK_CONTROL` and (`hop_start != 0` or `hop_limit != 0`).
8. `is_broadcast` bit does not match the frame type's requirement in §2.3 (e.g., `DM_DATA` or `ACK_RECEIPT` with `is_broadcast == 1` -> DROP; `OPEN` with `is_broadcast == 0` -> DROP).
9. `frame_type == ACK_RECEIPT` and `want_ack == 1` -> DROP (prevents ACK-to-ACK loops at wire validation).
10. `frame_type == OPEN` and (`want_ack == 1` or `ok_to_bridge == 1` or `dst_tag != OPEN_TAG`) -> DROP (`OPEN_TAG = [0x75, 0x63, 0x78, 0x42]`; `ok_to_bridge == 1` is forbidden in v1 per `RFC-0001 SG-8`).

### 2.4 Open / SOS Wire Body Layout (`frame_type = 0x6`, `open_ver = 0x01`)
`OPEN` frames are versioned and append-only from day one so SAR relays across firmware generations remain compatible (`RFC-0001 SG-9`). No variable CBOR parser is exposed to unauthenticated RF input.

**Fixed-Order Body Layout (`frame[26..]`):**

| Section | Field | Size (B) | Encoding & Normative Rules |
|---|---|---:|---|
| Mandatory Prefix (`19 B`) | `open_ver` | `1` | `0x01` (any other version -> DROP). |
| | `kind` | `1` | Bit 7 (`0x80`) = DISTRESS-family urgent class. Defined kinds below; `0x00` and `0x80` are invalid (-> DROP). |
| | `flags` | `1` | Bit 0 (`0x01`): `HAS_POSITION`. Bit 1 (`0x02`): `HAS_GPS_TIME`. Bit 2 (`0x04`): `BATTERY_CRITICAL`. Bit 3 (`0x08`): `HAS_CHALLENGE_ECHO`. Bit 4 (`0x10`): `HAS_DH_KEY`. Bits `5..7` (`0xE0`): reserved, MUST be `0` in `open_ver == 0x01` (-> DROP). |
| | `incident_id` | `8` | Random 64-bit identifier per `DISTRESS` activation (non-zero for DISTRESS family and `INTERROGATE`; MUST be `0` for `TEXT` and `URGENT`). |
| | `secs_since_activation` | `4` | `u32` LE elapsed seconds since incident activation (persisted across reboots for active `DISTRESS`; `0` for `TEXT`/`URGENT`). |
| | `batt_pct` | `1` | `0..=100` percent, or `0xFF` = unknown. **Receiver rule (A2):** `101..=254` MUST be accepted (authenticity comes from the signature, not a range check on an advisory field); record the raw value and clamp to `100` for display. |
| | `triage` | `2` | `[u8; 2]` compact coded triage fields (people count, injury, mobility; `[0, 0]` when unused). |
| | `ext_len` | `1` | Length `L` (`0..=255`) of opaque append-only extension block immediately following `ext_len`. **v1 parsers MUST skip `ext[..L]` cleanly**; the extension bytes ARE covered by the Ed25519 signature. |
| Extension (`L B`) | `ext` | `L` | Opaque versioned extension bytes (future fields append here). |
| Optional (`16 B`) | `position` | `16` | Present iff `HAS_POSITION == 1`. Fixed layout: `lat_e7 (i32 LE)` \|\| `lon_e7 (i32 LE)` \|\| `alt_m (i16 LE)` \|\| `acc_m (u16 LE)` \|\| `fix_age_s (u16 LE)` \|\| `src (u8: 0=none, 1=GNSS, 2=manual)` \|\| `precision_flags (u8: fix quality/staleness flags only; never coarsens DISTRESS)`. **Receiver rule:** a bad position field (`src == 0`, `src > 2`, or lat/lon outside `-900_000_000..=900_000_000` / `-1_800_000_000..=1_800_000_000`) costs the position (`position = None`, rendered as "no location", never `0,0`), **NEVER** the whole frame. |
| Optional (`4 B`) | `gps_utc` | `4` | Present iff `HAS_GPS_TIME == 1`. `u32` LE UTC Unix timestamp. |
| Optional (`4 B`) | `challenge_echo` | `4` | Present iff `HAS_CHALLENGE_ECHO == 1`. `u32` LE echoed responder liveness nonce (for `INTERROGATE`, carries the responder's challenge nonce). |
| Variable | `text` | `0..N` | Bounded UTF-8 bytes (`core::str::from_utf8` MUST succeed). |
| Trailer (`96` or `128 B`) | `open_x25519` | `32` | Present iff `HAS_DH_KEY == 1` (permitted on DISTRESS-family frames only; MUST pass RFC 7748 low-order rejection). |
| | `open_pub` | `32` | Sender's Ed25519 open public key (`RFC-0003 §6`). |
| | `sig` | `64` | `Ed25519(open_ik, "kestrel-v1-open-sig" \|\| frame[6..26] \|\| frame[26..frame.len()-64])`. |

**Defined `kind` Codes & Pre-Crypto Gate Coupling:**

| Code | Name | Urgent (`bit 7`) | Required `qos_class` | `hop_start` Bound | Kind-Specific Invariants |
|---:|---|---:|---:|---|---|
| `0x01` | `TEXT` | `0` | `0` (Background) | `<= 3` | `HAS_POSITION == 0`, `HAS_DH_KEY == 0`, `incident_id == 0` |
| `0x02` | `URGENT` | `0` | `1` (Normal) | `<= 3` | `HAS_DH_KEY == 0`, `incident_id == 0` |
| `0x03` | `INTERROGATE` | `0` | `1` (Normal) | `<= 3` | `HAS_CHALLENGE_ECHO == 1`, `HAS_DH_KEY == 0`, `incident_id != 0` |
| `0x04` | `RESPONDER_ATTESTED` | `0` | `0` (Background) | `<= 3` | Reserved for future SAR-org attestation |
| `0x81` | `DISTRESS` | `1` | `3` (Urgent) | Senders set `7`; receivers accept `<= 7` | `incident_id != 0`; uses full `255 B` LoRa MTU; carries `open_x25519` inline whenever it fits; oversized text truncates cleanly on a UTF-8 boundary so SOS never fails to build |
| `0x82` | `DISTRESS_KEY` | `1` | `3` (Urgent) | Senders set `7`; receivers accept `<= 7` | `incident_id != 0`, `HAS_DH_KEY == 1`; opportunistic Frame 2 companion (`173 B` minimal) for real `DISTRESS` only |
| `0x83` | `DISTRESS_CANCEL` | `1` | `3` (Urgent) | Senders set `7`; receivers accept `<= 7` | `incident_id != 0`; honest signed cancel bound to `incident_id` |
| `0x84` | `DISTRESS_TEST` | `1` | `3` (Urgent) | Senders set `7`; receivers accept `<= 7` | `incident_id != 0`; drill frame, same relay path, no loud alarm, **never splits into a 2-frame `DISTRESS_KEY` pair** |
| Other `0x05..=0x7F` | Unknown Non-Urgent | `0` | `0` or `1` | `<= 3` | Verified frames relayed within TEXT/OPEN budget; not rendered |
| Other `0x85..=0xFF` | Unknown Urgent | `1` | `3` (Urgent) | `<= 7` | Verified frames relayed within DISTRESS budget; shown as "unknown distress-class message" |

**Exact LoRa Byte Budgets (`26 B header + 19 B prefix + 32 B open_pub + 64 B sig = 141 B` base).** Every `OPEN` sub-type, including `TEXT`, `URGENT` and `INTERROGATE`, is bounded only by the `255 B` LoRa MTU; v1 defines no smaller cap.
- `TEXT` (no optional blocks): `141 B` overhead (`114 B` text at the `255 B` MTU).
- `DISTRESS` with position (`16 B`) + `gps_utc` (`4 B`): `161 B` without DH (`94 B` text at `255 B`), `193 B` with `open_x25519` (`62 B` text at `255 B`; `58 B` with `4 B` `challenge_echo`).
- `DISTRESS_KEY` companion (no pos/gps/echo/text, `HAS_DH_KEY = 1`): `173 B` (`229 ms` on `US500/SF9`, `914 ms` on `EU125/SF9`).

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
- **Unicast (`DM_DATA`, `ACK_RECEIPT`):**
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
- **`app_port = 3` (`SenderKeyDist` / `SenderKeyReq`, DM-only):** Carries Mode A group sender-key distribution (`0xA5`/`0xA6` map `{0: 3, 1: group_id, 2: sender_epoch, 3: chain_key, 4: chain_seq[, 5: next_epoch_root]}`) and sender-key recovery requests (`0xA2` map `{0: 3, 1: group_id}`, 38 bytes exact) strictly over authenticated forward-secret `DM_DATA` (`RFC-0003 §5.1`). MUST be rejected if received on `GROUP_DATA`. **Flat-map exception:** `app_port = 3` does not use the general envelope above. Its keys `2..5` are the sender-key fields shown, not `reply_to_seq` / `timestamp_sec`, so a decoder MUST dispatch on key `0` before interpreting any other key.
- **`app_port = 4` (`Admin`, DM-only):** Remote administration commands (`RFC-0005 §3`). MUST be rejected if received on `GROUP_DATA` or without an authorized admin identity key.
- **`app_port = 6` (`GatewayEnvelope`):** Carries external-network payloads with mandatory provenance and non-downgrade `trust_tier` (`RFC-0006 §4.3`).
- **`app_port = 7` (`GatewayControl`, DM-only):** Piconet gateway capability discovery and admin-challenge-authenticated bridge policy management (`RFC-0006 §4.4`). MUST be rejected if received on `GROUP_DATA`.
