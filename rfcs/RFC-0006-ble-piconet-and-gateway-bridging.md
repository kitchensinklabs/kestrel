<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# RFC-0006: Encrypted BLE Piconet, Multi-Radio Gateways, and Selective Cross-Network Bridging

- **Status:** Draft v0.1
- **License:** `Apache-2.0 OR MIT` / `CC-BY-4.0`
- **Normative References:** `RFC-0001` through `RFC-0005`, Bluetooth Core Specification v5.3+ (LE Secure Connections, GATT, Data Length Extension), Noise Protocol Framework Rev. 34, RFC 8949 §4.2 (Deterministic CBOR), RFC 7693 (BLAKE2s-256), RFC 4122 (UUID)

---

## 0. Motivation & Architectural Scope

Kestrel's primary physical layer (`RFC-0002 §1.1`) targets constrained sub-GHz/2.4 GHz packet radios such as the Semtech SX1262. Two practical operational constraints motivate this specification:

1. **Single-Transceiver RF Physics:** An SX1262 transceiver can tune to only one center frequency, bandwidth, spreading factor, coding rate, and sync word at any instant. A single handheld cannot simultaneously operate a Kestrel mesh and monitor incompatible external LoRa mesh networks (e.g., different sync words, presets, frequencies, or cryptographic stacks).
2. **Local Team / Personal-Area Chatter:** Nearby Kestrel devices (1–30 m, such as a user's primary handheld and pack/pocket companion radios, or a close-proximity squad) should be able to exchange Kestrel frames at low latency without consuming sub-GHz LoRa airtime or regional duty-cycle budgets.

Rather than importing third-party wire protocols into `kestrel-core` (which violates `PROVENANCE.md §2` and weakens security invariants), this RFC specifies a **clean-slate, transport-agnostic, encrypted BLE piconet and multi-radio gateway architecture**:

```text
                       Encrypted Kestrel-over-BLE Piconet (KS-BLE-1)
                      (Noise_IK unicast + Mode A Ed25519 group frames)
                                           │
         ┌─────────────────────────────────┼─────────────────────────────────┐
         ▼                                 ▼                                 ▼
┌─────────────────────┐         ┌─────────────────────┐           ┌─────────────────────┐
│  Primary Handheld   │◄──BLE──►│  Piconet Peer Node  │  ◄──BLE──►│   Gateway Node(s)   │
│ (P4+C6 or T-Deck)   │         │   (T-Deck / T3-S3)  │           │   (T3-S3 + SX1262)  │
│  • Pure Kestrel UI  │         │  • Local BLE chat   │           │  • BLE: Kestrel GW  │
│  • SX1262: Kestrel  │         │  • SX1262: Kestrel  │           │  • SX1262: External │
│  • Trust-tier badges│         │  • 0 LoRa airtime   │           │    mesh via out-of- │
└──────────┬──────────┘         └─────────────────────┘           │    tree adapter     │
           │ LoRa (0x5464)                                        │    (e.g., meshy)    │
           ▼                                                      └──────────┬──────────┘
     Kestrel RF Mesh                                                         │ External RF
                                                                             ▼
                                                                  External Mesh Network
                                                                  (Dedicated PHY/Preset)
```

---

## 1. Security Axioms (G1–G5)

Every implementation of this RFC MUST preserve the following five non-negotiable invariants:

- **Axiom G1 — Zero Security Downgrade & Explicit Provenance:**
  Messages originating from an external network MUST NEVER be unwrapped and re-injected as native Kestrel user payloads (`app_port = 0..2`). Every external-origin payload MUST travel inside a **`GatewayEnvelope` (`app_port = 6`)**, authenticated across the Kestrel transport by the **Gateway Node's** Kestrel identity, carrying an explicit `trust_tier` (`1..3`, NEVER `0`) and sanitized `origin_label`. Receivers and UIs MUST visibly distinguish bridged traffic from native Kestrel Ed25519/`Noise_IK`-verified messages.
- **Axiom G2 — Defense-in-Depth Piconet Cryptography:**
  Even without relying on BLE Link-Layer encryption (`LESC`), every Kestrel frame carried over the BLE piconet MUST remain a complete, authenticated `RFC-0002` / `RFC-0003` wire frame (`Noise_IK` `DM_DATA`, Mode A Ed25519 `GROUP_DATA`, signed `BEACON_IDENTITY`, `ACK_RECEIPT`, or `LINK_CONTROL`), wrapped per-hop in a `KSLA` v2 / `KSLF` v1 MAC-authenticated link envelope (§3.4). Compromise of a BLE HCI link or wireless co-processor (e.g., an ESP32-C6 bridged to an ESP32-P4) MUST NOT expose plaintext or permit message forgery.
- **Axiom G3 — Dual Opt-In Egress Consent:**
  A native Kestrel message MUST NOT be transmitted onto an external network unless **BOTH** conditions hold:
  1. The message's immutable `imm_flags.ok_to_bridge` bit (`RFC-0002 §2.2`, bit 4, protected by AEAD AAD) is set to `1` by the original sender (or the user explicitly authored an outbound `GatewayEnvelope` targeting that external network), **AND**
  2. An explicit, enabled, `KENC`-persisted `BridgePolicyRule` on the gateway authorizes the `(src_net_family, src_net_tag) -> (dst_net_family, dst_net_tag)` flow.
- **Axiom G4 — Cross-Mesh Loop, Storm, & Amplification Immunity:**
  Every bridged frame MUST pass a canonical 16-byte deduplication check, a `transit_nets_mask` loop check, a hard `bridge_hops <= 2` ceiling (default `1`), and a per-rule token-bucket rate limiter. Dropped or rejected frames MUST NEVER emit cross-mesh NAKs or error replies.
- **Axiom G5 — Clean-Slate Zero-Heap Core:**
  `kestrel-core` and `kestrel-hal` MUST remain `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap on packet paths, bounded by compile-time capacities, and strictly free of third-party mesh wire formats, sync words, or protobuf definitions (`PROVENANCE.md §2`). All foreign protocol codecs live strictly out-of-tree (e.g., in `meshy` or dedicated external gateway adapters).

---

## 2. Multi-Transport Abstraction (`kestrel-hal` & `kestrel-node`)

To decouple Kestrel's wire, cryptographic, and routing state machines from SX1262 LoRa, `kestrel-hal` introduces a general link abstraction alongside `PacketRadio`:

### 2.1 `TransportKind` & `TransportId`

```rust
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    LoRa = 0,
    BlePiconet = 1,
    UsbSerial = 2,
    TcpTls = 3,
    CoProcessorHci = 4,
}

/// Unique local interface handle (`0` = primary LoRa radio, `1..=7` = auxiliary links).
pub type TransportId = u8;
```

### 2.2 `LinkTransport` Trait (`#![no_std]`, Zero-Heap)

Each physical or virtual link implements `LinkTransport`:

- `transport_id(&self) -> TransportId`
- `kind(&self) -> TransportKind`
- `max_frame_len(&self) -> usize` (`255` for `LoRa`; `512` for `BlePiconet` / `UsbSerial` / `TcpTls` / `CoProcessorHci`)
- `consumes_rf_duty_cycle(&self) -> bool` (`true` for `LoRa`; `false` for `BlePiconet` / `UsbSerial` / `TcpTls`)
- `try_recv(&mut self, out: &mut [u8]) -> Result<Option<(usize, LinkRxMeta)>, LinkError>`
- `send(&mut self, peer_hint: Option<u16>, frame: &[u8]) -> Result<(), LinkError>`

Where `LinkRxMeta` carries `(transport_id, peer_handle_hint, rssi_dbm, snr_tenths)`:
- For non-LoRa links (`BlePiconet`, `UsbSerial`, `TcpTls`), `snr_tenths` is `0` and `rssi_dbm` reflects BLE RSSI (or `0` for wired links). Displays MUST track LoRa RF telemetry separately from BLE/USB link telemetry so wired or piconet frames never overwrite LoRa RSSI/SNR readouts.

### 2.3 Multi-Transport Routing & Precedence

1. **Per-Link Next-Hop Affinity:** `NextHopTable` records the preferred `transport_id` alongside `(neighbor_handle, last_seen_ms, link_quality)`.
2. **BLE Piconet Fast Path & LoRa-Only `RX-ONLY` Semantics:** When a destination peer has an active, cryptographically verified (`KSLA` v2) 0-hop `BlePiconet` link (or is reachable via an explicitly allow-listed radio-less hub), unicast frames (`DM_HANDSHAKE`, `DM_DATA`, `ACK_RECEIPT`, `GatewayEnvelope`, `GatewayControl`) MUST prefer `BlePiconet` over `LoRa` (0 LoRa airtime), and verified GATT connections stay routable across quiet idle periods until disconnect. Receive-Only (`RX-ONLY`, `RFC-0004 §4.0`) applies strictly to **LoRa RF TX**: a hybrid board with no LoRa region configured MUST still allow local sends to verified BLE piconet peers (`dm_init`, `dm`, `skd`, `group`, `beacon`) with **0 LoRa RF transmissions**. If a BLE write fails or the peer disconnects while a LoRa region IS configured, `ReliableDmQueue` transparently falls back to `LoRa` on retry.
3. **Zero LoRa Duty-Cycle Accounting, Independent Piconet Rate/Seen State & Oversize Frame Rule (`KA-32`):** Frames sent over `BlePiconet` (including local sends, hub BLE→BLE fan-out, and LoRa→BLE forwarding) MUST NOT consume the regional LoRa hourly duty-cycle tracker (`RFC-0004 §3.2`) or LoRa `OpaqueRateLimiter` / `RelaySeenRing` budgets; they use an independent piconet fairness limiter (`PiconetRateLimiter`, `MAX_PICONET_FRAMES_PER_SEC = 20`) and independent `PiconetSeenRing` (`TTL = 60 s`). LoRa frames with `hop_limit == 0` MUST NOT be forwarded onto BLE piconet peers (`LORA_TO_BLE` enforces `hop_limit > 0`, matching `BLE_RELAY` and `RFC-0004 §2.3`), so hop-0 beacons and link probes never leak onto BLE. Receiving a copy of a frame over `BlePiconet` MUST NEVER cancel a queued LoRa relay (`should_cancel_queued_relay` applies strictly to overheard LoRa transmissions), and multi-slot BLE hubs MUST NOT echo a relayed frame back to its originating BLE slot (per-slot GATT notifications). **Inner frame cap (v1):** every Kestrel frame carried inside a `KSLF` v1 envelope is at most `255 B`, the LoRa MTU (§3.4 #3), so `KS-BLE-1` v1 carries no `256..=512 B` Kestrel frames. The `512 B` transport limit (§2.2, §3.2 `max_frame_len`) and reassembly buffer bound the BLE framing layer, not the inner Kestrel frame.
   - **Link Security Note (`KA-32`):** Per Axiom G2, every frame over BLE carries full end-to-end Kestrel `Noise_IK` / Mode A wire crypto; BLE Link-Layer LESC/bonding is optional defense-in-depth and not relied upon for confidentiality or authenticity.
4. **Opt-In BLE→LoRa Bridging, Explicit Owner Allow-List (`KBC3`) & 20% Sub-Budget (`D5`):** A LoRa-equipped node MUST default BLE→LoRa bridging to **OFF** (`ble_lora_bridge_enabled = false`, allow-list empty, persisted in `KENC` `ble_cfg.bin` record magic `KBC3` with tagged 10-byte entries `kind(1) | flags(1) | id(8)`, `kind = 1` for `NodeId`, `flags` bit 0 = `MIGRATED_REVIEW`; upgrades from legacy `KBC1`/`KBC2` records with `ble_bridge on` perform a one-time deterministic migration of existing `KeyStore::pinned` peers up to 16 entries marked `migrated,review` and rewrite `KBC3`, while upgrades with `ble_bridge off` rewrite `KBC3` without migrating pinned peers). Control in production builds uses the authenticated `Noise_XX` companion (`kestrel-cli ble-bridge`, `ble-bridge-allow`, `ble-uplink`, `mesh`). Revoking an entry (`ble_bridge_allow del` / `clear`) or disabling bridging (`ble_bridge off`) immediately disconnects matching active BLE slots (`policy_revoked`) and logs the policy change. Even when enabled (`ble_bridge on`), a node MUST ONLY bridge a frame received over BLE onto LoRa if **all** of the following hold:
   - The frame arrived inside a verified `KSLF` v1 MAC envelope (`BleChannel::AuthWire`, strictly monotonic `seq > last_rx_seq`) on an actively connected BLE slot that completed mutual ephemeral X25519 + Ed25519 `KSLA` v2 (`BleChannel::LinkAuth`) authentication after RX CCCD subscription, with signed peer capability `radio_less` and non-zero `mesh_id`;
   - `meta.orig_non_lora == true` (frames received from LoRa MUST always be forwarded onto BLE with `orig_non_lora = false`, preventing LoRa→BLE→LoRa loops) AND either:
     - **Case A — Direct radio-less peer:** `verified_peer_radio_less(slot) == true`, `hdr.src_id == verified_peer_id`, and `hdr.hop_limit == hdr.hop_start` (0 hops); OR
     - **Case B — Handheld behind an explicitly allow-listed verified radio-less hub:** `verified_peer_radio_less(slot) == true`, the vouching hub's own `verified_peer_id` is **explicitly listed in `ble_bridge_allow`** (merely pinning a contact in `KeyStore` does NOT grant hub vouching privileges), `meta.vouched_src_id == Some(hdr.src_id)`, `hdr.src_id != verified_peer_id`, and `hdr.hop_limit + 1 == hdr.hop_start` (received at 0 hops by the hub, forwarded 1 BLE hop through the hub, then onto LoRa; never gains reach). A vouch from an un-approved peer MUST be ignored for both BLE→LoRa bridging and `reply_ble_slot_for` reply routing (even when `ble_bridge` is `OFF`), and `reply_ble_slot_for` MUST ONLY record a hub-vouched handheld after the inner frame from `hdr.src_id` is cryptographically authenticated (never from unauthenticated `OpaqueTransit` bytes).
   - `hdr.src_id` is **explicitly listed in `ble_bridge_allow`** (applies to **both** Case A direct radio-less peers AND Case B behind-hub handhelds; merely pinning a contact in `KeyStore` for DM verification NEVER grants BLE→LoRa bridging rights).
   - **Interim `mesh_id` Scope:** Separate LoRa radio meshes are NOT bridged in this stage (only radio-less peers/hubs are bridged); cross-mesh radio bridging with per-sender/per-group/per-app ACLs and per-rule loop circuit breakers is deferred to Stage 2. `mesh_id` in `KSLA` v2 and `origin_mesh_id` in `KSLF` v1 are retained as authenticated link metadata for Stage 2 policy evaluation.
   - The frame is valid, not addressed solely to the bridging node, fits within `LORA_MAX_FRAME_LEN` (`<= 255 B`), has `hop_limit > 0`, and passes `RelaySeenRing` and `OpaqueRateLimiter`; sibling radio boards bridged to the same hub use airtime-aware randomized backoff (`160 ms + (rand % 10) * max(300 ms, airtime_ms + 40 ms)`) and cancel queued `BLE_BRIDGE` transmissions if they overhear the same frame transmitted over LoRa first;
   - The node has remaining airtime in its rolling 60-minute **BLE→LoRa bridge sub-budget** (`20%` of the regional hourly LoRa duty-cycle ceiling — e.g., `7,200 ms/hr` / `7.2 s/hr` under `EU868_G1` 1%) **and** the shared `70%` non-local relay/bridge pool. **Operational disclosure (R4):** Bridge airtime draws out of the shared `70%` relay/bridge pool while preserving the `30%` local TX reserve; under sustained `EU868_G1` (1%) load, active bridging reduces pure LoRa relay capacity from `70%` down to `50%` (e.g., ~18 → ~13 relays/hr) and bridging stalls once the `20%` sub-budget or `70%` pool is exhausted. Refusals are logged non-silently (`[KESTREL BLE_BRIDGE] drop=duty_subbudget_exhausted` / `drop=not_allowlisted`) and reported in `@KS status` (`ble_br_drop=`).
5. **Silicon Mapping:**
   - **Native BLE 5.0 Targets (`ESP32-S3` on T-Deck / T3-S3, `nRF52840`, `nRF54L`):** Implement `LinkTransport` directly on the on-chip BLE controller (`TransportKind::BlePiconet`).
   - **Co-Processor Targets (`ESP32-P4` on T-Display-P4 V1):** Run all Kestrel wire framing, `Noise_IK`, Mode A Ed25519 crypto, and `BridgePolicy` evaluation on the ESP32-P4 RISC-V CPU, and transport opaque Kestrel frames across the onboard **ESP32-C6** SDIO/SPI/UART link (`TransportKind::CoProcessorHci`). Because Axiom G2 encrypts and authenticates above the link layer, the ESP32-C6 operates strictly as an untrusted radio modem with zero access to Kestrel private keys.

---

## 3. Kestrel-over-BLE Piconet Wire Framing (`KS-BLE-1`)

### 3.1 Clean-Slate 128-Bit GATT UUIDs

All four GATT UUIDs are deterministically derived from `BLAKE2s-128(label)` with RFC 4122 version/variant bits set (`h[6] = (h[6] & 0x0F) | 0x40`, `h[8] = (h[8] & 0x3F) | 0x80`):

| Role | Derivation Label | 128-Bit GATT UUID | Properties |
|---|---|---|---|
| **Service** | `"kestrel-v1-ble-piconet-service"` | `61006c13-f5e0-4462-a5b0-4142258f333c` | Primary Service (advertised) |
| **TX Char** | `"kestrel-v1-ble-piconet-tx"` | `206804d9-4dff-4267-b23b-33dba003c9a5` | Write / Write Without Response (Central → Peripheral) |
| **RX Char** | `"kestrel-v1-ble-piconet-rx"` | `196fb5e0-4054-4460-8d73-85570c63feed` | Notify (Peripheral → Central) |
| **Info Char** | `"kestrel-v1-ble-piconet-info"` | `0e5873c9-e074-4da4-95f1-919645649b10` | Read (static 40-byte unauthenticated capability header) |

### 3.2 `KS_PICONET_INFO` Static Discovery Record (40 Bytes, Little-Endian)

Allows a scanning Kestrel handheld to identify nearby Kestrel peers and gateway capabilities before initiating a connection. Contains **zero** private keys or sensitive telemetry:

| Offset | Field | Type | Description |
|---:|---|---|---|
| `0` | `ble_proto_ver` | `u8` | `0x01` for `KS-BLE-1`. |
| `1..8` | `node_id` | `[u8; 8]` | Node's public 64-bit Kestrel `NodeId` (`RFC-0003 §2`). |
| `9..10` | `role_flags` | `u16` LE | Bit 0: `HANDHELD`, Bit 1: `ROUTER`, Bit 2: `GATEWAY`, Bit 3: `BRIDGE_ENABLED`, Bit 4: `LESC_REQUIRED`. |
| `11..14` | `gw_family_mask` | `u32` LE | Bitmask of external `NetworkFamily` IDs (`1 << family_id`) served by this node (`0` if pure Kestrel node). |
| `15..16` | `max_frame_len` | `u16` LE | Maximum Kestrel frame size accepted on this BLE link (`255..=512`). |
| `17..39` | `reserved` | `[u8; 23]` | MUST be `0x00` in v1 (ignored by forward-compatible readers). |

### 3.3 `KS-BLE-1` Chunked Framing Header (4 Bytes per GATT Packet)

To operate cleanly across all BLE ATT_MTU sizes (from BLE 4.2 minimum 23 B / 20 B payload up to BLE 5.0 Data Length Extension 247–512 B), every GATT Write (`TX`) or Notification (`RX`) begins with a fixed **4-byte framing header**:

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|     flags     |    msg_seq    |      len_or_offset (LE)       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                     chunk payload (1..N bytes)                |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- **`flags` (byte 0):**
  - Bit 0 (`0x01`): `START` — first chunk of a frame (`len_or_offset` = `total_frame_len`).
  - Bit 1 (`0x02`): `END` — final chunk of a frame (single-chunk frames set `START | END = 0x03`).
  - Bits `2..3`: `chan_id` — `0 = KestrelWire` (`RFC-0002`, min `26 B`; rejected on piconet data slots once `KSLA` v2 / `KSLF` v1 is mandatory), `1 = CompanionNoise` (`RFC-0005 §2.1`, min `1 B`), `2 = LinkAuth` (`KSLA` v2 mutual X25519 + Ed25519 handshake, min `1 B`), `3 = AuthWire` (`KSLF` v1 link-MAC authenticated wire envelope, min `64 B` = `38 B` envelope overhead + `26 B` Kestrel header).
  - Bits `4..7`: MUST be `0` (non-zero → DROP).
- **`msg_seq` (byte 1):** Rolling per-link 8-bit message identifier; all chunks of one frame carry the same `msg_seq`.
- **`len_or_offset` (`u16` LE, bytes 2..3):**
  - When `START == 1`: exact total byte length of the reassembled frame (`min_len(chan_id)..=BLE_MAX_FRAME_LEN`, where `BLE_MAX_FRAME_LEN = 512`, and `KSLF` envelopes wrapping LoRa-sized frames fit within `BLE_AUTH_MAX_FRAME_LEN = 320`, exact max `293 B`).
  - When `START == 0`: exact byte offset where this continuation chunk begins (MUST equal the receiver's current write cursor; any gap or overlap → abort & zero reassembly slot).
- **Zero-Heap Reassembly & Pre-Node Filtering Bounds:**
  - Each connected BLE link owns exactly one static `512`-byte reassembly buffer (`MAX_PICONET_PEERS = 4`, `2,048` bytes total RAM).
  - Partial frames not completed within `2,000 ms` MUST be discarded and zeroed.
  - Once `END == 1` and `cursor == total_frame_len`, non-`KSLA` frames on unverified slots and un-MAC'd `KestrelWire` frames on verified slots MUST be dropped before entering `KestrelNode`; only `KSLF`-verified payloads enter the `RFC-0002 §2.3` pre-crypto header validator and `RFC-0003` decryption pipeline.

### 3.4 BLE Link-Layer Security, `KSLA` v2 Handshake, `KSLF` v1 Envelope & Piconet Topology

1. **Link-Layer Security Qualification (`LESC` Optional; Security Rests on `KSLA` v2 + `KSLF` v1 + Axiom G2):**
   - Embedded `trouble-host` GATT piconet drivers do NOT currently require or enforce BLE Link-Layer LESC/bonding; `ROLE_FLAG_LESC_REQUIRED` is informational/reserved for future host-stack enforcement.
   - Link-peer authentication, anti-injection, anti-downgrade, and confidentiality therefore rest strictly on **KSLA v2** + **KSLF v1** at the `KS-BLE-1` layer plus **Axiom G2** end-to-end Kestrel `Noise_IK` / Mode A Ed25519 wire cryptography above BLE.
2. **Mutual 1.5-RTT Ephemeral X25519 + Ed25519 Link Authentication (`BleChannel::LinkAuth`, magic `KSLA` v2):**
   - **Hello Record (`BleLinkHello`, 93 bytes, little-endian):**
     `node_id[8] || ed_pub[32] || eph_pub[32] || nonce[16] || flags[1] || mesh_id[4 LE]`
     - `flags`: bit 0 (`0x01`) = `BLE_LINK_FLAG_RADIO_LESS`; bits `1..7` MUST be `0`.
     - `mesh_id`: MUST be non-zero (`derive_rf_mesh_id` for radio boards, `derive_ble_mesh_id` for radio-less boards, or owner-configured `mesh <hex>`).
     - Both endpoints validate self-certifying `derive_node_id(&ed_pub) == node_id`, non-zero `node_id`/`nonce`/`mesh_id`, anti-reflection (`init.node_id != resp.node_id`), and reject low-order X25519 `eph_pub` points.
   - **Wire Messages (`magic = "KSLA"`, `ver = 0x02`):**
     - `Init` (`99 B`): `"KSLA" || 0x02 || 0x01 || init_hello(93)`
     - `Resp` (`163 B`): `"KSLA" || 0x02 || 0x02 || resp_hello(93) || resp_ed_sig(64)`
     - `Confirm` (`86 B`): `"KSLA" || 0x02 || 0x03 || initiator_id(8) || responder_id(8) || init_ed_sig(64)`
   - **Transcript & Signatures:**
     - `H_transcript = BLAKE2s-256("kestrel-v2-ble-link-auth-transcript" || init_hello(93) || resp_hello(93))`
     - Responder signs `H_transcript || b"R"` with its Ed25519 identity key; Initiator signs `H_transcript || b"I"`. Both sides verify with **strict** Ed25519 (`verify_strict`).
   - **Directional Session Keys (`Zeroize` on drop/disconnect/timeout):**
     - `shared = X25519(local_eph_priv, peer_eph_pub)` (rejecting all-zero shared secrets)
     - `K_i2r = BLAKE2s-256("kestrel-v2-ble-link-key-i2r" || shared || H_transcript)` (Initiator `tx_key`, Responder `rx_key`)
     - `K_r2i = BLAKE2s-256("kestrel-v2-ble-link-key-r2i" || shared || H_transcript)` (Responder `tx_key`, Initiator `rx_key`)
   - **State Machine, CCCD Gating, Liveness & Active Disconnect:**
     - **CCCD Gating:** Peripherals enter `ConnectedDeferred` on GATT accept and MUST NOT transmit `Init` until the remote Central enables RX notifications (`Subscribed`). Repeated CCCD writes on an already-subscribed slot MUST NOT reset the `10 s` `auth_timeout` clock. Centrals emit `Init` immediately after subscribing.
     - **Simultaneous-Open Tie-Break:** If both sides are in `InitSent` and receive `Init`, the peer with the lexicographically larger 64-bit `node_id` stays Initiator (ignores the peer's `Init` and waits for `Resp`), while the smaller `node_id` yields to Responder.
     - **Priority Control Queue & Retransmission:** `KSLA` v2 control frames use a dedicated TX queue drained strictly ahead of `KSLF` data fan-out so data traffic can never starve or drop `Init`/`Resp`/`Confirm`. Initiators resend `Init` every `1,000 ms` up to `5` attempts. Responders cache `(local_resp, resp_ed_sig)` in `RespSent` and replay the exact cached `Resp` (without re-keying) when an identical `Init` resend arrives.
     - **Policy-Before-Confirm & Half-Open Recovery:** Both sides enforce `KeyStore` identity consistency (`known.ed_pub == peer.ed_pub`) and Slot 3 `ble_uplink_target_id` policy **before** queueing `Confirm` or entering `Verified`. The Initiator enters `Verified` only once `Confirm` is successfully queued, retains cached `Confirm` for resend every `2,000 ms` (up to `3` attempts, or immediately on duplicate `Resp`) until the first valid `KSLF` frame arrives (`confirmed_rx = true`), and both sides emit an immediate `KSLF`-authenticated link-up beacon on verification (resetting any per-slot link-up beacon cooldown on every connect/disconnect and on each `Confirm` resend so fast reconnects, peer swaps, and single lost-`Confirm` recoveries never stall).
     - **Timeouts & Engine-to-Driver Disconnect:** Per-slot RX rate limiting bounds `KSLA` processing (`<= 8` frames / `5 s`). Three liveness timers zeroize keys, abort auth, and signal an active engine-to-driver BLE disconnect to release the slot: `10 s` unsubscribed peripheral stall (`unsubscribed_timeout`), `10 s` unverified handshake timeout (`auth_timeout`), and `12 s` half-open `Verified` stall with zero valid `KSLF` frames received (`confirm_stall_timeout`). Invalid signatures/DH or policy rejections immediately abort auth and trigger active disconnect.
3. **Link-Authenticated Wire Envelope (`BleChannel::AuthWire`, magic `KSLF` v1):**
   - **Wire Layout (`38 + payload_len` bytes, `payload_len` in `26..=255`):**
     ```text
     "KSLF"(4) || 0x01(1) || flags(1) || seq(4 LE) || origin_mesh_id(4 LE) || vouched_src_id(8) || payload(26..=255) || mac(16)
     ```
     - `flags`: bit 0 (`0x01`) = `ORIG_NON_LORA`, bit 1 (`0x02`) = `HAS_VOUCHED_SRC` (when set, `vouched_src_id` MUST be non-zero; when clear, `vouched_src_id` MUST be all-zero); bits `2..7` MUST be `0`.
     - `seq`: strictly monotonic per-connection 32-bit unsigned counter starting at `1` (`seq > last_rx_seq`; strict FIFO delivery on wire, no reorder window; zero replay tolerance).
     - `mac`: `HMAC-BLAKE2s-256(tx_key, "kestrel-v1-kslf-mac" || header_22B || payload)[0..16]` (128-bit truncated tag verified in constant time).
   - **Hop-by-Hop Semantics:** `flags`, `origin_mesh_id`, and `vouched_src_id` are **hop-by-hop claims authenticated by the immediate BLE neighbor's `KSLA` v2 session key**, NOT end-to-end assertions from the inner frame's `src_id`. Receiving nodes MUST NOT trust `vouched_src_id` unless the immediate neighbor's own verified `NodeId` is owner-approved (§2.3.4) and the inner `FrameHeader` matches. Raw un-MAC'd `KestrelWire` frames MUST be dropped on verified and unverified slots alike (no downgrade), and `last_seen_ms` MUST ONLY be refreshed after valid `KSLF` MAC verification or valid `KSLA` progression.
4. **Piconet Star & Opt-In Cross-Link Architecture:**
   - **Central Scanner Hygiene:** BLE Centrals MUST filter advertisements strictly by the 128-bit `KS-BLE-1` Service UUID (`61006c13-f5e0-4462-a5b0-4142258f333c`), never by unauthenticated device-name prefix alone.
   - **Multi-Slot Peripheral Hubs & Slot 3 Uplink:** A 4-slot hub (e.g., T-Dongle-S3, T3-S3, nRF52840 Peripheral) accepts up to 4 concurrent Centrals and fans out relayed BLE frames to all *other* verified slots using per-slot GATT notifications (zero echo back to the sender's slot; TX pumps pre-check `BLE_TX_QUEUE.is_full()` before popping to preserve strict `KSLF` sequence ordering). Optional Slot 3 Central cross-piconet uplink (`ble_uplink on <16hex>`) defaults to **OFF** (persisted in `ble_cfg.bin`), requires an exact non-zero 64-bit target `NodeId`, verifies `peer_info.node_id == expected_target` before subscribing, and withholds forwarding across Slot 3 until `KSLA` v2 verifies that exact `NodeId`.
   - **Local Piconet Chatter:** Handhelds connected over BLE exchange native `DM_DATA` and Mode A `GROUP_DATA` directly at BLE throughput (~10–40 KB/s, sub-50 ms latency) with zero LoRa airtime. Per-source BLE-first LoRa relay marks stored alongside `PeerRecord` / `SymReplaySlot` / `ReplaySlot` (armed ONLY on authenticated beacons/groups — never `OpaqueTransit` — expiring at `60 s`, and consumed ONLY after cryptographically verifying the incoming LoRa copy's Ed25519 signature or AEAD tag) ensure a BLE copy arriving ahead of LoRa never suppresses the node's own LoRa relay, cannot be evicted by unrelated BLE peers, and cannot be stolen by forged LoRa bytes.

---

## 4. Multi-Radio Gateway Protocol (`app_port = 6` & `app_port = 7`)

This RFC extends the `RFC-0002 §4` Deterministic CBOR application port registry with two core ports:

| `app_port` | Name | Allowed Frame Types | Purpose |
|---:|---|---|---|
| `6` | `GatewayEnvelope` | `DM_DATA` or Mode A `GROUP_DATA` | Carries external-network payloads with mandatory provenance & trust tier |
| `7` | `GatewayControl` | **`DM_DATA` ONLY** (reject on `GROUP_DATA`) | Gateway capability advertisement, health stats, and admin-authenticated bridge policy control |

### 4.1 `TrustTier` Classification (Mandatory Non-Downgrade Enum)

| Value | Name | Meaning | Required On-Device UI Badge Style |
|---:|---|---|---|
| `0` | `NativeKestrelVerified` | Reserved for native Kestrel frames; **FORBIDDEN inside `GatewayEnvelope`** (decoder MUST reject `trust_tier == 0` in `app_port = 6`) | Native `[DM]` / `[GRP]` |
| `1` | `ExternalStrongSigned` | Gateway verified per-sender asymmetric cryptographic signature on the external network (e.g., Ed25519 Link/LXMF signature) | Distinct gateway badge with verified mark: `[GW:<tag>✓]` |
| `2` | `ExternalSharedSecret` | Origin network uses a shared channel PSK or static group key without per-sender signature (intra-channel spoofing possible) | Amber warning gateway badge: `[GW:<tag>~]` |
| `3` | `ExternalUnauthenticated` | Origin network is cleartext or sender key could not be verified by the gateway | High-visibility unverified badge: `[GW:<tag>!]` |

### 4.2 `NetworkFamily` Opaque Identifier Registry

`kestrel-core` treats `NetworkFamily` purely as a 1-byte opaque discriminant (zero foreign protocol structs or codecs inside `kestrel-core`, upholding Axiom G5):

| Value | Symbolic Name | Intended Out-of-Tree Adapter Role |
|---:|---|---|
| `0` | `Kestrel` | Native Kestrel mesh (`RFC-0002..0005`) |
| `1` | `ExtLoRaPsk` | Shared-PSK sub-GHz LoRa broadcast mesh adapter (e.g., via `meshy`) |
| `2` | `ExtLoRaRepeater` | Path-routed sub-GHz LoRa repeater/room-server adapter (e.g., via `meshy`) |
| `3` | `ExtCryptoNet` | Transport-agnostic cryptographic internetwork / LXMF adapter (e.g., via `meshy`) |
| `4` | `ExtPacketRadio` | Amateur packet radio / APRS / AX.25 adapter |
| `5..127` | Reserved | Future standardized adapter families |
| `128..255` | Private | Experimental or site-specific custom radio adapters |

### 4.3 `GatewayEnvelope` Canonical CBOR Schema (`app_port = 6`)

Carried inside the standard `RFC-0002 §4` payload map (`{ 0: 6, 1: <GatewayEnvelope map>, ... }`), strictly adhering to RFC 8949 §4.2 Deterministic CBOR (strictly increasing integer keys, minimal lengths, no indefinite items, no trailing bytes):

```text
{
  0:  uint,         // dir: 0 = InboundFromExternal (GW -> Kestrel)
                    //      1 = OutboundToExternal  (Kestrel -> GW)
                    //      2 = CrossNetworkBridge  (GW -> Hub/GW -> External)
  1:  uint,         // src_net_family (NetworkFamily u8)
  2:  tstr,         // src_net_tag    (1..16 printable ASCII bytes, e.g. "mt-lf", "mc-us", "rns-0", "ks-grp")
  3:  uint,         // dst_net_family (NetworkFamily u8)
  4:  tstr,         // dst_net_tag    (1..16 printable ASCII bytes, e.g. "ks-bench", "mt-lf")
  5:  uint,         // trust_tier     (1..=3 for external/bridge; MUST NOT be 0 when src_net_family != 0 OR dir in {0, 2}; dir == 0 MUST have src_net_family != 0)
  6:  bstr,         // origin_addr    (1..32 bytes: opaque sender address/pubkey-hash on origin network)
  7:  tstr,         // origin_label   (0..24 UTF-8 bytes: sanitized display handle; control chars forbidden)
  8:  bstr,         // origin_msg_id  (4..16 bytes: origin packet ID or BLAKE2s content hash for dedup)
  9:  uint,         // bridge_hops    (0..=2; >2 MUST be dropped)
  10: uint,         // transit_mask   (u32 bitmask of NetworkFamily IDs already traversed)
  11: uint,         // payload_kind   (0 = UTF-8 Text, 1 = Position CBOR, 2 = Telemetry CBOR, 3 = Opaque Bytes)
  12: tstr / bstr,  // payload        (tstr if payload_kind == 0; bounded on BLE by the 255 B inner frame cap, max 112 B on LoRa Mode A)
  13: int,          // OPTIONAL ext_rssi_dbm   (gateway external-PHY RX RSSI in dBm)
  14: int,          // OPTIONAL ext_snr_tenths (gateway external-PHY RX SNR * 10)
}
```

**Mandatory Pre-Delivery Validation Rules (`kestrel-core`):**
1. If `src_net_family != 0` and `trust_tier == 0` → **REJECT** (`InvalidTrustTier`, enforces Axiom G1).
2. If `src_net_family != 0` and `trust_tier > 3` → **REJECT**.
3. If `bridge_hops > 2` → **REJECT** (enforces Axiom G4).
4. If `src_net_tag` or `dst_net_tag` is empty, `> 16` bytes, or contains non-printable ASCII (`!(0x21..=0x7E)`) → **REJECT**.
5. If `origin_label` contains ASCII control characters (`< 0x20` or `0x7F`) or exceeds `24` bytes → **REJECT** (prevents terminal/UI spoofing and ANSI injection).
6. If `payload_kind == 0`, key `12` MUST be a valid UTF-8 `tstr`; for `payload_kind == 1..3`, key `12` MUST be a `bstr`.

### 4.4 `GatewayControl` Canonical CBOR Schema (`app_port = 7`, DM-Only)

`app_port = 7` MUST be rejected if received on `GROUP_DATA` or without an authenticated `Noise_IK` DM session.

```text
{
  0: uint,   // op:
             //   0 = QueryCaps        (read-only, any paired piconet peer)
             //   1 = CapsReport       (reply to QueryCaps)
             //   2 = ListRules        (read-only, paired peer or admin)
             //   3 = RulesReport      (reply to ListRules)
             //   4 = UpsertRule       (MUTATING: requires AdminController + 1-use challenge!)
             //   5 = DeleteRule       (MUTATING: requires AdminController + 1-use challenge!)
             //   6 = SetBridgeMaster  (MUTATING: requires AdminController + 1-use challenge!)
  1: bstr,   // OPTIONAL challenge (16 bytes, mandatory for ops 4..6; obtained via RFC-0005 §3 Admin)
  2: map,    // OPTIONAL op-specific body
}
```

**`CapsReport` (`op = 1`) Body:**
- `0: uint` — `ext_net_family` (`NetworkFamily`)
- `1: tstr` — `ext_net_tag` (`1..16` ASCII, e.g., `"mt-us915-lf"`)
- `2: uint` — `cap_flags` (`bit 0 = RX_ACTIVE`, `bit 1 = TX_ACTIVE`, `bit 2 = BRIDGE_MASTER_ON`, `bit 3 = EXTERNAL_ADAPTER_READY`)
- `3: uint` — `rf_freq_hz` (e.g., `906_875_000`)
- `4: uint` — `active_rules` (`0..=8`)
- `5: uint` — `tx_queue_depth`
- `6: uint` — `bridged_rx_count`
- `7: uint` — `bridged_tx_count`
- `8: uint` — `policy_drop_count`

---

## 5. Selective Cross-Network Bridging Engine (`BridgePolicy`)

To prevent accidental cross-mesh traffic leaks, broadcast storms, and loops, every gateway or bridging hub evaluates candidate cross-network transfers through a deterministic, fail-closed, zero-heap `BridgePolicyEngine` in `kestrel-core`.

### 5.1 Policy Table (`MAX_BRIDGE_RULES = 8`, Persisted in `KENC` Flash)

Persisted as an AEAD-protected `KENC` v1 record (`gw_pol.bin`, magic `KGWP`, filename-bound AAD per `RFC-0005 §4`). Default state on fresh boot is **`bridge_master_enabled = false`** and **`0` rules** (fail-closed: zero automatic bridging until explicitly configured by an authorized admin).

Each `BridgePolicyRule` contains:

| Field | Type | Semantics |
|---|---|---|
| `rule_id` | `u8` | Unique rule identifier (`0..7`). |
| `enabled` | `bool` | Rule active flag. |
| `src_net_family` | `u8` | Required source `NetworkFamily`. |
| `src_net_tag` | `[u8; 16]` + `u8` len | Exact match on source tag (or `"*"` wildcard only if `src_net_family != Kestrel`). |
| `dst_net_family` | `u8` | Required destination `NetworkFamily` (`!= src_net_family`). |
| `dst_net_tag` | `[u8; 16]` + `u8` len | Exact destination network/group/channel tag (wildcards forbidden on destination). |
| `allowed_kinds` | `u8` bitmask | Bit 0: `Text`, Bit 1: `Position`, Bit 2: `Telemetry` (opaque bytes `bit 3` disabled by default). |
| `max_trust_tier` | `u8` | Lowest acceptable trust tier (`1` = strong signed only, `2` = allow shared PSK, `3` = allow unauthenticated). |
| `max_bridge_hops` | `u8` | Maximum allowed `bridge_hops` (`1` default, hard-clamped to `<= 2`). |
| `max_msgs_per_min` | `u16` | Token-bucket rate limit (`1..=30`, default `6`). |

### 5.2 Deterministic Evaluation Pipeline

Given a candidate message `(env, src_ok_to_bridge, now_ms)`:

1. **Master Switch Check:** If `!engine.bridge_master_enabled` → `Deny(MasterDisabled)`.
2. **Kestrel Egress Consent Check (Axiom G3):** If `env.src_net_family == 0` (`Kestrel`) and `!src_ok_to_bridge` → `Deny(MissingBridgeConsent)`.
3. **Hop & Transit Loop Check (Axiom G4):**
   - If `env.bridge_hops >= 2` → `Deny(HopCapExceeded)`.
   - Let `dst_bit = 1u32 << (env.dst_net_family.min(31))`. If `(env.transit_mask & dst_bit) != 0` → `Deny(NetworkLoopDetected)`.
4. **Rule Match Check:** Find first enabled rule where `src_net_family`, `src_net_tag`, `dst_net_family`, `dst_net_tag`, `allowed_kinds`, `env.trust_tier <= rule.max_trust_tier`, and `env.bridge_hops < rule.max_bridge_hops` all match. If none → `Deny(NoMatchingRule)`.
5. **Cross-Mesh Deduplication Check (Axiom G4):**
   - Compute 16-byte canonical dedup fingerprint:
     ```text
     dedup_key = BLAKE2s-256("kestrel-v1-gw-dedup" || [src_net_family] || origin_msg_id || BLAKE2s-256(payload))[0..16]
     ```
   - Check fixed-size 64-entry ring buffer (`TTL = 600_000 ms`). If present → `Deny(DuplicateBridgedFrame)`.
6. **Per-Rule Token Bucket Check:**
   - Refill rule tokens proportionally to elapsed `now_ms` up to `max_msgs_per_min`. If `< 1` token → `Deny(RateLimited)` (silent drop; zero cross-mesh NAK).
7. **Approve & Stamp:**
   - Insert `dedup_key` into dedup ring, consume 1 token, increment `bridge_hops += 1`, set `transit_mask |= 1u32 << (env.src_net_family.min(31))`, and return `Allow(rule_id)`.

---

## 6. Out-of-Tree Multi-Mesh Adapter Integration (`meshy` & `kestrel-ffi`)

To uphold `PROVENANCE.md §2` while enabling seamless interoperability across Kestrel, Meshtastic, MeshCore, Reticulum, and future protocols, the integration boundary is strictly layered:

1. **Inside `kitchensinklabs/kestrel` (`Apache-2.0 OR MIT`, clean-slate):**
   - `kestrel-hal`: `LinkTransport`, `TransportKind`, `LinkRxMeta`.
   - `kestrel-core`: `KS-BLE-1` chunk framer/reassembler, `GatewayEnvelope` (`app_port = 6`) & `GatewayControl` (`app_port = 7`) Deterministic CBOR codecs, `BridgePolicyEngine`, and `KENC` persistence (`gw_pol.bin`).
   - `kestrel-ffi`: C11 ABI exports for `kestrel_gateway_envelope_encode/decode`, `kestrel_ble_chunk_encode/decode`, and `Noise_XX`/`Noise_IK` companion sessions.
   - `firmware/`: Native Kestrel handheld UI (trust-tier badges, gateway peer cards, outbound target picker) and BLE Piconet transport on ESP32-S3 (native BLE 5.0) and ESP32-P4 (via ESP32-C6 co-processor).
2. **Outside `kestrel` (Cross-Platform Library `meshy` & Gateway Firmware Builds):**
   - Adds a **Kestrel backend** to `meshy` (consuming `kestrel-core` or `kestrel-ffi`) so `meshy` applications can natively RX/TX Kestrel frames, establish `Noise_IK`/`Noise_XX` sessions, and speak `GatewayEnvelope` over BLE piconet or USB serial.
   - Dedicated SX1262 **Piconet Gateway Nodes** run Kestrel's BLE piconet stack (`KS-BLE-1`) on their BLE radio and `meshy`'s target RF protocol stack (Meshtastic, MeshCore, Reticulum, etc.) on their SX1262 radio, translating messages through `GatewayEnvelope` + `BridgePolicyEngine`.

---

## 7. Operator UI & Ergonomics Requirements

1. **Distinct Visual Provenance (Axiom G1):**
   - On `T-Display-P4` (`568×1232` AMOLED), `T-Deck` (`320×240` TFT), `T3-S3` (`128×64` OLED), and `kestrel-cli`:
     - Native Kestrel `DM_DATA` / Mode A `GROUP_DATA` renders in standard native palette (`[DM]` / `[GRP]`).
     - Inbound `GatewayEnvelope` renders with explicit network & trust badge: `[GW:rns✓]` (tier 1), `[GW:mt-lf~]` (tier 2, amber), `[GW:ext!]` (tier 3, red/orange), followed by sanitized `origin_label`.
2. **Explicit Outbound Target Confirmation:**
   - When the operator targets a gateway destination in the compose bar (e.g., sending a message out through a Meshtastic or MeshCore gateway node), the compose prompt MUST display the external network tag and trust level (e.g., `> GW:mt-lf [PSK]: `) so the user cannot accidentally transmit sensitive text intended for a Kestrel forward-secret group onto a shared-PSK external mesh.
3. **Gateway Health Visibility:**
   - The `PEERS` screen shows connected BLE piconet gateways with a `[BLE]` + `[GW:<tag>]` badge, external frequency/preset, and live `BRIDGE ON/OFF` state.

---

## 8. Threat Model Extension (Adversary Analysis)

| Adversary / Failure Mode | Attack Vector | Mitigation in `RFC-0006` |
|---|---|---|
| **Rogue BLE Sniffer / MITM** | Passively sniffs BLE piconet traffic or attempts GATT injection | **KSLA v2** ephemeral X25519 + Ed25519 mutual link auth + **KSLF v1** per-frame HMAC-BLAKE2s + **Axiom G2** end-to-end Kestrel `Noise_IK` / Mode A Ed25519 crypto above BLE (BLE LESC optional defense-in-depth) |
| **Compromised Wireless Co-Processor (ESP32-C6 on P4)** | Co-processor attempts to read plaintext or forge messages over SDIO/UART | **Axiom G2**: P4 performs all Kestrel crypto; C6 only sees opaque `RFC-0002` ciphertext and holds zero keys |
| **External Mesh Spoofer** | Attacker holding an external shared channel PSK forges a trusted Kestrel operator's name | **Axiom G1**: Delivered strictly as `GatewayEnvelope` with `trust_tier = 2` (`[GW:mt-lf~]`), never as a native Kestrel Ed25519 identity |
| **Two-Gateway Cross-Mesh Echo Storm** | Two gateways bridge A→B and B→A creating an infinite RF storm | **Axiom G4**: `transit_mask` bitmask + `bridge_hops <= 2` + 16-byte `BLAKE2s` content dedup ring + token-bucket rate limiter |
| **Accidental Private Group Leak** | Private Kestrel team chat accidentally echoed to a public external LoRa channel | **Axiom G3**: Blocked unless sender explicitly sets AAD-protected `ok_to_bridge = 1` AND an admin-signed `BridgePolicyRule` allows that exact flow |
| **Unauthorized Remote Bridge Reconfiguration** | Non-admin peer tries to enable bridging via `GatewayControl` | `app_port = 7` is DM-only, and mutating ops (`4..6`) require `AdminController` allowlist + 1-use 60s HW-TRNG challenge |

---

## 9. Implementation Rollout Plan

1. **Phase 16C (Core + Native ESP32-S3 BLE Piconet):**
   - Implement `LinkTransport` in `kestrel-hal`, `KS-BLE-1` chunk framer, `GatewayEnvelope` (`app_port = 6`), `GatewayControl` (`app_port = 7`), and `BridgePolicyEngine` in `kestrel-core` (with unit tests, Python vectors, and C11 FFI bindings).
   - Bring up live encrypted Kestrel-over-BLE piconet chatter (`Noise_IK` DM + Mode A group) between physical **T-Deck** and **T3-S3** using native ESP32-S3 BLE 5.0.
2. **Stage 2 (`meshy` Cross-Platform Integration):**
   - Add native Kestrel RX/TX/codec + `GatewayEnvelope` support to `meshy` alongside Meshtastic, MeshCore, and Reticulum.
3. **Stage 3 (ESP32-P4 ↔ ESP32-C6 BLE Bridge + Dedicated Gateway Nodes):**
   - Wire T-Display-P4's onboard ESP32-C6 co-processor into `LinkTransport` (`CoProcessorHci`) so P4 acts as the primary BLE piconet handheld with `[GW:...]` provenance UI badges.
   - Flash a companion SX1262 gateway node running Kestrel-over-BLE + `meshy` external RF adapter and validate live end-to-end multi-mesh RX/TX.
4. **Stage 4 (Selective Cross-Network Bridging):**
   - Activate `KENC`-persisted `BridgePolicyRule`s and validate live policy-gated selective bridging across Kestrel ↔ external mesh networks with full loop/rate-limit/consent verification.
