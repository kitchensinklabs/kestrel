# RFC-0001: Threat Model, Security Goals, and Non-Goals

- **Status:** Draft v0.1
- **License:** `Apache-2.0 OR MIT` / `CC-BY-4.0`

---

## 1. Purpose

This document defines the adversary classes, trust boundaries, formal security guarantees, and explicit non-goals of the Kestrel mesh protocol and reference firmware. Every mechanism in `RFC-0002` through `RFC-0006` MUST trace back to a threat or constraint documented here.

---

## 2. System Model & Operational Constraints

Kestrel operates across heterogeneous transports with a strict lowest-common-denominator physical profile:

| Profile | Max Frame Size (MTU) | Typical Bandwidth | Target Hardware |
|---|---:|---|---|
| **LoRa Sub-GHz / 2.4 GHz (Primary)** | 255 bytes | 0.3 – 22 kbps | ESP32-S3, ESP32-P4, nRF54L/nRF52840, STM32WL, RP2350 |
| **BLE / Serial / USB Companion** | 512 – 2048 bytes | 50 – 1000 kbps | Mobile / desktop companion apps |
| **IP / UDP / TLS Bridge** | 1280 bytes | >= 1 Mbps | Linux / POSIX gateways, WiFi/Ethernet nodes |

Constrained MCU budgets targeted by `kestrel-core`:
- **RAM (Profile-Based Static Working Set, zero heap on packet paths, `KA-51`, `KC-19`, `M3`):**
  - `Leaf` / compact MCU profile (`KestrelNode<16, 8, 2>`): `<= 38 KiB` core node state regression tripwire (compile-time asserted on every target; host 64-bit upper bound measured `37,504 B` / `~36.6 KiB` with `NeighborTable<128>` [`<= 3,200 B`], `WatermarkStore<128>` [`<= 2,064 B`], and per-slot compact `PendingDmSession`; full `BoardApp` + `ResilientFlashStorage` engine host upper bound `<= 72 KiB`, measured `71,144 B`).
  - `Client` / `Router` extended profile (`KestrelNode<64, 16, 4>`): `<= 92 KiB` core node state (host upper bound measured `91,968 B` / `~89.8 KiB`).
  - **Measured Shipping Firmware Stack Regions (`check_stack_frames.py`, `--max-pct 25` single-frame cap; regression tripwire floors `--min-stack-region-bytes 81920` [`80 KiB`] on nRF52840 & ESP32-S3 — derived as tightest `techo,ble-peripheral` `85,968 B` minus `~4 KiB` headroom — and `262144` [`256 KiB`] on ESP32-P4):**
    - nRF52840 (`256 KiB` SRAM): `techo,ble-peripheral` `85,968 B` (`84.0 KiB`, max frame `23.4%`), `techo-lite,ble-peripheral` `86,752 B` (`84.7 KiB`, max frame `23.2%`), `dongle,ble-peripheral` & `dongle-nordic,ble-peripheral` `91,648 B` (`89.5 KiB`, max frame `21.9%`), `techo` `105,136 B` (`102.7 KiB`, `16.8%`), `techo-lite` `105,920 B` (`103.4 KiB`, `16.7%`), `dongle` / `dongle-nordic` `110,816 B` (`108.2 KiB`, `15.9%`).
    - ESP32-S3 (`512 KiB` SRAM, `72 KiB` heap separate from `.bss`/stack): `89.1–124.5 KiB` across all 7 shipping targets (`t3s3`, `tdeck`, `xiao-s3`, `t5s3-pro`, `station-g2`, `heltec-paper`, `tdongle-s3`; max frame `13.9–19.4%` across both prod and `bench-dev`).
    - ESP32-P4 (`768 KiB` HP SRAM): `409.6–409.9 KiB` (`17.0%`, both prod and `bench-dev`).
  - **Runtime Telemetry Limitation (`M2`):** `esp-alloc 0.11` exposes `size`, `current_usage`, `max_usage`, `total_allocated`, and `total_freed` but has no `largest_free_block` accessor; the `M2` soak bar therefore tracks `min free >= 25%` plus monotonic `used`/`free` stability over time, while `M1` painted stack HWM passes MUST exercise runtime KENC persistence writes (which allocate an `8 KiB` slot buffer) to capture true runtime peak.
- **Physical Capture (`Adversary A5`, `KA-18`):** At-rest KENC protection against A5 requires hardware Secure Boot + XTS-AES Flash Encryption / APPROTECT + JTAG lock provisioned per board. Bench-flashed devices without hardware root-of-trust fuses treat A5 as out of scope.
- **Flash:** <= 96 KiB for `kestrel-core` + cryptographic primitives.
- **Radio Duty Cycle:** Legal compliance down to 1%–10% hourly TX caps (e.g., ETSI EN 300 220 sub-bands).

---

## 3. Adversary Model

Kestrel assumes a Dolev-Yao network adversary operating across five distinct surfaces:

| Adversary Class | Capabilities |
|---|---|
| **A1 — Passive RF / Bridge Eavesdropper** | Records all over-the-air frames and IP/bridge traffic indefinitely; performs traffic analysis and retains ciphertexts for future key compromise ("harvest now, decrypt later"). |
| **A2 — Active RF / Relay Adversary** | Injects arbitrary malformed frames, replays captured frames immediately or after node reboots, tampers with cleartext routing headers, floods garbage traffic, sends spoofed beacons/Sybil identities, and attempts selective jamming or preamble/CAD starvation. |
| **A3 — Compromised Group Member** | Holds valid group membership credentials for Group $G$, observes all Group $G$ traffic, and attempts to impersonate another member of $G$, poison routing state, or pivot into direct messages or remote administration. |
| **A4 — Adjacent Local-Link Attacker (BLE / LAN / Browser)** | Within Bluetooth range of a node, on the same WiFi/Ethernet LAN, or serving a hostile webpage to a user's browser on the same LAN. Attempts pairing downgrades, cross-origin drive-by takeover, unauthenticated API access, or malicious OTA flashing. |
| **A5 — Physical Capture Adversary** | Steals a powered-off or locked node and attempts external/internal flash dump, SWD/JTAG readout, or offline brute-force against stored credentials. *(Hardware glitching/invasive decapping is mitigated to the limit of target silicon — e.g., ESP32-S3/P4 Flash Encryption + Secure Boot v2, nRF54L KMU/CRACEN, RP2350 OTP — and explicitly documented per target in `RFC-0005`.)* |

---

## 4. Security Goals (Normative Requirements)

1. **SG-1 — End-to-End Confidentiality & Integrity:** Every data and control payload MUST be protected by a 128-bit AEAD (`ChaCha20-Poly1305`, RFC 8439). Plaintext channel or DM transmission is prohibited.
   - *Exception:* The **Open class** (`frame_type = 0x6`, `RFC-0002 §2.3–§2.4`) carries only Open-class kinds in clear. It provides integrity and sender continuity, but no confidentiality. It MUST satisfy **SG-9**. No other frame type may be sent in clear.
2. **SG-2 — Immutable Header Authentication:** Every immutable header field (`version`, `frame_type`, `hop_start`, `want_ack`, `ok_to_bridge`, `is_broadcast`, `qos_class`, `src_id`, `dst_tag`, `epoch`, `seq`) plus implicit full-width `dst_id`/`group_id` MUST be authenticated in AEAD AAD. For `OPEN` (`frame_type = 0x6`), every immutable header field (`frame[6..26]`) plus the full body is covered by the sender's Ed25519 signature instead of AEAD AAD. Relays MUST NOT be able to forge `hop_start`, `want_ack`, `ok_to_bridge`, or transplant packets across groups/recipients.
3. **SG-3 — Per-Sender Attribution Inside Groups:** Holding a shared group secret MUST NOT allow impersonating another group member. Group messages MUST authenticate individual senders via per-sender ratcheted keys bound to the sender's Ed25519 identity key.
4. **SG-4 — Forward Secrecy (FS) & Post-Compromise Security (PCS) for Direct Messages:** Direct messages MUST use ephemeral-key handshakes (`Noise_IK` / `Noise_XX`) with symmetric chain ratcheting per message and periodic DH ratcheting. Compromise of a long-term static key MUST NOT decrypt previously completed ratcheted sessions.
5. **SG-5 — Cryptographic Self-Certifying Identity:** Node identities (`NodeId`, 64-bit) MUST be derived via cryptographic hash (`BLAKE2s-256`) of the node's Ed25519 public key. First-contact identity beacons MUST be self-signed, binding `NodeId`, Ed25519 key, and X25519 static key atomically.
6. **SG-6 — Persistent Anti-Replay:** Receivers MUST reject replayed frames both within an active session and across node reboots via persisted monotonic `epoch` counters and per-peer sliding replay windows.
7. **SG-7 — Zero-Amplification & Routing Resilience:**
   - Broadcast packets MUST NEVER elicit unicast error/NAK replies.
   - No unauthenticated frame (including `OPEN` frames) may evict authenticated deduplication records, outbound echo tracking, or pinned peer keys.
   - Next-hop routes MUST be learned only from cryptographically authenticated frames and MUST expire automatically.
   - Relayed traffic MUST NOT starve locally originated transmissions (reserved TX queue slots and duty-cycle sub-budget).
8. **SG-8 — Authenticated Companion, Bridge, & OTA Boundaries:**
   - Local companion links (BLE, USB, TCP, WebSocket) MUST authenticate via a Noise session (no unauthenticated admin endpoints, no wildcard CORS, no BLE JustWorks downgrade).
   - IP/MQTT bridges MUST require TLS 1.2/1.3 with CA certificate verification and MUST forward only end-to-end encrypted envelopes where `ok_to_bridge == 1`. `OPEN` (`frame_type = 0x6`) is NEVER IP-bridged in v1 (`ok_to_bridge` semantics for `OPEN` are reserved for a later DISTRESS-to-dispatch amendment).
   - Firmware updates MUST verify an Ed25519 signature over a versioned manifest before flashing.
9. **SG-9 — Open-Class Isolation (`frame_type = 0x6`):**
   1. Every `OPEN` frame MUST carry a strict Ed25519 signature (`verify_strict`, rejecting small-order keys) under the reserved `kestrel-v1-open-` domain prefix with cryptographic `src_id` binding (`BLAKE2s-256("kestrel-v1-open-nodeid" || open_pub)[0..8]`). No deduplication, replay, or quota state may be recorded before signature verification succeeds, and relays MUST NEVER forward an unverified `OPEN` frame.
   2. `OPEN` MUST carry Open-class kinds only — never application ports, control commands, key-distribution (`SenderKeyDist`), admin (`Admin`), or state-changing payloads.
   3. Receiving an `OPEN` frame MUST NOT alter trust, key-store, routing (`NeighborTable`/`NextHopTable`), or group state and MUST NOT elicit an automatic reply. *Sole exception:* a device in active `DISTRESS` mode MAY answer signature-verified, incident-matched `INTERROGATE` requests with a broadcast `DISTRESS` frame within dedicated originator/relay caps, and the scheduled `DISTRESS` beacon cadence always takes precedence.
   4. `OPEN` traffic MUST be displayed as public and unverified (amber/hazard treatment, never green), strictly separated from keyed traffic, with deliberate user gestures required to transmit (`OPEN` compose mode never sticks).
   5. `OPEN` traffic MUST be metered under dedicated budgets isolated from keyed traffic: `TEXT` is shed first under load, while the `DISTRESS` family holds a reserved relay share ranked above keyed background traffic.
   6. The open identity (`open_ik`, `open_x25519`, open `src_id`, and open `(epoch, seq)` counters) MUST be cryptographically unlinkable to the node's private `NodeId` unless the user performs an explicit scoped link grant.
   7. No received frame of any kind — verified or unverified — may stop, pause, or lengthen an active `DISTRESS` transmit schedule; only a deliberate local user cancel terminates `DISTRESS`.

---

## 5. Explicit Non-Goals (Balanced High-Assurance Profile)

To keep per-packet wire overhead practical on 255-byte LoRa frames (a 26-byte wire header plus a 16-byte AEAD tag, 42 bytes of total overhead, leaving 213 bytes of encrypted payload):

1. **Full RF Metadata Anonymity / Mixnet Routing:** Intermediate blind relays read cleartext `src_id`, `dst_tag`, `epoch`, `seq`, `hop_limit`, `next_hop`, and `relay_id`. Passive RF observers (A1) can perform link-layer traffic analysis and timing correlation. *(A future Privacy Profile using ephemeral link-layer blinded tokens can layer cleanly via `version_type` without changing v1 core invariants.)*
2. **Protection Against Broadband Physical-Layer Jamming:** Continuous RF jamming or physical destruction of spectrum cannot be defeated cryptographically; Kestrel mitigates *protocol-level* low-duty-cycle amplification and LBT/duty-cycle starvation only.
3. **Post-Quantum Key Exchange in v1 LoRa Profile:** ML-KEM-768 ciphertexts (1088 bytes) exceed single-frame LoRa MTUs by >4x. Kestrel v1 uses Curve25519/Ed25519 with optional pre-shared symmetric key (PSK) mixing in Noise handshakes (`Noise_IKpsk2` / `Noise_XXpsk3`) to provide symmetric quantum resistance against harvest-now-decrypt-later (A1) for high-assurance deployments.
4. **Backward Compatibility With Legacy Mesh Protocols:** Kestrel v1 is intentionally non-derivative and wire-incompatible with existing unauthenticated mesh stacks.
