<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Kestrel Mesh Protocol & Firmware Stack

> **Repository:** `https://github.com/kitchensinklabs/kestrel`  
> **Release Status:** `v0.1.0-rc1` — Hardware-Validated on ESP32-P4 & ESP32-S3 SX1262 Boards, ProVerif 2.05 Formally Verified (5/5 Queries)  
> **License:** Dual-licensed under **Apache-2.0 OR MIT**  
> **Primary Targets:** ESP32-P4 (RISC-V), ESP32-S3 (Xtensa), ARM Cortex-M (`nRF54L`, `nRF52840`, `STM32WL`, `RP2350`), and Linux/POSIX

Kestrel is a clean-slate, security-first wireless mesh protocol and `#![no_std]` Rust firmware stack engineered for constrained sub-GHz/2.4 GHz radios (including LoRa PHYs with a 255-byte frame ceiling) as well as local encrypted BLE piconet, USB/serial, and IP links.

---

## Design Philosophy

Security and reliability invariants are built into the wire format and state machines from commit zero rather than retrofitted:

1. **Authenticated Envelopes Everywhere:** Every data and control frame is protected with RFC 8439 `ChaCha20-Poly1305` (full 128-bit tag) whose AAD covers the entire 20-byte immutable wire header plus implicit full-width recipient/group context (`RFC-0002`).
2. **Formally Verified Forward-Secret DMs & Authenticated Groups:** Direct messages use `Noise_IK_25519_ChaChaPoly_BLAKE2s` with symmetric/DH ratcheting and 6-digit out-of-band SAS confirmation. Default Mode A group channels use per-sender ratcheted Sender Keys signed with each sender's Ed25519 identity key, preventing intra-group spoofing even by compromised group members (`RFC-0003`, verified in ProVerif 2.05).
3. **Self-Certifying Identity & Persistent Anti-Replay:** Node IDs are 64-bit cryptographic hashes (`BLAKE2s-256`) of Ed25519 public keys. Persisted `(epoch, sliding-window)` tracking closes both cache-eviction and post-reboot replay windows.
4. **Adversary-Resistant Routing & Zero Amplification:** Broadcasts never trigger unicast NAKs or error replies. Next-hop routes are learned exclusively from cryptographically authenticated frames using 16-bit neighbor handles, bounded static queues, role-separated SNR-weighted CSMA/CA, and 70/30 regional duty-cycle enforcement (`RFC-0004`).
5. **Zero-Trust Companion, Storage, Bridge, & OTA Boundaries:** Companion transports require a `Noise_XX`/`Noise_IK` authenticated session. On-device state is persisted in filename-bound `KENC` v1 AEAD flash records. Remote admin is DM-only with 1-use hardware-TRNG challenges. IP/serial bridges forward opaque E2E ciphertext only when `ok_to_bridge` is set. OTA manifests require Ed25519 signatures, full-image BLAKE2s-256 digests, board-ID binding, and monotonic anti-rollback version floors (`RFC-0005`).
6. **Memory Safety & Clean-Slate Portability:** `kestrel-core`, `kestrel-hal`, `kestrel-radio-sx126x`, and `kestrel-node` are `#![no_std]`, `#![forbid(unsafe_code)]`, and zero-heap on packet paths, with a tested C11 static library ABI (`kestrel-ffi`) for C/C++/ESP-IDF/Zephyr integration.

---

## How Kestrel Compares to Existing Mesh Systems

No single mesh protocol is optimal for every use case. Below is an honest engineering comparison of **where Kestrel is stronger** and **where it is weaker or narrower** compared to **Meshtastic**, **MeshCore**, and **Reticulum (RNS)**.

### At-a-Glance Tradeoff Matrix

| Dimension | **Kestrel (`v0.1.0-rc1`)** | **Meshtastic** | **MeshCore** | **Reticulum (RNS)** |
|---|---|---|---|---|
| **Primary Niche** | Security-hardened bare-metal LoRa handhelds & local BLE piconets | Broad consumer/community off-grid LoRa mesh & telemetry | Structured multi-hop LoRa repeater & room-server networks | General-purpose, transport-agnostic cryptographic internetwork |
| **DM Cryptography** | `Noise_IK` + symmetric/DH ratchet (**forward-secret + PCS**, 6-digit SAS) | Static X25519/Curve25519 PKC (no per-message forward secrecy) | Static X25519 ECDH shared secret (no per-message forward secrecy) | Ephemeral X25519 Links (forward-secret) + Ed25519 identity |
| **Group Spoofing Defense** | **Mode A Ed25519-signed Sender Keys** (blocks intra-group spoofing) | Shared AES-CTR channel PSK (any channel holder can spoof any sender) | Shared channel key (no per-sender Ed25519 group signature) | Primarily point-to-point Links / LXMF & propagation nodes |
| **Formal Crypto Verification** | **ProVerif 2.05 (5/5 queries in CI)** | None | None | Independent security audits (no formal ProVerif model in CI) |
| **Bare-Metal MCU Footprint** | `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap core (~300 KB flash) | C++ firmware across 50+ MCUs | C++ firmware across ESP32/nRF52/RP2040 | Reference stack is Python/Linux (MCUs typically act as RNode TNCs or run minimal ports) |
| **LoRa Payload Overhead** | **Higher on Mode A groups** (26 B header + 16 B tag + 64 B Ed25519 sig) | Low (compact header, no per-packet Ed25519 group sig) | Very low (compact header + path bytes, no group Ed25519 sig) | Medium (designed for 500 B MTU; efficient over RNode/multi-transport) |
| **Transport Scope** | LoRa + Encrypted BLE Piconet (`RFC-0006`) + Serial/IP opaque bridge | LoRa + BLE/Wi-Fi companion + MQTT | LoRa + BLE/USB/Wi-Fi companion | **Broadest:** LoRa/RNode, Wi-Fi, TCP/UDP, I2P, packet radio, serial, multi-hop auto-routing |
| **Ecosystem & Maturity** | **Early (`v0.1.0-rc1`)** — 3 validated boards, CLI + on-device UI | **Largest** — tens of thousands of nodes, iOS/Android/Web apps, ATAK/GPS/sensors | **Growing fast** — polished mobile/desktop apps, active repeater deployments | **Mature** — LXMF, NomadNet, Sideband, multi-year real-world deployments |
| **License** | `Apache-2.0 OR MIT` | `GPL-3.0` | `MIT` (firmware/core; some companion apps proprietary) | `Reticulum License` (permissive MIT-style) |

---

### Kestrel vs. Meshtastic

#### Where Kestrel is better than Meshtastic
- **End-to-end cryptographic rigor:** Kestrel DMs use `Noise_IK` with forward secrecy and post-compromise ratcheting (verified in ProVerif 2.05) plus 6-digit SAS verification. Compromise of a node later does not decrypt past DM traffic.
- **No intra-group impersonation:** Meshtastic channels rely on a shared symmetric PSK, so anyone holding the channel key (including a single captured radio) can forge messages claiming to come from any other node on that channel. Kestrel Mode A groups authenticate every sender with Ed25519-signed ratcheted Sender Keys and support DM-based key rotation / member revocation.
- **Zero-trust boundaries by default:** Kestrel eliminates plaintext BLE/USB companion access (requiring `Noise_XX`/`Noise_IK`), removes shared-PSK/open MQTT plaintext decryption (opaque E2E forwarding gated by immutable `ok_to_bridge`), protects persisted state at rest in `KENC` v1 AEAD flash, enforces Ed25519 anti-rollback OTA manifests, and gates remote admin behind DM-only 1-use hardware-TRNG challenges.
- **Memory safety & deterministic parsing:** `#![forbid(unsafe_code)]`, zero-heap packet paths, and strict Deterministic CBOR validation eliminate entire classes of C/C++ buffer overflow and protobuf parser bugs.
- **Permissive licensing:** Dual `Apache-2.0 OR MIT` allows clean integration into open or commercial embedded products without GPL copyleft obligations.

#### Where Kestrel is worse than Meshtastic
- **Tiny installed base:** Meshtastic has tens of thousands of live nodes worldwide. If you turn on a Kestrel radio in a random city today, you will only hear other Kestrel nodes you or your team deployed.
- **Early hardware & app ecosystem:** Kestrel currently ships validated firmware for 3 LilyGO boards (`T-Display-P4`, `T-Deck`, `T3-S3`) with on-device UI and a host CLI (`kestrel-cli`). Meshtastic supports 50+ boards, native iOS/Android/Web apps, map overlays, ATAK plugins, store-and-forward, canned messages, and rich sensor/telemetry modules out of the box.
- **Smaller per-frame group text capacity:** Mode A's 64-byte Ed25519 signature + 16-byte Poly1305 tag + 26-byte wire header consume 106 bytes per LoRa packet, leaving fewer bytes per single-frame group text than a symmetric-only PSK frame.
- **Zero native compatibility with Meshtastic airframes:** By design (for both security and clean-slate IP provenance), Kestrel's core radio protocol cannot talk directly to Meshtastic radios on the same single SX1262 without a dedicated gateway node (see [Multi-Mesh Interop](#multi-mesh-interop-encrypted-ble-piconet--gateway-nodes)).

---

### Kestrel vs. MeshCore

#### Where Kestrel is better than MeshCore
- **Forward secrecy & post-compromise security (PCS):** MeshCore DMs derive a static ECDH shared secret between two node keys; if a node's static key is ever extracted, past recorded RF traffic can be decrypted. Kestrel's `Noise_IK` + symmetric/DH ratchet protects past messages (FS) and heals after ephemeral compromise (PCS).
- **Authenticated group sender keys & revocation:** Kestrel Mode A signs group traffic per sender with Ed25519 and distributes/rotates per-sender keys over forward-secret DMs, allowing clean member revocation without trusting all group holders not to spoof one another.
- **Formally verified & memory-safe core:** Kestrel's core crypto protocol is machine-checked in ProVerif 2.05 in CI, and the entire core/radio/node stack is `#![forbid(unsafe_code)]` Rust with encrypted `KENC` flash persistence and Ed25519 anti-rollback OTA.
- **Fully open end-to-end stack:** Core protocol, firmware, CLI, C11 FFI, and specs are all permissively dual-licensed (`Apache-2.0 OR MIT`).

#### Where Kestrel is worse than MeshCore
- **Community, apps, & turnkey infrastructure:** MeshCore already has polished mobile and desktop apps, an active user community, and widely deployed dedicated repeater and room-server networks.
- **Simpler, lower-overhead multi-hop repeater routing:** MeshCore's explicit path-recorded repeater forwarding is straightforward, battle-tested across long multi-hop chains, and carries less cryptographic overhead per packet than Kestrel's Ed25519-authenticated Mode A groups.
- **Broad board availability today:** MeshCore ships prebuilt firmware images for a wide range of Heltec, RAK, LilyGO, and SenseCAP boards, whereas Kestrel is still expanding its board-support packages beyond our initial ESP32-P4 and ESP32-S3 hardware bench.

---

### Kestrel vs. Reticulum (RNS)

#### Where Kestrel fits relative to Reticulum
Reticulum and Kestrel share a strong security-first philosophy (cryptographic self-certifying identities, zero central authority, no unauthenticated trust assumptions), **but they operate at different layers and target different hardware constraints**:

- **Reticulum** is a **general-purpose cryptographic networking stack** (closer in scope to a zero-trust replacement for IP/TCP + routing across heterogeneous links) that excels when connecting LoRa/RNode, Wi-Fi, Ethernet, I2P, packet radio, and serial links into a unified internetwork with LXMF store-and-forward messaging.
- **Kestrel** is a **purpose-built, bare-metal `#![no_std]` handheld mesh stack** designed from scratch to run the entire protocol, forward-secret DMs, Ed25519-authenticated LoRa multicast groups, routing, encrypted flash storage, and interactive touchscreen/keyboard UI directly inside a single low-power microcontroller with zero heap allocation and no companion Linux/Python host.

#### Where Kestrel is better than Reticulum (in its niche)
- **True zero-heap bare-metal MCU execution:** The complete Kestrel stack — crypto, Noise DMs, Mode A groups, routing, `KENC` flash persistence, and display UI — runs standalone on bare-metal ESP32-S3/ESP32-P4 (and cross-checks on `nRF52840`/`nRF54L`/`STM32WL`/`RP2350`) with no Python runtime, OS, or tethered phone/SBC required.
- **LoRa-native airtime & MAC tightness:** Kestrel's fixed 26-byte wire header, 16-bit neighbor handles, SNR-weighted CSMA/CA, `Client`-only duplicate relay cancellation, and 70/30 regional duty-cycle enforcement are tuned specifically for 255-byte half-duplex LoRa frames.
- **Native LoRa multicast groups with sender authentication:** Kestrel provides first-class Mode A Ed25519-signed Sender Key group chats directly over LoRa broadcast frames, whereas Reticulum focuses primarily on unicast cryptographic Links and LXMF propagation nodes.

#### Where Reticulum is better than Kestrel
- **True multi-transport internetworking:** Reticulum seamlessly routes across LoRa/RNode, Wi-Fi, TCP/UDP over the internet, I2P, packet radio, and serial links with automatic path discovery and transport bridging. Kestrel is intentionally scoped to constrained LoRa meshes plus local piconets and opaque point-to-point bridges.
- **Richer higher-layer ecosystem & larger transfers:** Reticulum + LXMF provide mature store-and-forward propagation networks, large-MTU streaming `Link`s and `Resource` transfers, and established applications (`NomadNet`, `Sideband`, `MeshChat`).
- **Years of real-world field testing:** Reticulum has a proven multi-year operational track record across diverse hardware and disaster/off-grid deployments.

---

### Multi-Mesh Interop: Encrypted BLE Piconet & Gateway Nodes (`RFC-0006`)

A single SX1262 LoRa transceiver cannot listen simultaneously across different center frequencies, bandwidths, spreading factors, and sync words. Rather than compromising Kestrel's security or bloating `kestrel-core` with third-party wire formats, **`RFC-0006`** defines a clean multi-radio architecture:

1. **Encrypted Kestrel-over-BLE Piconet:** Kestrel devices communicate locally over BLE GATT using Kestrel's own `Noise_IK` / Mode A encryption above the BLE layer — enabling zero-LoRa-airtime local chatter and multi-node personal area networks.
2. **Dedicated Multi-Radio Gateway Nodes:** Your primary handheld (e.g., `T-Display-P4` or `T-Deck`) always speaks pure Kestrel, while companion SX1262 nodes on your encrypted BLE piconet act as dedicated RF gateways to other networks (Meshtastic, MeshCore, Reticulum, etc.) via out-of-tree cross-platform adapters (such as `meshy`).
3. **Selective Policy-Gated Bridging with Non-Downgrade Guarantees:** Opt-in bridge rules selectively forward messages across networks while carrying explicit **provenance and trust-tier tags** inside `GatewayEnvelope` (`app_port = 6`) so bridged frames from weaker networks are clearly labeled on-device and can never masquerade as native Kestrel Ed25519/`Noise_IK`-verified messages.

See [RFC-0006: Encrypted BLE Piconet, Multi-Radio Gateways, and Selective Bridging](rfcs/RFC-0006-ble-piconet-and-gateway-bridging.md) for the complete wire, framing, and security specification.

---

## Hardware Validation & Supported Silicon

All core crates are CI-verified `#![no_std]` across `thumbv7em-none-eabihf` (`nRF52840`/`STM32WL`), `thumbv8m.main-none-eabihf` (`nRF54L`/`RP2350`), `riscv32imac-unknown-none-elf`, and `riscv32imafc-unknown-none-elf` (`ESP32-P4`).

Live over-the-air hardware validation (`v0.1.0-rc1`) runs continuously across three physical SX1262 boards (detailed in [docs/HARDWARE_VALIDATION.md](docs/HARDWARE_VALIDATION.md) and [firmware/README.md](firmware/README.md)):

| Board | Silicon | Radio | UI / Peripherals | Verified Capabilities |
|---|---|---|---|---|
| **LilyGO T-Display-P4 V1** | ESP32-P4 (RISC-V rev v1.0 ECO2) | SX1262 (915 MHz) | RM69A10 `568×1232` MIPI-DSI AMOLED + GT9895 touch + XL9535 | 720 Mbps zero-underrun DSI, 3-page touch UI (`DASH`/`CHAT`/`PEERS`), `KENC` flash persistence, DM pairing, `[PIN]` badges, `fb_snap` |
| **LilyGO T-Deck** | ESP32-S3 (Xtensa LX7, native BLE 5.0) | SX1262 (915 MHz) | ST7789V `320×240` TFT + I2C keyboard + Hall-effect trackball | `RouterBackbone` 2-hop relay, live Group/DM compose bar, `Noise_XX` USB companion, `OpaqueBridge`, on-device OTA verification, `fb_snap` |
| **LilyGO TLora T3-S3 V1.x** | ESP32-S3 (Xtensa LX7, native BLE 5.0) | SX1262 (915 MHz) | SSD1306 `128×64` 140 Hz OLED + status LED | `Client` node, persisted `AdminController` + monotonic OTA floor, remote 2-hop admin & HW-TRNG key rotation, `fb_snap` |

---

## Repository Layout

```text
kestrel/
├── CHARTER.md                         # Project governance, scope, and architectural axioms
├── PROVENANCE.md                      # Clean-slate IP provenance and contributor rules
├── CHANGELOG.md                       # Release history (v0.1.0-rc1)
├── Cargo.toml                         # Rust workspace (7 crates, zero-heap no_std core)
├── deny.toml                          # cargo-deny license & advisory gate
├── rfcs/
│   ├── RFC-0001-threat-model.md       # Adversary taxonomy (A1–A7) and security goals
│   ├── RFC-0002-wire-format.md        # 26-byte wire header, AEAD AAD, Deterministic CBOR
│   ├── RFC-0003-cryptography.md       # Ed25519/X25519 identity, Noise_IK, Mode A Sender Keys
│   ├── RFC-0004-routing-and-mac.md    # CSMA/CA, 70/30 duty cycle, NextHopTable, DoS limits
│   ├── RFC-0005-platform-api-ota.md   # HW entropy, Noise companion API, KENC, Admin, OTA
│   └── RFC-0006-ble-piconet-and-gateway-bridging.md # BLE piconet, GatewayEnvelope, selective bridge
├── crates/
│   ├── kestrel-core/                  # #![no_std], #![forbid(unsafe_code)] wire, crypto, router, admin, OTA
│   ├── kestrel-hal/                   # #![no_std] Radio, Clock, Rng, Storage, OtaFlash traits
│   ├── kestrel-hal-std/               # Linux/POSIX HAL implementation
│   ├── kestrel-radio-sx126x/          # #![no_std] Semtech SX1262 driver
│   ├── kestrel-node/                  # #![no_std] full node state machine, ReliableDmQueue, KENC boot
│   ├── kestrel-ffi/                   # C11 static library + kestrel.h + compiled ABI test suite
│   └── kestrel-cli/                   # Noise_XX companion chat, OTA signing, opaque bridge, monitor
├── firmware/
│   ├── kestrel-bench-app/             # Shared #![no_std] firmware app, KENC NOR flash, CLI/bridge
│   ├── esp32p4/                       # LilyGO T-Display-P4 V1 firmware (RISC-V)
│   └── esp32s3/                       # LilyGO T-Deck & T3-S3 V1.x firmware (Xtensa)
├── formal/
│   ├── kestrel_v1.pv                  # ProVerif 2.05 model: Noise_IK secrecy, auth, FS
│   ├── kestrel_pcs.pv                 # ProVerif 2.05 model: Post-Compromise Security (PCS)
│   └── kestrel_group_a3.pv            # ProVerif 2.05 model: Mode A A3 unforgeability
├── docs/
│   └── HARDWARE_VALIDATION.md         # Complete multi-board RF & display bring-up record
└── tests/
    ├── verify_vectors.py              # 56 independent Python cryptographic test vectors
    └── tamper_sweep.py                # 101 bit-flip & header/tag mutation rejection checks
```

---

## Quickstart & Verification

```bash
# 1. Build & run the full Rust workspace test suite + strict clippy
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 2. Verify independent Python reference vectors (56 checks) & tamper sweep (101 mutations)
python3 tests/verify_vectors.py
python3 tests/tamper_sweep.py

# 3. Build & execute the C11 FFI ABI integration suite
cargo build -p kestrel-ffi --release
cc -std=c11 -Wall -Wextra -Werror \
  -Icrates/kestrel-ffi/include \
  crates/kestrel-ffi/tests/c_abi_test.c \
  target/release/libkestrel_ffi.a \
  -lpthread -ldl -lm -o /tmp/kestrel_c_abi_test
/tmp/kestrel_c_abi_test

# 4. Run kestrel-cli (Noise_XX companion chat, OTA signing, opaque bridge, multi-board monitor)
cargo run -p kestrel-cli -- --help
```

For flashing instructions on **T-Display-P4**, **T-Deck**, and **T3-S3**, see [firmware/README.md](firmware/README.md).

---

## Specification & Documentation Index

- [CHARTER.md](CHARTER.md) — Project mission, architectural invariants, and governance.
- [PROVENANCE.md](PROVENANCE.md) — Clean-slate originality policy and allowed reference standards.
- [CHANGELOG.md](CHANGELOG.md) — Release history (`v0.1.0-rc1`).
- [docs/HARDWARE_VALIDATION.md](docs/HARDWARE_VALIDATION.md) — Multi-board RF, display, and protocol hardware validation report.
- [RFC-0001: Threat Model & Security Goals](rfcs/RFC-0001-threat-model.md)
- [RFC-0002: Wire Framing, Deterministic CBOR & AEAD Envelope](rfcs/RFC-0002-wire-format.md)
- [RFC-0003: Cryptography, Identity, Noise Handshakes & Sender-Key Groups](rfcs/RFC-0003-cryptography.md)
- [RFC-0004: Link Layer, Authenticated Routing, Anti-Replay & Congestion Control](rfcs/RFC-0004-routing-and-mac.md)
- [RFC-0005: Platform Security, Companion Noise API, Encrypted Storage & Signed OTA](rfcs/RFC-0005-platform-api-ota.md)
- [RFC-0006: Encrypted BLE Piconet, Multi-Radio Gateways, and Selective Bridging](rfcs/RFC-0006-ble-piconet-and-gateway-bridging.md)
