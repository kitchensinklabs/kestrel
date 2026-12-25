<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Changelog

All notable changes to **Kestrel** (`kitchensinklabs/kestrel`) are documented in this file.

## [0.1.0-rc1] - 2026-12-08

First hardware-validated release candidate of the clean-slate, `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap Kestrel v1 wireless mesh protocol stack across ESP32-P4 (RISC-V) and ESP32-S3 (Xtensa) SX1262 hardware.

### Core Protocol & Cryptography (`kestrel-core`, `kestrel-node`)
- **Wire & Framing (`RFC-0002`):** Fixed 26-byte wire header (`mutable[0..6] || immutable[6..26]`), AAD-protected immutable bytes, RFC 8949 Deterministic CBOR encoder/validator, and strict zero-counter/hop-invariance rejection.
- **Identity & Trust (`RFC-0003 §2`):** Self-certifying Ed25519 + X25519 `BEACON_IDENTITY`, partitioned `KeyStore` (`Pinned` + LRU `Observed`) with `promote_to_pinned` / `restore_pinned` preserving `(last_beacon_epoch, last_beacon_seq)`.
- **Forward-Secret Direct Messages (`RFC-0003 §3–§4`):** `Noise_IK_25519_ChaChaPoly_BLAKE2s` with 6-digit out-of-band SAS, symmetric send/recv ratchet, bounded skipped-key ring, and authenticated `ACK_RECEIPT`.
- **Authenticated Groups (`RFC-0003 §5`):** Default Mode A Ed25519-Signed Sender Keys (mitigating Adversary A3 intra-group spoofing), bounded post-Ed25519 forward ratchet lookahead (`MAX_SENDER_RATCHET_SKIP = 128`, updated from 32 in `KC-53`), DM-only `SenderKeyDist` (`app_port = 3`), and hardware-TRNG key rotation / member revocation.
- **Routing & DoS Hardening (`RFC-0004`):** Role-separated SNR-weighted CSMA/CA, 70/30 regional hourly duty-cycle tracker, authenticated ACK/LinkControl-learned `NextHopTable`, `ReliableDmQueue<8>` with 2-failure `TRANSIT_FALLBACK_FLOOD`, `Client`-only duplicate relay cancellation, 91-byte Ed25519 1-hop `LINK_CONTROL` probes, `OpaqueRelayLimiter`, and `HandshakeRateLimiter`.
- **Encrypted Flash Persistence (`RFC-0005 §4`):** `KENC` v1 (`ChaCha20-Poly1305` filename-bound AAD) A/B ping-pong NOR flash store persisting identity, monotonic boot epoch, role, bonded companion key, `AuthReplayTable` (`replay_tbl.bin`), `KeyStore` (`peers.bin`), rotated Mode A/B groups (`groups.bin`), and `AdminController` allowlist + monotonic OTA floor (`admin.bin`).
- **DM-Only Remote Admin, Signed OTA & Opaque Bridge (`RFC-0005 §3, §5, §6`):** Constant-time `AdminController` (`app_port = 4`, 16-byte 1-use 60s hardware-TRNG challenges), Ed25519 + BLAKE2s-256 anti-rollback OTA manifest verification, and key-less `OpaqueBridge` (`ok_to_bridge` consent, `TRANSIT_VIA_BRIDGE` loop guard, `OwnUplinkEcho` suppression, 2-hop downlink cap).

### Formal Verification, C11 FFI & Tooling (`formal/`, `kestrel-ffi`, `kestrel-cli`)
- **ProVerif 2.05:** Baseline formal security queries verified in CI (4 models: `kestrel_v1`, `kestrel_pcs`, `kestrel_group_a3`, and `kestrel_companion_xx` — 10 safety queries + 5 reachability sanity guards; see `formal/README.md` for exact scope).
- **C11 FFI (`kestrel-ffi`):** Full static library & C11 header (`kestrel.h`) with compiled & executed `-std=c11 -Wall -Wextra -Werror` end-to-end ABI test covering wire headers, Deterministic CBOR, beacons, `NodeId`, `KENC` v1, `SenderKeyDist`, signed OTA manifest + image verification, and tamper/rollback rejection.
- **Host CLI (`kestrel-cli`):** Zero-trust `Noise_XX` USB companion client (`pair`, `status`, `cmd`, interactive `chat`, on-device `ota-check`), offline OTA release signing (`ota-keygen`, `ota-sign`, `ota-verify`), zero-knowledge `bridge` daemon, and multi-board `monitor` live topology observer.

### Bare-Metal Hardware Firmware (`firmware/`)
- **LilyGO T-Display-P4 V1 (ESP32-P4 rev v1.0 ECO2 + SX1262 + RM69A10 `568×1232` AMOLED + GT9895 touch):** 720 Mbps/lane Burst MIPI-DSI (`hi0=0x0 hi1=0x0 brg_raw=0x0 vid_mode=0xb702 vid_hline=1227`), 9-clock open-drain `I2C0` bus recovery, 3-page touch UI (`DASH`/`CHAT`/`PEERS`) with peer DM targeting & gold `[PIN]` badges, and lossless RLE16+Base64 `fb_snap`.
- **LilyGO T-Deck (ESP32-S3 + SX1262 + ST7789V `320×240` TFT + I2C keyboard + Hall-effect trackball):** 3-page trackball/keyboard UI with live Group/DM compose bar, peer DM targeting, `[PIN]` badges, and zero-heap banded `fb_snap`.
- **LilyGO TLora T3-S3 V1.x (ESP32-S3 + SX1262 + 140 Hz SSD1306 `128×64` OLED):** Flicker-free OLED telemetry + `fb_snap`.
- **Multi-Silicon Embedded CI Matrix:** Verified `#![no_std]` cross-compilation across `thumbv7em-none-eabihf`, `thumbv8m.main-none-eabihf`, `riscv32imac-unknown-none-elf`, and `riscv32imafc-unknown-none-elf`.
