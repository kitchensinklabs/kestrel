<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Kestrel v1 — Live 3-Node Cross-Architecture Hardware Validation Report

**Date:** 2026-12-07  
**RF Band / Profile:** US 915 MHz ISM — `906.875 MHz`, `BW 250 kHz`, `SF9`, `CR 4/5`, `Preamble 16`, `Sync Word 0x5464`, Bench TX Power `+8 dBm`  
**Stack Under Test:** 100% pure Rust `#![no_std]` (`kestrel-core`, `kestrel-hal`, `kestrel-radio-sx126x`, `kestrel-node`, `kestrel-bench-app`) on bare-metal `esp-hal 1.2`

---

## 1. Hardware Testbed

| Node | Board | MCU / ISA | Radio & Bus | Display / LED | Kestrel Role | Flash Size |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Alice** | LilyGO TLora T3-S3 V1.x | ESP32-S3 (Xtensa LX7, rev v0.2) | Semtech SX1262 (`SPI2`, `CS=7`, `RST=8`, `BUSY=34`, `DIO1=33`, `TCXO 1.8V`) | SSD1306 128×64 I2C OLED (`SDA=18, SCL=17`) + Green LED (`GPIO37`) | `Client` | 273,808 B |
| **Relay** | LilyGO T-Deck | ESP32-S3 (Xtensa LX7, rev v0.2) | Semtech SX1262 (`SPI2` shared, `PWR=10`, `CS=9`, `RST=17`, `BUSY=13`, `DIO1=45`, `TCXO 1.8V`) | ST7789V 320×240 Color IPS TFT (`CS=12`, `DC=11`, `BL=42`) | `RouterBackbone` | 265,312 B |
| **Bob** | LilyGO T-Display-P4 V1 | ESP32-P4 (RISC-V `rv32imafc`, rev v1.0 / ECO2) | Semtech SX1262 (`SPI2`, `CS=24`, `BUSY=6`, XL9535 `0x20` `IO16=RST`, `IO17=DIO1`, `IO0=3V3_EN(low)`, `IO1=SKY13453(high)`, `TCXO 1.6V`) | RM69A10 568×1232 MIPI-DSI AMOLED + GT9895 Touch (`0x5D`) | `Client` | 304,288 B |

All three nodes passed hardware SX1262 silicon identification (`0x0320` = `"SX1261"`) and zero device error checks (`dev_err = 0x0000`) on boot.

---

## 2. Live On-Air RF Validation Results

| # | Test Scenario | Architecture Path | Verified Outcome | Observed RF Metrics |
| :--- | :--- | :--- | :--- | :--- |
| 1 | **Self-Certifying `BEACON_IDENTITY` + KeyStore** | All 3 nodes | Ed25519 signature + BLAKE2s-256 `NodeId` binding verified across all 3 boards; duplicate relayed beacons caught by `(epoch, seq)` replay window; own-echo suppression verified (`[KESTREL ECHO] suppressed`) | RSSI `-11` to `-54 dBm`, SNR `+10.25` to `+11.50 dB` |
| 2 | **CSMA/CA Role Priority** | `RouterBackbone` vs `Client` | `T-Deck` (`RouterBackbone`) scheduled relays at `75 ms` vs `Client` (`T3-S3` / `T-Display-P4`) at `650 ms` | Verified per `RFC-0004` |
| 3 | **Cross-Arch `Noise_IK` Handshake + SAS** | Xtensa LX7 ↔ RISC-V | `T3-S3` sent `DM_HS_MSG1` (123 B); `T-Display-P4` derived `SAS = 928549`, dropped `T-Deck`'s relayed duplicate of `DM_HS_MSG1` as `Replay`, and replied `DM_HS_MSG2` (75 B); `T3-S3` derived matching **`SAS = 928549`** | Direct RSSI `-31` / `-35 dBm`, SNR `+11.00` / `+11.50 dB` |
| 4 | **True 2-Hop Blind-Relay DM + ACK (Forward)** | `T3-S3` → `T-Deck` (blind) → `T-Display-P4` | Both endpoints enforced `relayed on` (dropped 0-hop direct frames). `T-Deck` blindly relayed opaque ciphertext (`85 B`, `new_hop_limit=2`); `T-Display-P4` decrypted `hops=1` plaintext (`2-hop via T-Deck: Xtensa->RISC-V!`) and emitted authenticated `ACK_RECEIPT` (`52 B`); `T-Deck` blindly relayed ACK (`new_hop_limit=0`); `T3-S3` verified `ACK_RX` (`hops_obs=1, rx_hops=1`) | Relayed DM: `-55 dBm / +10.50 dB`; Relayed ACK: `-10 dBm / +10.50 dB` |
| 5 | **True 2-Hop Blind-Relay DM + ACK (Reverse)** | `T-Display-P4` → `T-Deck` (blind) → `T3-S3` | `T3-S3` ignored direct 0-hop, decrypted `T-Deck`'s `hops=1` relay (`2-hop reply from ESP32-P4 RISC-V!`), emitted authenticated `ACK_RECEIPT`; `T-Display-P4` ignored direct 0-hop and verified `T-Deck`'s relayed `ACK_RX` (`hops_obs=1, rx_hops=1`) | Relayed DM: `-10 dBm / +10.25 dB`; Relayed ACK: `-55 dBm / +10.50 dB` |
| 6 | **Mode A Ed25519-Signed Sender-Key Group** | `T-Display-P4` → `T3-S3` & `T-Deck` | `GROUP_DATA` (`146 B`) decrypted and individually Ed25519-verified (`mode=A-Ed25519`) by both `T3-S3` and `T-Deck`; relayed duplicate rejected by replay filter | `T3-S3`: `-31 dBm / +11.00 dB`; `T-Deck`: `-52 dBm / +11.00 dB` |

---

## 3. Real-World Hardware & Protocol Findings Fixed During Bring-Up

1. **SX1262 Calibration Order & Wall-Clock BUSY Wait (`crates/kestrel-radio-sx126x`):**
   - `SetPacketType(LORA)` and `SetStandby(STDBY_XOSC)` TCXO warm-up must precede `CalibrateImage` and `SetRfFrequency` for reliable PLL lock across SX1262 module steppings.
   - Replaced fixed iteration spin counts on `BUSY` with a wall-clock bounded fallback (`500 ms` via `delay_ms(1)`), preventing premature timeout on fast 360 MHz RISC-V cores.
2. **On-Air Collision Avoidance & Handshake Replay Protection (`firmware/kestrel-bench-app`):**
   - Live RF testing caught an on-air collision when a responder transmitted `DM_HS_MSG2` (`160 ms`) simultaneously with the backbone relay forwarding `DM_HS_MSG1` (`60..250 ms`). Spacing reply TX (`DM_HS_MSG2` / `ACK_RECEIPT`) to `420 ms` eliminated the collision.
   - Live RF testing also caught a relayed duplicate of `DM_HS_MSG1` (`hops=1`) re-triggering responder session creation and overwriting the just-negotiated session. Adding `(src_id, epoch, seq)` duplicate suppression on `DM_HS_MSG1` eliminated the race cleanly.
3. **ESP32-P4 Silicon Revision v1.0 (ECO2) vs v3.0 (ECO5) Notes (`firmware/esp32p4`):**
   - `esp-hal 1.2` defaults to ESP32-P4 rev v3.0+ (ECO5), which differs from rev v1.0 (ECO2) in three hardware interfaces: (a) CLIC `mintthresh` (`0x2080_0008` MMIO vs CSR `0x347`) and `mintstatus` (CSR `0x346` vs `0xFB1`), (b) L2 cache placement (`0x4FF8_0000..0x4FFC_0000` on ECO2 vs bottom of L2MEM on ECO5), and (c) Mask ROM symbol table (`esp32p4.rom.{ld,libgcc.ld,rvfp.ld}` vs `eco5`). See [`firmware/README.md`](../firmware/README.md) for exact build flags for both ECO2 and ECO5 silicon.

## Phase 6: Reboot-Safe `KENC` v1 Flash Persistence & Live `Noise_XX` Companion Verification

All three hardware nodes were upgraded with `KencFlashStorage` (crash-safe A/B ping-pong 4 KiB NOR flash slots at `0x9000` / `0xA000` with `BLAKE2s-256` integrity trailer and per-key `KENC` v1 `ChaCha20-Poly1305` AEAD envelopes) and the `@KS` `Noise_XX_25519_ChaChaPoly_BLAKE2s` companion server:

| Verification Check | T3-S3 (ESP32-S3 Xtensa) | T-Deck (ESP32-S3 Xtensa) | T-Display-P4 (ESP32-P4 RISC-V) |
| :--- | :--- | :--- | :--- |
| **Persisted `NodeId` across hard resets & reflashes** | `2be498e8d701046d` (**PASS**) | `e1ef061c17321255` (**PASS**) | `cbff8051a73113ec` (**PASS**) |
| **Monotonic `boot_epoch` (`RFC-0004 §1.1`)** | `4 -> 5 -> 6` (**PASS**) | `3 -> 4 -> 5` (**PASS**) | `6 -> 8 -> 12 -> 13` (**PASS**) |
| **Live `kestrel-cli` `Noise_XX` pairing + 6-digit SAS** | `sas=836040` (**PASS**) | `sas=105673` (**PASS**) | `sas=598394` (**PASS**) |
| **Bonded reconnect (`bonded=true` from `KENC` flash)** | `sas=923053` (**PASS**) | Verified (**PASS**) | `sas=975217` post-reset (**PASS**) |
| **Encrypted `Noise_XX` companion -> live LoRa TX/relay** | Queued 141B Mode A group (**PASS**) | Relayed live (`rly=1`) (**PASS**) | Verified (`dev_err=0x0000`) (**PASS**) |
| **Live On-Board Display Dashboard** | 128×64 SSD1306 I2C OLED (`0xD5=0xF0` ~140 Hz) + GPIO37 LED (**PASS**) | 320×240 ST7789V SPI TFT + I2C Keyboard (`0x55`) + Trackball (`GPIO0`) (**PASS**) | 568×1232 **RM69A10 MIPI-DSI AMOLED** + GT9895 Touch (`0x5D`) + 32 MB HEX PSRAM @ 125 MHz double-buffered VDMA (**PASS**) |

---

## Phase 9: Zero-Error MIPI-DSI AMOLED Bring-Up, On-Device Controls & Mode A Ratchet Recovery

1. **ESP32-P4 RM69A10 `568×1232` MIPI-DSI Zero-Underrun Pipeline (`firmware/esp32p4`):**
   - Verified on ESP32-P4 rev v1.0 (ECO2) silicon with **`MIPI_DSI_HOST::INT_ST0 = 0x0`, `INT_ST1 = 0x0`, `DSI_BRG::INT_RAW = 0x0`**, steady **50 Hz** VDMA frame cadence (`ch_st = 0x1`), and seamless recovery across ~70 ms `KENC` NOR flash erases.
   - Root causes resolved via live MMIO telemetry:
     - Cleared `CMD_MODE_CFG.ack_rqst_en` (`0x500A_0068` bit 1) before DCS writes so `DsiDbi` does not wedge Lane 0 waiting for BTA ACK.
     - Switched init delays from Mask ROM `ets_delay_us` to hardware `SYSTIMER` and sequenced RM69A10 brightness `0x51=0x00 -> 0x11 SLPOUT (120 ms) -> 0x29 DISPON (40 ms) -> 0x51=0xFF`.
     - Configured `MipiDsiPhyPllRefclkConfig::new(Xtal, 1)` (`M=50, N=1`) to run D-PHY at exact **1000 Mbps/lane** on ECO2's fixed 20 MHz `PLL_F20M` refclk (eliminating 50% vertical squish and `dpi_pld_wr_err`).
     - Upgraded system clocks to `CpuClock::_200MHz` (`200 MHz` CPU/MEM/SYS) and switched Synopsys DSI Host (`0x500A_0038`) to **Non-Burst with Sync Pulses (`vid_mode_type = 0`)** at `60 MHz` DPI (`PLL_F240M / 4`), eliminating `DPI_BUFF_PLD_UNDER (0x80000)` bottom-half diagonal scanline skew.
     - Fixed DW-GDMA interrupt masking (`write_with_zero` before `CH_EN=1`, `IOC_BLKTFR`, `ARLEN=15/AWLEN=15`, `blk_tfr_resumereq0()` + cache writeback on LLI underrun).
2. **Interactive On-Device Controls & Display Refinements (All 3 Boards):**
   - **T-Display-P4:** True-black AMOLED obsidian card UI with bezel-safe margins (`x=24..544`) and live **GT9895 capacitive touch** (`0x5D` I2C0) wired to 3 bottom touch buttons: `BEACON`, `PING` (Mode A Ed25519 group broadcast), and `BR` (live LP DCS `0x51` brightness cycling `100% -> 55% -> 20%`).
   - **T-Deck:** Deep-obsidian ST7789V TFT layout with bordered cards, live bottom **Keyboard Compose Bar** (`0x55` I2C0 keyboard typing/backspace/Enter-to-send Mode A Ed25519 group broadcast), and **Trackball center click** (`GPIO0`) for immediate signed beacon.
   - **T3-S3:** Raised SSD1306 oscillator/refresh from `0xD5, 0x80` to `0xD5, 0xF0` (~140+ Hz) to eliminate camera rolling-shutter scan banding, plus crisp 1 px inverted header separation.
3. **Mode A Sender-Key Bounded Forward Ratchet Recovery (`crates/kestrel-core/src/group.rs`):**
   - Live 3-board RF testing revealed that a single dropped LoRa `GROUP_DATA` frame (half-duplex collision) or a routine same-epoch re-beacon could desynchronize a peer's Mode A sender chain key.
   - Added `MAX_SENDER_RATCHET_SKIP = 32` bounded forward lookahead inside `GroupChannel::decrypt_group` — executed strictly *after* Ed25519 signature verification (zero unauthenticated DoS surface, strict forward secrecy preserved, no chain mutation on failure) — plus epoch-bound peer chain tracking and widened boot-beacon jitter in `kestrel-bench-app`.
   - Live 3-board RF verification confirmed automatic 1-step ratchet recovery across a missed `GROUP_DATA` frame (`T3-S3 -> P4 & T-Deck`, `mode=A-Ed25519`, RSSI `-22` to `-31 dBm`, SNR `+10.50 dB`) and full 3-board Mode A delivery (`T-Deck -> P4 & T3-S3`).

---

## Phase 10: Zero-Trust `SenderKeyDist`, ACK-Learned `NextHopTable`, DoS Limiters & `KENC` Replay Persistence

1. **T-Display-P4 Boot-Order & Underrun Phase Lock (`firmware/esp32p4`):**
   - Moved `KENC` flash open & boot-epoch NOR sector erase *ahead* of `Rm69a10Display::init()`, started `DsiDpi` directly in Non-Burst Sync Pulses (`vid_mode_type = 0`), set `fifo_underrun_discard_vcnt = 0`, and added automatic `DSI_BRG` + VDMA stream phase resynchronization on underrun inside `DsiDpi::commit()`, eliminating horizontal pixel-stream wraparound permanently (including across runtime `KENC` flash writes).
2. **Production RFC-0003 §5.1 Mode A `SenderKeyDist` (`app_port = 3`) & Member Revocation:**
   - Implemented Deterministic CBOR `SenderKeyDist` in `kestrel-core::group` and C11 FFI (`kestrel_encode_sender_key_dist` / `kestrel_decode_sender_key_dist`, passing `cc -std=c11 -Wall -Wextra -Werror`), with automatic DM-only installation (`RxEvent::SenderKeyInstalled`) and hardware-TRNG rotation (`rotate_own_sender_key`) in `kestrel-node`.
   - **Live 3-Board RF Proof (`906.875 MHz`, SF9, BW 250 kHz):**
     - `T-Display-P4` (RISC-V) ↔ `T3-S3` (Xtensa) established `Noise_IK` DM with matching **`SAS = 901318`**.
     - `T-Display-P4` ran hardware-TRNG `rekey` and distributed its fresh Mode A chain key **only** to `T3-S3` over a 2-hop blind-relayed `SKD_DM` (`124 B`) through `T-Deck` -> `T3-S3` logged `[KESTREL SKD_RX] from=cbff8051a73113ec grp=0 sender_epoch=77 hops=1` and returned an authenticated `ACK_RECEIPT` (`52 B`).
     - Post-rekey Mode A `GROUP_DATA` (`136 B`, `"Phase 10 rekey verified!"`) was decrypted and Ed25519-verified by `T3-S3` (`mode=A-Ed25519`, `-26 dBm / +10.75 dB`), while revoked `T-Deck` dropped decryption with `reason=AuthFailed` (still blindly relaying ciphertext).
3. **Authenticated `NextHopTable` (`RFC-0004 §2.3`) & DoS Rate Limiters (`RFC-0004 §2.2`, `RFC-0003 §3.1`):**
   - Upon verifying `T3-S3`'s relayed `ACK_RECEIPT`, `T-Display-P4` learned `T-Deck`'s 16-bit handle **`0xefe1`** in `NextHopTable` (`active_next_hops=1`) and transmitted its subsequent 2-hop DM directed (`[KESTREL DM_TX] to=2be498e8d701046d next_hop=0xefe1 len=72`), decrypted by `T3-S3` (`hops=1`, `"Directed via NextHop!"`).
   - Added fixed-size zero-heap `OpaqueRelayLimiter` (4/10s per-source, 20/10s global) inside relay admission and `HandshakeRateLimiter` (4/s global, 1/10s per unknown source) on `DM_HANDSHAKE`.
4. **Persisted `AuthReplayTable` in `KENC` v1 Flash (`RFC-0004 §1`):**
   - Implemented panic-free `save_replay_table` / `load_replay_table` (`replay_tbl.bin` inside `KENC` v1 AEAD storage), automatically restored inside `KestrelNode::boot_with_storage` and live-verified on ESP32-P4 (`[KESTREL REPLAY_SAVE] persisted=true`).

---

## Phase 11: Reliable DM Queue, `LINK_CONTROL` 1-Hop Probes, Duplicate Relay Cancellation & All-Board `fb_snap`

1. **720 Mbps Burst Mode P4 Alignment Lock & Cross-Board `fb_snap` Diagnostics:**
   - Tuned ESP32-P4 RM69A10 MIPI-DSI to `720.0 Mbps/lane` (`M=36, N=1` on ECO2 20 MHz refclk) + `60.0 MHz` RGB565 in Burst with Sync Pulses (`vid_mode_type = 2`, exact `1.500×` ratio, `vid_hline = 1227`, `379 B` peak FIFO < 512 B). Live silicon telemetry verified **`hi0=0x0 hi1=0x0 brg_raw=0x0 vid_mode=0xb702 vid_hline=1227`**.
   - Added lossless RLE16 + Base64 framebuffer snapshot capture (`fb_snap`) across **all three physical boards** (`T-Display-P4` `568×1232` PSRAM front buffer, `T-Deck` `320×240` zero-heap banded canvas, `T3-S3` `128×64` SSD1306 page buffer) and verified 100% pixel reconstruction on all three (`699,776/699,776`, `76,800/76,800`, `8,192/8,192`).
   - Added RFC-0004-compliant timer-driven periodic discovery beacons (`45 s + jitter`, zero broadcast amplification) and non-clobbering `GROUP A-Ed25519` headlines so any rebooted board automatically rediscovers running peers without overwriting active chat messages.
2. **RFC-0004 Reliable DM Retransmission, Duplicate Relay Cancellation & 1-Hop `LINK_CONTROL` Probes:**
   - Implemented zero-heap `ReliableDmQueue<8>` (2 directed retries → automatic `NextHopTable` eviction + `TRANSIT_FALLBACK_FLOOD` on attempt #3; cancelled strictly by verified `ACK_RECEIPT`), `RelaySeenRing::should_cancel_queued_relay` (`Client`-only cancellation on distinct `relay_id`), and 91-byte Ed25519-authenticated 1-hop `LINK_CONTROL` probes (`hop_start=0, hop_limit=0`, never relayed).
   - **Live 3-Board RF Proof:** `T-Deck` transmitted `LINK_PROBE` (`91 B`) → both `T-Display-P4` (`-42 dBm / +10.25 dB`) and `T3-S3` (`-29 dBm / +10.75 dB`) verified `handle=0xefe1 role=2` and populated `NextHopTable` (`active_next_hops=1`), followed by simultaneous Mode A group delivery (`"Kestrel Phase 11 LIVE!"`) verified across all three captured screenshots.
3. **Multi-Silicon Embedded CI Matrix (`CHARTER.md` Phase 4):**
   - Extended `.github/workflows/ci.yml` to verify `#![no_std]` cross-compilation of `kestrel-core`, `kestrel-hal`, `kestrel-radio-sx126x`, `kestrel-node`, `kestrel-ffi`, and `kestrel-bench-app` across **ARM Cortex-M4F (`thumbv7em-none-eabihf` — nRF52840 / STM32WL)**, **ARM Cortex-M33 (`thumbv8m.main-none-eabihf` — nRF54L / RP2350)**, and **RISC-V (`riscv32imac` / `riscv32imafc` — ESP32-P4)**.

---

## Phase 12: `KENC` Persisted `KeyStore`, Multi-Page Touch/Trackball UI, P4 I2C0 Bus Recovery & Signed OTA CLI

1. **Zero-Wait Reboot `KeyStore` Persistence (`peers.bin` inside `KENC` v1 AEAD Flash):**
   - Implemented panic-free `save_keystore` / `load_keystore` (`peers.bin`, magic `"KPRS"`, up to 16 peers × 79 B = 1,270 B) in `kestrel-node` with cryptographic identity re-verification (`derive_node_id`, non-low-order X25519 check) in `kestrel-core::crypto::KeyStore::restore_observed`, automatically loaded inside `KestrelNode::boot_with_storage()` and pre-seeding bench Mode A sender chains at `t = 0 ms`.
   - Added textbook 9-clock open-drain `I2C0` bus recovery (`GPIO7 SDA` / `GPIO8 SCL`) before `I2c::new(...)` on `T-Display-P4` so warm RTS resets mid-GT9895/XL9535 read never leave `SDA` latched low.
   - **Live Hardware Proof (Zero-Wait Reboot):**
     - `T-Display-P4` persisted `peers=2` (`e1ef061c17321255` + `2be498e8d701046d`) into `KENC` flash (`gen=105`), executed an isolated hardware reset (`epoch=93, gen=107, peers=2`), and immediately decrypted `T-Deck`'s Mode A Ed25519 `GROUP_DATA` (`"ZERO WAIT REBOOT OK!"`, `rssi=-31 dBm, snr=+10.75 dB`) with **zero re-beacon** from `T-Deck` — while preserving zero-underrun MIPI-DSI alignment (`hi0=0x0 hi1=0x0 brg_raw=0x0 vid_mode=0xb702 vid_hline=1227`).
2. **Multi-Page Interactive UI (`DASH` / `CHAT` / `PEERS`) on P4 Touchscreen & T-Deck Trackball:**
   - Added rolling 4-entry `chat_log`, 6-entry `peer_list` with learned `NextHopTable` handles, and serial `page <0|1|2>` / `save_peers` commands in `kestrel-bench-app`.
   - **T-Display-P4 (`568×1232`):** Upgraded bottom GT9895 capacitive touch bar to 4 buttons (`BCN` | `PING` | `DASH/CHAT/PEER` | `BR100`) with full-resolution `DASH`, `CHAT`, and `PEERS` views (verified visually via `fb_snap` on all 3 pages).
   - **T-Deck (`320×240`):** Wired Hall-effect directional trackball (`GPIO1/2/3/15`, 280 ms debounce) to cycle `[1/3] DASH`, `[2/3] CHAT`, and `[3/3] PEERS` while keeping the live bottom I2C keyboard compose bar active on every page (verified visually via `fb_snap` on all 3 pages).
   - **T3-S3 (`128×64`):** Verified live `fb_snap` OLED output showing Mode A group traffic alongside `P4` and `T-Deck`.
3. **Signed OTA Release Tooling (`RFC-0005 §6`, `kestrel-cli`):**
   - Added `encode_ota_manifest` in `kestrel-core::ota` and `ota-keygen` / `ota-sign` / `ota-verify` subcommands in `kestrel-cli` (panic-free, zero indexing).
   - End-to-end verified signing and anti-rollback verification of the compiled `kestrel-fw-esp32p4` binary (`122 B` signed CBOR+Ed25519 manifest, `board=0x4b535034`, `ver=0.12.0`, `sec_ver=12`).

---

## Phase 13: Persisted Rekeyed Mode A Groups (`groups.bin`), On-Device DM Target UI & Interactive `Noise_XX` CLI

1. **Persisted Post-Rekey Mode A Sender Keys (`groups.bin` in `KENC` v1 AEAD Flash):**
   - Implemented panic-free `save_groups` / `load_groups` (`groups.bin`, magic `KGRP`, up to 2 groups × 16 sender chains, stack-zeroized) in `kestrel-node` and bumped `KencFlashStorage::MAX_RECORD_PLAINTEXT_LEN` to `1536 B`.
   - Automatically loaded inside `KestrelNode::boot_with_storage()`, auto-saved on `rekey` and `RxEvent::SenderKeyInstalled`, and guarded so routine peer discovery beacons never overwrite rotated/SKD sender chains.
   - **Live 3-Board Cold-Reboot Rekey Proof:**
     - `T-Display-P4` ran hardware-TRNG `rekey` (`groups_saved=true`) and distributed its rotated Mode A key over `Noise_IK` `SKD_DM` (`124 B`) strictly to `T-Deck` (`[KESTREL SKD_RX]`).
     - `T-Display-P4` executed a standalone hardware reset (`epoch=96, gen=115, peers=2, grps=3`, zero-underrun `hi0=0x0 hi1=0x0 brg_raw=0x0 vid_mode=0xb702 vid_hline=1227`).
     - Immediately post-reboot (zero re-`SKD_DM`), `T-Display-P4` transmitted `GROUP_DATA` (`"POST REBOOT REKEY OK!"`) → **`T-Deck` decrypted & Ed25519-verified it (`-22 dBm / +11.25 dB`)**, while revoked **`T3-S3` dropped decryption with `reason=AuthFailed`** (and still blindly relayed ciphertext).
2. **Standalone On-Device Peer Selection & Direct `Noise_IK` DM UI (`T-Display-P4` + `T-Deck`):**
   - **T-Display-P4 (`568×1232`):** Tapping any peer card on `PEERS` toggles it as the active DM target (`>E1EF061C17321255`, `SAS:999277 [DM]`); bottom button #2 dynamically switches `PING` (Group) ↔ `PAIR` (unpaired DM) ↔ `DM TX` (paired DM).
   - **T-Deck (`320×240`):** Left/Right trackball switches pages (`DASH`/`CHAT`/`PEERS`); Up/Down cycles target peer (`GROUP` ↔ peers); center click initiates `Noise_IK` pairing on `PEERS`; bottom compose bar switches dynamically (`> GRP:` vs emerald `> DM CBFF: TYPE + ENT`).
   - Live RF + `fb_snap` verified matching `SAS = 999277`, direct reliable DM `"Phase 13 DM LIVE!"` + authenticated `ACK_RECEIPT`, and crisp layout across all three boards.
3. **Interactive `kestrel-cli` `Noise_XX` Chat & On-Device `ota-check` (`RFC-0005 §2, §6`):**
   - Added encrypted `@KS` companion commands `peers`, `tail`, `dm_init`, `dm`, and `ota_check` (`MAX_COMPANION_BYTES = 384`) plus `kestrel-cli --port <dev> chat` and `ota-check`.
   - Verified live over `Noise_XX` against physical `T-Deck`: accepted signed `0.13.0` (`sec_ver=13 >= 13`) manifest (`ok ota_verified board=0x4b535034 ver=0.13.0 sec_ver=13 size=5668972`), rejected rollback (`min_sec=14`), and executed live encrypted `chat` (`/status`, `/peers`, `/tail`, group broadcast).

---

## Phase 14: 2-Hop DM-Only Remote Admin RPCs, Peer Pinning (`[PIN]`) & Zero-Knowledge Opaque Bridge (`RFC-0005 §3, §5`)

1. **Non-Evictable Peer Pinning (`KeyStore::promote_to_pinned`, `KENC` `peers.bin`):**
   - Upgraded `KeyStore::restore_pinned` / `promote_to_pinned` in `kestrel-core` and `load_keystore` in `kestrel-node` to preserve `(last_beacon_epoch, last_beacon_seq)` across promotion and reboot.
   - Added `pin <16hex>` (serial & encrypted `@KS` companion) and gold **`[PIN]`** badges on `T-Display-P4` and `T-Deck` `PEERS` screens, visually verified via lossless `fb_snap` (`p4_p14_peers_pin.png`, `tdeck_p14_peers_pin.png`) with zero MIPI-DSI underruns (`hi0=0x0 hi1=0x0 brg_raw=0x0 vid_mode=0xb702 vid_hline=1227`).
2. **2-Hop DM-Only Remote Administration (`AdminController`, `app_port = 4`, `RFC-0005 §3`):**
   - Wired constant-time `AdminController` (DM-only enforcement, 16-byte 1-use 60s hardware-TRNG challenges, `GetStatus`, `RequestChallenge`, `SetRole`, `RotateKeys`, `FactoryReset`, `StageOta`) into `kestrel-bench-app` with `1,350 ms` half-duplex reply spacing past backbone ACK relays.
   - **Live 2-Hop RF Proof (`P4 -> T-Deck backbone -> T3-S3` with `relayed on`, `SAS = 006555`):**
     - Unauthorized `admin_status` → denied (`[KESTREL ADMIN_DENY] err=Unauthorized`).
     - Post-`admin_allow`: `admin_status` → executed on `T3-S3` (`hops=1`) and returned encrypted DM `ADMIN_OK t3-s3 ...` to `P4`.
     - Destructive `admin_rekey` without challenge → denied (`err=InvalidChallenge`).
     - `admin_chal` → `T3-S3` issued 16-byte TRNG nonce over DM → `admin_rekey` executed (`op=RotateKeys rotated=true`, saved to `KENC` `groups.bin`) and replied `ADMIN_OK rotated=true` → immediate replay of the same challenge nonce rejected (`err=InvalidChallenge`).
3. **Zero-Knowledge Opaque Bridge Gateway (`OpaqueBridge`, `kestrel-cli bridge`, `RFC-0005 §5`):**
   - Wired `bridge <on|off>`, `group_bridge <text>` (`ok_to_bridge = true`), `@KS BR_UP <hex>` uplink, and `@KS BR_DN <hex>` downlink into `kestrel-bench-app`, plus the key-less `kestrel-cli bridge <port_a> <port_b> [duration_secs]` host daemon.
   - **Live Hardware Proof:** Non-consented `group` (`ok_to_bridge = false`) emitted zero `@KS BR_UP`; consented `group_bridge` emitted raw opaque ciphertext `@KS BR_UP`; downlink `@KS BR_DN` enforced `hop_limit=2` and `TRANSIT_VIA_BRIDGE (0x01)` with zero loop bounce and rejected broker echo with `err=OwnUplinkEcho`.

---

## Phase 15 (`v0.1.0-rc1`): Persisted `AdminController` (`admin.bin`), Live Multi-Node Monitor, Full C11 FFI & 12/12 On-Device Regression Suite

1. **Persisted `AdminController` Allowlist & Monotonic OTA Floor (`admin.bin` in `KENC` v1 Flash):**
   - Implemented panic-free `AdminController::save_state` / `load_state` (`admin.bin`, magic `KADM`) with upward-only monotonic `advance_security_version` in `kestrel-node::admin` and auto-loaded on boot in `kestrel-bench-app` (`admins=1 sec_ver=13`).
   - **Live Hardware Proof:** `T3-S3` persisted `P4`'s Ed25519 admin key into `KENC` flash (`admin_allow ... persisted=true`), cold-rebooted (`epoch=69, admins=1, sec_ver=13`), and executed remote encrypted `admin_status` (`ADMIN_OK t3-s3 ...`) from `P4` with **zero re-authorization**.
2. **Real-World Bugs Found & Fixed During Full On-Device Regression:**
   - **Half-Duplex Backbone Collision Fix:** Direct 0-hop `DM_HS_MSG2` (`420 ms`) collided with a nearby `RouterBackbone` relaying 123-byte `DM_HS_MSG1` (~550 ms at SF9/BW250); tuned `DM_HS_MSG2` to `780 ms`, `ACK_RECEIPT` to `650 ms`, and `ADMIN_REPLY` to `1,600 ms` — verified clean direct `Noise_IK` (`SAS = 751728`) and persisted `admin_status` with `T-Deck` backbone actively relaying.
   - **Unrekeyed Bench Chain Refresh in `groups.bin`:** When a node saved `groups.bin` (from receiving another peer's `SKD_DM`) and later rebooted into a higher epoch, its own unrekeyed default bench chain previously stayed pinned to the older epoch; boot now refreshes stale default bench chains while preserving hardware-TRNG rotated keys verbatim.
   - **Bridge Downlink RSSI Guard:** Preserved real LoRa RF `RSSI`/`SNR` on displays when locally evaluating USB-downlinked `BRIDGE_DN` frames (`rssi_dbm == 0`).
3. **Live Multi-Node Monitor (`kestrel-cli monitor`), Full C11 FFI Execution & 12/12 On-Device Pass:**
   - Verified `kestrel-cli monitor --duration 6` simultaneously streaming live telemetry & topology table across all three USB-attached boards (`t-display-p4`, `t-deck`, `t3-s3`).
   - Expanded `crates/kestrel-ffi/tests/c_abi_test.c` to cover **100% of every symbol in `kestrel.h`** (including `kestrel_verify_ota_manifest` + `kestrel_verify_ota_image` board/rollback/tamper checks), compiled & executed with `cc -std=c11 -Wall -Wextra -Werror`.
   - **Full `v0.1.0-rc1` Verification:** **37/37** Rust workspace tests, **56/56** Python conformance vectors, **101/101** single-field tamper mutations, **100%** C11 FFI symbols, **5/5** ProVerif proofs, and **12/12** live on-device hardware regression checks passed (with `hi0=0x0 hi1=0x0 brg_raw=0x0 vid_mode=0xb702 vid_hline=1227` on P4).


---

## Per-Board Hardware Bring-Up & Validation Ledger (`KA-56`)

> **Provenance & Flavour Accounting:** Phases 1–15 above ran on pre-split firmware (prior to commit `c663ca1`, before `bench-dev` was separated from default production builds) across the original 3 boards (`t3s3`, `tdeck`, `p4`). Subsequent board bring-ups on 2026-12-08/09 exercised `bench-dev` images on physical hardware. Beginning with the Round-2 audit closure (`KA-56`), every firmware image embeds `build=<git-sha>` and `flavour=<prod|bench-dev>` in `[KESTREL BOOT]` and `Noise_XX` `status`, stamps `KENC` storage (`PROD` vs `BDEV`), and requires a clean **default (`prod`) flavour hardware pass from wiped `KENC` storage** (`--erase-kenc`) before any release claim.

| # | Board (`flash.sh` target) | MCU / Radio | Date (PST) | Commit / Flavour Verified | Storage Wiped | Hardware Test Scope | Expected / Observed Result | Clean `prod` Pass Status |
|---|---|---|---|---|---|---|---|---|
| 1 | **LilyGO T-Display-P4 V1** (`p4`) | ESP32-P4 RISC-V + SX1262 | 2026-12-07..09 | `18424ff` (pre-split), `37600d4` (`bench-dev`) | No (persisted KENC) | 5-page AMOLED + GT9895 touch + touch keyboard + 2-hop DM/ACK + Mode A SKD/rekey + `Noise_XX` + `fb_snap` | **PASS** (zero DSI underruns, live RF + touch verified) | Scheduled post-audit (`--erase-kenc`) |
| 2 | **LilyGO T-Deck** (`tdeck`) | ESP32-S3 + SX1262 + BLE 5.0 | 2026-12-07..09 | `18424ff` (pre-split), `37600d4` (`bench-dev`) | No (persisted KENC) | ST7789V TFT + I2C keyboard + GT911 touch + trackball + 2-hop relay + `Noise_XX` + `ota_check` | **PASS** (fast dirty-rect TFT + touch + RF relay verified) | Scheduled post-audit (`--erase-kenc`) |
| 3 | **LilyGO TLora T3-S3 V1.x** (`t3s3`) | ESP32-S3 + SX1262 + BLE 5.0 | 2026-12-07..08 | `18424ff` (pre-split) | No (persisted KENC) | SSD1306 OLED + 2-hop DM/ACK + persisted `admin.bin` + remote admin rekey + `OpaqueBridge` | **PASS** (live 2-hop RF + persisted admin verified) | Scheduled post-audit (`--erase-kenc`) |
| 4 | **Seeed XIAO ESP32-S3 + Wio-SX1262** (`xiao-s3`) | ESP32-S3 + Wio-SX1262 + BLE 5.0 | 2026-12-08..09 | `37600d4` (`bench-dev`) | No | SSD1306 OLED + RF_SW GPIO38 + UserBtn GPIO2 + live RF beacons/chat + BLE 5.0 | **PASS** (boot + OLED + RF TX/RX verified) | Scheduled post-audit (`--erase-kenc`) |
| 5 | **LilyGO T5-S3 4.7" E-Paper Pro** (`t5s3-pro`) | ESP32-S3 + SX1262 + BLE 5.0 | 2026-12-08..09 | `37600d4` (`default` + `bench-dev`) | No | `ED047TC1` `I8080` DMA + `PCA9535` + `TPS65185` clean small-text refresh + live RF | **PASS** (clean e-paper rendering + RF verified) | Scheduled post-audit (`--erase-kenc`) |
| 6 | **B&Q Consulting Station G2** (`station-g2`) | ESP32-S3 + SX1262 (+18.5 dB PA/LNA) + BLE 5.0 | 2026-12-09 | `37600d4` (`bench-dev`) | No | SH1107 OLED + UART1 GPS (`kestrel-geotz`) + `+2 dBm` drive bring-up + RF beacons | **PASS** (OLED + GPS NMEA + RF verified; connector power meter check pending) | Scheduled post-audit (`--erase-kenc`) |
| 7 | **LilyGO T-Echo v1** (`techo`) | nRF52840 + SX1262 + BLE 5.0 | 2026-12-08..09 | pre-split (`01:51`..`03:23`) | No | `200×200` SSD1681 E-Paper + L76K GPS + frontlight + USB-CDC + `KENC` NVMC | **PASS** (display + GPS + RF verified) | Scheduled post-audit (clean NVMC) |
| 8 | **LilyGO T-Echo Lite** (`techo-lite`) | nRF52840 + AcSiP S62F SX1262 + BLE 5.0 | 2026-12-08..09 | `37600d4` (`bench-dev`) | No | `192×176` SSD1681 E-Paper + S62F `VC1/VC2` + native BLE 5.0 `KS-BLE-1` + `KENC` NVMC | **PASS** (boot + BLE + RF verified) | Scheduled post-audit (clean NVMC) |
| 9 | **nRF52840 USB BLE Dongle** (`dongle` / `dongle-nordic`) | nRF52840 (BLE 5.0 `KS-BLE-1`, no LoRa) | 2026-12-09 | `37600d4` (`bench-dev`) | No | USB-CDC + PCA10059 RGB LED + SW1 + native BLE 5.0 `KS-BLE-1` piconet + `KENC` NVMC | **PASS** (USB-CDC + BLE piconet verified) | Scheduled post-audit (clean NVMC) |
| 10 | **LilyGO T-Dongle-S3** (`tdongle-s3`) | ESP32-S3 (BLE 5.0 `KS-BLE-1`, no LoRa) | 2026-12-10, 2026-12-14 | `e05c03c-dirty` (`bench-dev`, 2026-12-10); `cccbdde` (`prod`, 2026-12-14) | Yes (`--erase-kenc` `0x9000..0xE000` on 2026-12-14 after confirming `dev_state_in_prod_build` fault) | `prod` (`cccbdde`): wiped-`KENC` boot (`BLE-ONLY`, `epoch=1..4`), ST7735S `160×80` IPS + APA102 LED, `KS-TDONG` `KS-BLE-1` GATT advertising discovered over 2.4 GHz RF, `Noise_XX` companion `pair` + plaintext CLI rejection. `bench-dev` (`e05c03c-dirty`): live encrypted BLE Mode A group RX/TX with T-Echo v1. **Not yet run on hardware:** post-`87ec491` (`KSLA` v2 / `KSLF`) live BLE piconet & Slot 3 `ble_uplink` pass, pre-draw pairing button rejection check. | **PASS** on tested scope (clean `prod` wiped-`KENC` boot, `FLAVOUR FAULT` fail-closed, display/LED, BLE GATT adv & `Noise_XX` pair verified; post-`87ec491` `KSLA` v2/`KSLF` & `ble_uplink` not yet run) | Partial (`cccbdde` wiped `KENC` verified; post-`87ec491` `KSLA` v2 / `ble_uplink` pass not yet run) |
| 11 | **Heltec Wireless Paper v1.1** (`heltec-paper`) | ESP32-S3 + SX1262 + BLE 5.0 | 2026-12-14..15 | `e70e64a` (`prod`), `e70e64a-dirty` / `b6fe19b` (`prod`) | No (persisted `KENC`, `epoch=2..10`) | CP2102 `UART0` console, `Vext` (`GPIO45`) sequencing, SX1262 init (`radio_ok=true`, `dev_err=0x0000`, `region=UNSET(RX-ONLY)`), `JD79656` (`LCMEN2R13EFC1`) `250×122` E-Paper electrical `Pull::Down`/`Pull::Up` BUSY probe (`present=true`, `pd=1 pu=1`), `PON`/`DRF`/`POF` refresh (`refreshes=1, rej=0, spi_err=0, busy=true`), right-side-up landscape splash visually confirmed on glass. **Not yet run on hardware:** live LoRa TX/RX after region set, BLE piconet / `KSLA` v2 link, `Noise_XX` pairing & DTR/GPIO0 button gate, clean `--erase-kenc` `prod` pass. | **PASS** on tested scope (boot, SX1262 RX-ONLY init, `JD79656` BUSY probe & on-glass refresh verified; live RF TX/RX, BLE piconet, and `Noise_XX` pairing not yet run) | Partial (`prod` boot + SX1262 init + E-Paper verified on persisted `KENC`; wiped `--erase-kenc`, RF TX/RX, BLE, and `Noise_XX` pairing not yet run) |

**Board Count Summary (source of truth for `README.md`):** **11 supported hardware targets** — **9 SX1262 LoRa boards** (6 ESP32-S3, 1 ESP32-P4, 2 nRF52840) + **2 standalone BLE 5.0 USB dongles** (1 ESP32-S3 `tdongle-s3`, 1 nRF52840 `dongle`/`dongle-nordic`). Note: this ledger records bench-verified hardware runs only; CI build and stack-gate status is tracked separately in `.github/workflows/ci.yml`.
