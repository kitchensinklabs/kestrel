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
| **Bob** | LilyGO T-Display-P4 V1 | ESP32-P4 (RISC-V `rv32imafc`, rev v1.0 / ECO2) | Semtech SX1262 (`SPI2`, `CS=24`, `BUSY=6`, XL9535 `0x20` `IO16=RST`, `IO17=DIO1`, `IO0=3V3_EN(low)`, `IO1=SKY13453(high)`, `TCXO 1.6V`) | Serial telemetry (MIPI-DSI deferred) | `Client` | 267,184 B |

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
| **Live On-Board Display Dashboard** | 128×64 SSD1306 I2C OLED + GPIO37 LED (**PASS**) | 320×240 ST7789V SPI TFT (**PASS**) | 568×1232 **RM69A10 MIPI-DSI AMOLED** + 32 MB HEX PSRAM @ 125 MHz double-buffered VDMA (**PASS**) |
