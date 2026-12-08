<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Kestrel v1 Bare-Metal Rust Firmware (`firmware/`)

Pure Rust `#![no_std]` hardware bench firmware built directly on `kestrel-core`,
`kestrel-hal`, `kestrel-radio-sx126x`, and `kestrel-node` using `esp-hal 1.2`.

## Directory Layout

- `kestrel-bench-app/` — MCU-agnostic `#![no_std]` `#![forbid(unsafe_code)]` interactive Kestrel v1 bench engine (serial CLI, `BEACON_IDENTITY`, on-air `Noise_IK` handshake + SAS, `DM_DATA` + `ACK_RECEIPT`, Mode A Ed25519 `GROUP_DATA`, blind relay with CSMA/CA backoff, status LED & display sink traits).
- `esp32s3/` — Bare-metal Xtensa LX7 firmware supporting:
  - `--features t3s3` — **LilyGO TLora T3-S3 V1.x** (SX1262 + 128×64 SSD1306 I2C OLED @ ~140 Hz + GPIO37 status LED)
  - `--features tdeck` — **LilyGO T-Deck** (SX1262 + 320×240 ST7789V IPS TFT on shared SPI2 + I2C Keyboard `0x55` live Mode A group composer + Trackball `GPIO0` beacon trigger)
- `esp32p4/` — Bare-metal RISC-V (`riscv32imafc-unknown-none-elf`) firmware for **LilyGO T-Display-P4 V1** (XL9535 I2C GPIO expander + SX1262 + 32 MB HEX PSRAM @ 125 MHz + 2-lane 1000 Mbps Non-Burst **MIPI-DSI RM69A10 `568×1232` AMOLED** double-buffered VDMA dashboard + **GT9895 capacitive touch** `0x5D` buttons for `BEACON`/`PING`/live AMOLED brightness + runtime I2C0 `0x5D`/`0x68` panel auto-detect + UART0 console).

## Building & Flashing

### ESP32-S3 (LilyGO T-Deck & T3-S3 V1.x)

Requires the Espressif Xtensa Rust toolchain (`espup install --targets esp32s3`) and `espflash`:

```bash
source ~/export-esp.sh
cd firmware/esp32s3

# LilyGO T-Deck (RouterBackbone + ST7789V 320x240 TFT)
cargo +esp build --release --features tdeck
espflash flash --chip esp32s3 target/xtensa-esp32s3-none-elf/release/kestrel-fw-esp32s3

# LilyGO TLora T3-S3 V1.x (Client + SSD1306 OLED + GPIO37 LED)
cargo +esp build --release --no-default-features --features t3s3
espflash flash --chip esp32s3 target/xtensa-esp32s3-none-elf/release/kestrel-fw-esp32s3
```

### ESP32-P4 (LilyGO T-Display-P4 V1)

Uses standard stable Rust with `rustup target add riscv32imafc-unknown-none-elf`:

```bash
cd firmware/esp32p4
cargo build --release
espflash flash --chip esp32p4 target/riscv32imafc-unknown-none-elf/release/kestrel-fw-esp32p4
```

> **Note for ESP32-P4 Revision v1.0 (ECO2) Engineering Silicon:**  
> Upstream `esp-hal 1.2` targets ESP32-P4 revision `>= v3.0` (ECO5). When targeting rev `v1.0` (ECO2) boards:
> 1. Keep `ESP_HAL_CONFIG_MIN_CHIP_REVISION = "100"` in `.cargo/config.toml` and pass `--min-chip-rev 1.0` to `espflash`.
> 2. Patch `esp-hal` (`clic.rs` MMIO `0x2080_0008` + `mintstatus` CSR `0x346` + `memory.x` RAM ceiling `0x4FF7_C000` below ECO2 L2 cache + `mipi_dsi/{dpi,vdma}.rs` DW-GDMA `write_with_zero` IRQ masking before `CH_EN=1`, `IOC_BLKTFR`, `ARLEN/AWLEN=15`, and `blk_tfr_resumereq0()` on LLI underrun), `esp-sync` (`raw.rs` MMIO `0x2080_0008`), and `esp-rom-sys` (`rom-functions.x` referencing `esp32p4.rom.{ld,libgcc.ld,rvfp.ld}` instead of `eco5`).

## Interactive Serial CLI (`115200 8N1`)

| Command | Description |
| :--- | :--- |
| `info` | Print board info, `node_id`, role, silicon ID, `dev_err`, RF params, and TX/RX/CRC stats |
| `beacon` | Broadcast signed `BEACON_IDENTITY` frame |
| `role <client\|backbone\|leaf>` | Switch forwarding role live |
| `dm_init <16hex>` | Initiate `Noise_IK` handshake to a beacon-verified peer and display 6-digit SAS |
| `dm <16hex> <text>` | Send forward-secret `DM_DATA` with `want_ack=true` (uses ACK-learned `NextHopTable` handle when present) |
| `skd <16hex>` | Distribute own Mode A Sender Chain key to `<16hex>` over forward-secret DM (`app_port = 3`, `RFC-0003 §5.1`) |
| `rekey` | Rotate own Mode A Sender Chain key with hardware TRNG (member revocation / PCS; follow with `skd <peer>`) |
| `routes` | Print active authenticated ACK/LinkControl-learned route count & pending reliable DMs (`RFC-0004 §2.3`) |
| `link_probe` | Broadcast a 1-hop Ed25519-authenticated `LINK_CONTROL` neighbor probe (`hop_start=0, hop_limit=0`, never relayed) |
| `save_replay` | Persist `AuthReplayTable` peer `(epoch, seq, bitmap)` windows into `KENC` v1 NOR flash (`RFC-0004 §1`) |
| `save_peers` | Persist verified `KeyStore` peer identities & epochs (`peers.bin`) into `KENC` v1 NOR flash for zero-wait reboot recovery |
| `save_groups` | Persist installed Mode A/B groups & rotated sender chains (`groups.bin`) into `KENC` v1 NOR flash |
| `pin <16hex>` | Promote a verified peer to non-evictable `KeyStore::Pinned` (`[PIN]` badge, persisted in `peers.bin`) |
| `admin_allow <16hex>` | Authorize a verified peer's Ed25519 key for DM-only remote administration (`RFC-0005 §3`) |
| `admin_status <16hex>` | Query remote node status over `Noise_IK` DM (`app_port = 4`) |
| `admin_chal <16hex>` | Request a 16-byte 1-use 60s hardware-TRNG admin challenge nonce over DM |
| `admin_role <16hex> <role>` | Remotely update forwarding role (`leaf\|client\|backbone\|fill`) over DM |
| `admin_rekey <16hex>` | Execute challenge-bound remote Mode A group key rotation over DM |
| `bridge <on\|off>` | Toggle RFC-0005 §5 zero-knowledge opaque bridge (`@KS BR_UP` / `@KS BR_DN`) |
| `group_bridge <text>` | Broadcast Mode A `GROUP_DATA` with immutable `ok_to_bridge = true` consent flag |
| `target <none\|next\|16hex>` | Select active handheld messaging target (`GROUP` broadcast vs direct `Noise_IK` DM peer; also controlled via P4 touch / T-Deck trackball Up/Down) |
| `page <0\|1\|2>` | Switch interactive on-device UI screen (`0 = DASH`, `1 = CHAT`, `2 = PEERS`; also toggled via P4 touch bar or T-Deck trackball Left/Right) |
| `dsi_stat` | Print live display / MIPI-DSI hardware status registers (`INT_ST0/1`, `BRG::INT_RAW`, `VID_MODE_CFG`, `VID_HLINE`) |
| `fb_snap` | Stream a lossless RLE16 + Base64 framebuffer snapshot over serial (supported on **all 3 boards**: P4 `568×1232`, T-Deck `320×240`, T3-S3 `128×64`) |
| `group <text>` | Broadcast Mode A Ed25519-signed sender-key `GROUP_DATA` |
| `relayed <on\|off>` | Bench-only filter ignoring direct 0-hop frames to verify true 2-hop RF relaying |
| `txpwr <dbm>` | Adjust SX1262 TX power (`-9..=14 dBm`) |
| `factory_reset` | Erase `KENC` v1 flash sectors (`0x9000..0xC000`) so next boot provisions fresh keys |

## Zero-Trust `Noise_XX` Companion CLI (`kestrel-cli`)

All firmware images also run an RFC-0005 §2 `Noise_XX_25519_ChaChaPoly_BLAKE2s` companion server (`@KS` framed lines) over USB-Serial/UART that displays the 6-digit pairing SAS on attached OLED/TFT displays and persists bonded companion keys inside `KENC` v1 flash:

```bash
# Pair with a board (displays matching 6-digit SAS on host & device screen)
cargo run -p kestrel-cli -- --port /dev/ttyACM1 pair

# Reconnect automatically using bonded static key and fetch encrypted telemetry
cargo run -p kestrel-cli -- --port /dev/ttyACM1 status

# Transmit a Mode A Ed25519-signed LoRa group broadcast over the encrypted companion link
cargo run -p kestrel-cli -- --port /dev/ttyACM1 cmd group "Hello via Noise_XX!"

# Open an interactive Noise_XX encrypted chat & telemetry session (/peers, /tail, /pair, /pin, /dm, group text)
cargo run -p kestrel-cli -- --port /dev/ttyACM1 chat

# Run a zero-knowledge RFC-0005 §5 opaque bridge between two USB-attached Kestrel boards (holds zero keys)
cargo run -p kestrel-cli -- bridge /dev/ttyACM0 /dev/ttyACM1

# Watch live RF telemetry and topology across multiple USB-attached Kestrel boards
cargo run -p kestrel-cli -- monitor /dev/ttyACM0 /dev/ttyACM1 /dev/ttyACM4

# Generate an Ed25519 OTA release authority key, sign a firmware binary, verify locally, and verify ON-DEVICE over Noise_XX (`RFC-0005 §6`)
cargo run -p kestrel-cli -- ota-keygen release.key
cargo run -p kestrel-cli -- ota-sign release.key 0x4B535034 0.13.0 13 firmware.bin release.kmf
cargo run -p kestrel-cli -- ota-verify <pinned_ed25519_pub_hex_64> 0x4B535034 13 release.kmf firmware.bin
cargo run -p kestrel-cli -- --port /dev/ttyACM1 --yes ota-check <pinned_ed25519_pub_hex_64> 0x4B535034 13 release.kmf
```
