<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Kestrel v1 Bare-Metal Rust Firmware (`firmware/`)

Pure Rust `#![no_std]` hardware bench firmware built directly on `kestrel-core`,
`kestrel-hal`, `kestrel-radio-sx126x`, and `kestrel-node` using `esp-hal 1.2`.

## Directory Layout

- `kestrel-bench-app/` — MCU-agnostic `#![no_std]` `#![forbid(unsafe_code)]` interactive Kestrel v1 bench engine (serial CLI, `BEACON_IDENTITY`, on-air `Noise_IK` handshake + SAS, `DM_DATA` + `ACK_RECEIPT`, Mode A Ed25519 `GROUP_DATA`, blind relay with CSMA/CA backoff, status LED & display sink traits).
- `esp32s3/` — Bare-metal Xtensa LX7 firmware supporting:
  - `--features t3s3` — **LilyGO TLora T3-S3 V1.x** (SX1262 + 128×64 SSD1306 I2C OLED @ ~140 Hz + GPIO37 status LED + BLE 5.0 Piconet)
  - `--features tdeck` — **LilyGO T-Deck** (SX1262 + 320×240 ST7789V IPS TFT on shared SPI2 + I2C Keyboard `0x55` live Mode A group composer + Trackball + BLE 5.0 Piconet)
  - `--features xiao-s3` — **Seeed Studio XIAO ESP32-S3 + Expansion Board + Wio-SX1262** (SX1262 with external RF switch `GPIO38` + 128×64 SSD1306 I2C OLED `SDA=5, SCL=6` + UserBtn `GPIO2` + Active-Low LED `GPIO21` + BLE 5.0 Piconet)
  - `--features t5s3-pro` — **LilyGO T5-S3 4.7" E-Paper Pro** (PCA9535 `0x20` I/O expander + TPS65185 `0x68` HV PMIC + hardware `LCD_CAM` `I8080` 8-bit parallel `ED047TC1` `960×540` E-Paper + SX1262 + BLE 5.0 Piconet)
  - `--features station-g2` — **B&Q Consulting Station G2** (SX1262 + external +18.5 dB / 35 dBm P1dB high-power PA & ultra-low-NF LNA via DIO2, safe `+2 dBm` SX1262 startup drive / `~20.5 dBm` connector output with hardware PA drive protection `<= +14 dBm` today — choosing operating power is the operator's responsibility via `txpwr`, 1.3" SH1107 128×64 I2C OLED `SDA=5, SCL=6` @ `0x3C`, external GPS UART1 `RX=7, TX=15` @ 9600 feeding `kestrel-geotz`, UserBtn `GPIO38`, BLE 5.0 Piconet)
  - `--features heltec-paper` — **Heltec Wireless Paper v1.1** (CP2102 UART0 `TX=43, RX=44` @ 115200 async non-blocking, `Vext=GPIO45` active-LOW powered before panel pins, dedicated SPI2 SX1262 `SCK=9, MOSI=10, MISO=11, NSS=8, RST=12, BUSY=13, DIO1=14` with 1.8 V TCXO & DIO2 RF switch, dedicated SPI3 `LCMEN2R13EFC1`/Fitipower `JD79656` 250×122 E-Paper `SCK=3, MOSI=2, CS=4, DC=5, RST=6, BUSY=7` active-LOW with `0x17 0xA5` HV auto power-off & V1.2 fail-closed detection, status LED `GPIO18`, PRG button `GPIO0` with CP2102 DTR guard, BLE 5.0 Piconet)
  - `--features tdongle-s3` — **LilyGO T-Dongle-S3** (radio-less USB-A BLE 5.0 4-slot `KS-BLE-1` Peripheral Hub `KS-TDONG` with opt-in KENC-persisted Slot 3 Central cross-piconet uplink `ble_uplink on <16hex> | off`, mutual ephemeral X25519+Ed25519 `KSLA` v2 link auth + per-frame `KSLF` MAC envelopes, 0.96" ST7735S `160×80` IPS TFT `SCK=5, MOSI=3, CS=4, DC=2, RST=1, active-low BL=38`, APA102 RGB status LED `DIN=40, CLK=39` with startup HSB rainbow + semantic breathing + real-message pulses, `GPIO0` user button, KENC flash)
- `esp32p4/` — Bare-metal RISC-V (`riscv32imafc-unknown-none-elf`) firmware for **LilyGO T-Display-P4 V1** (XL9535 I2C GPIO expander + SX1262 + 32 MB HEX PSRAM @ 125 MHz + 2-lane 1000 Mbps Non-Burst **MIPI-DSI RM69A10 `568×1232` AMOLED** double-buffered VDMA dashboard + **GT9895 capacitive touch** `0x5D` buttons + interactive `BLE` rescan pill + UART0 console).
- `nrf52840/` — Bare-metal ARM Cortex-M4F (`thumbv7em-none-eabihf`) Embassy firmware with **native BLE 5.0 `KS-BLE-1` piconet (`nrf-sdc 0.4` + `nrf-mpsl 0.4` + `trouble-host 0.8`)**, USB-CDC ACM + MPSL-timeslot-safe KENC NVMC flash + non-blocking SSD1681 E-Paper + L76K GPS NMEA -> `kestrel-geotz` (add `--features ble-peripheral` to run as a 4-slot concurrent `KS-BLE-1` GATT Peripheral hub instead of Central):
  - `--features techo` — **LilyGO T-Echo v1** (SX1262 + 200×200 SSD1681 E-Paper + frontlight `P1.11` + L76K GPS + capacitive touch + user button + RGB LED + BLE 5.0 `KS-BLE-1`)
  - `--features techo-lite` — **LilyGO T-Echo Lite** (`RT9080_EN=P0.30` + AcSiP S62F SX1262 Mode A `VC1=P0.27/VC2=P1.01` + 192×176 GDEM0122T61 SSD1681 E-Paper + user button + LEDs + BLE 5.0 `KS-BLE-1`)
  - `--features dongle` / `--features dongle-nordic` — **Standalone Kestrel nRF52840 USB Dongle** (Nordic PCA10059 pinout: `LED1=P0.06`, RGB `R=P0.08/G=P1.09/B=P1.12`, `SW1=P1.06`, USB-CDC Kestrel Console + Companion CLI + KENC NVMC flash + native BLE 5.0 `KS-BLE-1` Central or 4-slot Peripheral hub; `dongle` uses Adafruit `0x00026000` layout, `dongle-nordic` uses Nordic PCA10059 Open USB Bootloader `0x00001000` layout)

## Building & Flashing

### ESP32-S3 (LilyGO T-Deck, T3-S3, T5-S3 E-Paper Pro, T-Dongle-S3, Seeed XIAO ESP32-S3, B&Q Station G2 & Heltec Wireless Paper v1.1)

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

# Seeed Studio XIAO ESP32-S3 + Expansion Board + Wio-SX1262 (Client + SSD1306 OLED + RF_SW GPIO38)
cargo +esp build --release --no-default-features --features xiao-s3
espflash flash --chip esp32s3 target/xtensa-esp32s3-none-elf/release/kestrel-fw-esp32s3

# LilyGO T5-S3 4.7" E-Paper Pro (RouterBackbone + ED047TC1 960x540 Parallel E-Paper + PCA9535 + TPS65185)
cargo +esp build --release --no-default-features --features t5s3-pro
espflash flash --chip esp32s3 target/xtensa-esp32s3-none-elf/release/kestrel-fw-esp32s3

# B&Q Consulting Station G2 (RouterBackbone + SX1262/PA/LNA + 1.3" SH1107 OLED + GPS UART1 + BLE 5.0)
cargo +esp build --release --no-default-features --features station-g2
espflash flash --chip esp32s3 target/xtensa-esp32s3-none-elf/release/kestrel-fw-esp32s3

# Heltec Wireless Paper v1.1 (Client + SX1262 + JD79656 250x122 E-Paper + CP2102 UART0 + BLE 5.0)
cargo +esp build --release --no-default-features --features heltec-paper
espflash flash --chip esp32s3 target/xtensa-esp32s3-none-elf/release/kestrel-fw-esp32s3

# LilyGO T-Dongle-S3 (4-Slot BLE 5.0 Peripheral Hub KS-TDONG + Slot 3 Cross-Link Uplink + ST7735S 160x80 IPS + APA102)
cargo +esp build --release --no-default-features --features tdongle-s3
espflash flash --chip esp32s3 target/xtensa-esp32s3-none-elf/release/kestrel-fw-esp32s3
```

### nRF52840 (LilyGO T-Echo v1, T-Echo Lite & Standalone nRF52840 USB Dongle)

Uses standard stable Rust with `rustup target add thumbv7em-none-eabihf` and our Serial DFU / UF2 tool (`tools/nrf52_dfu.py`, which requires `pyserial` for `--port` serial DFU; `--uf2` / `--flash-uf2` need only Python stdlib). All three boards include native BLE 5.0 `KS-BLE-1` (`nrf-sdc` + `trouble-host`), interactive USB-CDC `dfu` / `dfu_uf2` / `bootloader` / `dfu_serial` commands to flush KENC flash and reboot cleanly into the bootloader, boot-time `[KESTREL NRF_BOOT]` register logging on all builds (builds with `dev-1200-dfu` / `bench-dev` also support 1200-baud auto-DFU, `reboot`, and on-demand `nrf_boot` query), a `CLOCK_POWER` interrupt guard plus clean-start handover self-reset (`KC-112`) so first boots after Serial DFU enumerate cleanly without a manual reset, and on T-Echo v1 an upright 90° CCW e-paper panel with the frontlight defaulting OFF at boot (capacitive top button toggles ON/OFF). Append `,ble-peripheral` to run as a 4-slot concurrent BLE piconet Peripheral hub instead of Central:

> **UF2 vs Serial DFU tip:** Adafruit nRF52 bootloaders expose both a UF2 mass-storage drive (`TECHOBOOT` / `NRF52BOOT`, typically mounted under `/media/$USER/...` on Ubuntu or `/run/media/$USER/...` on Fedora/Arch) and a USB-CDC serial DFU port when entered via `dfu` / `dfu_uf2` / `bootloader` (`GPREGRET=0x57`) or a Reset double-tap. You can copy a padded 256-byte-block UF2 via `python3 ../../tools/nrf52_dfu.py --flash-uf2 /media/$USER/TECHOBOOT --expect-board T-Echo /tmp/techo.bin` (checks `INFO_UF2.TXT`; exits `0` on verified sync, `1` on error, or `3` if post-write `fsync` returns `EIO`/`ENXIO`/`ENODEV` — meaning transfer is unconfirmed and you must verify application boot over USB-CDC), or use Serial DFU (`--port`). **For Serial DFU on Linux desktops, enter bootloader mode with `dfu_serial` (`GPREGRET=0x4E`) instead of `dfu`**: `dfu_serial` exposes USB-CDC only with no UF2 drive, avoiding a host race where a desktop automounter mounts the UF2 drive and a background read on it goes unanswered during the transfer, hitting a 30-second SCSI timeout USB port reset. If no application is running (e.g., after an interrupted flash or double-tap Reset) and the UF2 drive is mounted, flash via `--flash-uf2`.

```bash
cd firmware/nrf52840

# LilyGO T-Echo v1 (200x200 SSD1681 E-Paper + L76K GPS + SX1262 + BLE 5.0)
# Note (KC-42): If ESP-IDF / espup exported LIBCLANG_PATH pointing to an Xtensa libclang,
# unset it first so bindgen for nrf-sdc/nrf-mpsl uses the host libclang (`tools/flash.sh` does this automatically).
unset LIBCLANG_PATH
cargo build --release --no-default-features --features techo
objcopy -O binary target/thumbv7em-none-eabihf/release/kestrel-fw-nrf52840 /tmp/techo.bin
python3 ../../tools/nrf52_dfu.py --port /dev/ttyACM* /tmp/techo.bin
# Or generate a drag-and-drop UF2 for the TECHOBOOT USB drive:
python3 ../../tools/nrf52_dfu.py --uf2 /tmp/kestrel-techo.uf2 /tmp/techo.bin

# LilyGO T-Echo Lite (192x176 GDEM0122T61 SSD1681 E-Paper + AcSiP S62F SX1262 + BLE 5.0)
cargo build --release --no-default-features --features techo-lite
objcopy -O binary target/thumbv7em-none-eabihf/release/kestrel-fw-nrf52840 /tmp/techo-lite.bin
python3 ../../tools/nrf52_dfu.py --port /dev/ttyACM* /tmp/techo-lite.bin

# Standalone Kestrel nRF52840 USB Dongle (PCA10059 Open USB Bootloader 0x00001000, 4-slot BLE Peripheral Hub)
cargo build --release --no-default-features --features dongle-nordic,ble-peripheral
objcopy -O ihex target/thumbv7em-none-eabihf/release/kestrel-fw-nrf52840 /tmp/kestrel-dongle-nordic.hex

# Standalone Kestrel nRF52840 USB Dongle (Adafruit UF2/DFU Bootloader 0x00026000)
cargo build --release --no-default-features --features dongle,ble-peripheral
objcopy -O binary target/thumbv7em-none-eabihf/release/kestrel-fw-nrf52840 /tmp/kestrel-dongle.bin
python3 ../../tools/nrf52_dfu.py --uf2 /tmp/kestrel-dongle.uf2 /tmp/kestrel-dongle.bin
```

### ESP32-P4 (LilyGO T-Display-P4 V1)

Uses standard stable Rust with `rustup target add riscv32imafc-unknown-none-elf`:

```bash
cd firmware/esp32p4
cargo build --release
espflash flash --chip esp32p4 target/riscv32imafc-unknown-none-elf/release/kestrel-fw-esp32p4
```

> **Note for ESP32-P4 Revision v1.0 (ECO2) Engineering Silicon (`KA-47`):**  
> This repository builds against stock crates.io `esp-hal 1.2.3` (targeting ESP32-P4 rev `>= v3.0` / ECO5). If flashing legacy rev `v1.0` (ECO2) engineering silicon, you must apply out-of-tree patches to `esp-hal` (`clic.rs`, `memory.x`, `mipi_dsi/{dpi,vdma}.rs`), `esp-sync`, and `esp-rom-sys` via `[patch.crates-io]` and pass `--min-chip-rev 1.0` to `espflash`.

## Production vs `bench-dev` Interactive Serial CLI (`115200 8N1`)

> **Production Security Default (`KA-28`, `KA-29`, `KA-31`, `KA-55`, `KA-56`, `RFC-0004 §4.0`):** Standard release builds (`./tools/flash.sh <board>`) disable plaintext serial commands, stamp `KENC` flash as `PROD`, and never emit decrypted message text or SAS codes on unauthenticated serial. **Every LoRa-equipped board without a stored `region.bin`** (fresh, factory-reset, or upgraded from an earlier build without a stored region) boots **fail-closed into LoRa Receive-Only mode (`RX-ONLY`, `tx_ok=false`)** — listening on `917.250 MHz / BW 500 kHz / SF9` with **zero** LoRa RF transmissions (no boot beacons, relays, ACKs, DMs, or downlinks) until you explicitly select and persist a regulatory region via `@KS region <us915|eu868|eu868_1|au915|bench>` (BLE on hybrid boards and `BLE-ONLY` dongles continues working normally; note that `BW 500 kHz` listen will not demodulate legacy `BENCH` `BW 250 kHz` peers until you select `region bench` on conducted/shielded setups or move peers to `us915`). All control and chat flows run over the `Noise_XX` encrypted companion protocol (`@KS ...`, via `kestrel-cli` with `region`, `group_create`, `group_join`, `group_add`, `group_revoke`, `skd`, `rekey`, `txpwr`, `ble_bridge`, `ble_uplink`, `dm_init`, `dm`, `group`, `pin`, `gw_peer`, `sec_counters`, `status`, `peers`, `tail`).  
> Pass `--bench-dev` ONLY for isolated shielded-bench testing (enables the plaintext debug CLI table below, displays a permanent `DEV MODE` badge on every screen, and stamps `KENC` flash as `BDEV` so production builds fail closed if flashed without `--erase-kenc`). Operating TX power is always the operator's responsibility (only hardware PA drive limits are enforced).
>
> **BLE→LoRa Bridging, Explicit Owner Allow-List (`D5`) & EU 1% Duty-Cycle Disclosure (`RFC-0006 §2.3` / `§3.4`):** Both **BLE→LoRa bridging** (`ble_bridge on|off`, persisted in KENC `ble_cfg.bin` `KBC3`) and **Slot 3 BLE cross-piconet uplink** (`ble_uplink on <16hex> | off`, persisted in KENC `ble_cfg.bin`) default to **OFF** on fresh boots. Control them in production builds via authenticated Noise-XX USB `kestrel-cli` (`ble-bridge`, `ble-bridge-allow`, `ble-uplink`, `mesh`). Only radio-less peers that complete mutual ephemeral X25519+Ed25519 `KSLA` v2 link authentication (carrying per-frame `KSLF` MAC envelopes) **and** are **explicitly listed in `ble-bridge-allow`** can have frames bridged onto LoRa — both direct 0-hop non-LoRa frames from a radio-less peer AND 1-BLE-hop handheld frames vouched by an explicitly allow-listed radio-less hub (both the hub and the handheld must be explicitly listed; merely pinning a contact in `KeyStore` for DM verification never grants BLE→LoRa bridging rights, though upgrading a legacy `KBC1`/`KBC2` radio that already had `ble_bridge on` performs a one-time migration of existing pinned peers marked `migrated,review`; never re-bridging LoRa-originated traffic). Receive-Only (`RX-ONLY`) applies to **LoRa RF TX only** — hybrid boards without a LoRa region configured may still send over verified BLE piconet links with zero LoRa RF transmissions. **EU 1% Duty-Cycle Note (R4):** BLE→LoRa bridging is capped at a rolling 60-minute **20% sub-budget** (`7.2 s/hr` on `EU868_G1` 1%), which is drawn **out of the shared 70% relay/bridge pool** — under sustained EU 1% load, active bridging reduces pure LoRa relay headroom from 70% down to 50% (e.g., ~18 → ~13 relays/hr) and bridging stalls once the 20% sub-budget or 70% pool is exhausted (logged as `[KESTREL BLE_BRIDGE] drop=duty_subbudget_exhausted` and counted in `@KS status` `ble_br_drop=`). The 30% local TX reserve always remains protected.

| Command (`bench-dev` only) | Description |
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
| `ble_bridge <on\|off\|status>` | Toggle opt-in KENC-persisted BLE→LoRa bridging (default OFF; requires verified `BleLinkAuth` 0-hop origin; capped at 20% LoRa hourly sub-budget / `7.2 s/hr` on EU 1%; also available in production builds over `@KS`) |
| `ble_uplink <on <16hex>\|off\|status>` | Toggle opt-in KENC-persisted Slot 3 BLE cross-piconet Central uplink targeting an exact 64-bit `NodeId` (default OFF; verified via `BleLinkAuth`; also available in production builds over `@KS`) |
| `group_bridge <text>` | Broadcast Mode A `GROUP_DATA` with immutable `ok_to_bridge = true` consent flag |
| `target <none\|next\|16hex>` | Select active handheld messaging target (`GROUP` broadcast vs direct `Noise_IK` DM peer; also controlled via P4 touch / T-Deck trackball Up/Down) |
| `page <0\|1\|2\|3\|4>` | Switch interactive on-device UI screen (`0 = DASH`, `1 = CHAT`, `2 = PEERS`, `3 = BRIDGE`, `4 = RADIO`) |
| `dsi_stat` | Print live display / MIPI-DSI hardware status registers (`INT_ST0/1`, `BRG::INT_RAW`, `VID_MODE_CFG`, `VID_HLINE`) |
| `fb_snap` | Stream a lossless RLE16 + Base64 framebuffer snapshot over serial (supported on **all 3 boards**: P4 `568×1232`, T-Deck `320×240`, T3-S3 `128×64`) |
| `group <text>` | Broadcast Mode A Ed25519-signed sender-key `GROUP_DATA` |
| `relayed <on\|off>` | Bench-only filter ignoring direct 0-hop frames to verify true 2-hop RF relaying |
| `region [us915\|eu868\|eu868_1\|au915\|bench]` | Query or persist active regulatory region profile (transitions fresh Receive-Only nodes to TX-enabled operation; also available in default builds over `@KS region <id>`) |
| `txpwr <dbm>` | Adjust SX1262 chip drive power (`-9..=max_drive`, reports both chip drive and connector output dBm; also available in default builds over authenticated `Noise_XX` companion) |
| `factory_reset` | Erase `KENC` v1 flash sectors (`0x9000..0xE000`) so next boot provisions fresh keys (production builds also support holding the board button 5 s in fault mode or `./tools/flash.sh <board> --erase-kenc`) |

> **T-Echo / T-Echo Lite `bench-dev` FLASH trim (`slim-bench-cli`):** To stay comfortably within the nRF52840 1 MiB FLASH budget, `techo,bench-dev` and `techo-lite,bench-dev` omit the following plaintext-only lab commands: `kb`, `dsi_stat`, `off_branding`, `panic_test`, `ble_gw`, `admin_allow`, `admin_status`, `admin_chal`, `admin_role`, `admin_rekey`, `gw_bridge`, `gw_rule_add`, `gw_rule_del`, `gw_rule_list`, `bridge`, `group_bridge`, `dm_bridge`, `loc`, `time`, `tz`, `relayed`, `link_probe`, `save_peers`, `save_groups`, `save_replay`, and `target`. Production firmware, `json_state`, `fb_snap`, hardware `gnss`, full `DM_TX`/`ACK_RX` serial lines, and the encrypted `@KS` companion (`kestrel-cli`) remain fully intact (Kestrel Console buttons that rely on the omitted plaintext serial commands won't work over USB on a trimmed T-Echo `bench-dev` build).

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

## Upgrade & Storage Migration Compatibility Notes (`KC-85`, `KC-92`)

- **Mode A `epoch_root` forward-secrecy upgrade (`KC-59`, `KC-85`):** Starting with PR #1 (`bb74629`), Mode A `SenderKeyDist` (`app_port = 3`, key `5`) and persisted `groups.bin` (`KGR2`/`KGR3`) store **`next_epoch_root` (`R_{E+1}`)** instead of the current boot's root (`R_E`), so neither an SKD nor an at-rest dump can re-derive earlier messages from the current boot. Upgrade a fleet together; mixed pre-PR#1 and post-PR#1 nodes do not stay in step across silent sender reboots (automatic rate-limited sender-key recovery / a DM handshake re-syncs if mixed nodes communicate).
- **One-way `KENC` 4 KiB → 8 KiB storage migration (`KC-56`, `KC-92`):** Upgrading from pre-PR#1 firmware automatically migrates legacy 4 KiB `KENC` slots into the 8 KiB A/B slot layout on first boot while preserving identity, monotonic boot epoch, peers, groups, and companion bond. Downgrading back to pre-PR#1 firmware after migration is unsupported (use `--erase-kenc` before flashing an older pre-migration image).
