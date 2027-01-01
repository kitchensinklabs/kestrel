<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Kestrel Mesh Protocol & Firmware Stack

> **Repository:** `https://github.com/kitchensinklabs/kestrel`  
> **Release Status:** Active `main` (post-`v0.1.0-rc1`) — 11 Supported Hardware Targets (9 SX1262 LoRa Boards + 2 BLE 5.0 USB Dongles; ESP32-P4, ESP32-S3, nRF52840), ProVerif 2.05 Formally Verified (7 Models: 31 Safety Queries + 6 Documented Boundary Falsifications + 16 Reachability Guards in CI; see [formal/README.md](formal/README.md))  
> **License:** Dual-licensed under **Apache-2.0 OR MIT**  
> **Primary Targets:** ESP32-P4 (RISC-V), ESP32-S3 (Xtensa), ARM Cortex-M (`nRF52840`, `nRF54L`, `STM32WL`, `RP2350`), and Linux/POSIX

Kestrel is a clean-slate, security-first wireless mesh protocol, `#![no_std]` bare-metal Rust firmware stack, zero-trust companion CLI, and browser-based **Kestrel Console** SPA engineered for constrained sub-GHz LoRa radios (255-byte frame ceiling), encrypted BLE 5.0 piconets (`KS-BLE-1`), USB serial, and opaque IP links.

---

## How Kestrel Compares to Existing Mesh Systems

No single mesh protocol is optimal for every use case. Below is an honest engineering comparison of **where Kestrel is stronger** and **where it is weaker or narrower** compared to **Meshtastic**, **MeshCore**, and **Reticulum (RNS)**.

### At-a-Glance Tradeoff Matrix

| Dimension | **Kestrel (`v0.1.0-rc1`)** | **Meshtastic** | **MeshCore** | **Reticulum (RNS)** |
|---|---|---|---|---|
| **Primary Niche** | Security-hardened bare-metal LoRa handhelds & local BLE piconets | Broad consumer/community off-grid LoRa mesh & telemetry | Structured multi-hop LoRa repeater & room-server networks | General-purpose, transport-agnostic cryptographic internetwork |
| **DM Cryptography** | `Noise_IK` + symmetric/DH ratchet (**forward-secret + PCS**, 6-digit SAS) | Static X25519/Curve25519 PKC (no per-message forward secrecy) | Static X25519 ECDH shared secret (no per-message forward secrecy) | Ephemeral X25519 Links (forward-secret) + Ed25519 identity |
| **Group Spoofing Defense** | **Mode A Ed25519-signed Sender Keys** (blocks intra-group spoofing) | Shared AES-CTR channel PSK (any channel holder can spoof any sender) | Shared channel key (no per-sender Ed25519 group signature) | Primarily point-to-point Links / LXMF & propagation nodes |
| **Formal Crypto Verification** | **ProVerif 2.05 (7 models, 31 safety + 6 boundary falsification + 16 reachability queries in CI)** | None | None | Independent security audits (no formal ProVerif model in CI) |
| **Bare-Metal MCU Footprint** | `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap core (~220 KB nRF52840 – ~1.2 MB ESP32 w/ BLE+UI) | C++ firmware across 50+ MCUs | C++ firmware across ESP32/nRF52/RP2040 | Reference stack is Python/Linux (MCUs typically act as RNode TNCs or run minimal ports) |
| **LoRa Payload Overhead** | **Higher on Mode A groups** (26 B header + 16 B tag + 64 B Ed25519 sig) | Low (compact header, no per-packet Ed25519 group sig) | Very low (compact header + path bytes, no group Ed25519 sig) | Medium (designed for 500 B MTU; efficient over RNode/multi-transport) |
| **Transport Scope** | LoRa + Encrypted BLE Piconet (`RFC-0006`) + Serial/IP opaque bridge | LoRa + BLE/Wi-Fi companion + MQTT | LoRa + BLE/USB/Wi-Fi companion | **Broadest:** LoRa/RNode, Wi-Fi, TCP/UDP, I2P, packet radio, serial, multi-hop auto-routing |
| **Ecosystem & Maturity** | **Early (post-`v0.1.0-rc1`)** — 11 board targets (9 SX1262 + 2 BLE dongles), Kestrel Console Web SPA, CLI & on-device UI | **Largest** — tens of thousands of nodes, iOS/Android/Web apps, ATAK/GPS/sensors | **Growing fast** — polished mobile/desktop apps, active repeater deployments | **Mature** — LXMF, NomadNet, Sideband, multi-year real-world deployments |
| **License** | `Apache-2.0 OR MIT` | `GPL-3.0` | `MIT` (firmware/core; some companion apps proprietary) | `Reticulum License` (permissive MIT-style with custom terms) |

---

### Kestrel vs. Meshtastic

#### Where Kestrel is better than Meshtastic
- **End-to-end cryptographic rigor:** Kestrel DMs use `Noise_IK` with forward secrecy and post-compromise DH ratcheting plus 6-digit SAS verification (baseline `Noise_IK` static-key forward secrecy, passive post-DH-step secrecy, Mode A Ed25519 sender authenticity, and pinned `Noise_XX` v2 commit-reveal are machine-checked in ProVerif 2.05; see [formal/README.md](formal/README.md) for exact scope boundaries). Compromise of a node's static X25519 key later does not decrypt past completed DM traffic.
- **No intra-group impersonation:** Meshtastic channels rely on a shared symmetric PSK, so anyone holding the channel key (including a single captured radio) can forge messages claiming to come from any other node on that channel. Kestrel Mode A groups authenticate every sender with Ed25519-signed ratcheted Sender Keys and support DM-based key rotation / member revocation.
- **Zero-trust boundaries by default:** Kestrel eliminates plaintext BLE/USB companion access (requiring `Noise_XX`/`Noise_IK`), removes shared-PSK/open MQTT plaintext decryption (opaque E2E forwarding gated by immutable `ok_to_bridge`), protects persisted state at rest in `KENC` v1 AEAD flash, enforces Ed25519 anti-rollback OTA manifests, and gates remote admin behind DM-only 1-use hardware-TRNG challenges.
- **Memory safety & deterministic parsing:** `#![forbid(unsafe_code)]`, zero-heap packet paths, and strict Deterministic CBOR validation eliminate entire classes of C/C++ buffer overflow and protobuf parser bugs.
- **Permissive licensing:** Dual `Apache-2.0 OR MIT` allows clean integration into open or commercial embedded products without GPL copyleft obligations.

#### Where Kestrel is worse than Meshtastic
- **Tiny installed base:** Meshtastic has tens of thousands of live nodes worldwide. If you turn on a Kestrel radio in a random city today, you will only hear other Kestrel nodes you or your team deployed.
- **Early hardware & app ecosystem:** Kestrel currently ships firmware for 11 board targets (9 SX1262 LoRa boards + 2 BLE 5.0 USB dongles) with on-device UIs, the Kestrel Console Web SPA, and `kestrel-cli`. Meshtastic supports 50+ boards, native iOS/Android apps, map overlays, ATAK plugins, store-and-forward, canned messages, and rich sensor/telemetry modules out of the box.
- **Smaller per-frame group text capacity:** Mode A's 64-byte Ed25519 signature + 16-byte Poly1305 tag + 26-byte wire header consume 106 bytes per LoRa packet, leaving fewer bytes per single-frame group text than a symmetric-only PSK frame.
- **Zero native compatibility with Meshtastic airframes:** By design (for both security and clean-slate IP provenance), Kestrel's core radio protocol cannot talk directly to Meshtastic radios on the same single SX1262 without a dedicated gateway node (see [Pathway 5](#pathway-5-multi-mesh-gateway--selective-bridging-rfc-0006)).

---

### Kestrel vs. MeshCore

#### Where Kestrel is better than MeshCore
- **Forward secrecy & post-compromise security (PCS):** MeshCore DMs derive a static ECDH shared secret between two node keys; if a node's static key is ever extracted, past recorded RF traffic can be decrypted. Kestrel's `Noise_IK` + symmetric/DH ratchet protects past messages (FS) and heals after ephemeral compromise (PCS).
- **Authenticated group sender keys & revocation:** Kestrel Mode A signs group traffic per sender with Ed25519 and distributes/rotates per-sender keys over forward-secret DMs, allowing clean member revocation without trusting all group holders not to spoof one another.
- **Formally verified & memory-safe core:** Kestrel's core crypto protocol is machine-checked in ProVerif 2.05 in CI, and the entire core/radio/node stack is `#![forbid(unsafe_code)]` Rust with encrypted `KENC` flash persistence and Ed25519 anti-rollback OTA.
- **Fully open end-to-end stack:** Core protocol, firmware, Kestrel Console Web SPA, CLI, C11 FFI, and specs are all permissively dual-licensed (`Apache-2.0 OR MIT`).

#### Where Kestrel is worse than MeshCore
- **Community, apps, & turnkey infrastructure:** MeshCore already has polished mobile and desktop apps, an active user community, and widely deployed dedicated repeater and room-server networks.
- **Simpler, lower-overhead multi-hop repeater routing:** MeshCore's explicit path-recorded repeater forwarding is straightforward, battle-tested across long multi-hop chains, and carries less cryptographic overhead per packet than Kestrel's Ed25519-authenticated Mode A groups.
- **Broad board availability today:** MeshCore ships prebuilt firmware images for a wide range of Heltec, RAK, LilyGO, and SenseCAP boards, whereas Kestrel currently ships 11 board targets (9 LoRa boards + 2 BLE USB dongles) and is actively expanding.

---

### Kestrel vs. Reticulum (RNS)

#### Where Kestrel fits relative to Reticulum
Reticulum and Kestrel share a strong security-first philosophy (cryptographic self-certifying identities, zero central authority, no unauthenticated trust assumptions), **but they operate at different layers and target different hardware constraints**:

- **Reticulum** is a **general-purpose cryptographic networking stack** (closer in scope to a zero-trust replacement for IP/TCP + routing across heterogeneous links) that excels when connecting LoRa/RNode, Wi-Fi, Ethernet, I2P, packet radio, and serial links into a unified internetwork with LXMF store-and-forward messaging.
- **Kestrel** is a **purpose-built, bare-metal `#![no_std]` handheld mesh stack** designed from scratch to run the entire protocol, forward-secret DMs, Ed25519-authenticated LoRa multicast groups, routing, encrypted flash storage, offline Geo-TZ, and interactive AMOLED/TFT/E-Paper/OLED UI directly inside a single low-power microcontroller with zero heap allocation and no companion Linux/Python host.

#### Where Kestrel is better than Reticulum (in its niche)
- **True zero-heap bare-metal MCU execution:** The complete Kestrel stack runs standalone on bare-metal ESP32-P4, ESP32-S3, and nRF52840 (and cross-checks on `nRF54L`/`STM32WL`/`RP2350`) with no Python runtime, OS, or tethered phone/SBC required.
- **LoRa-native airtime & MAC tightness:** Kestrel's fixed 26-byte wire header, 16-bit neighbor handles, SNR-weighted CSMA/CA, `Client`-only duplicate relay cancellation, and 70/30 regional duty-cycle enforcement are tuned specifically for 255-byte half-duplex LoRa frames.
- **Native LoRa multicast groups with sender authentication:** Kestrel provides first-class Mode A Ed25519-signed Sender Key group chats directly over LoRa broadcast frames, whereas Reticulum focuses primarily on unicast cryptographic Links and LXMF propagation nodes.

#### Where Reticulum is better than Kestrel
- **True multi-transport internetworking:** Reticulum seamlessly routes across LoRa/RNode, Wi-Fi, TCP/UDP over the internet, I2P, packet radio, and serial links with automatic path discovery and transport bridging. Kestrel is intentionally scoped to constrained LoRa meshes plus local piconets and opaque point-to-point bridges.
- **Richer higher-layer ecosystem & larger transfers:** Reticulum + LXMF provide mature store-and-forward propagation networks, large-MTU streaming `Link`s and `Resource` transfers, and established applications (`NomadNet`, `Sideband`, `MeshChat`).
- **Years of real-world field testing:** Reticulum has a proven multi-year operational track record across diverse hardware and disaster/off-grid deployments.


---

## Getting Started

Choose the pathway that matches what you want to do first:

### Pathway 1: Explore Kestrel Console in 30 Seconds (No Radio Hardware Needed)

Requires only [Rust stable](https://rustup.rs/).

```bash
git clone https://github.com/kitchensinklabs/kestrel.git
cd kestrel

# Start the local Kestrel Console SPA (defaults to http://127.0.0.1:8765)
cargo run -p kestrel-cli -- web
```

Open **`http://127.0.0.1:8765`** in Chrome, Edge, or Brave and click **Live Demo** to explore the unified multi-mesh feed, provenance & trust-tier inspector, BLE piconet topology graph, fail-closed `RFC-0006` bridge rule editor, SX1262 RX watchdog telemetry, offline Geo-TZ clock, and Dark/Light themes.

---

### Pathway 2: Build & Flash a Supported LoRa Board (One Command)

First install the toolchain for your target MCU family:

- **ESP32-S3** (`tdeck`, `t3s3`, `xiao-s3`, `t5s3-pro`, `station-g2`, `heltec-paper`, `tdongle-s3`):
  ```bash
  cargo install espup espflash
  espup install --targets esp32s3
  ```
- **ESP32-P4** (`p4`):
  ```bash
  rustup target add riscv32imafc-unknown-none-elf
  cargo install espflash
  ```
- **nRF52840** (`techo`, `techo-lite`, `dongle`, `dongle-nordic`):
  ```bash
  rustup target add thumbv7em-none-eabihf
  pip install pyserial
  ```

Plug in your board over USB, optionally inspect detected serial ports, and flash in one command with [`tools/flash.sh`](tools/flash.sh):

```bash
# List connected USB serial boards
cargo run -p kestrel-cli -- ports

# Flash any supported board (production default: zero pre-shared group key, no plaintext USB logs)
./tools/flash.sh tdeck
./tools/flash.sh t3s3
./tools/flash.sh xiao-s3
./tools/flash.sh t5s3-pro
./tools/flash.sh station-g2
./tools/flash.sh heltec-paper
./tools/flash.sh tdongle-s3
./tools/flash.sh p4

# nRF52840 boards: enter serial-only DFU via `dfu_serial` over USB-CDC (preferred on Linux
# desktops to avoid UF2 automount interference; if no app is running and TECHOBOOT is mounted,
# flash via --uf2 / --flash-uf2 instead):
./tools/flash.sh techo --port /dev/ttyACM0
./tools/flash.sh techo-lite --port /dev/ttyACM0
./tools/flash.sh dongle --port /dev/ttyACM0

# Or generate a drag-and-drop UF2 file for the mounted TECHOBOOT USB drive:
./tools/flash.sh techo --uf2

# Opt-in insecure lab bench build (enables public bench group + plaintext serial CLI for lab testing ONLY):
./tools/flash.sh tdeck --bench-dev
```

For manual `cargo` / `espflash` commands and ESP32-P4 rev v1.0 ECO2 notes, see [firmware/README.md](firmware/README.md).

---

### Pathway 3: Connect & Operate Your Node

Once flashed, Kestrel automatically generates an Ed25519/X25519 identity from hardware TRNG, persists it inside encrypted `KENC` v1 flash, and on **every LoRa-equipped board without a stored `region.bin`** (fresh, factory-reset, or upgraded from an earlier build without a stored region) boots **fail-closed into Receive-Only mode (`RX-ONLY`, `tx_ok=false`)** listening on `917.250 MHz` (`SF9 / BW500 / CR 4/5 / Sync 0x5464`) with **zero** LoRa RF transmissions until you explicitly select and persist a regulatory region (e.g., `region us915` for `500 kHz` FCC Part 15.247 DTS, `region eu868`, `region au915`, or `region bench` for conducted/shielded lab testing only — see `RFC-0004 §4.0`). BLE on hybrid boards and radio-less BLE dongles (`BLE-ONLY`) remain usable without LoRa region selection. **Migration note:** Receive-Only listens at `BW 500 kHz` (`US915` wideband) and therefore cannot demodulate legacy `BENCH` (`BW 250 kHz`) nodes until you select `region bench` (or switch the fleet to `us915`); boards on `917.250 MHz` are also `10.375 MHz` away from legacy `906.875 MHz` builds. You can operate your node in **three ways**:

#### Option A: Kestrel Console Web SPA (USB Serial or BLE Piconet)
1. Run `cargo run -p kestrel-cli -- web` and open `http://127.0.0.1:8765` in Chrome, Edge, or Brave.
2. Click **USB Serial** (115200 8N1) or **BLE Piconet** (`KS-BLE-1` GATT) to attach directly to your radio. *(Note: On production firmware, USB serial commands require a `Noise_XX` companion session via `kestrel-cli`; direct plaintext Web Serial commands are available only on explicit `--bench-dev` lab builds.)*
3. Send Mode A signed group messages or forward-secret `Noise_IK` DMs, toggle Dark/Light theme on both the console and attached screen, sync offline Geo-TZ coordinates & UTC time, inspect RX watchdog stats, or manage `RFC-0006` bridge rules.

#### Option B: Zero-Trust `Noise_XX` Terminal CLI (`kestrel-cli`)
```bash
# 1. Pair with a USB-attached node (displays a matching 6-digit SAS on host & device screen)
cargo run -p kestrel-cli -- --port /dev/ttyACM0 pair

# 2. Reconnect automatically using your KENC-bonded static key and fetch encrypted telemetry
cargo run -p kestrel-cli -- --port /dev/ttyACM0 status

# 3. Open an interactive Noise_XX encrypted terminal chat (/peers, /tail, /pin, /dm, group text)
cargo run -p kestrel-cli -- --port /dev/ttyACM0 chat

# 4. Monitor live RF & topology telemetry across multiple attached boards at once
cargo run -p kestrel-cli -- monitor /dev/ttyACM0 /dev/ttyACM1

# 5. Run a zero-knowledge RFC-0005 §5 opaque bridge between two Kestrel boards (holds zero keys)
cargo run -p kestrel-cli -- bridge /dev/ttyACM0 /dev/ttyACM1
```

#### Option C: Standalone On-Device Controls (No Host Required)

| Board | Physical Controls |
| :--- | :--- |
| **T-Display-P4** (`568×1232` AMOLED) | Tap `DASH \| CHAT \| PEER \| GW \| RF` tabs; tap top-right `BLE` pill to rescan/reconnect; tap bottom bar `BCN` (beacon), `PING`, `LITE`/`DARK` (theme), `BR100` (brightness). |
| **T-Deck** (`320×240` TFT + KB) | Type on keyboard + Enter to send; Trackball Left/Right switches pages; Up/Down selects target/filter (Pages 0–2); Click broadcasts a beacon (or toggles GW/theme on Pages 3–4). |
| **T5-S3 4.7" E-Paper Pro** (`960×540`) | `BOOT` button: short press cycles pages (`DASH`–`RF`); hold ≥600 ms broadcasts a beacon. |
| **T-Echo v1 / T-Echo Lite** (E-Paper) | User button: short press cycles pages (`DASH`–`RF`); hold ≥600 ms broadcasts a beacon. Capacitive touch on T-Echo v1 toggles the frontlight. |
| **T3-S3 / XIAO ESP32-S3** (`128×64` OLED) | User/`BOOT` button: short press cycles OLED pages (`1/3`–`3/3`); hold ≥600 ms broadcasts a beacon. |

---

### Pathway 4: First Two-Node Encrypted Mesh Walkthrough

Connect two production boards over the authenticated `Noise_XX` companion session (`kestrel-cli --port /dev/ttyACM0 pair` followed by `kestrel-cli --port /dev/ttyACM0 cmd ...` — or direct USB serial on `--bench-dev` lab builds):

```text
# 0. Select & persist your regulatory region on both fresh boards to leave Receive-Only mode
#    (use `us915`, `eu868`, `eu868_1`, `au915`, or `bench` for conducted/shielded lab testing ONLY)
region us915

# 1. Discover peers over RF (both boards verify Ed25519 self-certifying Node IDs)
beacon

# 2. Start a forward-secret Noise_IK DM session with a discovered peer & compare the 6-digit SAS
dm_init <16-hex-peer-id>
dm <16-hex-peer-id> SAS matches! Pinning your key.

# 3. Pin the peer in KENC flash so it can never be evicted by untrusted traffic
pin <16-hex-peer-id>

# 4. Create a private Mode A group (on node A), join the same Group ID (on node B), authorize each other,
#    and exchange ratcheted Ed25519-signed Sender Keys over your forward-secret DM:
group_create                     # prints 64-hex gid (on node A)
group_join <64-hex-group-id>     # on node B
group_add 0 <16-hex-peer-id>     # on both nodes
skd <16-hex-peer-id>             # on both nodes
group Hello Kestrel mesh!

# 5. Rotate your Mode A group sender key (member revocation / PCS) and push it to remaining trusted peers
group_revoke 0 <16-hex-revoked-id>
rekey
skd <16-hex-peer-id>

# 6. Set offline Geo-TZ coordinates & UTC clock (automatically resolves timezone & DST with zero internet)
loc 37.8044 -122.2712 1752580800
```

Type `help` on any board's serial console to see the full categorized command reference (`mesh`, `sec`, `gw`, `ui`).

---

### Pathway 5: Multi-Mesh Gateway & Selective Bridging (`RFC-0006`)

A single SX1262 transceiver cannot simultaneously monitor multiple frequencies, spreading factors, and sync words. Under **`RFC-0006`**, your primary handheld always speaks pure Kestrel while companion SX1262 nodes on your encrypted `KS-BLE-1` piconet act as dedicated gateways to other mesh protocols (such as Meshtastic or MeshCore via `meshy`).

Bridging is **fail-closed by default**:
- **Axiom G1 (Non-Downgrade):** External frames carry explicit `src_net_family`, `src_net_tag`, and `trust_tier` (`T1`–`T3`) provenance metadata and can never impersonate `T0` native Kestrel Ed25519/`Noise_IK` messages.
- **Axiom G3 (Explicit Egress Consent):** Native Kestrel messages are never bridged off-mesh unless the sender explicitly sets the immutable header consent bit (`group_bridge`, `dm_bridge`, or the `ok_to_bridge` checkbox in Kestrel Console).

Enable a targeted bridge rule in Kestrel Console (**Gateways & Bridge** tab) or via serial CLI:

```text
gw_bridge on
gw_rule_add 0 1 LongFast 0 ks-bench 3 2 1 30
```

> **Note (T-Echo / T-Echo Lite `bench-dev`):** To fit within the nRF52840 1 MiB FLASH budget, `techo,bench-dev` and `techo-lite,bench-dev` omit plaintext gateway/admin/lab CLI commands (`gw_bridge`, `gw_rule_*`, `ble_gw`, `bridge`, `group_bridge`, `dm_bridge`, `admin_*`, `loc`, `time`, `tz`, `relayed`, `link_probe`, `save_*`, `target`, `kb`, `dsi_stat`, `off_branding`, `panic_test`). Kestrel Console buttons that send these plaintext commands won't work over USB on a trimmed T-Echo `bench-dev` build; use the encrypted `@KS` companion (`kestrel-cli`) — all `@KS` handlers remain intact on T-Echo — or a dongle / ESP32-S3 build.

---

### Pathway 6: Verify Cryptography, Test Vectors & C11 FFI Locally

```bash
# 1. Rust formatting, strict clippy (-D warnings), and full workspace unit/conformance/adversarial tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 2. Independent Python reference vectors (60 checks across 9 suites) & tamper sweep (104 mutations)
python3 tests/verify_vectors.py
python3 tests/tamper_sweep.py

# 3. Kestrel Console Web SPA protocol, KS-BLE-1 framing, and UI security tests
node --test web/kestrel-proto.test.mjs web/kestrel-ui.test.mjs

# 4. C11 FFI static library & compiled ABI integration suite
cargo build -p kestrel-ffi --release
cc -std=c11 -Wall -Wextra -Werror \
  -Icrates/kestrel-ffi/include \
  crates/kestrel-ffi/tests/c_abi_test.c \
  target/release/libkestrel_ffi.a \
  -lpthread -ldl -lm -o /tmp/kestrel_c_abi_test
/tmp/kestrel_c_abi_test
```


---

## Screenshots: Kestrel Console & On-Device Interfaces

### Kestrel Console (Web SPA — Dark & Light Themes, Web Serial + Web Bluetooth)

| Dark Theme (Live Multi-Mesh Feed + Provenance Inspector) | Light Theme (Unified Feed + Provenance Legend) |
| :---: | :---: |
| ![Kestrel Console Dark Theme](docs/images/console-dark.png) | ![Kestrel Console Light Theme](docs/images/console-light.png) |

### Real On-Device Hardware Screenbuffers (Captured Directly via `fb_snap`)

| LilyGO T-Display-P4 (`568×1232` AMOLED + Touch) | LilyGO T-Deck (`320×240` IPS TFT, Dark & Light) | LilyGO T5-S3 4.7" E-Paper Pro (`960×540` Parallel) |
| :---: | :---: | :---: |
| <img src="docs/images/device-t-display-p4.png" width="210" alt="T-Display-P4 AMOLED" /> | ![T-Deck Dark](docs/images/device-t-deck-dark.png)<br>![T-Deck Light](docs/images/device-t-deck-light.png) | ![T5-S3 4.7 inch E-Paper Pro](docs/images/device-t5s3-epaper.png) |

| LilyGO T-Echo Lite (`176×192` SSD1681 E-Paper) | Seeed XIAO ESP32-S3 + Wio-SX1262 (`128×64` OLED) |
| :---: | :---: |
| ![T-Echo Lite E-Paper](docs/images/device-techo-lite-epaper.png) | ![XIAO ESP32-S3 OLED](docs/images/device-xiao-s3-oled.png) |


---

## Design Philosophy

Security and reliability invariants are built into the wire format and state machines from commit zero rather than retrofitted:

1. **Authenticated Envelopes Everywhere:** Every data and control frame is protected with RFC 8439 `ChaCha20-Poly1305` (full 128-bit tag) whose AAD covers the entire 20-byte immutable wire header plus implicit full-width recipient/group context (`RFC-0002`).
2. **Formally Checked Forward-Secret DMs & Authenticated Groups:** Direct messages use `Noise_IK_25519_ChaChaPoly_BLAKE2s` with symmetric/DH ratcheting and 6-digit out-of-band SAS confirmation. Default Mode A group channels use per-sender ratcheted Sender Keys signed with each sender's Ed25519 identity key, preventing intra-group spoofing even by compromised group members (`RFC-0003`; see [formal/README.md](formal/README.md) for exact ProVerif 2.05 model coverage and scope boundaries).
3. **Self-Certifying Identity & Persistent Anti-Replay:** Node IDs are 64-bit cryptographic hashes (`BLAKE2s-256`) of Ed25519 public keys. Persisted `(epoch, sliding-window)` tracking closes the cache-eviction replay window and bounds the post-reboot one: the window is saved every `REPLAY_PERSIST_STRIDE` (128) accepted frames under a per-medium daily wear cap, so after a reboot a bounded number of duplicates of authentic traffic may be accepted again. This residual allows no forgery and no decryption (Decision 3b).
4. **Adversary-Resistant Routing & Zero Amplification:** Broadcasts never trigger unicast NAKs or error replies. Next-hop routes are learned exclusively from cryptographically authenticated frames using 16-bit neighbor handles, bounded static queues, role-separated SNR-weighted CSMA/CA, and 70/30 regional duty-cycle enforcement (`RFC-0004`).
5. **Zero-Trust Companion, Storage, Bridge, & OTA Boundaries:** Companion transports require a `Noise_XX`/`Noise_IK` authenticated session. On-device state is persisted in filename-bound `KENC` v1 AEAD flash records. Remote admin is DM-only with 1-use hardware-TRNG challenges. IP/serial bridges forward opaque E2E ciphertext only when `ok_to_bridge` is set. OTA manifests require Ed25519 signatures, full-image BLAKE2s-256 digests, board-ID binding, and monotonic anti-rollback version floors (`RFC-0005`).
6. **Memory Safety & Clean-Slate Portability:** `kestrel-core`, `kestrel-hal`, `kestrel-radio-sx126x`, `kestrel-geotz`, and `kestrel-node` are `#![no_std]`, `#![forbid(unsafe_code)]`, and zero-heap on packet paths, with a tested C11 static library ABI (`kestrel-ffi`) for C/C++/ESP-IDF/Zephyr integration.


---

## Hardware Validation & Supported Silicon

All core crates are CI-verified `#![no_std]` across `thumbv7em-none-eabihf` (`nRF52840`/`STM32WL`), `thumbv8m.main-none-eabihf` (`nRF54L`/`RP2350`), `riscv32imac-unknown-none-elf`, and `riscv32imafc-unknown-none-elf` (`ESP32-P4`).

Hardware bring-up and validation covers **11 physical board targets** (**9 SX1262 LoRa boards** + **2 BLE 5.0 USB dongles**, per-board commit/flavour ledger in [docs/HARDWARE_VALIDATION.md](docs/HARDWARE_VALIDATION.md) and [firmware/README.md](firmware/README.md)):

| Board | Silicon | Radio | UI / Peripherals | Capabilities (see [HARDWARE_VALIDATION.md](docs/HARDWARE_VALIDATION.md) for bench status) |
|---|---|---|---|---|
| **LilyGO T-Display-P4 V1** | ESP32-P4 (RISC-V) | SX1262 (915 MHz) | RM69A10 `568×1232` MIPI-DSI AMOLED + GT9895 touch + XL9535 | 5-page touch UI (`DASH`/`CHAT`/`PEER`/`GW`/`RF`), Dark/Light themes, touch keyboard, interactive `BLE:UP` pill, `KENC` flash, Geo-TZ, `fb_snap` |
| **LilyGO T-Deck** | ESP32-S3 (Xtensa, BLE 5.0) | SX1262 (915 MHz) | ST7789V `320×240` TFT + I2C keyboard + GT911 touch + trackball | `Client` handheld, Dark/Light themes, live Group/DM compose bar, `Noise_XX` companion, `OpaqueBridge`, OTA verify, `fb_snap` |
| **LilyGO T5-S3 4.7" E-Paper Pro** | ESP32-S3 (Xtensa, BLE 5.0) | SX1262 (915 MHz) | `ED047TC1` `960×540` parallel E-Paper (`I8080` DMA) + `PCA9535` + `TPS65185` | `Client` handheld, 5-page paper-white E-Paper UI, auto HV power-down, BLE 5.0 Central, `KENC` flash, Geo-TZ, `fb_snap` |
| **B&Q Consulting Station G2** | ESP32-S3 (Xtensa, BLE 5.0) | SX1262 (+18.5 dB PA/LNA) | `128×64` SH1107 OLED + UART1 GPS + UserBtn | `RouterBackbone` fixed relay, connector output power telemetry, GPS NMEA -> `kestrel-geotz`, `KENC` flash, `Noise_XX` companion |
| **Heltec Wireless Paper v1.1** | ESP32-S3 (Xtensa, BLE 5.0) | SX1262 (915 MHz) | `LCMEN2R13EFC1`/`JD79656` `250×122` E-Paper + CP2102 UART0 + PRG button + LED | `Client` E-Paper node, `Vext` power sequencing, dual-panel BUSY probe, auto HV power-off, BLE 5.0 piconet, `KENC` flash, `Noise_XX` companion (`heltec-paper`) |
| **Seeed XIAO ESP32-S3** | ESP32-S3 (Xtensa, BLE 5.0) | Wio-SX1262 (`RF_SW=GPIO38`) | Expansion Board `128×64` SSD1306 OLED + UserBtn + LED | `Client` node, 3-page OLED UI, BLE 5.0 Central, `Noise_XX` companion pairing, DM/SKD/rekey/admin, Geo-TZ, `fb_snap` |
| **LilyGO TLora T3-S3 V1.x** | ESP32-S3 (Xtensa, BLE 5.0) | SX1262 (915 MHz) | `128×64` 140 Hz SSD1306 OLED + BOOT button + status LED | `Client` node, BLE 5.0 Piconet peripheral, persisted `AdminController` + OTA floor, remote admin & rekey, `fb_snap` |
| **LilyGO T-Dongle-S3** | ESP32-S3 (Xtensa, BLE 5.0) | BLE 5.0 `KS-BLE-1` (no LoRa) | `160×80` ST7735S IPS TFT + APA102 RGB LED + `GPIO0` button | 4-slot `KS-BLE-1` Peripheral hub (`KS-TDONG`), opt-in Slot 3 Central uplink (`ble_uplink`), `KSLA` v2 + `KSLF` MAC envelopes, `Noise_XX` companion, `KENC` flash (`tdongle-s3`) |
| **LilyGO T-Echo v1** | nRF52840 (Cortex-M4F, BLE 5.0) | SX1262 (915 MHz) | `200×200` SSD1681 E-Paper + frontlight + L76K GPS + touch + RGB LED | Non-blocking E-Paper UI, GPS NMEA -> `kestrel-geotz`, native BLE 5.0 `KS-BLE-1`, USB-CDC DFU, `KENC` NVMC flash |
| **LilyGO T-Echo Lite** | nRF52840 (Cortex-M4F, BLE 5.0) | AcSiP S62F SX1262 (`VC1/VC2`) | `192×176` GDEM0122T61 SSD1681 E-Paper + UserBtn + LEDs | Non-blocking E-Paper UI, live mesh discovery & Mode A RX/TX, native BLE 5.0 `KS-BLE-1`, USB-CDC DFU, `KENC` NVMC flash |
| **nRF52840 USB BLE Dongle** | nRF52840 (Cortex-M4F, BLE 5.0) | BLE 5.0 `KS-BLE-1` (no LoRa) | PCA10059 RGB LED + SW1 button + USB-CDC | Standalone `KS-BLE-1` Central or 4-slot Peripheral hub, `Noise_XX` companion, `KENC` NVMC flash (`dongle` / `dongle-nordic`) |

---

## Repository Layout

```text
kestrel/
├── CHARTER.md                         # Project governance, scope, and architectural axioms
├── PROVENANCE.md                      # Clean-slate IP provenance and contributor rules
├── CHANGELOG.md                       # Release history (v0.1.0-rc1)
├── Cargo.toml                         # Rust workspace (9 crates, zero-heap no_std core)
├── deny.toml                          # cargo-deny license & advisory gate
├── rfcs/
│   ├── RFC-0001-threat-model.md       # Adversary taxonomy (A1–A5) and security goals
│   ├── RFC-0002-wire-format.md        # 26-byte wire header, AEAD AAD, Deterministic CBOR
│   ├── RFC-0003-cryptography.md       # Ed25519/X25519 identity, Noise_IK, Mode A Sender Keys
│   ├── RFC-0004-routing-and-mac.md    # CSMA/CA, 70/30 duty cycle, NextHopTable, DoS limits
│   ├── RFC-0005-platform-api-ota.md   # HW entropy, Noise companion API, KENC, Admin, OTA
│   └── RFC-0006-ble-piconet-and-gateway-bridging.md # BLE piconet, GatewayEnvelope, selective bridge
├── crates/
│   ├── kestrel-core/                  # #![no_std], #![forbid(unsafe_code)] wire, crypto, router, admin, OTA
│   ├── kestrel-hal/                   # #![no_std] Radio, Clock, Rng, Storage, OtaFlash traits
│   ├── kestrel-hal-std/               # Linux/POSIX HAL implementation
│   ├── kestrel-radio-sx126x/          # #![no_std] Semtech SX1262 driver + adaptive RX deafness watchdog
│   ├── kestrel-geotz/                 # #![no_std] offline geographic timezone & DST resolver
│   ├── kestrel-node/                  # #![no_std] full node state machine, ReliableDmQueue, KENC boot
│   ├── kestrel-gateway-meshy/         # Optional RFC-0006 Rust <-> C++ meshy multi-protocol gateway adapter
│   ├── kestrel-ffi/                   # C11 static library + kestrel.h + compiled ABI test suite
│   └── kestrel-cli/                   # Kestrel Console web server, Noise_XX chat, OTA, bridge, monitor
├── firmware/
│   ├── kestrel-bench-app/             # Shared #![no_std] firmware engine, KENC NOR flash, CLI/bridge
│   ├── esp32p4/                       # LilyGO T-Display-P4 V1 firmware (RISC-V + MIPI-DSI AMOLED)
│   ├── esp32s3/                       # T-Deck, T3-S3, T5-S3 Pro, XIAO-S3, Station G2, Heltec Paper v1.1 & T-Dongle-S3
│   └── nrf52840/                      # LilyGO T-Echo v1, T-Echo Lite & nRF52840 USB BLE Dongle
├── web/                               # Kestrel Console SPA (Web Serial + Web Bluetooth KS-BLE-1)
├── tools/
│   ├── flash.sh                       # One-command build & flash helper for all 11 board targets
│   └── nrf52_dfu.py                   # Nordic Legacy Serial DFU (pyserial) & stdlib UF2 generator
├── formal/
│   ├── README.md                      # Exact ProVerif 2.05 query inventory & scope boundaries
│   ├── kestrel_v1.pv                  # ProVerif 2.05 model: single-session Noise_IK FS, DM/ACK auth
│   ├── kestrel_pcs.pv                 # ProVerif 2.05 model: passive rk0-leak post-DH secrecy
│   ├── kestrel_group_a3.pv            # ProVerif 2.05 model: replicated Mode A A3 unforgeability
│   ├── kestrel_companion_xx.pv        # ProVerif 2.05 model: Noise_XX v2 commit-reveal companion
│   ├── kestrel_group_dist.pv          # ProVerif 2.05 model: Mode A group SKD, epoch_root & revoke
│   ├── kestrel_mesh_hs.pv             # ProVerif 2.05 model: replicated Noise_IK, _bound headers & KCI
│   └── kestrel_mesh_ratchet.pv        # ProVerif 2.05 model: 1-sided DH ratchet, dhcross & ack_key
├── docs/
│   ├── HARDWARE_VALIDATION.md         # Complete multi-board RF & display bring-up record
│   └── images/                        # Kestrel Console & lossless on-device fb_snap screenshots
└── tests/
    ├── verify_vectors.py              # 60 independent Python cryptographic test vectors (9 suites)
    └── tamper_sweep.py                # 104 bit-flip & header/tag mutation rejection checks
```

---

## Specification & Documentation Index

- [CHARTER.md](CHARTER.md) — Project mission, architectural invariants, and governance.
- [PROVENANCE.md](PROVENANCE.md) — Clean-slate originality policy and allowed reference standards.
- [CHANGELOG.md](CHANGELOG.md) — Release history (`v0.1.0-rc1`).
- [firmware/README.md](firmware/README.md) — Detailed per-board build/flash commands and serial CLI reference.
- [docs/HARDWARE_VALIDATION.md](docs/HARDWARE_VALIDATION.md) — Multi-board RF, display, and protocol hardware validation report.
- [RFC-0001: Threat Model & Security Goals](rfcs/RFC-0001-threat-model.md)
- [RFC-0002: Wire Framing, Deterministic CBOR & AEAD Envelope](rfcs/RFC-0002-wire-format.md)
- [RFC-0003: Cryptography, Identity, Noise Handshakes & Sender-Key Groups](rfcs/RFC-0003-cryptography.md)
- [RFC-0004: Link Layer, Authenticated Routing, Anti-Replay & Congestion Control](rfcs/RFC-0004-routing-and-mac.md)
- [RFC-0005: Platform Security, Companion Noise API, Encrypted Storage & Signed OTA](rfcs/RFC-0005-platform-api-ota.md)
- [RFC-0006: Encrypted BLE Piconet, Multi-Radio Gateways, and Selective Bridging](rfcs/RFC-0006-ble-piconet-and-gateway-bridging.md)
