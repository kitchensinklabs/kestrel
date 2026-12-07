# RFC-0005: Platform Hardware Security, Companion Noise API, Bridges, Encrypted Storage & Signed OTA

- **Status:** Draft v0.1
- **License:** `Apache-2.0 OR MIT` / `CC-BY-4.0`
- **Normative References:** Noise Protocol Framework Rev. 34, RFC 9106 (Argon2id), RFC 8018 (PBKDF2), RFC 8446 (TLS 1.3), RFC 8032 (Ed25519), Bluetooth Core Spec v5.3

---

## 1. Platform Entropy & Hardware Security Profiles

### 1.1 Fail-Closed Hardware Entropy (`kestrel_hal::Rng`)
Every platform HAL MUST implement a fallible `fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError>`. Silent fallback to `rand()`, boot timers, or unseeded PRNGs is **forbidden**.

| Target Silicon | Mandatory Entropy Source | Boot-Time Entropy Rule | At-Rest & Boot Hardware Security |
|---|---|---|---|
| **ESP32-S3** | Hardware TRNG (`RNG_DATA_REG`) | MUST enable SAR ADC / bootloader entropy (`bootloader_random_enable`) **before** first-boot keygen if WiFi/BLE RF is not yet active; mix radio noise floor once radio initializes. | **Secure Boot v2** (RSA-PSS/ECDSA eFuse), **Flash Encryption** (XTS-AES-256), **NVS Encryption** (HMAC/XTS eFuse key), JTAG disabled via eFuse. |
| **ESP32-P4 (RISC-V)** | Hardware TRNG + Digital Signature / HMAC eFuse peripherals | Enable bootloader hardware entropy before initial keygen. | **Secure Boot v2**, **Flash Encryption**, **eFuse HMAC-derived KEK** (hardware-bound without exposing raw key to CPU), JTAG lock. |
| **nRF54L (ARM Cortex-M33)** | CRACEN TRNG | Direct hardware TRNG ready at boot. | **ARM TrustZone-M**, **KMU (Key Management Unit)** hardware key slots, **RRAM/Flash readback protection**, signed MCUboot. |
| **nRF52840 (ARM Cortex-M4)** | CC310 / RNG peripheral | Direct hardware TRNG ready at boot. | Signed MCUboot + software `EncryptedStorage` (§4). *Documented silicon caveat:* hardware `APPROTECT` on pre-rev-F silicon is susceptible to physical voltage glitching; operators requiring physical-capture immunity should target nRF54L, ESP32-S3/P4, or RP2350. |
| **STM32WL (ARM Cortex-M4)** | Hardware `RNG` peripheral | Verify `RNG_SR` clock/seed error flags; fail closed on fault. | RDP Level 2 (production) + PCROP/WRP + signed bootloader. |
| **RP2350 (ARM Cortex-M33 / Hazard3)** | Hardware TRNG (`TRNG` block, not ROSC) | Direct hardware TRNG. | **ROM Secure Boot** (ECDSA/Ed25519 OTP key hash), **OTP glitch-resistant key storage**, TrustZone-M. |
| **Linux / POSIX** | `getrandom(2)` / OS CSPRNG | Fail closed on `EAGAIN`/error. | Dedicated unprivileged service user (`0600` key files, optional TPM 2.0 sealing). |

---

## 2. Zero-Trust Companion API (BLE, USB/Serial, TCP, WebSocket)

Unlike legacy embedded radios that treat any BLE, WiFi, or Ethernet link as implicitly trusted, Kestrel separates **transport framing** from **session authentication**:

### 2.1 Mandatory Noise-Authenticated Companion Session
Every companion transport (BLE GATT, USB-CDC, UART, TCP, WebSocket) carries length-prefixed frames wrapping a **`Noise_XX_25519_ChaChaPoly_BLAKE2s`** (first-time pairing with out-of-band SAS confirmation) or **`Noise_IK_25519_ChaChaPoly_BLAKE2s`** (bonded client) session:
- **Zero Unauthenticated Endpoints:** No configuration read, key export, message read, TX trigger, MQTT proxy injection, file transfer, or reboot is permitted before the Noise session authenticates an authorized client static key.
- **No Plaintext Private Key Export:** Node private identity keys (`ik_priv`, `sk_priv`) are **never** exported in routine config syncs. Backup requires explicit physical button press / local confirmation + dedicated passphrase-encrypted backup envelope.
- **Transport-Specific Hardening:**
  - **BLE:** MUST enforce **LE Secure Connections (LESC) + MITM protection + bonding** on **every** GATT characteristic (zero `NO_MITM` / JustWorks downgrade; numeric comparison timeout MUST default to **reject**; random per-device 6-digit passkey never logged to UART).
  - **HTTP / WebSocket (optional UI host only):** MUST NOT set `Access-Control-Allow-Origin: *`. MUST validate HTTP `Origin` header on WebSocket upgrade against an explicit allowlist. Static asset serving MUST canonicalize paths and strictly confine reads inside an immutable read-only asset bundle (no arbitrary `/upload` or `/delete` endpoints over HTTP).
  - **Serial / File Transfer:** Confined strictly to a dedicated sandbox directory; `CANCEL` signals never delete files during read operations; all `read()` return values checked as signed before length casting.

---

## 3. Remote Administration (`app_port = 4`, `Admin`)

1. **DM-Only Enforcement:** `Admin` payloads MUST be rejected on `GROUP_DATA` or unauthenticated paths — valid ONLY inside a forward-secret `DM_DATA` session (`RFC-0003 §3`) whose authenticated `src_id` and `ik_pub` match an explicitly configured entry in `admin_pubkeys[]` (compared in constant time).
2. **Host-Pinned Keys on Linux/POSIX:** When an OS-level host config file specifies `admin_pubkeys`, those keys are immutable over the mesh (cannot be appended or replaced via local API). Interactive shell modules (if ever built as external plugins) MUST drop privileges to an unprivileged account with an allowlisted environment and refuse to start without host-pinned admin keys.
3. **No Shared Global Passkeys:** Because every `DM_DATA` packet already carries per-sender forward-secret AEAD + persisted `(epoch, seq)` anti-replay (`RFC-0004 §1.1`), admin commands inherit strict per-admin anti-replay automatically without shared global session tokens. Destructive operations (factory reset, key rotation, OTA trigger) additionally require a fresh 1-use per-admin challenge nonce (TTL 60s, consumed on use, compared in constant time).

---

## 4. At-Rest Encrypted Storage & Device Lockdown

When device lockdown / encrypted storage is enabled (or on targets without hardware Flash Encryption):
1. **Stretched Salted KEK:** Derive the 32-byte KEK using **Argon2id** (RFC 9106: `m=64 KiB..1 MiB`, `t=3`, `p=1` on ESP32-S3/P4/Linux) or **PBKDF2-HMAC-SHA256** (`>= 100,000` iterations on RAM-constrained Cortex-M) with a **16-byte hardware-TRNG random salt** per device. Enforce a minimum passphrase policy (>= 12 chars or >= 6 random diceware words).
2. **Domain-Separated AEAD File Envelope (`KENC` v1):**
   - Never reuse a raw key between encryption and MAC. Wrap every persisted file (`identity`, `peers`, `groups`, `replay_state`, `config`) with `ChaCha20-Poly1305` using a per-file subkey `HKDF-Expand(dek, "kestrel-v1-file" || canonical_filename, 32)` and a fresh 12-byte hardware-TRNG nonce, binding `canonical_filename || format_version` in AAD (preventing cross-file substitution).
   - **Zero Plaintext Sidecar Stores:** Peer databases, cached positions, waypoints, and backups MUST all pass through the encrypted storage layer when lockdown is active (never raw unencrypted flash sectors).
3. **Lockout & Backoff Hygiene:** Failed unlock backoff MUST allow elapsed monotonic uptime (or verified RTC) to clear the delay without trapping the user in a multi-reboot loop, while persisting failure count + monotonic rollback counter (failing **closed** if the counter file is tampered with or missing).
4. **No Passphrase-Less Public-ID Unlock Tokens:** Public device identifiers (`device_id`, BLE MAC, readable chip serial numbers) MUST NEVER be used alone to wrap the DEK. Hardware-assisted auto-unlock is permitted ONLY via genuinely unreadable hardware secrets (ESP32 eFuse HMAC/XTS, nRF54L KMU, RP2350 OTP, TPM 2.0).

---

## 5. IP / MQTT Bridge Security

1. **Mandatory CA-Verified TLS:** Bridges MUST connect over TLS 1.2/1.3 with strict CA certificate chain and hostname verification (`setInsecure()` is prohibited in production builds).
2. **Opaque End-to-End Forwarding Only:** Bridges forward raw wire frames (`frame[0..N]`) verbatim — bridges MUST NEVER require channel keys, MUST NOT inject pre-decoded plaintext payloads, and MUST inspect `imm_flags.ok_to_bridge` (bit 4 of immutable byte 7, `RFC-0002 §2.2`):
   - If `ok_to_bridge == 0`, the bridge MUST NOT uplink the frame (this works even for opaque DM/group frames the bridge cannot decrypt!).
   - On downlink, the bridge sets `transit_flags |= VIA_BRIDGE` (`0x01`), enforces `hop_limit <= bridge_max_hops` (default `2`), and applies strict downlink rate limiting.
3. **No Synthetic Bridge ACKs:** Hearing a frame echoed back from a broker MUST NEVER generate a delivery ACK or cancel LoRa retries.

---

## 6. Cryptographically Signed OTA Firmware Updates

Every OTA mechanism across all targets (BLE, WiFi, Ethernet, USB, Serial, Mesh) MUST enforce:
1. **Ed25519 Signed Manifest:** An update image is staged ONLY after verifying an Ed25519 signature (against one or more compile-time pinned release/fleet public keys, optionally $k$-of-$n$ threshold) over a Deterministic CBOR manifest containing:
   - `target_board_id` (prevents cross-board flashing),
   - `firmware_version` + `monotonic_security_version` (anti-rollback; MUST be `>= current_security_version`),
   - `image_size` and `image_blake2s_256` (full-image cryptographic digest — CRC32 alone is forbidden).
2. **Stream Authentication & Non-Blocking Transfer:** OTA downloads MUST run over an authenticated Noise or TLS session (no hardcoded default PSKs, no plaintext TCP firmware transfers) and MUST yield cooperatively so transfers cannot starve radio or watchdog tasks.
3. **A/B Atomic Rollback:** Bootloader boots the newly flashed slot in trial mode; firmware MUST confirm self-health (radio + storage + watchdog check) within 60 seconds or automatically roll back to the known-good slot.
