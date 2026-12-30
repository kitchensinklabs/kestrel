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
  - **BLE:** BLE Link-Layer **LE Secure Connections (LESC) + MITM protection + bonding are optional defense-in-depth in v1**; no v1 firmware enforces them. Companion-over-BLE security rests on the `Noise_XX` v2 commit-reveal handshake and SAS confirmation (§2.2); piconet security rests on `KSLA` v2 + `KSLF` v1 + Axiom G2 (`RFC-0006 §3.4`). Where LESC pairing is used, numeric comparison timeout MUST default to **reject** and the per-device passkey is never logged to UART.
  - **HTTP / WebSocket (optional UI host only):** MUST NOT set `Access-Control-Allow-Origin: *`. MUST validate HTTP `Origin` header on WebSocket upgrade against an explicit allowlist. Static asset serving MUST canonicalize paths and strictly confine reads inside an immutable read-only asset bundle (no arbitrary `/upload` or `/delete` endpoints over HTTP).
  - **Serial / File Transfer:** Confined strictly to a dedicated sandbox directory; `CANCEL` signals never delete files during read operations; all `read()` return values checked as signed before length casting.

### 2.2 Companion `Noise_XX` v2 Commit-Reveal Handshake, Timers & State-Transition Table (`B1`)
To eliminate offline 6-digit SAS grinding by an active cable or transport interposer (closing finding `B1`), all companion links MUST use the `Noise_XX` v2 commit-reveal protocol implemented once in `crates/kestrel-core/src/companion.rs` (`CompanionHandshakeV2` + `CompanionPendingReveal` → `CompanionSession`):

1. **Cryptographic Construction (`G1–G6, G9`):**
   - **Suite & Prologue (`G6`):** `Noise_XX_25519_ChaChaPoly_BLAKE2s` with v2 prologue `b"kestrel-v2-companion-xx"` (distinct from legacy v1 `b"kestrel-v1-companion-xx"` so transcripts never collide). A v2 radio MUST unconditionally reject legacy `@KS XX1` with `@KS ERR companion_v2_required`.
   - **Nonces:** Both responder (`nonce_r[16]`) and initiator (`nonce_c[16]`) draw 128-bit nonces from a fail-closed CSPRNG/TRNG per handshake.
   - **Session-Bound Commitment (`G3`):** Let `h_commit` be the Noise handshake hash `h` immediately **before** encrypting/decrypting `msg2`'s payload (already mixing `NOISE_XX_PROTO`, v2 prologue, `e_i`, `e_r`, and `enc(s_r)`). The responder computes `commit_r = BLAKE2s-256("kestrel-v2-sas-commit" || h_commit || nonce_r)` (`32 B`) and sends `commit_r` as `msg2`'s encrypted payload (`XX2V2`, exact length `128 B`; Noise `enc_and_hash` also folds `enc(commit_r)` into the final `h`).
   - **Initiator Contribution:** `msg1` (`XX1V2`, exact length `32 B`) carries an empty payload; `msg3` (`XX3V2`, exact length `80 B`) carries `nonce_c[16]` as its encrypted payload.
   - **Reveal & Mandatory Pre-Display Verification (`G4`):** ONLY after `read_msg3` succeeds does the responder emit `@KS SASV2 <06d> <true|false> <32hex nonce_r>`. The initiator holds a `CompanionPendingReveal` type-state after `write_msg3` (exposing no `sas_code()` or transport encrypt/decrypt) and MUST call `verify_reveal(nonce_r)` — checking `BLAKE2s-256("kestrel-v2-sas-commit" || h_commit || nonce_r) == commit_r` in **constant time** — **before** deriving or displaying the SAS. **The reveal check runs on bonded reconnects (`authorized == true`) as well as first pairings (`authorized == false`)**; any mismatch immediately consumes & zeroizes the pending state, displays no SAS, and aborts.
   - **SAS Derivation (`G5`):** `sas_code = u32::from_le_bytes(hkdf_expand_4(&ck, &[b"kestrel-v2-companion-sas", &h, &nonce_r, &nonce_c])) % 1_000_000`.
   - **KEY Handling (`G7`):** Display-equipped radios MUST display `KEY <16-hex>` (first 8 bytes of companion static X25519 pubkey) alongside `"VERIFY PAIR SAS"` and `"COMPANION LINK UP"`. On v2 first pairing, the client displays both the 6-digit SAS and full 16-hex `KEY` for human comparison (auto-verifying `--expect-radio <16hex>` if provided; typing `KEY` is optional). Typed 16-hex `KEY` (or `--expect-radio <16hex>`) remains **mandatory** when re-trusting a bonded radio whose local pin was lost (`authorized == true`, no SAS shown) and for any non-v2 pairing. Headless boards remain physical-presence-only on first pairing.

2. **Wire Framing (`@KS <op> [arg]\n`):**
   - `@KS XX1V2 <64hex m1>` (`32 B`) → `@KS XX2V2 <256hex m2>` (`128 B`) → `@KS XX3V2 <160hex m3>` (`80 B`) → `@KS SASV2 <06d> <true|false> <32hex nonce_r>` → (on first pairing) `@KS AUTH_OK` → `@KS PINNED enroll` or `@KS PINNED session` (plain `@KS PINNED` is refused on unbonded radios, §2.3 #3) → `@KS PIN_OK` → `@KS MSG <hex(ct)>`.

3. **Timers & Human/Machine Classification (`G8`):**

| Timer | Duration | Class | Scope & Expiry Behaviour |
|---|---:|---|---|
| **`T_XX2_XX3`** | `10 s` (`10_000 ms`) | **Machine** | Starts on `@KS XX2V2`, stops on `@KS XX3V2`. Expiry drops & zeroizes `pending` and emits `@KS ERR xx_timeout` (enforced both on `poll()` and inline on late `XX3V2`). Client MUST NOT prompt or await user input between `XX1V2 → XX2V2 → XX3V2 → SASV2 verify_reveal`. |
| **`T_TENTATIVE_PIN`** | `10 s` (`10_000 ms`) | **Machine** | Starts on `@KS AUTH_OK`, stops on `@KS PINNED`. Expiry rolls back tentative bond, drops session, emits `@KS ERR pairing_not_completed`. Client MUST NOT prompt user between `AUTH_OK → PINNED`. |
| **`T_PAIR_CONFIRM`** | `90 s` (`90_000 ms`; `95 s` while confirm press is armed) | **Human** | Starts on entering `AwaitConfirm`. Gives user >= 60 s (`90 s`) to compare SAS & `KEY <16-hex>` and physically confirm. Expiry drops session and emits `@KS ERR pairing_timeout` (or `pairing_timeout cooldown=30s` on 2nd consecutive timeout). |
| **`T_PAIR_COOLDOWN`** | `30 s` (`30_000 ms`) | **Anti-abuse** | Triggered by explicit physical reject or 2 consecutive `T_PAIR_CONFIRM` timeouts; rejects new `XX1V2` with `@KS ERR pairing_cooldown <n>s`. |

4. **Responder (Radio) State-Transition Table (`CompanionServer` + `BenchApp`):**

| Current State | Event | Guard / Condition | Next State | Output / Side Effect |
|---|---|---|---|---|
| Any | `@KS XX1 ...` (legacy v1) | Always (`G6`) | Unchanged | `@KS ERR companion_v2_required` |
| Any | `@KS AUTH ...` | Always (`KST-02`) | Unchanged | `@KS ERR physical_confirm_required` |
| `Cooldown` | `@KS XX1V2 <hex>` | `now < cooldown_until` | `Cooldown` | `@KS ERR pairing_cooldown <n>s` |
| `Idle` / `AwaitXx3` / `Authorized` | `@KS XX1V2 <hex>` | Valid `32 B` `m1`, RNG ok | `AwaitXx3` | Drops prior session/pending; draws fresh `e_priv[32]` + `nonce_r[16]`; computes `commit_r`; starts `T_XX2_XX3` (`10 s`); emits `@KS XX2V2 <256hex>`. |
| `Idle` / `AwaitXx3` / `Authorized` | `@KS XX1V2 <hex>` | Bad hex / len != 32 / weak key / RNG fault | `Idle` | Drops prior session/pending; emits `@KS ERR bad_hex\|xx1_failed\|rng_fault`. |
| `AwaitConfirm` / `TentativeBond` | `@KS XX1V2 <hex>` | Pairing confirmation in progress (`KA-30`) | Unchanged | `@KS ERR pairing_pending` |
| `AwaitXx3` | `poll()` or `@KS XX3V2` | `now - pending_xx_started_ms > 10_000` | `Idle` | Drops & zeroizes `pending`; emits `@KS ERR xx_timeout`. |
| `AwaitXx3` | `@KS XX3V2 <hex>` | Valid `80 B` `m3`, bonded & `s_i == bonded` | `Authorized` | Clears `T_XX2_XX3`; authorizes session; displays `"COMPANION LINK UP"` + `"KEY <16hex>"`; emits `@KS SASV2 <06d> true <32hex nonce_r>` before display flush. |
| `AwaitXx3` | `@KS XX3V2 <hex>` | Valid `80 B` `m3`, bonded & `s_i != bonded` | `Idle` | Drops & zeroizes session; emits `@KS ERR already_bonded`. |
| `AwaitXx3` | `@KS XX3V2 <hex>` | Valid `80 B` `m3`, unbonded & `!local_confirm_supported` | `Idle` | Drops & zeroizes session; emits `@KS ERR no_safe_confirm_hw`. |
| `AwaitXx3` | `@KS XX3V2 <hex>` | Valid `80 B` `m3`, unbonded & `local_confirm_supported` | `AwaitConfirm` | Clears `T_XX2_XX3`; starts `T_PAIR_CONFIRM` (`90 s`); displays `"VERIFY PAIR SAS"` + `"KEY <16hex>"`; emits `@KS SASV2 <06d> false <32hex nonce_r>` before display flush. |
| `AwaitXx3` | `@KS XX3V2 <hex>` | Bad hex / len != 80 / AEAD fail / weak `s_i` | `Idle` | Drops & zeroizes `pending`; emits `@KS ERR bad_hex\|xx3_failed`. |
| Not `AwaitXx3` | `@KS XX3V2 <hex>` | No pending handshake | Unchanged | `@KS ERR no_handshake` |
| `AwaitConfirm` | Physical confirm | Armed after panel rendered exact `sas`, `local_confirm_supported` | `TentativeBond` | Clears `T_PAIR_CONFIRM`; starts `T_TENTATIVE_PIN` (`10 s`); sets `tentative_bond`; emits `@KS AUTH_OK` before display flush. |
| `AwaitConfirm` | Physical reject | User rejects | `Cooldown` (`30 s`) | Drops & zeroizes session; clears SAS; emits `@KS ERR pairing_rejected`. |
| `AwaitConfirm` | `poll()` timeout | `>= 90 s` (`95 s` if hold armed) | `Idle` or `Cooldown` | Drops & zeroizes session; clears SAS; emits `@KS ERR pairing_timeout` (`cooldown=30s` on 2nd consecutive). |
| `TentativeBond` | `@KS PINNED` | `tentative_bond == Some(s_i)` | `Authorized` | Clears `T_TENTATIVE_PIN`; on unbonded radios plain `@KS PINNED` is refused (`enroll_required` / `factory_anchor_must_rotate`) and the host must send `@KS PINNED enroll` or `@KS PINNED session` (§2.3 #3); a bond is persisted as a `KCS1` slot in `companion_slots.bin` (§2.3 #5), never in legacy `companion_pub.bin` (migrate/erase only); emits `@KS PIN_OK` (or `persisted=false`). |
| `TentativeBond` | `poll()` timeout | `>= 10 s` (`T_TENTATIVE_PIN`) | `Idle` | Rolls back tentative bond & zeroizes session; emits `@KS ERR pairing_not_completed`. |
| Not `TentativeBond` | `@KS PINNED` | — | Unchanged | `@KS ERR no_tentative_bond` |
| `Authorized` | `@KS MSG <hex>` | AEAD decrypt ok | `Authorized` (or `Idle` on `unpair`) | Executes command; emits `@KS MSG <hex>`. |
| Not `Authorized` | `@KS MSG <hex>` | — | Unchanged | `@KS ERR unauthorized` |
| Any | Unknown `@KS <op>` | — | Unchanged | `@KS ERR unknown_op` |

5. **Initiator State-Transition Table:** `Init` → send `@KS XX1V2` → `AwaitXx2` → receive `@KS XX2V2`, immediately send `@KS XX3V2` (zero user prompt) entering `AwaitReveal` (`CompanionPendingReveal`) → receive `@KS SASV2 <06d> <auth> <32hex nonce_r>`, call `verify_reveal(nonce_r)` (runs on **both** first pairing and bonded reconnect; mismatch zeroizes & aborts with no SAS shown) → `VerifiedSas` → if `auth == true` verify `known_radios` (mandatory typed `KEY` / `--expect-radio <16hex>` if local pin missing) → `Authorized`; if `auth == false` check `--expect-radio <16hex>` if set, display SAS + 16-hex `KEY` for comparison → `AwaitAuthOk` → on `@KS AUTH_OK` durably pin radio & send `@KS PINNED [enroll|session]` (zero user prompt) → `AwaitPinOk` → on `@KS PIN_OK` → `Enrolling` / `EphemeralSession` / `Authorized`.

### 2.3 Guarded Enrollment, Multi-Slot Bonds (`KCS1`), & Ephemeral Sessions (`D2`)
1. **Guarded Physical Bootstrap (`ENROLL_WINDOW`, `E1`):**
   - `ENROLL_WINDOW` (`120 s` human timer) opens **ONLY** via deliberate physical radio action (`3 s` button hold or UI menu **"Enroll Companion"**) and is **NEVER** auto-opened on power-on, reset, or USB plug-in.
   - Gates unbonded `XX1V2` and `RECOVER_INIT` (returns `@KS ERR enroll_window_closed` outside window). Does NOT gate reconnects from stored `KCS1` slots or pre-authorized `bond_add` / delegated `session_add` targets.
   - Closes immediately on entering `ENROLLING`, on `@KS PINNED session`, after `120 s`, or on explicit cancel.
2. **Standalone Companion Lock (`KCL1`, `E2`):**
   - Persisted in `KENC` (`companion_lock.bin`, `5 B`: `b"KCL1" || locked(0|1)`). Malformed records fail closed to `STORAGE FAULT`.
   - **Enforcement:** While locked, `ENROLL_WINDOW`, unbonded `XX1V2`, `RECOVER_INIT`, `bond_add`, and `session_add` fail closed with `@KS ERR companion_locked` / `err companion_locked`, and activating the lock cancels any in-flight `Noise_XX` handshake, recovery challenge, or pending add/session target (`B05`). Existing `KCS1` bonded slots continue to reconnect normally while locked.
   - **Entry Points (Call B):**
     - **Self-sufficient local-UI boards (`T-Deck`, `T-Display-P4`):** Dedicated Page 4 (`RF`) on-device `COMPANION PORT` control toggles `companion_locked` both ON and OFF locally with zero host required via a deliberate 2 s touch hold (firing strictly once per touch-down and cancelled on slide-off).
     - **Display-only & headless boards (`T-Echo`, `T-Echo Lite`, `T3S3`, `T5-S3 Pro`, `Station G2`, `T-Dongle S3`, `XIAO S3`, `nRF52840 Dongle`):** Lock ON via physically-confirmed companion commands — **`companion_lock`** in `Bonded` mode (recommended **"Bonded-then-Locked"** flow: pair your console/CLI first, then lock to freeze the companion set) or **`enroll_lock_standalone`** in RAM-only `ENROLLING` mode (0-slot **"Pure Standalone"** lock) — displaying `"Wipe-only unlock!"` before physical confirmation. Unlock OFF is strictly **wipe-only** (Condition 4 `factory_reset()`). Recovery while locked on button-only boards is likewise wipe-only; operators requiring non-wipe recovery should leave the port unlocked or use a local-UI board.
     - **No-safe-confirm boards (`Heltec Wireless Paper`, `local_confirm_supported=false`):** Unbonded enroll/recover and privileged lock commands already fail closed (`no_safe_confirm_hw`).
   - **Visibility:** Both `status` / `info` and `enroll_status` surface `companion_locked=0|1`.
3. **RAM-Only `ENROLLING` Sandbox (`E3`, `R3`, `R4`):**
   - On unbonded fresh or factory-anchored radios, plain `@KS PINNED` is refused (`enroll_required` / `factory_anchor_must_rotate`, `R4`). Host MUST send `@KS PINNED enroll` (closing `ENROLL_WINDOW`, zero flash write, `10 min` idle timer `T_ENROLLING_IDLE = 600 s`) or `@KS PINNED session` (`D2`).
   - While `ENROLLING`, ONLY `enroll_status`, `ble_id`, `enroll_wipe`, `enroll_commit`, and `enroll_lock_standalone` are permitted; every other command returns `err enrollment_incomplete`.
   - Stray `@KS XX1V2` while `ENROLLING` is refused (`enroll_window_closed`) without disturbing `ENROLLING` (`R3`); a fresh physical `3 s` hold cancels `ENROLLING` cleanly and opens a fresh `120 s` `ENROLL_WINDOW`.
4. **Canonical Public-Only `trust_digest` & `enrolled_before` (`E4`, `R2`):**
   - `enroll_meta.bin` (`KEM1`, `6 B`: `b"KEM1" || ver(1) || flags(bit0=enrolled_before)`). Malformed records fail closed to `enrolled_before = true`.
   - `trust_digest` (`32 B` `BLAKE2s-256` with domain `b"kestrel-v1-trust-digest-v1"`) covers ONLY public persisted trust/config metadata (`role`, `region`, `tx_drive_dbm`, `ble_uplink_target_id`, `configured_mesh_id`, sorted pinned `node_id`s, sorted `gw_peer` `node_id`s, sorted `KBC3` allow-list `(kind, flags, id)`, sorted public 4-byte `group_tag`s, sorted public remote `admin` Ed25519 pubkeys, and canonical public `gw_pol.bin` policy blob) — **ZERO secret key bytes**.
   - Non-fresh radios (`!fresh`) refuse `enroll_commit` with `err not_factory_fresh` unless `accept_existing <64hex trust_digest>` matches the live digest in constant time.
5. **Multi-Slot Companion Bonds (`KCS1`, `N = 4`, `E5`):**
   - `companion_slots.bin` (`b"KCS1" || ver(1) || count(0..=4) || slots[count]`, `55 B` per slot: `slot_id(1) || flags(1=0) || created_epoch(4 LE) || s_pub(32) || label_len(1) || label(16)`). Two-pass strict validation on load; corrupt `KCS1` fails closed to `STORAGE FAULT`.
   - Deterministic crash-safe one-time migration from legacy `companion_pub.bin` (`32 B`): writes `companion_slots.bin` (slot 0 `"primary"`) + `enroll_meta.bin` (`enrolled_before = true`) FIRST, then erases `companion_pub.bin` SECOND (`E9`).
   - Bonded slot operations: `bond_list`, `bond_add <64hex> [label]` (physical `90 s` confirm → `120 s` target window), `bond_revoke <slot_id>` (physical `90 s` confirm for another slot; immediate for own slot / `unpair`).
6. **Ephemeral `D2` Sessions — Strict Uniform Use-Only Allow-List (`E8`, `R1`):**
   - Entered via unbonded `@KS PINNED session` (gated by `ENROLL_WINDOW` + Condition 3 if anchored) or bonded delegated `session_add <64hex>` (physical `90 s` confirm → `120 s` target window → `@KS PINNED session`). Zero flash writes; displays `"TEMP SESSION"` + `"KEY <16hex>"`.
   - Applies a strict **use-only allow-list** uniformly across unbonded and delegated `D2`: ONLY `status`, `info`, `sec_counters`, `peers`, `tail`, `dm_init`, `dm`, `group <txt>` (non-empty text only), `beacon`, `ble_id`, `help`, and own `unpair` (RAM-only `ok session_ended`). Every other command returns `err ephemeral_session_restricted`.

### 2.4 Recovery Anchor (`KRA1`) & Two-Factor Recovery (`E6`, `E7`, `E9`)
1. **Single-Source-of-Truth `KRA1` Format (`recovery_anchor.bin`, `43 B`):**
   - `b"KRA1" || ver(1) || anchor_type(1 = 0x01) || flags(1: bit0=KRA_FLAG_FACTORY) || epoch(4 LE) || r_pub(32)`.
   - Invariant enforced on load & write: `flags & !0x01 == 0`, `(flags & 0x01 != 0) <=> (epoch == 0)`, and `r_pub` decompresses as a valid non-zero Ed25519 public key. Corrupt `KRA1` fails closed to `STORAGE FAULT`.
   - Paper recovery code format `KSRK1`: canonical BIP-350 Bech32m over 128-bit entropy (`hrp = "ksrk"`, `derive_recovery_keypair(entropy)` via `BLAKE2s-256("kestrel-v1-recovery-anchor-ed25519-v1" || entropy)`).
     - **Normative KAT (`P4`, independently verified in Python + Rust):**
       - `entropy`: `000102030405060708090a0b0c0d0e0f`
       - `r_seed`: `2861233db80f1e00a4b0a41c79f0590c67a9868d55b05777bc7c721329f228bf`
       - `r_pub`: `7a485e6d4f05a38b9433ca563c9968d75a7ec54cc729ee4d2e3ee7d7e7b71659`
       - `KSRK1`: `KSRK1-QQQS-YQCY-Q5RQ-WZQF-PG9S-CRGW-PUEZ-XXHV`
   - Factory anchor (`epoch == 0`, `factory == true`) mandates rotation during `enroll_commit 01 <new_r_pub> <pop_sig>` with `new_r_pub != factory_r_pub` (`factory_anchor_must_rotate`).
2. **Recovery Proof-of-Possession & Challenge-Response (`E7`):**
   - `enroll_commit 01` and `recovery_set 01` verify `Ed25519::verify_strict(r_pub, "kestrel-v1-recovery-set-v1" || noise_handshake_hash, pop_sig)` + physical `90 s` confirm.
   - `@KS RECOVER_INIT <64hex new_s_pub>` (gated by `!companion_locked`, `ENROLL_WINDOW`, `anchor.is_some()`, `local_confirm_supported`, not in cooldown) issues a 1-use 16-byte TRNG challenge (`T_RECOVER_CHAL = 15 s` machine timer): `@KS RECOVER_CHAL <32hex chal> <16hex nid> <64hex radio_s_pub> <u32 epoch> <64hex r_pub>`.
   - `@KS RECOVER_PROOF <128hex sig>` consumes the challenge immediately (2 invalid sigs → `30 s` cooldown), verifies `Ed25519::verify_strict(anchor.r_pub, "kestrel-v1-companion-recover-v1" || node_id[8] || radio_s_pub[32] || challenge[16] || new_s_pub[32], sig)`, and arms a `90 s` physical confirm (`"RECOVER UNPAIR?"` + `@KS RECOVER_READY`).
3. **Conditions 1–4 & Crash-Safe Write Order (`E6`, `E9`):**
   - **Condition 1:** Every privileged state change (`enroll_commit`, `enroll_wipe`, `enroll_lock_standalone`, `companion_lock`, `recovery_set`, `recovery_clear`, `RECOVER_INIT`, `bond_add`, `bond_revoke` of another slot, `session_add`, `wipe`) requires `local_confirm_supported == true` (`no_safe_confirm_hw`) + physical button confirm (`90 s` / `95 s` hold grace).
   - **Conditions 2 & 3:** While `slots.is_empty() && anchor.is_some()`, ANY unbonded `XX3V2` pairing (enroll OR `D2` session) fails with `recovery_required` (or `recovery_target_mismatch`) unless an unexpired `120 s` `recovery_target` matches `peer_static`.
   - **Condition 4:** Every full wipe (`enroll_wipe`, bonded `wipe`, fault-mode wipe, admin `FactoryReset`) erases `companion_slots.bin`, `companion_pub.bin`, `recovery_anchor.bin`, `enroll_meta.bin`, and `companion_lock.bin`.
   - **Crash-Safe Order (`E9`):** `enroll_commit` writes (1) `KRA1`, (2) `KEM1`, (3) `KCS1`; `RECOVER` confirm writes (1) clear `ble_cfg.bin` allow-list, (2) clear `KCS1`, (3) set RAM `recovery_target`; legacy migration writes (1) `KCS1` + `KEM1`, (2) erase `companion_pub.bin`.

**Outer `@KS` commands (v1):** the outer (pre-`MSG`) commands v1 handles are `@KS XX1V2`, `@KS XX3V2`, `@KS PINNED [enroll|session]`, `@KS RECOVER_INIT`, `@KS RECOVER_PROOF` and `@KS MSG`; `@KS AUTH ...` is always refused (§2.2). *Open:* the complete grammar of the commands carried inside `@KS MSG` (`enroll_commit`, `bond_*`, `session_add`, `recovery_*`, Open/SOS) is not yet tabulated here.

**`.ksrb` recovery backup (`KSRB` v1, host-only):** a passphrase-wrapped backup of the 16-byte recovery entropy, produced and read by host tools only (never compiled into embedded firmware). Binary form: `129 B` = a `97 B` header (beginning `"KSRB"`, version `1`, KDF id `1` = Argon2id v1.3 (RFC 9106), AEAD id `1` = ChaCha20-Poly1305 (RFC 8439)) bound as AAD, then `16 B` ciphertext and a `16 B` tag. Argon2id bounds: `m` from `64 MiB` (floor) to `2 GiB` (decoder cap), native default `256 MiB`; `t` from `3` to `64`; `p` from `1` to `16`. Default passphrase: 7 BIP-39 English words (77 bits). ASCII armor: `-----BEGIN KESTREL RECOVERY BACKUP-----` … `-----END KESTREL RECOVERY BACKUP-----`. *Open for the spec owners:* the full field table of the 97-byte header, and whether v1 should also carry `ed_seed` / `x_seed` / `open_id_gen` as `RFC-0003 §6.1` suggests; v1 wraps only the recovery entropy.

---

## 3. Remote Administration (`app_port = 4`, `Admin`)

1. **DM-Only Enforcement:** `Admin` payloads MUST be rejected on `GROUP_DATA` or unauthenticated paths — valid ONLY inside a forward-secret `DM_DATA` session (`RFC-0003 §3`) whose authenticated `src_id` and `ik_pub` match an explicitly configured entry in `admin_pubkeys[]` (compared in constant time).
2. **Host-Pinned Keys on Linux/POSIX:** When an OS-level host config file specifies `admin_pubkeys`, those keys are immutable over the mesh (cannot be appended or replaced via local API). Interactive shell modules (if ever built as external plugins) MUST drop privileges to an unprivileged account with an allowlisted environment and refuse to start without host-pinned admin keys.
3. **No Shared Global Passkeys:** Because every `DM_DATA` packet already carries per-sender forward-secret AEAD + persisted `(epoch, seq)` anti-replay (`RFC-0004 §1.1`), admin commands inherit strict per-admin anti-replay automatically without shared global session tokens. Destructive operations (factory reset, key rotation, OTA trigger) additionally require a fresh 1-use per-admin challenge nonce (TTL 60s, consumed on use, compared in constant time).

4. **Request schema (v1):** the decrypted `DM_DATA` payload is a Deterministic CBOR map `{ 0: 4 (app_port), 1: op, ... }`. Unknown opcodes, extra or missing keys, and wrong types are rejected.

   | `op` | Command | Further keys | Challenge |
   |---:|---|---|---|
   | `1` | `GetStatus` | none | no |
   | `2` | `RequestChallenge` | none | issues one (TTL `60 s`) |
   | `3` | `SetRole` | `2: role` (`0` Leaf, `1` Client, `2` RouterBackbone, `3` RouterFill) | no |
   | `4` | `FactoryReset` | `2: challenge` (`bstr`, 16 B) | required |
   | `5` | `RotateKeys` | `2: challenge` (`bstr`, 16 B) | required |
   | `6` | `StageOta` | `2: challenge` (`bstr`, 16 B), `3: signed_manifest` (`bstr`) | required |

   v1 replies are human-readable UTF-8 text DMs on the same session (for example `ADMIN_CHAL <hex>`); v1 defines no structured reply map. *Open:* a production-build path for enrolling `admin_pubkeys[]` and originating `SetRole` (`R-221..R-223`); v1 offers only the debug plaintext CLI.

---

## 4. At-Rest Encrypted Storage & Device Lockdown

When device lockdown / encrypted storage is enabled (or on targets without hardware Flash Encryption):
1. **Stretched Salted KEK:** Derive the 32-byte KEK using **Argon2id** (RFC 9106: `m=64 KiB..1 MiB`, `t=3`, `p=1` on ESP32-S3/P4/Linux) or **PBKDF2-HMAC-SHA256** (`>= 100,000` iterations on RAM-constrained Cortex-M) with a **16-byte hardware-TRNG random salt** per device. Enforce a minimum passphrase policy (>= 12 chars or >= 6 random diceware words).
2. **Domain-Separated AEAD File Envelope (`KENC` v1):**
   - Never reuse a raw key between encryption and MAC. Wrap every persisted file with `ChaCha20-Poly1305` using a per-file subkey `HKDF-Expand(dek, "kestrel-v1-file" || canonical_filename, 32)` and a fresh 12-byte hardware-TRNG nonce, with AAD `"kestrel-v1-kenc" || version (u16 LE) || canonical_filename` (preventing cross-file substitution). Envelope: `"KENC"(4) || version(2 LE, = 1) || nonce(12) || ciphertext || tag(16)`, 34 B of overhead; record plaintext is at most `3,072 B`; canonical filenames are 1–64 bytes, with no `..`, no NUL and no leading `/`.
   - **v1 filenames (20):** `identity.bin`, `node_epoch.bin`, `flavour.bin`, `role.bin`, `region.bin`, `peers.bin`, `groups.bin`, `replay_tbl.bin`, `admin.bin`, `ble_cfg.bin`, `gw_pol.bin`, `gw_peers.bin`, `companion_slots.bin`, `companion_pub.bin` (legacy; migrate and erase only, §2.3 #5), `companion_lock.bin`, `enroll_meta.bin`, `recovery_anchor.bin`, `open_sos.bin`, `open_rec.bin`, `ui_prefs.bin`.
   - **Flash store (`KSTF` v2, A/B dual slot):** two snapshot slots of up to `8 KiB` (two 4 KiB sectors each) plus one 4 KiB DEK sector. Slot header (16 B): `"KSTF"(4) || version(2 LE, = 2) || record_count(2 LE) || generation(8 LE)`, the generation being a 64-bit monotonic commit counter. Records follow as `name_len(1) || env_len(2 LE) || name || KENC envelope`. The last 32 B of the slot are a keyed trailer `BLAKE2s-256(HKDF-Expand(dek, "kestrel-v1-flash-slot-mac") || slot[0..trailer])`. Every write builds a complete new snapshot in the inactive slot, then erases, programs and reads it back; boot opens the valid slot with the highest generation. A slot that fails its trailer is ignored. *Note (`R02`):* the DEK sector is plaintext flash in v1 unless platform flash encryption is provisioned.
   - **Zero Plaintext Sidecar Stores:** Peer databases, cached positions, waypoints, and backups MUST all pass through the encrypted storage layer when lockdown is active (never raw unencrypted flash sectors).
3. **Lockout & Backoff Hygiene:** Failed unlock backoff MUST allow elapsed monotonic uptime (or verified RTC) to clear the delay without trapping the user in a multi-reboot loop, while persisting failure count + monotonic rollback counter (failing **closed** if the counter file is tampered with or missing).
4. **No Passphrase-Less Public-ID Unlock Tokens:** Public device identifiers (`device_id`, BLE MAC, readable chip serial numbers) MUST NEVER be used alone to wrap the DEK. Hardware-assisted auto-unlock is permitted ONLY via genuinely unreadable hardware secrets (ESP32 eFuse HMAC/XTS, nRF54L KMU, RP2350 OTP, TPM 2.0).

### 4.5 Per-Medium Flash Endurance & Write-Ahead Budget (`KC-53`)
Security-critical persistent state (identity, monotonic boot epoch, trust floor, companion bond, region, group allowlists, rotated sender keys, and replay/counter write-ahead watermarks) MUST write directly to dual-slot authenticated flash with readback verification — never to volatile PSRAM or removable media (a removable SD card can be swapped for an older image). Volatile PSRAM holds losable runtime buffers only; optional SD traffic/audit logs are disabled by default and MUST disclose what metadata they record (`KA-28`).

Ordinary traffic-driven persistence (`replay_tbl.bin`, `groups.bin`) is budgeted per storage medium from a **5-year continuous 24/7 service-life target** across two alternating KENC slots, met by design via write-ahead strides (`REPLAY_PERSIST_STRIDE = 128`, `GROUP_CHAIN_PERSIST_STRIDE = 48`, Mode B `+64` TX reserve, post-signature Mode A lookahead `128`):

| Storage Medium | Verified Endurance | 5-Year 24/7 Ceiling (2 Slots) | Ordinary-Traffic Budget | Hardware Notes |
|---|---|---|---|---|
| **nRF52840 internal NVMC** (and unconfirmed parts) | 10,000 min P/E cycles / 4 KiB page (Nordic PS v1.11 `nENDURANCE`) | ~0.46 commits/h | **<= 11 commits / 24h** (burst `<= 2/h` paid back over 24h; 130 min debounce) | Max 2 writes per 32-bit word between erases; interrupted page erase leaves bits undefined (requires dual-slot + readback). |
| **ESP32-S3 / ESP32-P4 SPI NOR** (GigaDevice `GD25Q128E` / `GD25Q64E`, `ESP32-S3-WROOM-1`, Winbond `W25Q*JV`) | 100,000 min P/E cycles (manufacturer datasheets + hardware JEDEC `RDID` verification) | ~4.6 commits/h | **<= 4 commits / h**, **<= 96 commits / 24h** (15 min debounce) | T-Display-P4, T-Deck, Station G2 confirmed `GD25Q128E` (`0xc8 0x4018`); XIAO-S3 `GD25Q64E` (`0xc8 0x4017`); T5-S3 Pro `0x46 0x4018` (`WROOM-1`). |

- **User-initiated actions** (settings, pairing, group create/join/add/revoke, pinning, region, TX power) execute outside the ordinary-traffic budget.
- **Remotely-triggered structural writes** (e.g. rotated Mode A `SenderKeyDist`, `KC-16`/`KC-54`) persist immediately under a dedicated tight remote-structural cap (`<= 4/h`, minimum 60 s spacing) so wear never delays legitimate rekeying while insiders cannot exhaust flash.

---

## 5. IP / MQTT Bridge Security

1. **Mandatory CA-Verified TLS:** Bridges MUST connect over TLS 1.2/1.3 with strict CA certificate chain and hostname verification (`setInsecure()` is prohibited in production builds).
2. **Opaque End-to-End Forwarding Only:** Bridges forward raw wire frames (`frame[0..N]`) verbatim — bridges MUST NEVER require channel keys, MUST NOT inject pre-decoded plaintext payloads, and MUST inspect `imm_flags.ok_to_bridge` (bit 4 of immutable byte 7, `RFC-0002 §2.2`):
   - If `ok_to_bridge == 0`, the bridge MUST NOT uplink the frame (this works even for opaque DM/group frames the bridge cannot decrypt!).
   - On downlink, the bridge sets `transit_flags |= VIA_BRIDGE` (`0x01`), enforces `hop_limit <= bridge_max_hops` (default `2`), and applies strict downlink rate limiting.
3. **No Synthetic Bridge ACKs:** Hearing a frame echoed back from a broker MUST NEVER generate a delivery ACK or cancel LoRa retries.

---

## 6. Cryptographically Signed OTA Firmware Updates & Multi-Tier PKI

> **Design Status:** Architecture and wire invariants signed off; operational domain adoption, root key ceremonies, and opt-in hardware fuse enablement (`KA-18`) remain explicit owner decisions.

Every OTA mechanism across all targets (BLE, WiFi, Ethernet, USB, Serial, Mesh) MUST enforce:

### 6.1 Signed Envelope, Domain Separation & Hash Split
- **Encoding & Signature:** All §6 PKI envelopes use RFC 8949 §4.2 Deterministic CBOR with **short ASCII string map keys** in canonical order (RF wire packets keep integer keys) and RFC 8032 Ed25519 verified with `verify_strict`.
- **Signed Input:** `len16_be(topic) || topic || header_cbor || body_cbor`, where `topic` is one of:
  - `kestrel/release` — firmware release manifest
  - `kestrel/rotate-keys` — complete signed authority/role key-list
  - `kestrel/current` — declarative freshness / currency statement
  - `kestrel/key-proof` — mandatory Proof of Possession for newly introduced keys
- **Explicit Domain:** Every `header_cbor` carries `domain` (`"prod"` or `"dev"`), `signer_id`, and `signer_ctr` (`u64`) inside the signed bytes. Production verifiers MUST reject `"dev"` envelopes and vice versa.
- **Strict Hash Split:** `BLAKE2s-256` is used exclusively for firmware content (`image_blake2s_256`). `SHA-256` is used exclusively for PKI object/key identity (`key_id = sha256(raw_ed25519_pubkey)[..8]` / 16 hex chars, `list_sha256`, `envelope_sha256`, `root_pin_sha256`, and `KTFL` integrity trailers). The two hash domains are never shared or cross-compared.

### 6.2 Per-Signer Monotonic Counters & Commit-on-Effect
- Each active epoch maintains a fixed-size table `signer_counters[16]` mapping `key_id -> last_ctr: u64`.
- Counters MUST be strictly increasing (`signer_ctr > last_ctr`; gaps legal) — counters, not wall-clock timestamps, are the primary anti-replay mechanism.
- **No Pruning Within an Epoch:** Removed keys retain their tombstone counter entry until an epoch bump starts a fresh table. When all 16 slots are occupied within a single epoch, the verifier MUST **refuse** new signers (never evict an existing high-water mark), signaling an epoch bump.
- **Commit-on-Effect Across All Three Signed Topics:** Verification alone MUST NOT burn `signer_ctr`. Across all three topics (`kestrel/release`, `kestrel/rotate-keys`, and `kestrel/current`), `signer_ctr` commits to `KTFL` only when the object takes effect (release staged/activated, rotated key-list installed, statement accepted as current). Equal-counter retries (`signer_ctr == last_ctr`) are permitted strictly for an identical `envelope_sha256` (allowing interrupted downloads/staging to resume safely).

### 6.3 Role Separation, Complete Key-List, Root Rotation & Proof of Possession
- **Active Key-List Roles (max 8 entries):**
  - `"keys"` — routine key-list rotation signer inside the held list.
  - `"release"` — signs `kestrel/release` within its `(boards, domain, min_sec_ver..=max_sec_ver)` scope.
  - `"timestamp"` — signs declarative `kestrel/current` freshness statements.
- **Routine Rotation (`"keys"`-signed `kestrel/rotate-keys`):**
  - Advances `new.epoch == cur.epoch && new.gen == cur.gen + 1` (bounded `gen <= 1_000_000_000`).
  - **Strict Authority Boundary:** A `"keys"`-signed rotation MUST keep `epoch`, `root_pin`, **and the entire `"keys"` role set byte-identical** — routine rotations may change `"release"` and `"timestamp"` entries only. Modifying `"keys"` entries is an authority change requiring a root-signed epoch bump.
- **Authority / Glass-Break Rotation (Root-Signed `kestrel/rotate-keys`):**
  - Compile-time pinned `(root_primary_pub, root_backup_pub)` are genesis/recovery anchors only (never routine signers).
  - Advances `new.epoch == cur.epoch + 1 && new.gen == 1` (bounded `epoch <= 9999`), signed by the active `root_primary` (or `root_backup` for glass-break recovery). Installs a complete fresh key-list, resets `signer_counters` for the new epoch, and may update `root_primary_pub` (and/or `root_backup_pub` under the prior `root_backup`'s signature) by committing the new `root_pin_sha256` to `KTFL` with synchronous dual-slot readback. Once `KTFL` holds a verified epoch `> genesis_epoch`, `KTFL`'s committed `root_pin_sha256` is authoritative.
- **Mandatory Proof of Possession (`kestrel/key-proof`):**
  - Every `pubkey` newly introduced in a `kestrel/rotate-keys` list (absent from the currently held list) MUST carry a companion `kestrel/key-proof` signed by that new key's own private key (`signer_id == key_id(new_pubkey)`, `domain == header.domain`, `body = { "pubkey": bstr(32), "role": tstr, "target_epoch": u32, "target_gen": u32 }`). The verifier MUST validate every new key's proof before installing the list.

### 6.4 Release Manifest (`kestrel/release`) & A/B Atomic Rollback
1. **Manifest Fields:** `target_board_id` (prevents cross-board flashing), `firmware_version`, `security_version` (`>= current_security_version`), `image_size`, `image_blake2s_256` (full-image cryptographic digest — CRC32 alone is forbidden), and `build_commit` (verified by host/CI attestation at staging and by the newly booted trial image's self-test `KESTREL_BUILD_COMMIT == staged_manifest.build_commit` before confirming the A/B slot — not checked against the prior running image).
2. **Stream Authentication & Non-Blocking Transfer:** OTA downloads MUST run over an authenticated Noise or TLS session (no hardcoded default PSKs, no plaintext TCP firmware transfers) and yield cooperatively so transfers cannot starve radio or watchdog tasks.
3. **A/B Atomic Rollback:** Bootloader boots the newly flashed slot in trial mode; firmware MUST confirm self-health (radio + storage + watchdog + `build_commit` check) within 60 seconds or automatically roll back to the known-good slot.

### 6.5 Declarative Currency Statement (`kestrel/current`)
- Signed by an active `"timestamp"` key; strictly declarative — **never mutates `KTFL` `min_security_version`**.
- `body_cbor`: `{ "board_id": u32, "flavour": "prod"|"dev", "sealed_at": u64, "valid_for_s": u32, "min_list_epoch": u32, "min_list_gen": u32, "expected_list_sha256": bstr(32), "expected_release": { "security_version": u32, "manifest_sha256": bstr(32) } }`.
- Enforces `now <= sealed_at + valid_for_s` whenever a trusted/verified clock is present (offline nodes still enforce monotonic `signer_ctr` and list/release freshness, warning when clock-unverified). Refuses stale manifests/lists until the device catches up to the declared freshness floor.

### 6.6 Trust Floor Persistence (`KTFL`), Erased-Floor Guard, Dev Isolation & Hardware Protection (`KA-18`)
- **Dedicated Dual-Slot `KTFL` Region:** Stored in a dedicated A/B flash region strictly outside `KENC` (never erased by `factory_reset()`). On ESP32 targets, `ota_trust` (8 KiB) MUST be placed in an explicit committed `partitions.csv` clear of both `nvs`/`KENC` (`0x9000..0xE000`) and stock `phy_init` (`0xF000`).
- **Deterministic Slot Selection:** When both `KTFL` slots validate, the higher `(list_epoch, list_gen, slot_seq)` tuple wins; equal tuples MUST be byte-identical, else **fail closed**.
- **Erased-Floor Defense:** Both `KTFL` slots reading `0xFF` while `KENC` holds an existing `identity.bin` MUST be treated as a **`FLOOR FAULT`** (fail closed), never virgin boot. Every production image compiles in `(BUILD_MIN_LIST_EPOCH, BUILD_MIN_LIST_GEN, BUILD_MIN_SEC_VER)` so even virgin flash never initializes below the running image's own release floor.
- **Dev/Prod Isolation:** `bench-dev` builds keep their dev trust floor strictly in **RAM only** and never touch `KTFL` flash sectors.
- **Opt-In Hardware Flash Protection (`KA-18`):** Physical dual-erase of both `KTFL` and `KENC` is bounded only by platform hardware flash protection (ESP32 Secure Boot v2 / Flash Encryption / eFuse, nRF52840 `APPROTECT`). Hardware fuse locking is **opt-in only, never default**, and MUST NOT be enabled on any unit until all four prerequisites are satisfied: (a) the signed §6 OTA path is implemented and proven end-to-end, (b) a dry-run preflight checks every target eFuse/UICR bit, (c) sacrificial dev units survive full lock + signed OTA + recovery cycles, and (d) per-platform recovery documentation exists.
