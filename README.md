# Kestrel Mesh Protocol & Firmware Stack

> **Repository:** `https://github.com/kitchensinklabs/kestrel`  
> **Status:** RFC v0.1-draft + Verified `no_std` Rust Core & Cross-Language Conformance Suite  
> **License:** Dual-licensed under **Apache-2.0 OR MIT**  
> **Primary Targets:** ESP32-S3, ESP32-P4 (RISC-V), ARM Cortex-M (nRF54L, nRF52840, STM32WL, RP2350), and Linux/POSIX

Kestrel is a clean-slate, security-first wireless mesh protocol and `no_std` Rust firmware stack engineered for constrained sub-GHz/2.4 GHz radios (including LoRa PHYs with a 255-byte frame ceiling) as well as IP/serial/BLE links.

## Design Philosophy

Security invariants are built into the wire format and state machines from commit zero rather than retrofitted:

1. **Authenticated Envelopes Everywhere:** Every data and control frame is protected with RFC 8439 `ChaCha20-Poly1305` (full 128-bit tag) whose AAD covers the entire immutable wire header plus implicit full-width recipient/group context.
2. **Forward-Secret Direct Messaging & Authenticated Group Channels:** Direct messages use a Noise Protocol (`Noise_IK` / `Noise_XX`) handshake with symmetric and DH ratcheting. Group channels use per-sender ratcheted Sender Keys authenticated by each sender's Ed25519 identity key, preventing intra-group spoofing.
3. **Cryptographic Self-Certifying Identity & Persistent Anti-Replay:** Node IDs are 64-bit cryptographic hashes (`BLAKE2s-256`) of Ed25519 public keys. Per-peer `(epoch, sliding-window)` tracking closes both cache-eviction and post-reboot replay.
4. **Adversary-Resistant Routing & Zero Amplification:** Broadcasts never trigger unicast NAKs or error replies. Routes are learned only from cryptographically verified frames using 16-bit neighbor handles, bounded static queues, and reserved local TX/duty-cycle headroom.
5. **Zero-Trust Companion, Bridge, & Boot Boundaries:** Companion transports (BLE LESC-MITM, USB, TCP/WS) require a Noise-authenticated session. Bridges forward end-to-end encrypted envelopes only over CA-pinned TLS. Firmware updates require Ed25519-signed manifests.
6. **Memory Safety by Construction:** The core protocol crate (`kestrel-core`) is `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap on packet paths, and exports a minimal C ABI (`kestrel-ffi`) for integration with C/C++/ESP-IDF/Zephyr board packages.

## Repository Layout

```text
kestrel/
├── CHARTER.md                 # Project governance, scope, and architectural axioms
├── PROVENANCE.md              # Clean-slate IP provenance and contributor rules
├── README.md
├── Cargo.toml                 # Rust workspace (no_std core + FFI + reference CLI)
├── rfcs/
│   ├── RFC-0001-threat-model.md
│   ├── RFC-0002-wire-format.md
│   ├── RFC-0003-cryptography.md
│   ├── RFC-0004-routing-and-mac.md
│   └── RFC-0005-platform-api-ota.md
├── crates/
│   ├── kestrel-core/          # #![no_std], #![forbid(unsafe_code)] wire, crypto, router
│   ├── kestrel-hal/           # Async/sync Radio, Clock, Rng, Storage HAL traits
│   └── kestrel-ffi/           # C11 ABI bindings for ESP-IDF / Zephyr / desktop callers
└── tests/
    └── vectors/               # Independent deterministic test vectors (Phase 2)
```

## Specification Index

- [CHARTER.md](CHARTER.md) — Project mission, architectural invariants, and roadmap phases.
- [PROVENANCE.md](PROVENANCE.md) — Clean-slate originality policy and allowed reference standards.
- [RFC-0001: Threat Model & Security Goals](rfcs/RFC-0001-threat-model.md)
- [RFC-0002: Wire Framing, Deterministic CBOR & AEAD Envelope](rfcs/RFC-0002-wire-format.md)
- [RFC-0003: Cryptography, Identity, Noise Handshakes & Sender-Key Groups](rfcs/RFC-0003-cryptography.md)
- [RFC-0004: Link Layer, Authenticated Routing, Anti-Replay & Congestion Control](rfcs/RFC-0004-routing-and-mac.md)
- [RFC-0005: Platform Security, Companion Noise API, Encrypted Storage & Signed OTA](rfcs/RFC-0005-platform-api-ota.md)
