# Kestrel Project Charter

**Working Name:** Kestrel (subject to final community/trademark check before v1.0 release)  
**License:** Dual-licensed under Apache License, Version 2.0 (`Apache-2.0`) or MIT License (`MIT`), at your option. All specifications in `rfcs/` are dual-licensed under `Apache-2.0 OR MIT` and `CC-BY-4.0`.

---

## 1. Mission

Design and implement an open, patent-unencumbered, high-assurance wireless mesh networking protocol and embedded firmware stack capable of running on resource-constrained microcontrollers (ESP32-S3, ESP32-P4, ARM Cortex-M including nRF54L/nRF52840/STM32WL/RP2350, and Linux/POSIX gateways) over low-bandwidth sub-GHz/2.4 GHz radios and IP links.

## 2. Core Engineering Invariants

Any RFC amendment or code contribution MUST preserve these six invariants:

1. **Specification First, Vectors Before Code:** Every wire-visible or security-critical behavior is specified in `rfcs/` and locked by independently generated test vectors before production implementation merges.
2. **Memory Safety & Determinism:** `kestrel-core` is `#![no_std]`, `#![forbid(unsafe_code)]`, performs zero dynamic heap allocation on packet RX/TX/routing paths, and never panics on untrusted input (`Result`-based error handling only).
3. **Fail-Closed Cryptography:** RNG failures, key-derivation errors, low-order elliptic curve points, invalid AEAD tags, missing keys, or corrupt monotonic counters MUST fail closed. Plaintext fallback is structurally impossible.
4. **Zero-Amplification Network Posture:** No unauthenticated or broadcast packet may trigger a multi-packet response, a higher-hop response, or unbounded memory allocation.
5. **Hardware-Backed Root of Trust Where Available:** Platform HALs leverage hardware TRNGs, secure boot, flash/NVS encryption, and isolated key storage (ESP32-S3/P4 eFuse + Secure Boot v2, ARM TrustZone / KMU / OTP, nRF54L CRACEN, RP2350 OTP) rather than obfuscated software secrets.
6. **Clean-Slate Originality:** Kestrel defines its own wire format, cryptographic constructions, routing state machine, and companion protocol strictly from open public standards (see `PROVENANCE.md`).

## 3. Phased Execution Roadmap

| Phase | Deliverable | Exit Criteria |
|---|---|---|
| **Phase 0** | Charter, Provenance Policy, RFC Structure | Clean repository, dual license, signed-off architectural axioms. |
| **Phase 1** | Core RFC Suite (`RFC-0001` through `RFC-0005`) | Byte-exact wire tables, formal state machines, crypto schedules, zero TBD security fields. |
| **Phase 2** | Symbolic Proof & Reference Vectors | ProVerif/Verifpal models for `Noise_IK`, Sender Keys, and anti-replay; independent Python reference implementation emitting deterministic JSON/CBOR test vectors. |
| **Phase 3** | `kestrel-core` & `kestrel-ffi` + Continuous Fuzzing | 100% vector conformance, stateful multi-packet libFuzzer / `cargo-fuzz` harnesses, mutation checks, zero `unsafe` in core. |
| **Phase 4** | Hardware HALs & Reference Firmware | Verified builds and on-air hardware tests on ESP32-S3, ESP32-P4, nRF54L/nRF52840, STM32WL, RP2350, and Linux/POSIX. |
| **Phase 5** | Independent Security Audit & v1.0 Freeze | External cryptographic & embedded review prior to freezing wire format v1. |
