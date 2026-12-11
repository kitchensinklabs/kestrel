# Clean-Slate Provenance & Intellectual Property Policy

Kestrel is an original, non-derivative protocol and firmware stack developed strictly from first principles and open public standards. Maintaining unambiguous provenance protects every contributor and downstream adopter under the project's `Apache-2.0 OR MIT` dual license.

## 1. Permitted Reference Sources

Contributors and automated tooling working on Kestrel MAY consult and cite ONLY:

1. **Open Cryptographic & Internet Standards:**
   - IETF RFCs: RFC 7748 (X25519), RFC 8032 (Ed25519), RFC 5869 (HKDF), RFC 7693 (BLAKE2s/BLAKE2b), RFC 8439 (ChaCha20-Poly1305), RFC 8949 (Deterministic CBOR), RFC 9106 (Argon2id), RFC 8446 (TLS 1.3).
   - Noise Protocol Framework (Revision 34).
   - NIST Publications: SP 800-38D, SP 800-90A/B, SP 800-132, FIPS 180-4, FIPS 202.
   - Signal / MLS published academic specifications (Double Ratchet, Sender Keys, RFC 9420 design concepts).
2. **Hardware & Radio Standards:**
   - Semtech SX1261/62/68, SX1276/78, LR1121 datasheets and AN1200.13 (LoRa modem airtime calculations).
   - Espressif ESP32-S3 / ESP32-P4 Technical Reference Manuals and ESP-IDF security guides.
   - Nordic Semiconductor nRF52840 / nRF54L, STMicroelectronics STM32WL, and Raspberry Pi RP2350 datasheets and ARM TrustZone-M specifications.
   - Bluetooth Core Specification v5.3+ (LE Secure Connections), IEEE 802.15.4, ETSI EN 300 220, FCC Part 15.247.
3. **Language & Ecosystem Docs:**
   - ISO/IEC Rust language reference, `RustCrypto` crate documentation, Embassy / `esp-hal` / `defmt` documentation.
4. **Files inside this repository** (`rfcs/`, `crates/`, `tests/`).

## 2. Clean-Slate Boundaries

To keep Kestrel legally and technically non-derivative:

- **No copied wire formats, sync words, packet headers, protobuf schemas, magic constants, channel-hashing algorithms, or state-machine code** from any third-party GPL or proprietary mesh radio project.
- **No interoperability hacks** that import foreign packet structures or identifier conventions into `kestrel-core`. (If a third party ever builds an external gateway translator outside this repository, it does not belong in `kestrel-core`.)
- **Developer Certificate of Origin (DCO):** All commits require `Signed-off-by:` affirming original authorship and compliance with `Apache-2.0 OR MIT` and this provenance policy.
- **CI Provenance Gate:** Automated CI checks verify SPDX license headers (`SPDX-License-Identifier: Apache-2.0 OR MIT`) on every source file and audit third-party Cargo dependency licenses via `cargo-deny`.

## 3. Historical Disclosures

### 2026-12-07 Pre-Project Defensive Security Analysis (Disclosed 2026-12-10)

- **Context & Purpose:** On **2026-12-07** (11:33–11:34 PST), prior to Kestrel's design or creation, the project owner directed an engineering session to perform a defensive security analysis of `meshtastic/firmware` alongside `jstockdale/meshy` in order to identify protocol and implementation pitfalls to avoid. Shallow clones of those repositories were placed in that session's scratch directory for that analysis.
- **Design & Non-Derivation Statement:** Kestrel was subsequently designed and implemented from scratch as an independent protocol and bare-metal Rust firmware stack (`0x56` wire format, `Noise_IK`/`Noise_XX`, Ed25519/X25519, XChaCha20-Poly1305, BLAKE2s, `KENC`, and `KS-BLE-1`). No source code, wire format, sync word, packet header, schema, magic constant, channel hashing algorithm, or state-machine code was carried over from either repository into Kestrel.
- **Basis of Statement:** This statement rests on the authoring session's own attestation. There was no clean-room separation between the Dec 7 analysis and subsequent Kestrel authoring in that session, and no independent code-to-code comparison against those repositories has been performed.
- **Disposition & Ongoing Audit Option:** On **2026-12-10**, following discovery of the scratch clones by an independent audit reader (who did not open them) and at the project owner's explicit ruling, the scratch clone directory was purged (verified deleted on 2026-12-10). Because both analyzed repositories are public at known dates, the purge removed only local copies; an independent comparison remains available at any time at the project owner's direct authorization.
