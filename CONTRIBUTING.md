# Contributing to Kestrel (`kitchensinklabs/kestrel`)

Thank you for contributing to Kestrel!

## 1. Clean-Slate Provenance & Licensing
- All contributions are dual-licensed under **Apache-2.0 OR MIT** (RFCs also under **CC-BY-4.0**).
- Read [PROVENANCE.md](PROVENANCE.md) before writing code or specs: Kestrel is strictly original and non-derivative, built only from open public standards (IETF RFCs, Noise Protocol Framework, NIST publications, and silicon/radio datasheets).
- Sign off every commit with `git commit -s` (`Signed-off-by: Your Name <email>`).
- Include `SPDX-License-Identifier: Apache-2.0 OR MIT` at the top of every source file.

## 2. Spec-First & Vector-First Workflow
1. Wire-visible or cryptographic changes start with an RFC update under `rfcs/`.
2. Update `reference/kestrel_ref/` and regenerate deterministic vectors (`python3 tests/generate_vectors.py`).
3. Confirm both `python3 tests/verify_vectors.py` and `python3 tests/tamper_sweep.py` pass.
4. Implement in `crates/kestrel-core/` (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap allocation on packet paths) and verify:
   ```sh
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   cargo check -p kestrel-core -p kestrel-hal --target thumbv7em-none-eabihf
   cargo check -p kestrel-core -p kestrel-hal --target thumbv8m.main-none-eabihf
   cargo check -p kestrel-core -p kestrel-hal --target riscv32imac-unknown-none-elf
   ```
