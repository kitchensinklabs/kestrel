# Kestrel v1 Formal Verification Models

This directory contains four ProVerif 2.05 applied pi-calculus models of Kestrel v1's core cryptographic protocols (`RFC-0003`, `RFC-0005`):

- [kestrel_v1.pv](kestrel_v1.pv) — single-session `Noise_IK` DM secrecy/forward secrecy (`phase 1` static X25519 key leak), `A → B` DM authentication correspondence, and `B → A` `ACK_RECEIPT` authentication correspondence.
- [kestrel_pcs.pv](kestrel_pcs.pv) — passive root-key leak (`rk0`) followed by a fresh two-scalar ephemeral DH step proving confidentiality of the post-step ciphertext (zero attacker inputs; see scope boundaries below).
- [kestrel_group_a3.pv](kestrel_group_a3.pv) — replicated Mode A group sender authenticity under Adversary A3 (compromised fellow group member holding Alice's static symmetric chain key `grp_ckA`).
- [kestrel_companion_xx.pv](kestrel_companion_xx.pv) — `RFC-0005 §2.2` `Noise_XX` v2 commit-reveal companion handshake (pinned/bonded path): command forward secrecy (`phase 1` static key leak), commit-before-reveal causal ordering, mutual reveal correspondence, and command authenticity.

## Verified Properties (Exact Scope, `KA-43`)

All 10 safety/correspondence queries verified by CI (`10/10 is true.`), plus 5 non-vacuity reachability sanity queries (`5/5 is false.` — proving honest execution completes in every model so safety proofs cannot pass vacuously), enforced per model with `set -euo pipefail`:

1. **DM Secrecy & Forward Secrecy (`kestrel_v1.pv`: `query attacker(secret_dm_msg)`):** Active Dolev-Yao adversary cannot recover `secret_dm_msg` even when both nodes' long-term static X25519 private keys (`skA`, `skB`) are leaked in `phase 1`.
2. **`A → B` DM Authentication Correspondence (`kestrel_v1.pv`: `event(RecvDM) ==> event(SendDM) || event(Compromise)`):** Non-injective correspondence under identity-bound Noise prologues in a single-session (unreplicated) run (`B → A` authentication rests on Q3 below).
3. **`ACK_RECEIPT` Authentication Correspondence (`kestrel_v1.pv`: `event(AcceptAck) ==> event(SendAck) || event(Compromise)`):** Non-injective correspondence showing relays/attackers cannot forge an authenticated delivery receipt without prior compromise.
4. **Post-Compromise Ciphertext Secrecy (`kestrel_pcs.pv`: `query attacker(secret_pcs_msg)`):** Secrecy of a ciphertext keyed from leaked `rk0` mixed with DH of two fresh uncompromised scalars (passive eavesdropper model; no attacker `in(c, ...)` injection).
5. **Mode A Sender Authenticity under A3 (`kestrel_group_a3.pv`: `event(RecvGroupMsg) ==> event(SendGroupMsg)`):** Over replicated sender/receiver roles (`!GroupSender | !GroupReceiver`), leaking Alice's symmetric sender chain key (`grp_ckA`) to the adversary does not allow forging a Mode A message attributed to Alice because her Ed25519 signing key (`ikA`) remains unshared.
6. **Companion v2 Command Secrecy & Forward Secrecy (`kestrel_companion_xx.pv`: `query attacker(secret_companion_cmd)`):** Active Dolev-Yao adversary cannot recover `secret_companion_cmd` even when both client and radio long-term static X25519 private keys (`sC`, `sR`) are leaked in `phase 1`.
7. **Companion v2 Mutual Reveal Correspondence (`kestrel_companion_xx.pv`: `ClientVerifiedReveal ==> RadioReveal || Compromise`):** Client only accepts a revealed `nonce_r` and derived SAS if the genuine Radio revealed that exact `(commit_r, nonce_r, nonce_c, sas)` tuple for the exact same handshake.
8. **Companion v2 Responder Commit-Before-Reveal (`kestrel_companion_xx.pv`: `RadioReveal ==> RadioCommit || Compromise`):** Radio only reveals `nonce_r` and derives SAS after committing `commit_r` in `msg2`.
9. **Companion v2 Initiator Nonce-Before-Reveal (`kestrel_companion_xx.pv`: `RadioReveal ==> ClientCommitNonce || Compromise`):** Radio only reveals `nonce_r` and derives SAS after receiving the client's `nonce_c` committed against that exact `commit_r` in `msg3`.
10. **Companion v2 Command Authenticity (`kestrel_companion_xx.pv`: `RadioAcceptCmd ==> ClientSendCmd || Compromise`):** Radio only accepts an encrypted companion command genuinely sent by the paired client prior to compromise.

### Reachability Sanity Queries (Non-Vacuity Guard — Every Model)

11. **`kestrel_v1.pv` S1 (`AcceptAck ==> Compromise`, expected `is false.`):** Proves an honest pre-compromise (`phase 0`) run completes handshake, DM #1, and `ACK_RECEIPT`.
12. **`kestrel_pcs.pv` S1 (`event(PcsSealed)`, expected `is false.`):** Proves the PCS process reaches ciphertext sealing.
13. **`kestrel_group_a3.pv` S1 (`event(RecvGroupMsg)`, expected `is false.`):** Proves an honest Mode A signed group message verifies and decrypts.
14. **`kestrel_companion_xx.pv` S1 (`ClientVerifiedReveal ==> Compromise`, expected `is false.`):** ProVerif reconstructs a concrete pre-compromise (`phase 0`) honest run reaching `ClientVerifiedReveal`.
15. **`kestrel_companion_xx.pv` S2 (`RadioAcceptCmd(..., secret_companion_cmd) ==> Compromise`, expected `is false.`):** ProVerif reconstructs a concrete pre-compromise (`phase 0`) honest run delivering `secret_companion_cmd` through `XX1V2 -> XX2V2 -> XX3V2 -> SASV2 -> cmd` to `RadioAcceptCmd`.

## Explicit Scope Boundaries (Not Modeled in These 4 Baseline `.pv` Files)

The following protocol and implementation mechanisms are outside these four baseline models (with expanded ProVerif models for Mode A group distribution/`epoch_root` and replicated multi-identity `Noise_IK` + active crossing DH ratchet scoped in Milestones 1–2, while arithmetic/numeric mechanisms remain in Rust/Python/fuzz suites):
- Multi-session replication (`!P`) in `kestrel_v1.pv` and `kestrel_companion_xx.pv` (only `kestrel_group_a3.pv` currently uses `!P`), dishonest keystore peers, injective correspondence (`inj-event`), and per-peer `AuthReplayTable` / `(epoch, seq)` watermarks.
- One-sided DH ratchet stepping, active-attacker PCS healing, full active-state leak (including `prev_root_key` and non-ratcheting `ack_key`), and `kestrel-v1-dhcross` crossing reconciliation (`core/noise.rs`).
- Per-message Mode A chain stepping, one-way `epoch_root` reboot ratcheting, DM-only `SenderKeyDist`, `SenderKeyReq`/`KC-98` recovery, and local-only group revocation (`core/group.rs`).
- Unbonded first-time companion `Noise_XX` v2 enrollment and the quantitative `10^-6` per-attempt SAS-grinding probability bound (verified empirically by `crates/kestrel-core/tests/sas_grind_regression.rs`, `N = 20,000`).
- Frame-header hash binding for `DM_HANDSHAKE` (`*_bound`, `RFC-0003 §3.1`, `KA-11`), `KSLA` v2 BLE link authentication, KENC storage, and admin challenge-response.

## Running Locally

```sh
proverif formal/kestrel_v1.pv
proverif formal/kestrel_pcs.pv
proverif formal/kestrel_group_a3.pv
proverif formal/kestrel_companion_xx.pv
```
