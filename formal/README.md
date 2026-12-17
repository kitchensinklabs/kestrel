# Kestrel v1 Formal Verification Models

This directory contains four ProVerif 2.05 applied pi-calculus models of Kestrel v1's core cryptographic protocols (`RFC-0003`, `RFC-0005`):

- [kestrel_v1.pv](kestrel_v1.pv) — single-session `Noise_IK` DM secrecy/forward secrecy (`phase 1` static key leak), DM authentication correspondence, and `ACK_RECEIPT` authentication correspondence.
- [kestrel_pcs.pv](kestrel_pcs.pv) — post-compromise security (PCS) secrecy after a two-sided fresh ephemeral DH exchange following state compromise.
- [kestrel_group_a3.pv](kestrel_group_a3.pv) — Mode A group sender authenticity under Adversary A3 (compromised fellow group member holding the symmetric chain key `grp_ckA`).
- [kestrel_companion_xx.pv](kestrel_companion_xx.pv) — `RFC-0005 §2.2` `Noise_XX` v2 commit-reveal companion handshake: command forward secrecy (`phase 1` static key leak), commit-before-reveal causal ordering, mutual reveal correspondence, and command authenticity.

## Verified Properties (Exact Scope, `KA-43`)

All 10 safety/correspondence queries verified by CI (`10/10 true`), plus 2 pre-compromise reachability sanity queries (`2/2 is false.` — proving honest execution completes and safety proofs are non-vacuous):

1. **DM Secrecy & Forward Secrecy (`kestrel_v1.pv`: `query attacker(secret_dm_msg)`):** Active Dolev-Yao adversary cannot recover `secret_dm_msg` even when both nodes' long-term static X25519 private keys (`skA`, `skB`) are leaked in `phase 1`.
2. **DM Authentication Correspondence (`kestrel_v1.pv`: `event(RecvDM) ==> event(SendDM) || event(Compromise)`):** Non-injective correspondence under identity-bound Noise prologues in a single-session (unreplicated) run.
3. **`ACK_RECEIPT` Authentication Correspondence (`kestrel_v1.pv`: `event(AcceptAck) ==> event(SendAck) || event(Compromise)`):** Non-injective correspondence showing relays/attackers cannot forge an authenticated delivery receipt without prior compromise.
4. **Post-Compromise Secrecy (`kestrel_pcs.pv`: `query attacker(secret_pcs_msg)`):** Secrecy of post-DH-ratchet messages when both peers mix fresh uncompromised ephemeral X25519 keys after compromise.
5. **Mode A Sender Authenticity under A3 (`kestrel_group_a3.pv`: `event(RecvGroupMsg) ==> event(SendGroupMsg) || event(Compromise)`):** Leaking Alice's symmetric sender chain key (`grp_ckA`) to the adversary does not allow forging a Mode A message attributed to Alice because her Ed25519 signing key (`ikA`) remains unshared.
6. **Companion v2 Command Secrecy & Forward Secrecy (`kestrel_companion_xx.pv`: `query attacker(secret_companion_cmd)`):** Active Dolev-Yao adversary cannot recover `secret_companion_cmd` even when both client and radio long-term static X25519 private keys (`sC`, `sR`) are leaked in `phase 1`.
7. **Companion v2 Mutual Reveal Correspondence (`kestrel_companion_xx.pv`: `ClientVerifiedReveal ==> RadioReveal || Compromise`):** Client only accepts a revealed `nonce_r` and derived SAS if the genuine Radio revealed that exact `(commit_r, nonce_r, nonce_c, sas)` tuple for the exact same handshake.
8. **Companion v2 Responder Commit-Before-Reveal (`kestrel_companion_xx.pv`: `RadioReveal ==> RadioCommit || Compromise`):** Radio only reveals `nonce_r` and derives SAS after committing `commit_r` in `msg2`.
9. **Companion v2 Initiator Nonce-Before-Reveal (`kestrel_companion_xx.pv`: `RadioReveal ==> ClientCommitNonce || Compromise`):** Radio only reveals `nonce_r` and derives SAS after receiving the client's `nonce_c` committed against that exact `commit_r` in `msg3`.
10. **Companion v2 Command Authenticity (`kestrel_companion_xx.pv`: `RadioAcceptCmd ==> ClientSendCmd || Compromise`):** Radio only accepts an encrypted companion command genuinely sent by the paired client prior to compromise.

### Reachability Sanity Queries (Non-Vacuity Guard)

11. **Companion v2 Honest Reveal Reachability (`kestrel_companion_xx.pv`: `ClientVerifiedReveal ==> Compromise`, expected `is false.`):** ProVerif reconstructs a concrete pre-compromise (`phase 0`) honest run reaching `ClientVerifiedReveal`.
12. **Companion v2 Honest End-to-End Command Reachability (`kestrel_companion_xx.pv`: `RadioAcceptCmd(..., secret_companion_cmd) ==> Compromise`, expected `is false.`):** ProVerif reconstructs a concrete pre-compromise (`phase 0`) honest run delivering `secret_companion_cmd` through `XX1V2 -> XX2V2 -> XX3V2 -> SASV2 -> cmd` to `RadioAcceptCmd` (proving Q1–Q4 cannot pass vacuously due to a stalled handshake).

## Explicit Scope Boundaries (Not Modeled in These `.pv` Files)

The following implementation-level mechanisms are verified by Rust/Python conformance vectors and adversarial host tests rather than by these symbolic ProVerif models:
- Multi-session replication (`!P`), injective replay resistance (`inj-event`), and per-peer `AuthReplayTable` / `(epoch, seq)` watermarks.
- One-sided DH ratchet stepping and crossing-step reconciliation (`core/noise.rs`).
- The quantitative `10^-6` per-attempt SAS-grinding probability bound for `Noise_XX` v2 companion pairing (established by the cryptographic commitment/HKDF argument in `RFC-0005 §2.2` and verified empirically by the `N = 20,000` release statistical regression harness `crates/kestrel-core/tests/sas_grind_regression.rs`, rather than by the symbolic Dolev-Yao model).
- Frame-header hash binding for `DM_HANDSHAKE` (`RFC-0003 §3.1`, `KA-11`), `KSLA` v2 BLE link authentication, KENC storage, and admin challenge-response.

## Running Locally

```sh
proverif formal/kestrel_v1.pv
proverif formal/kestrel_pcs.pv
proverif formal/kestrel_group_a3.pv
proverif formal/kestrel_companion_xx.pv
```
