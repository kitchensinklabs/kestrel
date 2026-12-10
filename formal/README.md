# Kestrel v1 Formal Verification Models

This directory contains three ProVerif 2.05 applied pi-calculus models of Kestrel v1's core cryptographic protocols (`RFC-0003`):

- [kestrel_v1.pv](kestrel_v1.pv) — single-session `Noise_IK` DM secrecy/forward secrecy (`phase 1` static key leak), DM authentication correspondence, and `ACK_RECEIPT` authentication correspondence.
- [kestrel_pcs.pv](kestrel_pcs.pv) — post-compromise security (PCS) secrecy after a two-sided fresh ephemeral DH exchange following state compromise.
- [kestrel_group_a3.pv](kestrel_group_a3.pv) — Mode A group sender authenticity under Adversary A3 (compromised fellow group member holding the symmetric chain key `grp_ckA`).

## Verified Properties (Exact Scope, `KA-43`)

All 5 queries verified by CI (`5/5 true`):

1. **DM Secrecy & Forward Secrecy (`kestrel_v1.pv`: `query attacker(secret_dm_msg)`):** Active Dolev-Yao adversary cannot recover `secret_dm_msg` even when both nodes' long-term static X25519 private keys (`skA`, `skB`) are leaked in `phase 1`.
2. **DM Authentication Correspondence (`kestrel_v1.pv`: `event(RecvDM) ==> event(SendDM) || event(Compromise)`):** Non-injective correspondence under identity-bound Noise prologues in a single-session (unreplicated) run.
3. **`ACK_RECEIPT` Authentication Correspondence (`kestrel_v1.pv`: `event(AcceptAck) ==> event(SendAck) || event(Compromise)`):** Non-injective correspondence showing relays/attackers cannot forge an authenticated delivery receipt without prior compromise.
4. **Post-Compromise Secrecy (`kestrel_pcs.pv`: `query attacker(secret_pcs_msg)`):** Secrecy of post-DH-ratchet messages when both peers mix fresh uncompromised ephemeral X25519 keys after compromise.
5. **Mode A Sender Authenticity under A3 (`kestrel_group_a3.pv`: `event(RecvGroupMsg) ==> event(SendGroupMsg) || event(Compromise)`):** Leaking Alice's symmetric sender chain key (`grp_ckA`) to the adversary does not allow forging a Mode A message attributed to Alice because her Ed25519 signing key (`ikA`) remains unshared.

## Explicit Scope Boundaries (Not Modeled in These `.pv` Files)

The following implementation-level mechanisms are verified by Rust/Python conformance vectors and adversarial host tests rather than by these symbolic ProVerif models:
- Multi-session replication (`!P`), injective replay resistance (`inj-event`), and per-peer `AuthReplayTable` / `(epoch, seq)` watermarks.
- One-sided DH ratchet stepping and crossing-step reconciliation (`core/noise.rs`).
- Frame-header hash binding for `DM_HANDSHAKE` (`RFC-0003 §3.1`, `KA-11`), companion `Noise_XX`, SAS verification, KENC storage, and admin challenge-response.

## Running Locally

```sh
proverif formal/kestrel_v1.pv
proverif formal/kestrel_pcs.pv
proverif formal/kestrel_group_a3.pv
```
