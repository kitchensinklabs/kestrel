# Kestrel v1 Formal Verification Models

This directory contains five ProVerif 2.05 applied pi-calculus models of Kestrel v1's core cryptographic protocols (`RFC-0003`, `RFC-0005`):

- [kestrel_v1.pv](kestrel_v1.pv) — single-session `Noise_IK` DM secrecy/forward secrecy (`phase 1` static X25519 key leak), `A → B` DM authentication correspondence, and `B → A` `ACK_RECEIPT` authentication correspondence.
- [kestrel_pcs.pv](kestrel_pcs.pv) — passive root-key leak (`rk0`) followed by a fresh two-scalar ephemeral DH step proving confidentiality of the post-step ciphertext (zero attacker inputs; see scope boundaries below).
- [kestrel_group_a3.pv](kestrel_group_a3.pv) — replicated Mode A group sender authenticity under Adversary A3 (compromised fellow group member holding Alice's static symmetric chain key `grp_ckA`).
- [kestrel_companion_xx.pv](kestrel_companion_xx.pv) — `RFC-0005 §2.2` `Noise_XX` v2 commit-reveal companion handshake (pinned/bonded path): command forward secrecy (`phase 1` static key leak), commit-before-reveal causal ordering, mutual reveal correspondence, and command authenticity.
- [kestrel_group_dist.pv](kestrel_group_dist.pv) — Mode A group distribution, per-sender chain + bounded one-way `epoch_root` reboot ratchet (`E1 → E2 → E3`, `KC-59`), four protocol-triggered SKD delivery paths (`live DM`, `KC-98`, `KA-02`, `KC-103`), `KC-100` explicit re-add, and local-only revocation (`R04` falsification) under an idealized DM channel assumption (`PV-07`/`PV-08`).

## Verified Properties (Exact Scope, `KA-43`)

All 19 safety/correspondence queries verified by CI (`19/19 is true.`), plus 2 documented `R04` falsification queries (`2/2 is false.`) and 12 reachability sanity queries (`12/12 is false.` — proving honest execution reaches the witnessed receivers in every model; note that in `kestrel_group_dist.pv`, `GD-S1..S5` witness `gid_rev` and `gid_readd`, while `gid_out` decrypt and `ForwardSecrecyScenario` do not have separate reachability witnesses), enforced per model with `set -euo pipefail`:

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
11. **Mode A Authenticity under `A-A3-REVOKED` + 20 B Immutable Header Binding (`kestrel_group_dist.pv`: `GD-Q1`):** Even when compromised member `E` holds `A`'s Epoch `E1` chain key, `R_A(E2)`, and `skE`, no honest receiver accepts `(imm_hdr_20, gid, m)` attributed to `A` unless `A` signed and sent that exact tuple (the receiver checks `port = PORT_TEXT`, which implies the `check_group_allowed_port` denylist `group.rs:157-163` for this model).
12. **Outsider Group & SKD Confidentiality (`kestrel_group_dist.pv`: `GD-Q2a/b`):** In a dedicated non-member group (`gid_out`, `NEW-2`) where `E` is never inserted into `grp_allowlist`, neither `SenderKeyDist` chain keys nor Mode A payloads leak.
13. **Forward Secrecy of Sender State Snapshot `(ck(E2, P1), R_E3)` & `R_E2` Alone (`kestrel_group_dist.pv`: `GD-Q3a-ep`, `GD-Q3a-pos`, `GD-Q3b`):** Leaking sender state `(ck(E2, P1), R_E3)` (an idealized snapshot at the current position, abstracting away `groups.bin` wear-capped stride/debounce lag) does not recover `(E2, P0)` or Epoch `E1`, and leaking `R_E2` alone does not recover Epoch `E1` (`KC-59`).
14. **Post-Revocation Confidentiality (`kestrel_group_dist.pv`: `GD-Q4`):** After `A` locally revokes `E` and rotates `(ck, epoch_root)` behind production `send_skd_for_group_opts` (`fw:14755–14761`, table-gated by `grp_allowlist` / `grp_readd_cleared`), `E` cannot recover `A`'s post-rotation messages (replayed SKD is outside this model).
15. **Post-Revoke Handler Re-Add Gate (`kestrel_group_dist.pv`: `GD-Q5`):** `GD-Q5` checks that every accepting branch of `A`'s post-revoke handler requires the `KC-100` re-add marker (`grp_readd_cleared`). The tables encode the intended predicate (tombstoned and re-added), not the code's allowlist and tombstone checks; which group is re-added is fixed by the scenario. `SenderKeyReq` refusal is not observed by `GD-Q5`.
16. **Rotated-Key Delivery Causal Ordering (`kestrel_group_dist.pv`: `GD-Q6`):** Checks model-level wiring across the four protocol-triggered SKD delivery paths (`HadLiveDmAtRevoke`, `Kc98Recovered`, `Ka02AutoDist`, `Kc103Reciprocated`); operator and admin commands (`group_add` `fw:12422`, `skd <peer>` `fw:12498`, `rekey` `fw:12529`, admin `RotateKeys` `fw:16008`) are further production triggers through the same gated sender (`fw:14755–14761`).

### Documented Falsification Queries (Expected `is false.` — Explicit Protocol Boundaries)

17. **`kestrel_group_dist.pv` `GD-F1a` (`R04` Local-Only Revoke Asymmetry, expected `is false.`):** Because revocation is strictly local-only (no revocation message exists in the protocol), peer `C` still accepts `E`'s `GROUP_DATA` after `A` locally revokes `E`.
18. **`kestrel_group_dist.pv` `GD-F1b` (`R04` Unrotated Peer `epoch_root`, expected `is false.`):** Peer `C` does not rotate its sender chain; `E` decrypts `C`'s post-reboot Epoch `E2` frame (and all of `C`'s later epochs) using `C`'s previously distributed `R_C(E2)`.

### Reachability Sanity Queries (Non-Vacuity Guard — Every Model)

19. **`kestrel_v1.pv` S1 (`AcceptAck ==> Compromise`, expected `is false.`):** Proves an honest pre-compromise (`phase 0`) run completes handshake, DM #1, and `ACK_RECEIPT`.
20. **`kestrel_pcs.pv` S1 (`event(PcsSealed)`, expected `is false.`):** Proves the PCS process reaches ciphertext sealing.
21. **`kestrel_group_a3.pv` S1 (`event(RecvGroupMsg)`, expected `is false.`):** Proves an honest Mode A signed group message verifies and decrypts.
22. **`kestrel_companion_xx.pv` S1 (`ClientVerifiedReveal ==> Compromise`, expected `is false.`):** ProVerif reconstructs a concrete pre-compromise (`phase 0`) honest run reaching `ClientVerifiedReveal`.
23. **`kestrel_companion_xx.pv` S2 (`RadioAcceptCmd(..., secret_companion_cmd) ==> Compromise`, expected `is false.`):** ProVerif reconstructs a concrete pre-compromise (`phase 0`) honest run delivering `secret_companion_cmd` through `XX1V2 -> XX2V2 -> XX3V2 -> SASV2 -> cmd` to `RadioAcceptCmd`.
24. **`kestrel_group_dist.pv` `GD-S1`, `GD-S2`, `GD-S3a/b/c`, `GD-S4`, `GD-S5` (7 queries, expected `is false.`):** ProVerif reconstructs concrete honest witness traces for Epoch `E1` receive, `E1 → E2 → E3` `epoch_root` reboot jump without new SKD, the four protocol-triggered post-rotation delivery paths (`live DM`, `KC-98`, `KA-02`, `KC-103`), and `KC-100` `ExplicitReAdd` inserting the re-add marker (`grp_readd_cleared`, ProVerif tables are insert-only; `AcceptAfterLocalRevoke` non-vacuity guard for `GD-Q5`).

## Explicit Scope Boundaries (Not Modeled in These 5 `.pv` Files)

The following protocol and implementation mechanisms are outside these five models (with replicated multi-identity `Noise_IK` + active crossing DH ratchet scoped in Milestone 2, while arithmetic/numeric mechanisms remain in Rust/Python/fuzz suites):
- Multi-session replication (`!P`) in `kestrel_v1.pv` and `kestrel_companion_xx.pv` (only `kestrel_group_a3.pv` and `kestrel_group_dist.pv` currently use `!P`), dishonest keystore peers, injective correspondence (`inj-event`), and per-peer `AuthReplayTable` / `(epoch, seq)` watermarks.
- One-sided DH ratchet stepping, active-attacker PCS healing, full active-state leak (including `prev_root_key` and non-ratcheting `ack_key`), and `kestrel-v1-dhcross` crossing reconciliation (`core/noise.rs`).
- Joint composition of full `Noise_IK` DM establishment inside `kestrel_group_dist.pv` (`kestrel_group_dist.pv` assumes idealized DM channels for SKD/SKReq, `PV-08`; PR #48 models the DM handshake and ratchet separately and does not discharge this assumption, and firmware `KA-02` sends SKDs before `DM1` at `fw:11146–11156`; all models assume beacon/keystore binding, `PV-07`; note that a DM-state leak would expose `A`'s `chain_key` and `epoch_root`, because an SKD carries both, `node:3336–3346`).
- Persistence lag & failure modes in `groups.bin`: persisted `groups.bin` lags RAM (stride 48, debounce, and flash wear caps), receiver chains and skipped-key caches are not modeled in `GD-Q3a`, `group_revoke` inserts the tombstone best-effort (`TableFull` returns no tombstone at `node:1248–1260`, discarded via `let _` at `fw:12452`) and rotates best-effort (`fw:12452–12472`), a revocation persists across reboot only if the subsequent save succeeds (assumed to succeed in `kestrel_group_dist.pv`), after re-add the model accepts `E`'s pre-revocation `E1` chain again whereas code zeroizes it at revoke (`group.rs:536–547`), and the comment at `group.rs:93–96` does not reflect the actual implementation.
- Unbonded first-time companion `Noise_XX` v2 enrollment and the quantitative `10^-6` per-attempt SAS-grinding probability bound (verified empirically by `crates/kestrel-core/tests/sas_grind_regression.rs`, `N = 20,000`).
- Frame-header hash binding for `DM_HANDSHAKE` (`*_bound`, `RFC-0003 §3.1`, `KA-11`), `KSLA` v2 BLE link authentication, KENC storage, and admin challenge-response.

## CI Provenance Note

`.github/workflows/ci.yml` verifies `proverif2.05.tar.gz` against TOFU-pinned SHA-256 `4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4` (downloaded from Inria `bblanche.gitlabpages.inria.fr` with fallback to the official OCaml `opam.ocaml.org` content-addressed SHA-256 cache, verified in CI via `sha256sum -c`). The OCaml compiler is installed from Ubuntu `apt` without a separate digest pin (per Milestone 0).

## Running Locally

```sh
proverif formal/kestrel_v1.pv
proverif formal/kestrel_pcs.pv
proverif formal/kestrel_group_a3.pv
proverif formal/kestrel_companion_xx.pv
proverif formal/kestrel_group_dist.pv
```
