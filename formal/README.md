# Kestrel v1 Formal Verification Models

This directory contains seven ProVerif 2.05 applied pi-calculus models of Kestrel v1's core cryptographic protocols (`RFC-0003`, `RFC-0005`):

- [kestrel_v1.pv](kestrel_v1.pv) — baseline single-session `Noise_IK` DM secrecy/forward secrecy (`phase 1` static X25519 key leak), `A → B` DM authentication correspondence, and `B → A` `ACK_RECEIPT` authentication correspondence.
- [kestrel_pcs.pv](kestrel_pcs.pv) — baseline passive root-key leak (`rk0`) followed by a fresh two-scalar ephemeral DH step proving confidentiality of the post-step ciphertext.
- [kestrel_group_a3.pv](kestrel_group_a3.pv) — baseline replicated Mode A group sender authenticity under Adversary A3 (compromised fellow group member holding Alice's static symmetric chain key `grp_ckA`).
- [kestrel_companion_xx.pv](kestrel_companion_xx.pv) — `RFC-0005 §2.2` `Noise_XX` v2 commit-reveal companion handshake (pinned/bonded path): command forward secrecy (`phase 1` static key leak), commit-before-reveal causal ordering, mutual reveal correspondence, and command authenticity.
- [kestrel_group_dist.pv](kestrel_group_dist.pv) — Mode A group distribution, per-sender chain + bounded one-way `epoch_root` reboot ratchet (`E1 → E2 → E3`, `KC-59`), all four production SKD delivery paths (`live DM`, `KC-98`, `KA-02`, `KC-103`), `KC-100` explicit re-add, and local-only revocation (`R04` falsification) under an idealized DM channel assumption (`PV-07`/`PV-08`).
- [kestrel_mesh_hs.pv](kestrel_mesh_hs.pv) — replicated multi-identity `Noise_IK_25519_ChaChaPoly_BLAKE2s` handshake with `_bound` 20 B immutable wire headers, encrypted static key verification, dishonest keystore peer `E`, separate pre-compromised victim `D` (`R11` KCI auth/secrecy + Msg1 replacement falsification), `KC-06` higher-epoch reboot replacement, bidirectional DM/ACK auth, and injective handshake/DM1 correspondence.
- [kestrel_mesh_ratchet.pv](kestrel_mesh_ratchet.pv) — post-establishment one-sided DH ratchet, simultaneous `kestrel-v1-dhcross` crossing reconciliation (`attempt == 1`), full active-state leak PCS (passive-during-healing vs. active-MITM falsification), and documented non-ratcheting `ack_key` falsification, sharing a CI-verified byte-identical cryptographic prelude with `kestrel_mesh_hs.pv` (`NEW-3`).

## Verified Properties (Exact Scope, `KA-43`)

All 31 safety/correspondence queries verified by CI (`31/31 is true.`), plus 6 documented protocol-boundary falsification queries (`6/6 is false.`) and 16 non-vacuity reachability sanity queries (`16/16 is false.` — proving honest execution completes in every model so safety proofs cannot pass vacuously), enforced per model with `set -euo pipefail`:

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
11. **Mode A Authenticity under `A-A3-REVOKED` + 20 B Immutable Header Binding (`kestrel_group_dist.pv`: `GD-Q1`):** Even when compromised member `E` holds `A`'s Epoch `E1` chain key, `R_A(E2)`, and `skE`, no honest receiver accepts `(imm_hdr_20, gid, m)` attributed to `A` unless `A` signed and sent that exact tuple (`check_group_allowed_port` rejects `PORT_SKD`, `PORT_ADMIN`, `PORT_GW_CTRL`).
12. **Outsider Group & SKD Confidentiality (`kestrel_group_dist.pv`: `GD-Q2a/b`):** In a dedicated non-member group (`gid_out`, `NEW-2`) where `E` is never allowlisted, neither `SenderKeyDist` chain keys nor Mode A payloads leak.
13. **Forward Secrecy of Persisted Record `(ck(E2, P1), R_E3)` & `R_E2` Alone (`kestrel_group_dist.pv`: `GD-Q3a-ep`, `GD-Q3a-pos`, `GD-Q3b`):** Leaking persisted `groups.bin` / mid-chain SKD state `(ck(E2, P1), R_E3)` does not recover `(E2, P0)` or Epoch `E1`, and leaking `R_E2` alone does not recover Epoch `E1` (`KC-59`).
14. **Post-Revocation Confidentiality (`kestrel_group_dist.pv`: `GD-Q4`):** After `A` locally revokes `E` and rotates `(ck, epoch_root)` behind production `send_skd_for_group_opts` (`fw:14755–14761`), `E` cannot recover `A`'s post-rotation messages (including via forged `SenderKeyReq` or replayed SKD).
15. **Local Revocation & Tombstone Enforcement (`kestrel_group_dist.pv`: `GD-Q5`):** After `LocalRevoke(A, E, g)`, `A` rejects both `SenderKeyDist` and `GROUP_DATA` from `E` unless `ExplicitReAdd(A, E, g)` (`KC-100`) clears the tombstone.
16. **Rotated-Key Delivery Causal Ordering (`kestrel_group_dist.pv`: `GD-Q6`):** `B` receives `A`'s rotated group traffic only after one of the four production delivery paths (`HadLiveDmAtRevoke`, `Kc98Recovered`, `Ka02AutoDist`, `Kc103Reciprocated`).
17. **Replicated Bidirectional DM Secrecy & Forward Secrecy (`kestrel_mesh_hs.pv`: `MS-Q1a/b`):** Both `I → R` (`secret_dm_i2r`) and `R → I` (`secret_dm_r2i`) remain confidential across replicated multi-identity `Noise_IK` sessions with dishonest peer `E`, even after `phase 1` static key leak of `(skA, skB)`.
18. **Bidirectional DM Auth, 20 B Immutable Header Integrity & UKS Resistance (`kestrel_mesh_hs.pv`: `MS-Q2`):** Over replicated `A/B/D/E` sessions, `RecvDM(r, s, imm, m) ==> SendDM(s, r, imm, m) || Compromise(s) || Compromise(r)` authenticates every immutable header field.
19. **Handshake & Post-Confirmation Injectivity (`kestrel_mesh_hs.pv`: `MS-Q3a`, `MS-Q3b`):** Injective correspondence on `InitiatorAcceptMsg2 ==> ResponderSendMsg2` and `ResponderRecvDM1 ==> InitiatorSendDM1` (`PV-02`).
20. **Bidirectional Scoped `ACK_RECEIPT` Authenticity (`kestrel_mesh_hs.pv`: `MS-Q4`):** `AcceptAck` binds `(acked_ep, acked_seq, status)` across both directions (`PV-18`).
21. **Transport-Level KCI Auth & `D → A` Secrecy (`kestrel_mesh_hs.pv`: `MS-Q6a`, `MS-Q6b`):** With separate victim `D`'s static key `skD` leaked in `phase 0`, `A → D` DM auth and `D → A` DM secrecy both hold (`PV-01`).
22. **One-Sided Ratchet & `kestrel-v1-dhcross` Crossing PCS (`kestrel_mesh_ratchet.pv`: `MS-Q5a-sec/auth`, `MS-Q5b-sec/auth`):** After full active-state leak (including `prev_root_key` and `prev_dh_priv`), one passive-during-healing honest round-trip DH step restores DM confidentiality and authentication on both the normal one-sided ratchet path and the simultaneous `kestrel-v1-dhcross` crossing path (`PV-04`).

### Documented Falsification Queries (Expected `is false.` — Explicit Protocol Boundaries)

23. **`kestrel_group_dist.pv` `GD-F1a` (`R04` Local-Only Revoke Asymmetry, expected `is false.`):** After `A` locally revokes `E` without notifying `C`, un-notified peer `C` still accepts `E`'s `GROUP_DATA`.
24. **`kestrel_group_dist.pv` `GD-F1b` (`R04` Unrotated Peer `epoch_root`, expected `is false.`):** Un-notified peer `C` does not rotate its sender chain; `E` decrypts `C`'s post-reboot Epoch `E2` frame using `C`'s previously distributed `R_C(E2)`.
25. **`kestrel_mesh_hs.pv` `MS-Q3c` (`PV-02/03` Msg1 Non-Injectivity, expected `is false.`):** Msg1 carries no responder nonce, so `inj-event(ResponderAcceptMsg1) ==> inj-event(InitHandshake)` fails under `!Responder` (replay protection is pinned in Rust/Python `R05`/`R07` tests).
26. **`kestrel_mesh_hs.pv` `MS-F2` (`R11` KCI Availability Falsification, expected `is false.`):** Under `phase 0` `skD` leak, an attacker forges a valid `A → D` Msg1 (`es`, `ss = dh(skD, pkA)`) and triggers `ResponderReplaceOrPending(D, A, epI)` without `A` initiating.
27. **`kestrel_mesh_ratchet.pv` `MS-F1` (Non-Ratcheting `ack_key`, expected `is false.`):** After full active-state leak and DM ratchet healing, `ack_i2r`/`ack_r2i` remain unratcheted (`noise.rs:591–592`), so post-heal `ACK_RECEIPT` forgery succeeds.
28. **`kestrel_mesh_ratchet.pv` `MS-F4` (`PV-04` Active-MITM PCS Limit, expected `is false.`):** With `rk` leaked and an active MITM injecting its own `dh_pub` during healing, PCS healing does not occur.

### Reachability Sanity Queries (Non-Vacuity Guard — Every Model)

29. **`kestrel_v1.pv` S1, `kestrel_pcs.pv` S1, `kestrel_group_a3.pv` S1, `kestrel_companion_xx.pv` S1/S2 (5 queries, expected `is false.`):** Baseline honest execution witnesses.
30. **`kestrel_group_dist.pv` `GD-S1`, `GD-S2`, `GD-S3a/b/c`, `GD-S4`, `GD-S5` (7 queries, expected `is false.`):** Honest Epoch `E1`, `E1 → E2 → E3` `epoch_root` jump, all 4 post-rotation delivery witnesses, and `KC-100` `ExplicitReAdd` non-vacuity witness for `GD-Q5`.
31. **`kestrel_mesh_hs.pv` `MS-S1`, `MS-S4` (2 queries, expected `is false.`):** Honest `phase 0` `A ↔ B` handshake + DM + ACK and `EP1 → EP2` `KC-06` higher-epoch reboot replacement witnesses.
32. **`kestrel_mesh_ratchet.pv` `MS-S2`, `MS-S3` (2 queries, expected `is false.`):** Honest normal one-sided ratchet heal and `attempt == 1` `kestrel-v1-dhcross` crossing heal witnesses.

## Explicit Scope Boundaries (Not Modeled in These 7 `.pv` Files)

The following mechanisms are outside these seven symbolic models (verified in Rust/Python/fuzz suites or deferred):
- Joint composition of full `Noise_IK` DM establishment inside `kestrel_group_dist.pv` (`kestrel_group_dist.pv` assumes idealized DM channels for SKD/SKReq, `PV-08`, and all models assume beacon/keystore binding, `PV-07`).
- Bounded numeric/arithmetic/flash mechanisms: 64-pkt `ReplayWindow` bitmaps, 32-slot LRU eviction, `REPLAY_PERSIST_STRIDE = 128`, reboot-lag replay (`R05`/`R07`), `MAX_SKIP_ADVANCE = 32`, `MAX_SENDER_RATCHET_SKIP = 128`, `MAX_EPOCH_RATCHET_JUMP = 512`, and `KST-16` 16-send crossing counter (verified in Rust core/node tests & KAT vectors).
- Unbonded first-time companion `Noise_XX` v2 enrollment (deferred Milestone 3) and the quantitative `10^-6` per-attempt SAS-grinding probability bound (`crates/kestrel-core/tests/sas_grind_regression.rs`, `N = 20,000`).
- `KSLA` v2 BLE link authentication, KENC flash encryption/durability, and admin challenge-response.

## CI Provenance & Prelude Seam Note

`.github/workflows/ci.yml` verifies `proverif2.05.tar.gz` against SHA-256 `4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4` (pinned from the official OCaml opam / Inria ProVerif 2.05 release tarball; TOFU against the upstream release archive, verified in CI via `sha256sum -c`) and enforces via `diff -u` that `kestrel_mesh_hs.pv` and `kestrel_mesh_ratchet.pv` share a byte-identical cryptographic prelude (`NEW-3`).

## Running Locally

```sh
proverif formal/kestrel_v1.pv
proverif formal/kestrel_pcs.pv
proverif formal/kestrel_group_a3.pv
proverif formal/kestrel_companion_xx.pv
proverif formal/kestrel_group_dist.pv
proverif formal/kestrel_mesh_hs.pv
proverif formal/kestrel_mesh_ratchet.pv
```
