# Kestrel v1 Formal Verification Model

[kestrel_v1.pv](kestrel_v1.pv) encodes Kestrel v1's core cryptographic protocols (`RFC-0003`) in ProVerif's applied pi-calculus.

## Modeled Security Properties

1. **DM Secrecy & Forward Secrecy (`query attacker(secret_dm_msg)`):** Verifies that an active Dolev-Yao adversary cannot recover `secret_dm_msg` even when both nodes' long-term static X25519 private keys (`skA`, `skB`) are leaked in `phase 1`.
2. **Post-Compromise Security (`query attacker(secret_pcs_msg)`):** Verifies secrecy of post-DH-ratchet messages derived from fresh ephemeral X25519 exchanges.
3. **Mutual DM Authentication (`inj-event(RecvDM) ==> inj-event(SendDM)`):** Proves injective correspondence (both authenticity and replay resistance) under identity-bound Noise prologues.
4. **End-to-End `ACK_RECEIPT` Unforgeability (`inj-event(AcceptAck) ==> inj-event(SendAck)`):** Proves that relays and network attackers cannot forge delivery receipts.
5. **Mode A Group Non-Forgeability Under Adversary A3 (`inj-event(RecvGroupMsg) ==> inj-event(SendGroupMsg)`):** Explicitly leaks Alice's symmetric group chain key (`grp_ckA`) to the adversary (modeling a compromised fellow group member) and proves that the adversary still cannot forge a group message attributed to Alice because Ed25519 signing keys (`ikA`) remain unshared.

## Running Locally

```sh
proverif formal/kestrel_v1.pv
```
