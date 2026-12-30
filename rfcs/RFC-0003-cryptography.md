# RFC-0003: Cryptography, Identity, Noise Handshakes, Ratcheting & Group Channels

- **Status:** Draft v0.1
- **License:** `Apache-2.0 OR MIT` / `CC-BY-4.0`
- **Normative References:** RFC 7748 (X25519), RFC 8032 (Ed25519), RFC 7693 (BLAKE2s), RFC 5869 (HKDF), RFC 8439 (ChaCha20-Poly1305), Noise Protocol Framework Rev. 34

---

## 1. Cryptographic Primitives & Key-Separation Rules

Every primitive in Kestrel v1 is constant-time in pure software across ARM Cortex-M and RISC-V (ESP32-P4) without requiring AES hardware instructions:

| Role | Primitive | Parameters |
|---|---|---|
| **AEAD** | `ChaCha20-Poly1305` (RFC 8439) | 256-bit key, 96-bit nonce, 128-bit tag (never truncated) |
| **Key Agreement** | `X25519` (RFC 7748) | Mandatory §6.1 all-zero output check + low-order pubkey rejection |
| **Signatures** | `Ed25519` (RFC 8032) | Strict canonical $R$/$S$ encoding, small-order point rejection |
| **Hash & KDF** | `BLAKE2s-256` (RFC 7693) & `HKDF-BLAKE2s` (RFC 5869) | 256-bit output; explicit ASCII domain labels on every derivation |
| **Noise Suite** | `Noise_IK_25519_ChaChaPoly_BLAKE2s` (+ optional `IKpsk2` / `XX`) | Noise Rev. 34 §12 |

### Mandatory Cryptographic Invariants
1. **Strict Key Separation:** A node MUST maintain independent Ed25519 (`ik_priv`, `ik_pub`) and X25519 (`sk_priv`, `sk_pub`) keypairs. Keys MUST NEVER be reused across signing and DH, nor across AEAD encryption and receipt/control keys.
2. **RFC 7748 §6.1 Low-Order Rejection:** Every X25519 scalar multiplication MUST check in constant time that the 32-byte shared secret is non-zero; any all-zero output or low-order peer public key MUST abort immediately and zeroize buffers.
3. **Fail-Closed Entropy:** Key generation and ephemeral draws MUST come directly from the platform hardware TRNG (or OS CSPRNG on Linux). Silent fallback to weak PRNGs (`rand()`, timestamps) is forbidden (`RFC-0005 §1`).
4. **Guaranteed Secret Zeroization:** All private keys, DH outputs, chain keys, message keys, and plaintext buffers MUST be zeroized with a compiler-barrier wipe (`zeroize` crate) on drop and on every error path.

---

## 2. Node Identity, Self-Certifying Beacons & Key Store Trust Model

### 2.1 Cryptographic `NodeId` Derivation & Identity Seed Storage
Every Kestrel node draws two independent 32-byte TRNG seeds (`ed_seed`, `x_seed`, `ed_seed != x_seed`) and persists them together in encrypted KENC storage (`identity.bin`, `RFC-0005`). From `ed_seed` it derives its Ed25519 signing key (`ik_priv`, `ik_pub`), from `x_seed` its X25519 static key (`sk_priv`, `sk_pub`), and its 64-bit private `NodeId`:
```text
NodeId = BLAKE2s-256("kestrel-v1-nodeid" || ik_pub)[0..8]
```
If the 8-byte result equals `0x00*8` or `0xFF*8`, the node MUST discard the keypair and generate a new Ed25519 keypair. Because `NodeId` is derived from a cryptographic hash (64-bit collision/preimage space), forging an identity matching an existing `NodeId` is computationally infeasible.

### 2.2 Self-Certifying `BEACON_IDENTITY` (`frame_type = 0x3`)
Payload layout (154..255 bytes total on LoRa):
```text
ed25519_pub (32 B) || x25519_pub (32 B) || meta_cbor (0..101 B) || ed25519_sig (64 B)
```
Where `ed25519_sig` signs:
```text
sig_msg = "kestrel-v1-beacon" || frame[6..26] || ed25519_pub || x25519_pub || meta_cbor
```

**Mandatory Receiver Verification Pipeline:**
1. Reject if `BLAKE2s-256("kestrel-v1-nodeid" || ed25519_pub)[0..8] != frame.src_id`.
2. Reject if `x25519_pub` is all-zero or a known Curve25519 low-order point.
3. Verify `ed25519_sig` over `sig_msg` using `ed25519_pub`; reject on failure.
4. Validate `meta_cbor` under strict Deterministic CBOR rules (`RFC-0002 §4`).
5. Reject if `(frame.epoch, frame.seq)` is not strictly newer than the last accepted beacon for `src_id`.
6. Reject if `ed25519_pub` duplicates any stored key for a different `NodeId`, or if `x25519_pub` duplicates any **Pinned** peer's key for a different `NodeId` (`KST-07`, `KA-52`: relaxing the duplicate-`x25519_pub` check for unpinned `Observed` entries prevents an attacker from pre-registering a victim's `x25519_pub` under a throwaway `NodeId` to lock out the victim's genuine beacon).

### 2.3 Key Store Partitioning (No Self-Verification Lockout)
The peer key store MUST maintain two strictly separated partitions:
1. **`Pinned` Partition (Non-Evictable):** Populated **only** by explicit user/application actions (QR scan, out-of-band SAS confirmation, pre-provisioned fleet roster, or persisted verified store). Network packets can NEVER promote a peer into `Pinned` or evict a `Pinned` entry. Pinning (full 32-byte key comparison) is the primary defense against targeted 64-bit `NodeId` collision searches (`KA-52`).
2. **`Observed` Partition (Fixed-Size Protected LRU, 16–128 slots by profile):** Populated by verified `BEACON_IDENTITY` frames. If a new beacon for an existing `NodeId` carries a different `ed25519_pub` or `x25519_pub`, it MUST be rejected and surfaced as a `KeyConflict` security event. Eviction uses LRU within *unprotected* `Observed` entries only (refusing to evict peers with active DM sessions or installed group chains, `KA-25`) and NEVER blocks `Pinned` insertions.
   - **Reboot persistence (`peers.bin`, v1):** at most `16` peers are persisted, in this order: all `Pinned` peers; then `Observed` peers that are active (an open DM session, an allowed group member or installed sender chain, or an Established neighbor), most recent first; then the remaining `Observed` peers, most recent first.

---

## 3. Direct Messaging: Noise Handshake & Double-Style Ratchet

### 3.1 Handshake (`frame_type = 0x1`, `DM_HANDSHAKE`)
- **Known Recipient Static Key (1-RTT, required for RF DM):** `Noise_IK_25519_ChaChaPoly_BLAKE2s` (or `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` when an optional 32-byte out-of-band PSK is configured for symmetric post-quantum confidentiality). Peers MUST exchange a verified `BEACON_IDENTITY` first before initiating `Noise_IK`.
- **Mandatory Handshake Prologue (Identity & Transcript Binding):**
  ```text
  prologue = "kestrel-v1-dm-hs" || init_node_id (8 B) || resp_node_id (8 B)
             || init_ik_pub (32 B) || resp_ik_pub (32 B)
  ```
- **Framed `DM_HANDSHAKE` Wire Body & Header Binding (`KA-11`, `KA-45`):**
  Every over-the-air `DM_HANDSHAKE` frame body begins with a 1-byte stage prefix (`0x01 = HS_STAGE_MSG1`, `0x02 = HS_STAGE_MSG2`) followed by the Noise message bytes. Before writing or reading each Noise message, both peers MUST mix the 20-byte immutable wire frame header (`frame[6..26]`, authenticating `epoch`, `seq`, `src_id`, `dst_tag`, and flags) into the Noise handshake hash (`MixHash(frame[6..26])`).
  - `msg1` framed size: `26 B header + 1 B stage(0x01) + 32 B e + 48 B enc(s) + 16 B tag + payload` = `123 + payload` (up to **132 B** initial payload in 1 LoRa frame).
  - `msg2` framed size: `26 B header + 1 B stage(0x02) + 32 B e + 16 B tag + payload` = `75 + payload` (up to **180 B** reply payload in 1 LoRa frame).
- **Pending-Session Promotion (`KA-11`):** If a responder already holds an active DM session for `src_id`, receiving a valid Msg1 MUST NOT immediately overwrite the active session; the new session is stored as *pending* (TTL 120 s) and promoted to *active* ONLY upon decrypting the first valid `DM_DATA` under it.
- **Handshake Rate Limit / DoS Protection:** Unauthenticated `DM_HANDSHAKE` frames trigger X25519 work. Nodes MUST apply a per-source and global rolling-window rate limiter (e.g., max 4 handshakes/sec global, 1 per 10s per unknown `src_id`) and drop `DM_HANDSHAKE` when the sender's `NodeId` is unknown.

### 3.2 Post-Handshake Key Schedule & Directional Separation
Upon handshake completion with final Noise chaining key `ck_hs` and handshake hash `h`:
```text
root_key     = HKDF-Expand(ck_hs, "kestrel-v1-rk"  || h, 32)
ck_i2r       = HKDF-Expand(ck_hs, "kestrel-v1-i2r" || h, 32)
ck_r2i       = HKDF-Expand(ck_hs, "kestrel-v1-r2i" || h, 32)
ack_key_i2r  = HKDF-Expand(ck_hs, "kestrel-v1-ack-i2r" || h, 32)
ack_key_r2i  = HKDF-Expand(ck_hs, "kestrel-v1-ack-r2i" || h, 32)
sas_bytes    = HKDF-Expand(ck_hs, "kestrel-v1-sas" || h, 4)
```
Zeroize `ck_hs` immediately after split. Note that `DM_DATA` keys (`ck_*`) and `ACK_RECEIPT` keys (`ack_key_*`) are cryptographically separated.

### 3.3 Symmetric Chain Ratchet & Periodic DH Ratchet (`frame_type = 0x2`, `DM_DATA`)
Every `DM_DATA` body begins with a compact `ratchet_hdr` (covered by AEAD AAD):
- **Standard symmetric step (4 bytes):** `flags (1 B: bit 0 = HAS_DH_PUB=0)` || `dh_gen (1 B: current DH generation mod 256)` || `msg_step (2 B LE: message counter within dh_gen)`.
- **DH ratchet step (36 bytes, sent periodically e.g. every 32 messages or 24 h):** `flags (1 B: bit 0 = HAS_DH_PUB=1)` || `dh_gen (1 B)` || `msg_step (2 B LE)` || `new_ephemeral_x25519_pub (32 B)`.

For each message sent on a directional chain `ck`:
```text
mk  = HKDF-Expand(ck, "kestrel-v1-mk", 32)
ck' = HKDF-Expand(ck, "kestrel-v1-ck", 32)
```
The sender computes all ratchet/chain updates into candidate buffers and commits `ck := ck'` (and any DH step state) **atomically only after** frame sizing, header encoding, and `ChaCha20-Poly1305(mk, nonce, AAD, plaintext)` succeed, immediately zeroizing `mk`. On a DH ratchet step, `root_key` is mixed with `X25519(dh_priv, peer_dh_pub)` (with mandatory all-zero check) via `HKDF-Extract` to derive fresh `(root_key', ck_send')`, providing **Post-Compromise Security (PCS)**.

**Lossy-Link DH Repetition & Crossing-Step Reconciliation:**
- **Lost DH-carrying frame resilience:** After initiating a local DH ratchet step (`dh_gen > 0`), the sender MUST continue attaching its active `dh_pub` (`HAS_DH_PUB=1`, 36-byte `ratchet_hdr`, whenever the frame fits within `255` bytes) on subsequent outbound frames of that generation until the peer confirms receipt (either by sending a non-crossing DH ratchet step derived against `dh_pub`, or via an authenticated `ACK_RECEIPT` whose `(acked_epoch, acked_seq)` covers the first frame of that generation). Receivers MUST accept repeated `dh_pub` in the active `dh_gen_recv` idempotently after verifying constant-time equality with `peer_dh_pub`.
- **Simultaneous crossing DH steps:** A sender MUST NOT initiate a second local DH step while its previous local DH step is unacknowledged (`has_prev_dh == true`). While a local step is unacknowledged, the session retains `(prev_dh_priv, prev_root_key)`. If an incoming peer DH-carrying frame fails AEAD under `(dh_priv, root_key)`, the receiver retries against `(prev_dh_priv, prev_root_key)`. On Poly1305 success, both peers converge deterministically to the same reconciled root key using canonical initiator-first ordering (`RK_init` = initiator's step root, `RK_resp` = responder's step root):
  ```text
  prk_cross = HKDF-Extract(prev_root_key, RK_init || RK_resp)
  root_key  = HKDF-Expand(prk_cross, "kestrel-v1-dhcross", 32)
  ```
  and immediately zeroize `(prev_dh_priv, prev_root_key)`.

**Out-of-Order Tolerance (Bounded Static Storage):** Each active peer session stores up to `MAX_SKIPPED_KEYS = 16` skipped `(dh_gen, step, mk)` entries in a fixed static ring buffer, evicted after `SKIP_TTL = 15 min` or capacity (with `zeroize` on eviction). Receivers MUST reject packets requiring more than `MAX_SKIP_ADVANCE = 32` ratchet steps in a single jump (CPU-burn protection).

**Small-Order Ed25519 Key Rejection:** Every Ed25519 verification path (`verify_beacon`, `verify_link_probe`, Mode A `GROUP_DATA`, `OPEN` `frame_type = 0x6`, OTA manifest verification) MUST reject small-order public keys (all 8 points of order 1, 2, 4, or 8, including non-canonical encodings) before or via strict verification (`verify_strict`), preventing trivial `R = identity, S = 0` signature forgeries.

**DM session table and loss semantics (v1):**
- The session table holds `8` sessions on the compact profile, of which at most `6` may be unpinned. An unpinned session idle for `1 h` is reaped; pinned sessions are not.
- Sessions are RAM-only. A frame for a session the receiver no longer holds is dropped silently as `UnknownContext`; there is no reset frame on the wire. The sender treats the session as lost after `2` consecutive reliable DMs fail (`KA-09`).
- Ratchet edge rules follow the implementation as documented in `formal/README.md`: the `attempt == 1` pre-step crossing fallback for `has_prev_dh` (`P3`), the post-crossing re-arm delay (`P4`), the `KST-16` 16-send clearing window (`P7`), and `ack_key_*` not ratcheting (`MS-F1`).

### 3.4 Out-of-Band Key Verification (SAS — Zero Offline Brute-Force Surface)
Unlike hash-over-the-air verification protocols where a short numeric code can be brute-forced offline by an eavesdropper, Kestrel derives its **Short Authentication String (SAS)** directly from the authenticated Noise handshake hash `h`:
```text
sas_code = u32::from_le_bytes(sas_bytes) % 1_000_000   // 6-digit decimal (000000..999999)
```
Users compare `sas_code` visually/verbally (or scan a QR code containing `NodeId || ik_pub || sk_pub`). Because no hash of the SAS is ever transmitted over the air, passive or active attackers gain zero offline guessing advantage. Confirming the SAS promotes the peer into the `Pinned` partition.

---

## 4. Authenticated End-to-End Receipts (`frame_type = 0x4`, `ACK_RECEIPT`)

When a unicast frame has `imm_flags.want_ack == 1` (and is not itself an `ACK_RECEIPT`), the recipient MAY reply with `ACK_RECEIPT`:
- Encrypted with `ChaCha20-Poly1305(ack_key_dir, nonce, AAD, ack_plaintext)` using the peer's directional `ack_key_*` (derived during the Noise handshake).
- `ack_plaintext` (10 bytes; total frame length remains `26 + 10 + 16 = 52 B`):
  `acked_epoch (u16 LE)` || `acked_seq (u32 LE)` || `status_code (u8: 0=OK, 1=REJECTED_POLICY, 2=RATE_LIMITED)` || `hops_observed (u8)` || `sack_bitmap (u16 LE)`.
- **16-bit Selective Acknowledgment (`sack_bitmap`, bytes `8..10`):**
  - Bit `i` (`0..16`, mask `1 << i`) corresponds to `(acked_epoch, acked_seq - 1 - i)` (for `acked_seq > i + 1`; `seq == 0` is never claimed). A bit MUST NOT be set unless that `(acked_epoch, seq)` was cryptographically verified and committed in the recipient's per-peer replay window within the **same `acked_epoch`**; it MAY be `0` when that state is no longer tracked (for example, outside the 64-frame replay window or after an epoch advance).
  - Across an epoch change, `sack_bitmap` never asserts delivery of frames from any earlier or later epoch; if the recipient's replay window has already advanced past `acked_epoch` (e.g., when re-ACKing a cached duplicate from an earlier epoch), `sack_bitmap` MUST be `0`.
  - When `status_code != 0` (`REJECTED_POLICY` / `RATE_LIMITED`, not emitted by current implementations), `sack_bitmap` continues to report only previously committed same-epoch frames independent of the rejected primary frame and never implies acceptance of the primary frame.
  - Senders clear pending reliable DMs matching `(peer_id, acked_epoch, acked_seq)` and each set bit `(peer_id, acked_epoch, acked_seq - 1 - i)` in `ReliableDmQueue` (ignoring bits that do not match an outstanding reliable DM slot, e.g., non-DM frames or already-cleared DMs).
  - **Delivery-Only Semantics (No Extra Route Effects):** `sack_bitmap` ONLY clears pending reliable DM delivery state. Route confirmation (`record_success`), reverse-path `relay_id` learning, session activity refresh, and `unacked_failures` reset MUST execute **at most once per verified `ACK_RECEIPT` frame**, never once per SACKed DM.
- **Security Guarantee:** Only the genuine destination holding `ack_key_dir` can forge an `ACK_RECEIPT` or its `sack_bitmap`. Relays cannot spoof delivery receipts, and `want_ack` MUST be `0` on `ACK_RECEIPT` (preventing ACK-to-ACK loops). Because `ack_key_dir` is session-scoped, senders MUST enforce strictly monotonic `(epoch, seq)` across `ACK_RECEIPT` emissions (refusing any repeated or regressed pair) so `(ack_key_dir, nonce)` is never reused.

---

## 5. Authenticated Group Channels (`frame_type = 0x0`, `GROUP_DATA`)

Kestrel provides two explicit group security modes, configured per group via its 256-bit random `group_id`:

### 5.1 Mode A: Ed25519-Signed Sender Keys (Default — Mitigates Adversary A3)
- Every member $A$ generates a random 32-byte `sender_chain_key_A` and distributes `(group_id, sender_epoch, sender_chain_key_A, chain_seq[, next_epoch_root])` to authorized group members over their **authenticated forward-secret DM sessions** (`app_port = 3`, `SenderKeyDist` Deterministic CBOR map keys `0..4`, plus optional key `5: bstr(32)` `next_epoch_root`). Mode A groups enforce an explicit per-group member allowlist (`KA-33`).
- **One-Way Reboot Epoch Ratchet (`next_epoch_root`, `KA-10`, `KC-05`, `KC-59`):**
  To survive sender reboots without losing forward secrecy for earlier messages of the current boot:
  1. When a fresh chain `ck_0` is installed for epoch $E$, compute the **next** boot's root $R_{E+1} = \mathrm{HKDF\text{-}Expand}(R_E, \text{"kestrel-v1-grp-epoch-root"}, 32)$ where $R_E = \mathrm{HKDF\text{-}Expand}(\text{ck}_0, \text{"kestrel-v1-grp-epoch-init"}, 32)$, and store **only** $R_{E+1}$ (never $R_E$) in `SenderChain.epoch_root` and `SenderKeyDist` key `5`.
  2. When a sender advances by $\Delta \ge 1$ boot epochs ($E \to E + \Delta$), derive the new epoch's initial chain key from $R_{E+\Delta}$ via $\mathrm{HKDF\text{-}Expand}(R_{E+\Delta}, \text{"kestrel-v1-grp-epoch-chain"}, 32)$ (iterating `kestrel-v1-grp-epoch-root` $\Delta - 1$ times to reach $R_{E+\Delta}$) and advance stored `epoch_root` one further step to $R_{E+\Delta+1}$.
  3. Because `SenderKeyDist` key `5` and persisted `groups.bin` carry $R_{E+1}$ (strictly one-way past $R_E$), neither a mid-epoch late joiner nor an at-rest storage dump can derive earlier messages of the current boot, while receivers seamlessly advance across up to `MAX_EPOCH_RATCHET_JUMP = 512` silent sender reboots after verifying the sender's Ed25519 signature.
- For each `GROUP_DATA` packet:
  1. Derive `mk = HKDF-Expand(sender_chain_key_A, "kestrel-v1-grp-mk" || epoch || seq, 32)` and advance `sender_chain_key_A' = HKDF-Expand(sender_chain_key_A, "kestrel-v1-grp-ck", 32)`.
  2. Encrypt payload: `ct || tag(16) = ChaCha20-Poly1305(mk, nonce, AAD_grp, plaintext)`.
  3. Sign ciphertext + immutable header with $A$'s Ed25519 identity key: `sig(64) = Ed25519.Sign(ik_priv_A, "kestrel-v1-grp-sig" || frame[6..26] || group_id || ct || tag)`.
  4. Wire body: `ct || tag(16) || sig(64)`. (Overhead on LoRa: `26 + 16 + 64 = 106 B` -> **149 bytes** of encrypted CBOR payload.)
- **Receiver checks (order matters):** Verify explicit member allowlist (`KA-33`) and `sig` via `Ed25519::verify_strict` under $A$'s known `ik_pub` **first** before any forward chain/epoch lookahead (bounded to `MAX_SENDER_RATCHET_SKIP = 128` chain steps and `MAX_EPOCH_RATCHET_JUMP = 512` epoch steps post-signature, with 8 cached skipped keys for out-of-order delivery). No other member of the group can forge a message from $A$.
- **Member Revocation / Rotation:** Removing a member requires rotating `group_id` (or distributing a fresh `sender_chain_key` only to remaining members over their DMs).
  - **As built (v1):** revocation is **local-only**. The revoking node stores a tombstone for the removed member in `groups.bin` (v3, `revoked_group_members`), which blocks sender-key injection and recovery from that member; it then rotates and redistributes its own sender key. Peers that have not rotated keep encrypting with their old keys until they rotate too. Re-adding the member clears the tombstone (`KC-100`). If the tombstone table is full (`TableFull`), no tombstone is stored but the rotation still happens.
  - **Automatic `SenderKeyDist` (`KA-02`, `KC-103`):** a node distributes its sender keys automatically when a DM session is established: the initiator on receiving Msg2, the responder after Msg2 or the first `DM_DATA`. It never does so on an Open rescue session. Reciprocation follows `KC-103` (`60 s`).
- **Mode A Sender Key Recovery (`SenderKeyReq`, `app_port = 3`, DM-only):**
  When a receiver loses or falls out of sync with an allow-listed member's Mode A chain (for example after a receiver power cycle inside an SKD persistence throttle window or `> 128` missed frames), it MAY request the sender's current `SenderKeyDist` using a compact 2-entry Deterministic CBOR map (`0xA2`, 38 bytes exact):
  ```text
  {
    0: 3,             // app_port = APP_PORT_SENDER_KEY_DIST (DM-only)
    1: bstr(32),      // group_id
  }
  ```
  `SenderKeyReq` is distinguished on the wire from `SenderKeyDist` by map length (`0xA2` vs `0xA5`/`0xA6`), MUST be transmitted strictly inside an authenticated forward-secret `DM_DATA` frame with `want_ack = 0`, and MUST be rejected on `GROUP_DATA`.
  - **Strict anti-replay trigger:** A receiver MUST NOT schedule recovery unless the triggering `GROUP_DATA` frame (1) passes `Ed25519::verify_strict` under an allow-listed, non-revoked member's key, (2) fails decryption with `MissingSenderChain` or `SkipLimitExceeded`, (3) has `hdr.epoch >= installed_sender_epoch` (if a chain is installed), and (4) carries `(hdr.epoch, hdr.seq)` **strictly above** the peer's committed replay-window high-watermark `(max_epoch, max_seq)`. Replaying older missed frames at or behind the replay window MUST NEVER trigger recovery.
  - **Negative feedback, hourly re-arm, dead-DM fallback, and jitter:**
    - *Definitions:* An **attempt** is an actually-transmitted (duty-cycle-permitted) recovery message (`SenderKeyReq` or recovery `Noise_IK` Msg1); a request skipped due to local duty-cycle exhaustion MUST NOT advance the attempt counter. An **unanswered** request is a `SenderKeyReq` transmitted on an existing DM session for which neither `SenderKeyInstalled`/`SenderKeyUnchanged`, an authenticated `DM_DATA`, nor a verified `ACK_RECEIPT` from that peer has since arrived.
    - *Jitter & pacing:* Requesters MUST apply CSPRNG transmission jitter (`400..2800 ms` on initial recovery requests; `>= 1500 ms` global pacing across peers) and responders MUST jitter replies (`400..1400 ms` on `SenderKeyReq` replies; `800..2000 ms` on `SenderKeyInstalled` reciprocation).
    - *Backoff, recovery duty counters, & re-arm:* Per-`(group_id, peer_id)` exponential backoff MUST start strictly above the responder's `60 s` initial per-pair reply cooldown (`75 s -> 150 s -> 300 s -> 600 s`) so a single lost reply never collides with the responder cooldown (typical dead-session recovery heals around `~280 s` and re-added members on the 4th pass). Background recovery traffic MUST be metered in dedicated rolling 60-minute airtime counters: responder `SenderKeyReq` replies (including their reliable retries) are capped at `<= 35%` of the hourly duty budget, `<= 50%` total recovery, and `<= 75%` overall, while total recovery (own requests, recovery handshakes, and replies) is capped at `<= 50%` of the hourly duty budget and `<= 90%` overall — guaranteeing `>= 15%` own-recovery headroom up to the `90%` recovery ceiling against `TxClass::Relay` (`70%`) plus `TxClass::RecoveryReply` (`35%`/`75%`), and `>= 10%` headroom above background traffic for `TxClass::Local` (`100%` ceiling; note that `TxClass::Local` covers owner messages, DM ACKs, and KC-103 reciprocations, so heavy local traffic can still consume the upper `10–25%`). After `5` failed attempts, the pair enters a stopped/trickle state (surfaced in operator `status`) that re-arms at `3600 s` and backs off exponentially up to `86400 s` (1 day) for persistently unanswered pairs (`ever_synced`: `1 h -> 1 h -> 2 h -> 4 h -> 8 h -> 24 h`; never-synced: `1 h -> 2 h -> 4 h -> 8 h -> 16 h -> 24 h`), pulling a stopped re-arm back in to `now + 65 s` at most once per escalating stop period (`last_pull_s`, without resetting `stop_rearms`) strictly on authenticated unicast (`DM_DATA` or verified `ACK_RECEIPT`) from that peer — never on `GROUP_DATA`.
    - *Anti-reset & minimum spacing:* Only installing a genuinely new key (`SenderKeyInstalled`) or an explicit owner command (`group_add`, `rekey`, `skd`, `re_pair`) resets the `attempts` counter. `SenderKeyUnchanged` and `GroupDelivered` (strictly above the triggering `(epoch, seq)` watermark) clear pending recovery items and the unanswered-request streak (proving the DM session / current key is live) **without** resetting `attempts` or pulling stopped re-arms, so a hostile member replying with an unchanged key or interleaving genuine frames still escalates cleanly to stop.
    - *Non-destructive dead-DM fallback & handshake isolation:* After `2` unanswered `SenderKeyReq`s on an existing DM session, the requester initiates a fresh recovery `Noise_IK` handshake (`is_recovery = true`, which MUST NOT evict recently-active owner chats even when the target is pinned) in a **dedicated recovery pending-handshake slot** (independent of owner-initiated `pending_hs` for *different* peers, with `pending_hs` carrying a bounded `120 s` expiry so an unanswered owner handshake to an absent contact can never stall group recovery; for the *same* peer, a fresh `< 25 s` in-flight handshake is reused without burning a recovery attempt or promoted instead of launching a second parallel Msg1). The existing DM session is kept intact until `Msg2` authenticates and replaces it atomically, and the post-handshake `SenderKeyReq` is sent only after `Msg2` succeeds.
  - **Responder authorization and rate limiting:** Responders MUST verify that `src_id` is currently allow-listed and not revoked for the exact `group_id` named in key `1` (dropping unauthorized or unknown-group requests with zero reply), send recovery `SenderKeyDist` replies reliably (`want_ack = true`) while silently dropping expired reply slots without triggering responder-side KC-04 teardown, and downgrade replies to single-shot (`want_ack = false`) while a reliable DM to that peer is already in flight (`has_pending_reliable_dm_for`) or after a reliable reply exhausts unACKed (`unacked_reply = true`, stored per-peer across groups — expiring automatically after `30 min`, and cleared on a verified `ACK_RECEIPT`, on non-SKD authenticated `DM_DATA`, on completing a fresh authenticated responder-side Noise `DM_HS_MSG1` handshake with that peer so honest lossy links recover without remaining permanently downgraded, or on own key rotation of an allow-listed group the peer belongs to; retries or CAD-deferred copies refused by the responder's own reply airtime gates at either retry-poll or TX time cancel only the matching in-flight reliable recovery-reply slot quietly without marking `unacked_reply`). All replies and retries MUST be metered under both the global 60-minute `<= 35%` reply / `<= 75%` overall airtime sub-counter AND a single per-peer whole-second sliding `3600 s` reply ledger keyed on the full 8-byte `peer_id` (`1/3` of the `35%` reply sub-cap = `4,200 ms` on EU 1%, treating events as live while `now_s - ts_s <= 3600` so sub-second rounding never under-counts; reliable replies are admitted while `spent <= cap`, allowing at most one final in-flight copy to cross `cap` by `< 1` frame — `<= 4,265 ms` / 5 copies on EU 1% — so honest two-group and post-outage recovery complete promptly while bounding any single insider across groups, whereas single-shot replies require `spent + air <= cap`; multiple colluding insiders remain bounded collectively by the global `35%` reply sub-cap), alongside per-`(group_id, src_id)` exponential reply backoff (`60 s -> 120 s -> 240 s -> 480 s -> 900 s`, reset on own key rotation including admin `RotateKeys` or `30 min` quiet) with CSPRNG delay jitter (`400..1400 ms`).
  - **Backwards compatibility (no separate capability negotiation):** Nodes predating `SenderKeyReq` do not recognize the 2-entry `0xA2` CBOR map on `app_port = 3` and therefore neither reply nor crash (legacy UIs may display the unparsed DM line); the requester's bounded backoff (`75 s -> 150 s -> 300 s -> 600 s -> 3600 s`) ensures low-duty graceful degradation in mixed fleets.

### 5.2 Mode B: Symmetric Group Key (Explicit Opt-In for Trusted Closed Teams Only)
- For bandwidth-critical sensor/telemetry groups where every member is mutually trusted (no A3 intra-group threat) and full 213-byte LoRa payloads are required:
  - Per-sender key derived as `k_sender = HKDF-Expand(group_secret, "kestrel-v1-symgrp" || group_id || src_id, 32)` (preventing cross-sender nonce collisions even under a shared group secret).
  - **Hard Guard:** `group_secret` MUST be a high-entropy 256-bit key (no 1-byte or well-known default PSKs exist in Kestrel). Mode B groups MUST NEVER accept `Admin` (`app_port = 4`) or `SenderKeyDist` (`app_port = 3`), and UI/API layers MUST mark Mode B messages as `group_authenticated_only` (not individually signed).
  - **Nonce Monotonicity & Replay Window:** Because Mode B derives a static per-sender key `k_sender`, `GroupChannel` MUST enforce strictly monotonic `(epoch, seq)` on transmission (refusing repeats/regressions; nodes MUST persist and increment `epoch` in flash across reboots before resetting `seq`), and MUST maintain a per-sender sliding replay window (at least 64 sequences per epoch) rejecting replayed or old-epoch frames before delivery.

---

## 6. Open / SOS Class Cryptography (`frame_type = 0x6`, `RFC-0001 SG-9`)

### 6.1 Unlinkable Open Identity Derivation (`kestrel-v1-open-*`)
To keep Open/SOS traffic cryptographically unlinkable to a node's private `NodeId` without adding a separate 64-byte root secret, the open identity for generation `gen: u32` (persisted as a 4-byte LE counter alongside `identity.bin` and included in `.ksrb` recovery backups so both identities restore atomically or neither) is derived via HKDF-BLAKE2s from the persisted identity seeds `(ed_seed, x_seed)`:
```text
open_ikm       = HKDF-Extract(salt = "kestrel-v1-open-ikm", ikm = ed_seed || x_seed)
open_ed_seed   = HKDF-Expand(open_ikm, "kestrel-v1-open-id" || gen_u32_le, 32)
open_x_seed    = HKDF-Expand(open_ikm, "kestrel-v1-open-dh" || gen_u32_le, 32)
open_ik        = Ed25519::from_seed(open_ed_seed)
open_pub       = open_ik.public_key()
open_x25519    = X25519::public_key(open_x_seed)   // MUST reject low-order points
open_src_id    = BLAKE2s-256("kestrel-v1-open-nodeid" || open_pub)[0..8]
```
- Distinct Ed25519 (`open_ik`) and X25519 (`open_x25519`) keys preserve §1 Invariant 1 (zero key reuse).
- If `open_src_id` equals `0x00*8` or `0xFF*8` or `open_x25519` is low-order, that generation `gen` is skipped (`gen + 1`).
- The open identity maintains its own persisted monotonic `(open_epoch, open_seq)` counters completely separate from the node's private `(epoch, seq)` counters so counter values cannot correlate the two identities.
- **Lazy per-boot `open_epoch` (`NEW-E1`; PR #50, #51):** `open_epoch` is bumped and persisted lazily, before the first Open/SOS transmission of a boot, never on an idle boot, so `open_epoch` adds no flash write on an idle boot and does not move in lockstep with the node epoch. An immediate boot-time write happens only to auto-resume an active incident or to recover a corrupt `open_sos.bin`.
- **Wrap and corruption:** when `open_epoch` would pass `u16::MAX`, the node advances `open_id_gen` within the same half of the generation space and resets `open_epoch = 1`. If `open_sos.bin` is corrupt, the node draws a fresh random `open_id_gen` from the disjoint corrupt-recovery space rather than reuse epoch `1` on any previously used key. A signed link from the new open key to the prior one is deferred past v1.
- **Rotation:** strictly a deliberate user action (never timer-driven), applies to new sends only, and MUST be blocked while a `DISTRESS` incident is active and for `72 h` thereafter unless the user explicitly resolves the incident. The prior generation stays valid for receive, dedup, and any open post-SOS DM window until those close. Factory reset destroys both identities together.

### 6.2 Key-Ground Open Proof-of-Work (Zero Wire Bytes, Option A)
Open identities carry device-class churn resistance and pre-verify filtering with **zero wire overhead**:
```text
pow_digest = BLAKE2s-256("kestrel-v1-open-pow" || open_pub)
pow_bits   = count_leading_zero_bits(pow_digest)   // 0..=256 (MSB-first)
```
- At first boot (or user rotation), a low-priority checkpointed background task steps `gen` (persisting the last tried `gen` so brownouts never restart from `0`) until `pow_bits >= target_bits` (calibrated to ~60 s mean mint time on the weakest supported board — `D ≈ 13–14` on nRF52840 / T-Echo, pinned by on-hardware benchmark). Background minting MUST pause during active `DISTRESS` and MUST NEVER switch `open_pub` mid-incident.
- **Class Floors (checked in `~45 µs` before `Ed25519::verify_strict`):**
  - `DISTRESS` family (`(kind & 0x80) != 0`): **floor = `0` bits** (no SOS ever waits on minting; relays rank higher-work frames first within the same saturation tier).
  - `TEXT`, `URGENT`, and `INTERROGATE`: **floor = `OPEN_TEXT_POW_MIN_BITS`** (`12` bits default, tuned 2 bits below the `~60 s` target).

### 6.3 Open Frame Signature & Verification Order
Every `OPEN` frame signs the exact immutable header slice plus body bytes preceding the 64-byte signature:
```text
sig_msg = "kestrel-v1-open-sig" || frame[6..26] || frame[26..frame.len()-64]
sig(64) = Ed25519.Sign(open_ik, sig_msg)
```
Receivers MUST validate in strict order before mutating any state:
1. Header gate (`RFC-0002 §2.3–§2.4`) + body structural bounds + UTF-8 check + `ext_len` skip + optional `open_x25519` low-order check.
2. Cheap `src_id` binding check: `BLAKE2s-256("kestrel-v1-open-nodeid" || open_pub)[0..8] == hdr.src_id`.
3. Class PoW floor check (`pow_bits >= 0` for DISTRESS family; `>= OPEN_TEXT_POW_MIN_BITS` for non-urgent classes).
4. Read-only `RelaySeenRing` check, verify-rate class bucket, and read-only open dedup check (`distress_dedup` vs `text_dedup`).
5. `Ed25519::verify_strict(open_pub, sig_msg, sig)` (rejecting small-order keys).
6. **Only after step 5 succeeds:** commit open dedup + `RelaySeenRing` + per-origin quota, then deliver/relay.

### 6.4 Opportunistic DH Key Carriage & Post-SOS `open_x25519` Rescue Handshake
- In `DISTRESS` (`0x81`) frames, `open_x25519` (`FLAG_HAS_DH_KEY = 1`) rides inline whenever mandatory fields + text fit within `LORA_MAX_FRAME_LEN = 255 B`. If text requires the room, the sender emits the `DISTRESS` text frame first and follows after `150–300 ms` + CAD with a bound `DISTRESS_KEY` (`kind = 0x82`, same `incident_id`, signed by `open_ik`). At battery-critical / last-gasp, **and for all `DISTRESS_TEST` (`0x84`) drills**, a single frame is sent (drills never emit a standalone `DISTRESS_KEY` companion).
- **Dedicated `open_x25519` Rescue Handshake (Zero Prior Keystore Requirement):** While a real `DISTRESS` incident is active and for a bounded window **anchored to the most recent `DISTRESS` TX** (`PostSosDmWindow`: `K = 2` pending slots, `10 s` per-id retry spacing, `120 s` pending TTL, `300 s` cooldown, `30 min` anchored horizon), any SAR responder who has heard **only** the victim's `DISTRESS` / `DISTRESS_KEY` beacon MAY initiate a `Noise_IK_25519_ChaChaPoly_BLAKE2s` handshake addressed to the victim's unlinkable open identity (`dst_tag = victim_open_src_id[0..4]`) without being present in the victim's keystore beforehand:
  - **Prologue (`72 B`, domain-separated from `"kestrel-v1-dm-hs"`):**
    ```text
    prologue = "kestrel-v1-sos-h" || initiator_node_id(8) || victim_open_src_id(8)
               || incident_id(8) || victim_open_ed_pub(32)
    pre-msg  = mix_hash(victim_open_x25519(32))
    ```
    where `victim_open_src_id` is the victim's 8-byte open source identifier (`BLAKE2s-256("kestrel-v1-open-nodeid" || victim_open_ed_pub)[0..8]`) and `incident_id` is the active 8-byte incident identifier from the `DISTRESS` frame. Binding both `victim_open_src_id` and `incident_id` prevents cross-victim replay AND prevents replaying a captured Msg1 against the same victim's subsequent incident even before the 72-hour open-identity rotation.
  - **Self-Certified Msg1 Wire Layout (`219 B` total; `26 B` header + `1 B` stage `0x01` + `192 B` Noise body):**
    The initiator binds `frame[6..26]` into the handshake hash (`write_msg1_bound`) and encrypts a `96 B` self-certification payload inside Msg1 (`112 B` AEAD ciphertext):
    ```text
    bind_msg = "kestrel-v1-sos-bind" || initiator_x_pub(32) || victim_open_src_id(8) || incident_id(8)
    payload  = initiator_ed_pub(32) || Ed25519.Sign(initiator_ed_priv, bind_msg)(64)
    ```
    The victim decrypts Msg1 transactionally using `open_identity.open_x_priv()`, rejects low-order `re` and `initiator_x_pub`, verifies `derive_node_id(initiator_ed_pub) == hdr.src_id`, and verifies `Ed25519.VerifyStrict(initiator_ed_pub, bind_msg, bind_sig)` **strictly before** touching `PostSosDmWindow` or `KeyStore`. Any failure leaves window slots, cooldowns, and per-id state untouched.
  - **Msg2 & Isolated Session (`75 B` total; `26 B` header + `1 B` stage `0x02` + `48 B` Noise body):**
    The victim replies with `src_id = victim_open_src_id`, `dst_tag = initiator_node_id[0..4]`, `epoch = open_epoch`, and `seq` allocated from an isolated monotonic open-rescue sequence counter (`KestrelNode::alloc_open_rescue_seq()`, decoupled from private `next_seq` and shared across rescue `Msg2`, `DM_DATA`, `ACK_RECEIPT`, and re-ACK), and installs the resulting `DmSession` with `is_open_rescue = true` and `local_node_id = victim_open_src_id`. Rescue sessions are strictly isolated from private node-identity sessions (never processing group `SenderKeyDist`/`SenderKeyReq`, admin CBOR, or gateway envelopes), protect the responder's `Observed` keystore entry against LRU eviction while the window is open, are marked unverified/amber (`SOS?`) until out-of-band SAS confirmation, and never create a `Pinned` entry automatically.
  - **Pre-Auth vs. Post-Auth Rate Limiting & Measured Costs:**
    - *Rate limiting:* Msg1 carries no PoW floor. Pre-AEAD, the rescue path enforces ONLY the global unknown-handshake ceiling (`2/s`), **never** keying a per-source bucket on unauthenticated wire `src_id` (so a spoofer cannot spend an honest SAR's `10 s` bucket pre-auth). Per-id `10 s` spacing, `K = 2` slots, `120 s` TTL, and `300 s` cooldown apply strictly post-AEAD + post-binding verification. Fresh-key Sybils defeat per-id cooldowns by construction and are bounded by `K = 2`, the `120 s` TTL, and the global unknown cap.
    - *Airtime cost:* the `219 B` rescue Msg1, sent on the incident's rendezvous preset for its region (`RFC-0004 §4.3`), takes **`1,119 ms`** on EU868 (vs. `689 ms` for the standard `123 B` Msg1) and **`280 ms`** on US915, as computed from frame length by `lora_airtime_ms`; paid by the responder and observed by the victim's receiver/CAD.
    - *CPU cost:* Under the `2/s` global unknown ceiling, worst-case pre-per-id CPU work is `2 × (2 X25519 + 1 Ed25519 verify)` per second against fresh keys (on-hardware nRF52840 timing benchmark tracked as follow-up).
