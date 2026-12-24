# RFC-0004: Link Layer, Authenticated Routing, Anti-Replay & Congestion Control

- **Status:** Draft v0.1
- **License:** `Apache-2.0 OR MIT` / `CC-BY-4.0`
- **Normative References:** Semtech AN1200.13, ETSI EN 300 220, FCC Part 15.247

---

## 1. Isolated Deduplication & Persistent Anti-Replay Architecture

A central design requirement of Kestrel (`RFC-0001 SG-6 / SG-7`) is that **unauthenticated packets MUST NEVER poison or evict authenticated state**. Every node therefore maintains **three strictly isolated tables** (all fixed-size, zero-heap):

| Table | Keyed On | Updated When | Capacity (Min) | Persistence | Purpose |
|---|---|---|---:|---|---|
| **1. `AuthReplayTable`** | `src_id (8 B)` -> `(max_epoch, max_seq, u64 bitmap)` | **ONLY after AEAD / Ed25519 verification succeeds** | 16–128 peers (profile-dependent) | **Persisted** (stride-based watermarks, debounced) | Cryptographic anti-replay across cache pressure and reboots. |
| **2. `RelaySeenRing`** | `BLAKE2s-256(frame[6..])[0..12]` | After strict header validation (`RFC-0002 §2.3`) and opaque limiter check | 128–256 entries (TTL 10 min) | RAM only | Prevents relay loops and duplicate rebroadcasts without trusting unverified headers. |
| **3. `OutboundEchoRing`** | `(our_epoch, our_seq)` + `frame_hash[0..8]` | Only when this node originates a TX | 32 entries (TTL 10 min) | RAM only | Detects overheard echoes of our own frames; immune to RX floods. |

### 1.1 `AuthReplayTable` Sliding-Window Rules (RFC 6479 Style)
For each peer `src_id`, track `(max_epoch: u16, max_seq: u32, window: u64)` where bit `0` represents `max_seq` and bit `k` (`1..63`) represents `max_seq - k`:
1. If `frame.epoch < max_epoch` -> **DROP (Replay)**.
2. If `frame.epoch > max_epoch`:
   - Check authenticity **first** (never advance state on invalid MAC/sig!).
   - Once verified: set `max_epoch = frame.epoch`, `max_seq = frame.seq`, `window = 1`.
3. If `frame.epoch == max_epoch`:
   - If `frame.seq > max_seq`: verify auth first, then shift `window` left by `delta = frame.seq - max_seq` (zeroing if `delta >= 64`), set bit `0`, and update `max_seq = frame.seq`.
   - If `frame.seq <= max_seq`: compute `diff = max_seq - frame.seq`. If `diff >= 64` or `((window >> diff) & 1) == 1` -> **DROP (Replay)** *before* application delivery. Otherwise verify auth and set bit `diff`.

### 1.2 Why `RelaySeenRing` Hashes the Entire Immutable Frame (`frame[6..]`)
Keying relay deduplication solely on `(src_id, seq)` or a short body prefix lets an unauthenticated attacker inject a fake `hop_limit = 0` frame or a tail-corrupted copy with a matching prefix to suppress a genuine frame. Keying `RelaySeenRing` on a **12-byte digest of the full immutable frame `frame[6..]`** (`BLAKE2s-256(frame[6..])[0..12]`) ensures:
- A forged or tail-mangled frame produces a completely different digest and **cannot suppress** the genuine encrypted frame.
- Two copies of the *exact same* encrypted frame with different mutable `hop_limit`/`relay_id`/`next_hop` values produce the **same digest** and are cleanly deduplicated.
- **Upgraded-Hop Handling:** Each `RelaySeenRing` entry records `(digest, best_hop_limit, relayed: bool, fallback_relayed: bool, retry_relays: u8, last_relay_ms)`. If a copy arrives with `hop_limit > best_hop_limit` (and `hop_limit <= hop_start`), the node updates `best_hop_limit` and permits an upgraded relay (`relayed = true`), defeating keyless low-`hop_limit` ciphertext-eclipse attacks (`KA-37`).
- **Reliable-DM Retransmission & Fallback-Flood Allowance:** Because reliable DM retries carry the same immutable ciphertext (`frame[6..]`), relays MUST permit:
  1. **Fallback-Flood Transition:** Exactly **one** additional forward per digest when `transit_flags & FALLBACK_FLOOD != 0` and `fallback_relayed == false` (with `hop_limit > 0`).
  2. **Timed `want_ack` Retry:** At most **2** additional forwards per digest for `DM_DATA` frames with `want_ack == 1` and `hop_limit >= best_hop_limit` arriving at least `RETRY_RELAY_COOLDOWN = 1500 ms` after `last_relay_ms` (preventing downstream neighbor rebroadcast echoes with lower `hop_limit` from being re-relayed, `KC-07`).

### 1.3 Isolated Open/SOS Deduplication (`distress_dedup` & `text_dedup`)
To satisfy `RFC-0001 SG-9`, `OPEN` (`frame_type = 0x6`) frames NEVER enter `AuthReplayTable`, `KeyStore`, `NeighborTable`, or `NextHopTable`:
- Nodes maintain two separate RAM-only open deduplication tables keyed on `(open_pub, epoch, seq)`: `distress_dedup` (protected from `TEXT` floods) and `text_dedup`.
- Both `RelaySeenRing` and open dedup MUST be checked **read-only** before `Ed25519::verify_strict` and **committed strictly after** signature verification succeeds, preventing forged copies from pre-poisoning dedup for a real SOS (`KA-37` pattern).
- Relays MUST NEVER forward an unverified `OPEN` frame. Verify CPU budget is split into dedicated per-class limiters (`2 verifies/s` reserved for `DISTRESS` fair-queued round-robin per `open_pub`; `2 verifies/s` for `TEXT`/`URGENT`/`INTERROGATE`; global `OPEN` cap).

---

## 2. Routing Architecture: Managed Flooding + Authenticated Next-Hop

### 2.1 Node Roles
- `LEAF` (no relaying; minimal airtime and battery).
- `CLIENT` (standard SNR-weighted managed flood + directed next-hop relay; cancels pending relay on overheard duplicate).
- `ROUTER_BACKBONE` (elevated site; early contention window; does not cancel on client duplicates; strictly rate-limited opaque relay).
- `ROUTER_FILL` (late contention window strictly after worst-case `CLIENT` window; fills dead zones only when no client relayed).

### 2.2 Opaque (Blind) Relay Admission & Rate Limiting
Relays MUST forward valid frames for groups/DMs they cannot decrypt (end-to-end confidentiality), subject to **mandatory abuse controls**:
1. Frame MUST pass all strict header invariants in `RFC-0002 §2.3` (`hop_limit > 0`, `hop_limit <= hop_start`, valid version/type, non-zero `epoch`/`seq`, valid `src_id`).
2. `frame_type == LINK_CONTROL` is **NEVER** relayed.
3. If `next_hop != 0x0000` and `next_hop != our_handle`:
   - Unless `transit_flags & FALLBACK_FLOOD != 0`, do **NOT** immediately flood; optionally hold in a low-priority late fallback slot only if configured as `ROUTER_FILL`.
4. **Per-Source & Global Opaque Rate Limiters:** Every relay enforces a fixed-size rolling-window opaque rate limiter (e.g., max 4 opaque frames / 10s per `src_id`, max 20 opaque frames / 10s global) *inside* the relay admission path — never bypassed for `hop_limit == hop_start` or any role. Dedup suppression is checked read-only first (so duplicate copies do not consume limiter quota), and the limiter is checked *before* inserting a new digest into `RelaySeenRing`. Note: because opaque relays cannot verify encrypted frames' MACs, this per-source quota is intentionally a **best-effort DoS bound** (`KA-37`): an attacker forging 4 mangled copies with a victim's `src_id` can temporarily consume the victim's 10-second opaque quota until the window rolls over, bounded in duration to 10 s while protecting relay airtime against unbounded floods.
5. **Relaying Mutation & Multi-Hop Directed `next_hop` Rewrite:** When relaying, the node decrements `hop_limit` by `1`, writes `our_handle` (`u16 LE`, non-zero) into `relay_id`, and leaves `frame[6..]` byte-for-byte untouched.
   - If `(transit_flags & FALLBACK_FLOOD) != 0`, the relay MUST set `next_hop = 0x0000`.
   - Else if `next_hop == our_handle`, the relay MUST rewrite `next_hop` to a fresh non-looping entry from its own `NextHopTable` matching `dst_tag` (excluding `our_handle` and the inbound `relay_id`), or clear `next_hop = 0x0000` (controlled flood from this hop onward) if no route is cached. Leaving `next_hop == our_handle` is forbidden because the next intermediate relay would reject the frame.

### 2.3 Verified 1-Hop Neighbor Table & Authenticated Next-Hop Learning (Zero Route Poisoning)
Unlike unauthenticated routing schemes, Kestrel nodes maintain a fixed-capacity, zero-heap **LoRa-only** `NeighborTable` (`MAX_NEIGHBORS = 128`, 24 B `align 4` per entry) paired with a departed-neighbor `WatermarkStore` (`MAX_WATERMARK_TOMBSTONES = 128`, 16 B `align 4` per entry).

**1-Hop Neighbor Admission, Tiers, Transport & Role Rules:**
- **LoRa-Only Transport (`A1`):** Only cryptographically verified **LoRa** frames with immutable signed `hop_start == 0` may touch `NeighborTable`: 0-hop `BEACON_IDENTITY` frames (`hop_start == 0 && hop_limit == 0`) may admit, refresh, or graduate entries, whereas 1-hop `LINK_CONTROL` probes may admit or refresh freshness and role only and MUST NOT graduate entries (`A5`). BLE/bridge frames and multi-hop frames with rewritten mutable `hop_limit` MUST NEVER enter `NeighborTable` (`KA-36`). Gateways MUST also enforce `hdr.hop_limit > 0` on `LORA_TO_BLE` forwarding (matching `BLE_RELAY`) so hop-0 LoRa beacons do not leak onto BLE peers.
- **BLE-First Sibling Confirmation (`A2`):** If a hop-0 beacon arrives over BLE first (advancing `AuthReplayTable`) and the identical `(src_id, epoch, seq)` copy subsequently arrives over LoRa, the node consumes the one-shot `awaiting_lora_confirm` flag BEFORE Ed25519 verification (so forged header copies cannot buy repeated verifications), verifies once to confirm LoRa freshness without touching `KeyStore` or relaying, and rejects any further copies of the same `(epoch, seq)` with zero Ed25519 verifications.
- **Two-Tier Graduation, Protected Split & Retain-45 / Count-30 Freshness (`E1`, `E3`, `A5`):**
  - New 1-hop LoRa identities enter as **Probationary** and graduate to **Established** only upon a second strictly-newer `(epoch, seq)` hop-0 LoRa `BEACON_IDENTITY` arriving at least `570 s` (`NEIGHBOR_GRADUATION_MIN_GAP_S`) after `first_seen_s`. `LINK_CONTROL` probes refresh freshness and role only and MUST NOT advance `hop0_count` or graduate entries toward `N`.
  - **Protected Split (`E1`):** Unprotected peers MUST be **Established** (and LoRa-fresh within `30 min`) to satisfy KA-36 route learning or ACK next-hop stamping. A live **Protected** peer (pinned key, active DM session, or allow-listed group member, always evaluated via live predicate rather than a sticky flag) MAY satisfy KA-36 on its first verified hop-0 LoRa beacon, while still counting toward density `N` only after graduation. During boot warm-up (`< 45 min`, `NEIGHBOR_WARMUP_MS`), `lora_neighbor_count` MUST report unknown (`None`).
  - **Retain-45 / Count-30 Freshness Split (`E3`):** Slot retention, eviction expiry, and KA-36 collision-denominator freshness use a `45 min` window (`NEIGHBOR_FRESH_MS`, surviving a single dropped hop-0 beacon in the worst phase of the `0, 0, 3` cadence), while both density counting (`N`) and KA-36 positive relay matching use the tighter `30 min` window (`NEIGHBOR_ROUTE_TTL_MS == ROUTE_TTL_MS`).
- **Eviction & Keyed Reservoir Sampling (`E2`):** When full, `NeighborTable` evicts strictly in order: (1) expired entries (`>= 45 min`), (2) **unprotected** probationary entries via **keyed reservoir sampling** (full 32-byte `BLAKE2s(reservoir_key || (first_seen_s / 600)_le32 || node_id)` keyed by an ephemeral per-boot HKDF-derived `reservoir_key` and hashed on `first_seen_s`, so ranks stay fixed across period rollovers and neither oldest-first nor ground identities can lock out honest newcomers; protected probationary entries are exempt from reservoir eviction), and (3) only for **protected** peers, the oldest unprotected established entry.
- **Per-Entry Watermarks, Tombstoned Re-Entry & Tenure-Evicted Tombstones (`A2`, `A3`, `A4`):** Each `NeighborEntry` carries its own `(last_epoch, last_seq)` watermark so ANY resident hop-0 LoRa neighbor (probationary, established, or lapsed) with a strictly newer watermark refreshes its table slot BEFORE and independently of KA-25, `KeyStore`, and `AuthReplayTable` capacity churn with zero KA-25 charge (never bypassing `KeyConflict` / `DuplicatePublicKey` / `StaleBeacon`). Liveness (`is_live_established`, `< 45 min`) is snapshotted **before** the A4 refresh so KA-25 exemption for `KeyStore` re-entry and the new-beacon relay cap remains strictly limited to already-live established (`< 45 min`) entries, protected peers, and departed established 1-hop LoRa neighbors returning with a strictly newer watermark than their `WatermarkStore` tombstone (`A4` re-entry; a lapsed established resident's first beacon after a gap still refreshes its table slot even if KA-25 drops `KeyStore` re-entry, making the subsequent beacon live — no additional leverage over maintaining liveness every 44 min). Tombstones are retained across `A4` re-entry (so a once-established identity keeps `A4` re-entry for as long as its tombstone survives) and are monotonically ratcheted on BOTH `A4` re-entry AND every subsequent verified hop-0 LoRa refresh of that identity so replays of recorded beacons after probationary eviction cannot bypass KA-25. KA-25 quota is charged at brand-new admission regardless of `KeyStore`/`AuthReplayTable` capacity. Sightings increment `hop0_count` (for graduation and tenure alike) ONLY when at least `570 s` have elapsed since the previous counted sighting so rapid beaconing cannot buy inflated tenure with airtime (note: because an honest node on the `0, 0, 3` cadence averages ~`945 s` between hop-0 beacons, an attacker pacing at `571 s` can accrue tenure at up to `~1.65×` the honest rate while remaining strictly bounded by real wall-clock presence). When an established entry is evicted, its exact `node_id`, `(last_epoch, last_seq)`, and spaced presence tenure (`tenure_min = min(65535, hop0_count * 10)`) are recorded in `WatermarkStore<128>`; when `WatermarkStore` is full, incoming departures with `tenure_min` strictly lower than every resident are dropped, and otherwise the oldest-inserted lowest-tenure entry is evicted. Note (`A3-2`): only hop-0 beacons consult `WatermarkStore`; non-hop-0 replays after `KeyStore`/`AuthReplayTable` turnover remain bounded by `AuthReplayTable`.
- **Keyed-Phase Sub-Windowed & Paced KA-25 Admission (`A7`):** Brand-new unprotected peer admissions (`KA-25`, 8/10 s) are gated by an integer-millisecond keyed sub-window token bucket + keyed probabilistic pacer (`Ka25Gate`, `<= 96 B` in internal SRAM, never PSRAM, zeroized on drop) keyed by a per-boot 32-byte hardware TRNG secret mixed with an identity-derived per-epoch key (falling back to the secret identity-derived per-epoch key when `new`/`new_clamped` is called without a hardware TRNG secret) with distinct domain labels for phase (`b"kestrel-v1-ka25-phase"`) and pacing (`b"kestrel-v1-ka25-pacing"`):
  - Each 10,000 ms window `w = now_ms / 10_000` derives a secret phase `phi_w ∈ [0, 1250)` ms and releases 8 slots at `w*10_000 + phi_w + 1_250*k` (`k = 0..8`, no wrap; `[0, phi_w)` belongs to window `w - 1`'s final sub-window).
  - Unspent slots carry across sub-windows and window boundaries up to a hard cap of `2` (`avail = min(2, avail + releases)`, initial `avail = 2`), defeating front-of-window US915 Sybil burst capture while absorbing modest honest boot jitter.
  - Under sustained flood (`prev_count > 8` brand-new attempts in window `w - 1`), each brand-new attempt first undergoes a deterministic keyed pacing check (`draw_u32 * prev_count < 8 * 2^32`, pass rate `8 / prev_count`, consuming NO slot on refusal), followed by the slot check (`avail >= 1`) and the hard per-window admission cap (`admitted < 8`, consuming NO slot on refusal).
- **Three-Valued Role (`Unknown` / `Leaf` / `Relay`):** Beacons do not carry a role byte and leave `Unknown` unchanged (never upgrading `Leaf` to `Relay`); `LINK_CONTROL` probes set `Leaf` (`role_byte == 0`) or `Relay` (`role_byte > 0`). KA-36 accepts `Unknown` and `Relay` entries and strictly rejects `Leaf`.
- **16-Bit Handle Collisions (`K1`):** Any fresh (`< 45 min`) 16-bit handle collision (including against a fresh probationary entry) blocks KA-36 route learning for unprotected relays; a unique live **protected** non-leaf relay (fresh within `30 min`) wins a 16-bit handle collision against unprotected colliding entries (recording `neighbor_handle_collisions` for diagnostics).

**Authenticated Next-Hop Learning:**
Nodes learn and update `NextHopTable` (fixed capacity, profile-dependent) **ONLY** from:
1. An **authenticated `ACK_RECEIPT`** (`frame_type = 0x4`) that passed `ChaCha20-Poly1305` verification under `ack_key_dir`, recording `frame.relay_id` **ONLY** if non-zero, neither the ACK sender's own handle nor ours, received on a LoRa HAL transport (`consumes_rf_duty_cycle == true`) as a multi-hop frame (`hop_limit < hop_start`), AND matched to a fresh (`< 30 min`) KA-36-eligible 1-hop LoRa `NeighborTable` entry with `role != Leaf` (applying `E1` protected split and `K1` collision rules).
2. An **authenticated multi-hop LoRa `DM_DATA`** (reverse-route `dm_only` entry confirmed only by a subsequent same-relay LoRa `ACK_RECEIPT`) subject to the exact same `NeighborTable` + `K1` guards.
3. **Never** from unauthenticated traceroutes, broadcast packets, BLE frames, or unverified headers.

**Route Decay & Bounded Pending Retransmissions:**
- Every learned `next_hop` has a mandatory TTL (`ROUTE_TTL = 30 min`) and failure counter (`MAX_FAILURES = 2`, reset to `0` on every verified `ACK_RECEIPT`). A reliable `want_ack` DM executes up to **3 total transmissions**: attempt 1 (directed if route cached, else flood), attempt 2 (directed retry or flood), and attempt 3 (managed flood with `next_hop = 0x0000`, `transit_flags |= FALLBACK_FLOOD` after clearing the failed `next_hop`).
- **Hop-Aware Retry Timer:** Base retry timeout scales with `hop_start` (`3000 + hop_start * 5000 ms`) plus bounded jitter (`0..600 ms`) and `1.5×` backoff on attempt 2 so multi-hop Client DMs plus ACKs complete without spurious retries (`KC-03`).
- **Bounded Pending Queue:** Locally originated reliable sends have a dedicated static queue (`MAX_LOCAL_PENDING = 8`); full queue returns an explicit error/counter rather than silently dropping retry tracking.

### 2.4 Zero-Amplification Protocol Rules
1. **No Broadcast NAKs / Errors:** Broadcast frames (`imm_flags.is_broadcast == 1`) MUST NEVER elicit an `ACK_RECEIPT`, error packet, or automatic beacon reply.
2. **ACK Hop Budget Bound:** A first `ACK_RECEIPT`'s `hop_start` and `hop_limit` MUST be set to `min(req.hop_start - req.hop_limit, local_max_hops)` (never exceeding `req.hop_start`, which is authenticated in AEAD AAD!). If `req.hop_start == req.hop_limit`, the first ACK is sent direct (`0` hops).
3. **Duplicate Re-ACK Throttling & Return Budget:** When a duplicate `want_ack` `DM_DATA` hits `AuthReplayTable` (`RejectReplay`), the receiver MUST NOT redeliver plaintext, but checks a per-peer cache of recently acknowledged `(src_id, epoch, seq, frame_digest)`. If the exact authenticated frame digest matches and `REACK_COOLDOWN = 1500 ms` has elapsed since the previous ACK for that frame, the receiver emits a fresh-`seq` flooded `ACK_RECEIPT` (at most **2** additional re-ACKs per `(src_id, epoch, seq)`) with `hop_start = hop_limit = min(req.hop_start, local_max_hops)` (`3` on current firmware) rather than observed hops taken on the triggering duplicate copy, repairing lost ACKs across asymmetric or direct-in/multi-hop-out links while staying bounded by authenticated `req.hop_start` and preserving zero-amplification.
4. **No Keyless Implicit-ACK Cancellation for Unicast DMs:** Hearing an unverified echo of `(src_id, epoch, seq)` on the air MAY mark "heard by at least one relay" in UI telemetry, but MUST NOT cancel reliable retries for a `want_ack` DM — only a cryptographically verified `ACK_RECEIPT` cancels DM retransmissions.

### 2.5 Discovery Beacon Cadence & Relay Policy
To prevent quadratic cluster airtime saturation (`N²` beacon flooding) and stay within 1% EU868 duty regimes:
- **Boot Burst:** A newly booted node MAY emit up to 2 discovery beacons (`+1.5 s` with `hop_start = 1`, `+20 s` with `hop_start = 0`).
- **Steady State:** Periodic background beacons MUST use a long randomized interval (`>= 600 s` plus `0..60 s` CSPRNG jitter) with `hop_start = 0` (direct 1-hop neighbor discovery, zero relay flooding).
- **On-Demand Announcement:** An operator-triggered manual beacon MAY use `hop_start <= 3`.

---

## 3. MAC, Contention Window, Airtime & Duty-Cycle Enforcement

### 3.1 Safe, NaN-Proof Clamped Contention Window Math
All CSMA/CA backoff calculations MUST use integer or NaN-safe clamped arithmetic (`CW_MIN = 3`, `CW_MAX = 8`):
- **SNR clamping:** `snr_clamped = if snr.is_finite() { snr.clamp(-20.0, 10.0) } else { -20.0 }` (distant/weak receivers get smaller `cw` and relay first).
- **Channel utilization clamping:** `util_clamped = if util.is_finite() { util.clamp(0.0, 100.0) } else { 100.0 }`.
- **Shift safety:** `cw` is strictly bounded to `[CW_MIN, CW_MAX]` (`3..=8`) before computing `1u32 << cw` (impossible to overflow or divide by zero).
- **Role Tier Separation:**
  - `ROUTER_BACKBONE`: `[0, 2 * cw)` slots.
  - `CLIENT`: `[2 * CW_MAX, 2 * CW_MAX + 2^cw)` slots.
  - `ROUTER_FILL`: `[2 * CW_MAX + 2^CW_MAX, 2 * CW_MAX + 2^CW_MAX + 2^cw)` slots (strictly after worst-case `CLIENT`).
- **Duplicate Relay Cancellation:** A `CLIENT` cancels its queued relay only if it overhears a duplicate matching the exact 12-byte `RelaySeenRing` digest with `hop_limit <= queued_hop_limit` from a distinct `relay_id` (requiring >= 2 distinct `relay_id`s on sparse meshes where configured).

### 3.2 Airtime Accounting, Priority Queuing & Duty-Cycle Reservation
- **Log All Valid-PHY Airtime:** Every received LoRa frame (including rejected/malformed frames) MUST be accounted in `channel_util_pct` immediately upon PHY RX completion so malformed-header floods cannot hide channel congestion.
- **Reserved Local Origination Headroom:**
  1. **TX Queue Partitioning (`TX_QUEUE_CAP = 16`):** At least **4 slots** are strictly reserved for locally originated frames (`is_local == true`); relayed traffic may use at most 12 slots and can never evict a local packet.
  2. **Duty-Cycle Sub-Budgeting:** In duty-cycle-regulated regions (e.g., ETSI EU_868 1% / 10%), relayed traffic is capped at **70% of the hourly TX duty-cycle budget**, permanently preserving **30%** for locally originated messages, emergency alerts, and `ACK_RECEIPT`s.
     - **Open / DISTRESS Relay Carve-Out (`RFC-0001 SG-9`):** Within the `70%` relayed cap, the `DISTRESS` family holds a dedicated **10% reserved relay sub-budget** ranked above keyed background traffic, while `TEXT`/`URGENT` are shed first. Per-origin `DISTRESS` relays use a post-verify token bucket of **burst = `6` frames, refill = `1 / min`** (carrying activation bursts, first-fix updates, and opportunistic `DISTRESS_KEY` pairs). When the `DISTRESS` reserve saturates, relays shed strictly in reverse priority order: (1) `DISTRESS_CANCEL` (highest, always carried), (2) first frames of a new incident, (3) changed frames (new/better position, first `DISTRESS_KEY`, challenge echo), (4) unchanged keep-alives (including repeat `DISTRESS_KEY`) round-robin per `open_pub` at most once per `5 min`, (5) `URGENT`, then `TEXT` (shed first).
     - **Originator Active-DISTRESS Rules:** An active `DISTRESS` originator switches to `LEAF` (zero relaying for others), ranks `DISTRESS` first in its `30%` local reserve, persists its active incident (`open_sos.bin`) so reboots resume automatically, and enforces dedicated interrogation answer caps (`<= 1/min` overall, `<= 1/5 min` per requester, `<= 20%` local TX budget, suppressed if a scheduled beacon is due within `30 s` — folding the echo into the beacon). Private beacons and group replies stay live (`Line 8`).
  3. **Accurate Ring Indexing:** Hourly TX duty-cycle windows use a 60-minute ring buffer indexed cleanly from `(current_minute + 1) % 60` when calculating quiet-time recovery.
- **LBT / Preamble-Hold Bound:** Continuous preamble-hold deferral MUST be bounded per TX attempt (e.g., max 2 consecutive preamble holds per slot) so periodic low-duty-cycle preamble bursts cannot permanently starve transmission.

---

## 4. Regional RF Channel Plan & Default Frequencies

Kestrel selects its regional default frequencies from first-principles hardware, regulatory, coexistence, and antenna considerations rather than inheriting defaults from other mesh protocols.

### 4.0 Fail-Closed Receive-Only Before Region Selection
Every LoRa-equipped Kestrel board without a persisted `region.bin` record (whether freshly provisioned, factory-reset, or upgraded from an earlier firmware without a stored region) MUST boot **fail-closed into LoRa Receive-Only mode**:
- **Zero LoRa RF Transmission Before Explicit Region Selection:** Until an operator explicitly selects and persists a regulatory region profile (e.g., via authenticated `@KS region <us915|eu868|eu868_1|au915|bench>`), the firmware MUST suppress all LoRa RF transmissions — including boot/periodic `BEACON_IDENTITY` bursts, `GROUP_DATA`, `DM_HANDSHAKE` (Msg1 and Msg2), `DM_DATA`, `ACK_RECEIPT`, blind/directed relays, `SenderKeyDist`, `LINK_CONTROL`, and `@KS BR_DN` bridge downlinks — and enforce the LoRa-TX-disabled backstop (`set_lora_tx_enabled(false)`) inside `KestrelNode`.
- **Listen-Only RX & Honest Telemetry:** The SX126x receiver remains active on listen-only `US915` wideband parameters (`917.250 MHz`, `BW 500 kHz`, `SF9`, `CR 4/5`) so operators can hear and verify ambient `US915` traffic while pairing and selecting a region. (Note: because Receive-Only listens at `BW 500 kHz`, it cannot demodulate legacy `BENCH` `BW 250 kHz` transmitters or non-US bands until the matching region is selected.) Boot banners, companion `status`, and every on-device display report `UNSET(RX-ONLY)` / `RX-ONLY` and `tx_ok=false` until a region is persisted.
- **No Boot-to-`BENCH` TX Default:** `BenchUnlicensed` (`BENCH`, single-carrier `250 kHz`, 100% duty) is never the default TX profile when `region.bin` is absent and MUST be opted into explicitly for conducted/shielded lab testing.
- **BLE Exempt on Hybrid & BLE-Only Boards:** Receive-Only gates sub-GHz LoRa RF only. Radio-less BLE piconet dongles (`ble_only == true`, reported as `BLE-ONLY`) and the KS-BLE-1 transport (`via_ble == true`) on hybrid LoRa+BLE boards continue operating normally before a LoRa region is set, and BLE reliable-DM retries MUST stay strictly on BLE and never fall back onto LoRa RF.

### 4.0a Scoped `DISTRESS` Exception & Hardware Band Policy
§4.0 remains absolute for all ordinary traffic (`BEACON_IDENTITY`, `GROUP_DATA`, `DM_*`, `ACK_RECEIPT`, `LINK_CONTROL`, `OPEN TEXT`, `OPEN URGENT`, and all relaying). **Sole exception — active `DISTRESS` family only:**
1. **Evidence Cascade (strictly ordered; outer bound `60 s`, or `~15 s` without GNSS/peers; never a fixed delay):**
   - Step 0: Immediate `DISTRESS` over BLE (exempt under §4.0) under a `"NO REGION: BLE ONLY"` hazard banner.
   - Step 1: Authenticated companion phone region claim (1a) or strict-majority quorum of KSLA v2-verified piconet peers carrying a persisted user-set region (1b; assumed regions are never propagated).
   - Step 2: Fresh local 3D GNSS fix mapped to a regulatory region (`Ambiguous`/`Unknown` within ~20 km of borders falls through).
   - Step 3: Explicit manual region pick (writes `region.bin`).
   - Step 4 (Distress Exception): On outer-bound expiry with nothing resolved, transmit `DISTRESS` on the immutable rendezvous of `SKU_DEFAULT_REGION` (manifest-verified per-SKU build constant; generic/DIY builds carry `None` and stay BLE-only + manual picker).
2. **Incident-Only Scoping:** Auto-resolved regions (Steps 1, 2, 4) persist ONLY as `(assumed_region, assumed_source)` inside `open_sos.bin` — NEVER in `region.bin` — so reboots mid-incident keep beaconing while ordinary LoRa TX stays locked (`LEAF` mode, `DISTRESS` family only, rendezvous only). Cleared on cancel with an explicit post-incident prompt to confirm a region.
3. **No Policy-Gated Silence (Late GPS & `hw_band`):** Late GNSS evidence outranks assumed/stored regions for `DISTRESS` (moving the incident to that region's rendezvous on capable `SubGhz868_915` front-end hardware; ordinary TX still refuses on mismatch). Each board declares its RF front-end family (`HwBand`: `SubGhz868_915`, `SubGhz433` via opt-in `band-433`, `SubGhz470`, or `BleOnly`, printed as `hw_band=` in the boot banner). On cross-family mismatch (e.g., `SubGhz433` hardware in 868/915 territory), the device STILL transmits `DISTRESS` on its native band's rendezvous with BLE in parallel and an honest on-screen notice stating which band is transmitting and that no local rendezvous is guaranteed there. *(Legal footing: ITU Radio Regulations Article 4 / No. 4.9 distress provision; per-market legal review required before shipping Step 4 and cross-band operation.)*

### 4.1 US 915 MHz (`US915` / FCC Part 15.247 DTS)
- **Band & Regulatory Basis:** US `902.000–928.000 MHz` ISM band under **47 CFR § 15.247(a)(2)** Digital Transmission System (DTS) rules: single-channel wideband operation requires a minimum 6 dB occupied bandwidth of `>= 500 kHz`, permits up to `1 W` (`+30 dBm`) peak conducted output power (§ 15.247(b)(3); SX1262 bare PA ceiling is `+22 dBm`), enforces a peak power spectral density of `<= +8 dBm` in any `3 kHz` band (§ 15.247(e)), and requires `-20 dBc` out-of-band attenuation outside `902–928 MHz` (§ 15.247(d)).
  - **Dwell Cap (Kestrel Policy):** 47 CFR § 15.247(a)(2) DTS does not impose a 400 ms dwell cap (the 400 ms dwell rule applies to frequency hopping under § 15.247(a)(1)(i)). Kestrel enforces `max_dwell_ms = 400` on `US915` as **Kestrel airtime/fairness policy** (`SF9 / BW500 / CR 4/5` with the firmware's `16`-symbol preamble has a maximum 255-byte frame airtime of `321 ms` per Semtech AN1200.13 / `lora_airtime_ms`, well within the 400 ms policy cap).
  - **Shipping Default vs. Bench & Planned FHSS Profiles:** `500 kHz` DTS (`US915`) is Kestrel's shipping over-the-air US profile. Narrowband fixed-carrier operation (`BenchUnlicensed` / `BENCH`, `BW = 250 kHz`, single frequency) is for **conducted or shielded bench testing ONLY** and is not a regulated over-the-air US profile. True frequency-hopping spread spectrum (`FHSS`, >= 25 hop channels at 250 kHz or >= 50 below 250 kHz per § 15.247(a)(1)(i) with equal channel use and receiver rendezvous/sync retention) is a planned bench track adopted as a shipping profile only after on-hardware proof.
- **Kestrel 50-Channel 500 kHz DTS Grid:**
  `f(ch) = 902.750 MHz + ch * 0.500 MHz` for `ch ∈ 0..=49` (`902.750 MHz .. 927.250 MHz`, occupied bandwidth `902.500 .. 927.500 MHz`, providing a `500 kHz` guard band at both `902.0` and `928.0 MHz`).
- **SX1262 Exact PLL Synthesis:** Because the SX1262 RF step is `32_000_000 / 2^25 Hz` (`15_625 / 2^14 Hz`), every frequency that is a multiple of `15,625 Hz` — including all 50 channels on Kestrel's `500 kHz` grid — synthesizes with **zero PLL quantization error**.
- **Default Channel (`ch = 29`, `917.250 MHz` / `917_250_000 Hz`, SX1262 `SetRfFrequency = 0x3954_0000`, `CalibrateImage(0xE1, 0xE9)`):**
  - **Occupied Bandwidth:** `917.000–917.500 MHz` at `BW = 500 kHz` (`917.125–917.375 MHz` at `BW = 250 kHz` in conducted/shielded `BENCH` mode).
  - **Incumbent Coexistence:** Sits inside the `915.0–923.0 MHz` gap left unoccupied by LoRaWAN US915 Regional Parameters (RP002 uplink sub-bands `902.3–914.9 MHz`, downlink sub-bands `923.3–927.5 MHz`: `+2.04 MHz` above uplink Ch 63 upper edge and `-5.55 MHz` below downlink Ch 0 lower edge), and `+2.00 MHz` above the `915.000 MHz` ISM band center.
  - **Board Antenna Resonance:** At `+2.25 MHz` (`+0.25%`) above nominal `915.0 MHz`, `917.250 MHz` stays inside the peak low-VSWR passband of standard 915 MHz stubby, FPC, and collinear antennas fitted across all supported SX1262 boards (vs. near-lower-edge frequencies where narrowband 915 MHz antennas exhibit degraded return loss).
  - **Band-Edge Margin:** `15.25 MHz` from `902 MHz` and `10.75 MHz` from `928 MHz`.
  - **Upgrade Compatibility Note:** Moving the US default from `906.875 MHz` to `917.250 MHz` is a `10.375 MHz` carrier shift; nodes flashed before and after this change cannot hear each other on air and must be updated together.

### 4.2 EU 868 MHz (`EU868_G3` & `EU868_G1` / ETSI EN 300 220-2)
- **Primary (`EU868_G3`, `869.525 MHz` / `869_525_000 Hz`, `BW 125 kHz`, `10%` duty, Kestrel LBT policy):** Uniquely determined by regulatory geometry — the exact midpoint `(869.400 + 869.650) / 2 = 869.525 MHz` of ETSI EN 300 220-2 Annex B Band P (v3.2.1; Band O in v3.3.1) / ERC Rec 70-03 `h1.6` (`869.400–869.650 MHz`, `500 mW` ERP, `<= 10%` duty cycle), giving symmetric `62.5 kHz` guard bands at `BW = 125 kHz` (`869.4625–869.5875 MHz`).
- **Secondary (`EU868_G1`, `868.100 MHz` / `868_100_000 Hz`, `BW 125 kHz`, `1%` duty, Kestrel LBT policy):** Fallback profile in ETSI EN 300 220-2 Annex B **Band M** / ERC Rec 70-03 `h1.4` (`868.000–868.600 MHz`, `25 mW` / `+14 dBm` ERP, `<= 1%` duty cycle).
- **LBT / CAD Policy:** When Kestrel's hourly duty-cycle caps (`10%` / `1%`) are enforced, ETSI EN 300 220-2 does not additionally require Listen-Before-Talk; `require_lbt = true` is enforced as **Kestrel coexistence policy** on top of the duty-cycle ceiling.

### 4.3 Immutable Per-Region SOS Rendezvous Presets
All `DISTRESS`-family frames (`0x81..=0x84`, unknown `0x85..=0xFF`) transmit on the active region's immutable SOS rendezvous preset regardless of the node's home channel. Once shipped, these frequencies and modulations MUST NEVER move:

| Region / Band | Rendezvous Frequency | Bandwidth | SF | CR | Preamble | Max Duty | 255 B Airtime | Notes |
|---|---:|---:|---:|---|---:|---:|---:|---|
| **`US915`** (`SubGhz868_915`) | `917.250 MHz` (ch 29) | `500 kHz` | `SF9` | `4/5` | `16` | `100%` (400 ms policy) | `321 ms` | Fits 400 ms policy dwell with `79 ms` margin; zero SX1262 PLL error |
| **`AU915`** (`SubGhz868_915`) | `916.800 MHz` | `500 kHz` | `SF9` | `4/5` | `16` | `100%` (400 ms policy) | `321 ms` | Matches `Au915Wide500k` profile |
| **`EU868_G3` & `EU868_G1`** (`SubGhz868_915`) | `869.525 MHz` (sub-band G3) | `125 kHz` | `SF9` | `4/5` | `16` | `10%` (`360 s/hr`) | `1,284 ms` | Both EU868 profiles rendezvous on G3 (`10%`, `500 mW` ERP); G1 (`1%`) cannot sustain relay reserves |
| **`SubGhz433`** (native 433 SKUs) | `434.475 MHz` | `125 kHz` | `SF10` | `4/5` | `16` | `10%` (`10 mW` ERP) | `2,363 ms` | `434.4125–434.5375 MHz`: `>490 kHz` clear of `433.92 MHz` OOK fobs, clear of EU433 LoRaWAN & 70 cm FM repeaters, `>250 kHz` inside `434.790 MHz` (CEPT ECC/DEC/(04)02 Annex 1; pending field noise-floor check before freeze) |
| **`BENCH`** (lab only) | `917.250 MHz` | `250 kHz` | `SF9` | `4/5` | `16` | `100%` | `642 ms` | Conducted/shielded bench testing only |

