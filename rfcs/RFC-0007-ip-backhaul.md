<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# RFC-0007 (Draft): IP Transport and Backhaul

- **Status:** **Draft — NOT FOR IMPLEMENTATION**
- **License:** `Apache-2.0 OR MIT` / `CC-BY-4.0`
- **Cites (without reopening):** `RFC-0001` (Threat Model), `RFC-0002` (Wire Format — v2 header prerequisites), `RFC-0004` (Routing & Duty-Cycle MAC), `RFC-0005 §5` (IP Bridge Security), `RFC-0006` (Multi-Transport & Gateway Policy), `PROVENANCE.md`

> **Implementation Gate:** This document locks down security, privacy, loop-prevention, replay-defense, and duty-cycle invariants **before** any IP backhaul code is written. No firmware or host implementation may begin until (1) the v2 wire header prerequisites in §2 and the duty-cycle compliance fix in §5 land, (2) EU868 gateway simulations validate the benefit, and (3) the open regulatory and provenance questions in §7 are closed by the project owner.

---

## 1. Motivation & Scope

Under strict regional LoRa duty-cycle limits — most notably ETSI EN 300 220's **1% sub-band (`EU868_G1`, 36 s/h)** — multi-hop flooding spends most of a node's hourly airtime on relays. Optional IP backhaul between distant LoRa islands (RF segments) of the same mesh can reduce cross-island traffic to roughly one LoRa hop at each end without charging IP hops against LoRa airtime. It does **not** eliminate the first or last LoRa hop inside a single RF segment.

**Scope boundaries:**
- **Opt-in, mains-powered gateways only:** IP backhaul runs strictly on mains-powered host/companion gateways (Linux/POSIX) or mains-powered Wi-Fi/Ethernet-capable MCUs (e.g., ESP32-P4, ESP32-S3). Battery-powered handhelds and LoRa-only / BLE-only MCUs (e.g., nRF52840, nRF54L) never require Wi-Fi or IP stacks; they benefit only indirectly when reachable through an opted-in gateway.
- **Zero security downgrade (`RFC-0005 §5`, `RFC-0006` Axioms G1–G5):** Gateways forward complete, opaque, end-to-end authenticated Kestrel wire frames verbatim. Gateways never require DM or group plaintext keys, never emit synthetic delivery ACKs for IP-forwarded frames, and never uplink frames whose immutable `imm_flags.ok_to_bridge` bit is `0`.

---

## 2. Prerequisites: Authenticated Segments, Loops, Hops & IP Replay Defense

Today's v1 wire header (`RFC-0002`) places `transit_flags.VIA_BRIDGE` (`0x01`) and `hop_limit` in the **unauthenticated mutable prefix**. A malicious relay can clear `VIA_BRIDGE` to reopen a return path or reset `hop_limit` on IP re-injection. Because internet backhaul links are the easiest vector for cross-island loops and airtime-exhaustion replays, **no IP backhaul may ship on the v1 header**.

Before implementation, the v2 wire header (`RFC-0002`) and gateway ingress pipeline MUST provide:

1. **Authenticated Mesh & Segment Identities (`mesh_id` + `segment_id`):**
   - `mesh_id` identifies the logical Kestrel mesh being bridged so unrelated meshes never cross-pollinate.
   - **`segment_id`** identifies a contiguous RF island (LoRa segment) and is the **unit of loop prevention** — IP backhaul intentionally carries frames from segment A to segment B of the *same* `mesh_id`, while forbidding any frame from re-entering a segment it has already traversed.
   - **Co-located / overlapping gateways:** Two gateways within RF range of each other on the same channel/region MUST share one `segment_id` — either via explicit operator configuration in the gateway invite or deterministic RF-hearing convergence (gateways hearing another IP gateway's authenticated beacon for the same `mesh_id` on RF adopt a shared canonical `segment_id`, and MUST fail closed on IP downlink while a `segment_id` conflict is unresolved) so neither re-injects the other's frames.
2. **One Unified Authenticated Bridge-Path Record:** All bridge types (IP backhaul, BLE gateway, and external-mesh bridges under `RFC-0006`) MUST share a **single authenticated bridge-path record** listing traversed `segment_id`s. A downlink gateway MUST refuse any frame whose bridge-path record already contains its own `segment_id`, regardless of mutable prefix bits.
3. **Authenticated Hop / Bridge Budget:** Each IP backhaul crossing MUST spend from an authenticated hop or bridge-crossing budget (not solely the mutable prefix `hop_limit`). Downlink gateways MUST reject frames whose authenticated crossing budget is exhausted and MUST enforce a strict ceiling on injected LoRa `hop_limit` (default `<= 2`, matching `RFC-0005 §5`).
4. **IP-Side Replay Defense & Mandatory Pre-TX Checks:** Because an opaque downlink gateway lacks DM and group plaintext keys, a compromised-but-authenticated IP peer could otherwise replay old frames beyond a short 128-entry / 10-minute duplicate ring to burn local LoRa airtime (receivers would drop the replays, but the RF airtime would already be spent). Therefore:
   - The authenticated crossing record MUST carry a **bounded freshness timestamp or monotonic per-gateway crossing epoch/sequence** validated by the downlink gateway against its freshness/watermark window (or the gateway's deduplication state MUST span the full accepted crossing freshness window).
   - Every downlink gateway MUST run **every locally verifiable check** — crossing-record authentication & freshness, `segment_id` loop check, canonical deduplication, per-peer rate limit, and full signature/replay verification for cleartext-signed frames such as `BEACON_IDENTITY` — **before** enqueuing any frame for LoRa TX. Unchecked passthrough to LoRa TX is forbidden.
5. **Dual Opt-In Egress Consent (`RFC-0006` Axiom G3):** A gateway MUST NOT uplink a frame onto IP unless **both** the sender's immutable `imm_flags.ok_to_bridge == 1` bit is set **and** an explicit, enabled, `KENC`-persisted local gateway policy rule authorizes IP backhaul for that mesh/flow.

---

## 3. Peering: Proof Required Before Frames Flow

An IP backhaul gateway MUST NOT accept, forward, or reflect Kestrel frames from unauthenticated IP endpoints. Before any frames flow over an IP backhaul link, both peers MUST complete mutual cryptographic authentication:

- **Mutual Identity Proof:** Both gateways authenticate using their Kestrel Ed25519/X25519 identities over a forward-secret authenticated channel (e.g., `Noise_XX` / `Noise_IK`, mutually authenticated TLS 1.3, or WireGuard with pinned peer public keys).
- **Mesh Authorization Proof:** Both peers prove authorization for the specific `mesh_id` being bridged using a **mesh peering credential** — either an explicit pinned gateway allowlist in `KENC` (Stage 1) or a rotatable per-mesh `backhaul_auth_key` derived from the mesh's rotatable `rendezvous_secret` (exact key-schedule binding deferred to Open Question #3) — so an unrelated internet host cannot probe which meshes a gateway serves or inject cross-mesh noise.
- **Fail-Closed & Zero-Amplification Ingress:** Unauthenticated packets MUST be silently dropped with zero response (no UDP reflection). Authenticated peers remain subject to all §2 pre-TX checks, per-peer rate limits, and §5 downlink duty-cycle caps.

---

## 4. Staged Discovery, Privacy Model & Revocation

IP backhaul follows a strictly staged rollout. Later stages MUST NOT be built unless earlier stages prove insufficient.

| Stage | Mechanism | Prerequisites |
|---|---|---|
| **Stage 0** | **Simulation only** (`EU868_G1` 1% and `EU868_G3` 10% with 1–3 gateways) + EN 300 220 `EU868_G3` ERP verification | None (no code) |
| **Stage 1** | **Known peers (zero discovery):** LAN (optional local-subnet mDNS), static IP/DNS from mesh invite, or private VPN (WireGuard / Tailscale) | §2 v2 header + §3 peering + §5 duty fix |
| **Stage 2** | **Blinded DHT discovery (opt-in only):** Rotating rendezvous key `R = H(rendezvous_secret \|\| epoch)` indexing unlinkable, epoch-scoped signed address records | Stage 1 + owner sign-off |
| **Stage 3** | **NAT traversal & relays:** IPv6-first direct UDP, UDP hole punching, and optional relay fallback for symmetric/CGNAT links | Stage 2 + threat-model review |

### Stage 2 Unlinkability, Clock Boundaries & Revocation

- **Unlinkable Per-Epoch Signing Keys:** Stage 2 DHT address records MUST **NOT** be signed directly with a gateway's static long-term Ed25519 key (otherwise the public key serves as a stable cross-epoch tracking identifier, defeating weekly rendezvous rotation). Instead, each epoch `e` MUST sign its DHT record with a **per-epoch keypair derived from `(rendezvous_secret, gateway_id, e)`** (or an ephemeral keypair whose record payload is encrypted under an epoch key derived from `rendezvous_secret` and carries an inner signature by the gateway's long-term key), so DHT observers see a fresh, unlinkable public key every epoch while mesh members can still authenticate the gateway.
- **Epoch Clock-Boundary Overlap:** Near an epoch transition boundary (e.g., within a bounded skew window before and after rollover), gateways MUST publish and query under **both** the current epoch `e` and the adjacent epoch (`e + 1` approaching rollover / `e - 1` immediately after) so modest clock skew never partitions peers.
- **Revocation Rotates Discovery Secrets:** A removed member who retains an old `mesh_secret` could otherwise keep deriving future rendezvous keys and learning gateway IP addresses. Therefore, Stage 2 rendezvous keys MUST derive from a **rotatable `rendezvous_secret`** (rotated on member revocation — or by rotating the mesh secret itself — and distributed only to remaining authorized members over forward-secret DMs). In Stage 1, revoking a gateway removes its pinned key directly from `KENC`.

### Privacy Model (Who Learns Whose IP Address)

- **Stage 1 (Known Peers):** Only explicitly configured/invited gateway peers learn each other's IP addresses. No third party learns mesh membership or gateway liveness. Handheld LoRa clients behind a gateway never expose an IP address.
- **Stage 2 (Blinded DHT):**
  - **Active mesh members:** Anyone holding the current `rendezvous_secret` can derive `R` and resolve the public IP addresses and online timing of opted-in gateways for that epoch.
  - **Public DHT observers / bootstrap nodes:** Outsiders without `rendezvous_secret` cannot enumerate mesh names, decrypt records, or link records across epochs by public key, **but** DHT routing and bootstrap nodes still observe that a specific source IP published or queried the opaque key hash `R` (traffic-analysis / co-membership correlation).
  - **Not purely serverless:** Joining a public Kademlia DHT requires public bootstrap nodes operated by third parties.
- **Stage 3 (Relays for CGNAT):** Any NAT relay observes the public IPs, packet sizes, and timing of relayed gateways (though never Kestrel frame plaintext).

Users MUST be explicitly warned of the Stage 2/3 IP-exposure trade-off before enabling wide-area discovery; default posture remains Stage 1 (or IP backhaul disabled).

---

## 5. Duty-Cycle Accounting & Compliance Prerequisite

- **Hard Prerequisite — Sliding-Hour Compliance Fix:** The pre-existing 60-bucket rolling-hour tracker on `main` allows up to `1.53×` the nominal EU 1% hourly limit across a sliding 60-minute window. Fixing that sliding-hour over-run (e.g., 61-bucket conservative window or per-TX off-time enforcement) is a **hard prerequisite** before any IP backhaul downlink may ship, because IP downlink is specifically traffic that can drive a gateway continuously to its regional duty cap.
- **IP Uplink / Peer-to-Peer IP Transit:** Transmissions over IP (`TransportKind::TcpTls` / IP backhaul) do **NOT** consume the regional LoRa hourly duty-cycle tracker (`RFC-0004 §3.2`, `RFC-0006 §2.2`).
- **IP-to-LoRa Downlink:** Every frame received over IP backhaul and transmitted onto local LoRa RF **MUST** be accounted against the gateway's regional LoRa hourly duty-cycle tracker on completed RF TX, strictly classified as non-local bridge/relay traffic (subject to the `<= 70%` non-local ceiling in `RFC-0004 §3.2` so local owner traffic and group recovery headroom are never starved).
- **Downlink Abuse Cap:** Gateways MUST enforce a per-peer and aggregate IP-to-LoRa downlink rate limit strictly below the gateway's regional LoRa relay budget so a compromised or noisy remote IP peer cannot exhaust local LoRa airtime or cause ETSI EN 300 220 / FCC Part 15 non-compliance.
- **Local Segment Reality:** Moving multi-hop relays onto IP saves intermediate-hop LoRa airtime across segments, but the originating handheld's TX and the destination segment's downlink TX still count against their respective LoRa duty cycles.

---

## 6. Transport Choice & Provenance (`PROVENANCE.md`)

Selection of the underlying IP framing/transport is a **`PROVENANCE.md`** governance decision, not merely a technical choice:

1. **Option A — Kestrel-Native IP Transport (Default Candidate):** Encapsulate opaque Kestrel wire frames directly inside an authenticated Kestrel-native UDP/Noise or TCP/TLS 1.3 stream (or run over standard OS WireGuard/Tailscale tunnels). Built strictly from open public standards (Noise Rev. 34, RFC 8446, RFC 768) with zero third-party mesh provenance coupling.
2. **Option B — External Adapter Transport:** Tunneling Kestrel frames across an out-of-tree multi-protocol adapter requires explicit owner approval under `PROVENANCE.md` and MUST remain strictly isolated out of `kestrel-core` (`RFC-0006` Axiom G5).

Until the owner explicitly rules otherwise, this draft assumes **Option A** as the clean-slate baseline.

---

## 7. Open Questions (Must Close Before Implementation)

1. **ETSI EN 300 220 `EU868_G3` Power Limit:** Verify the authoritative EN 300 220-2 Band P (869.400–869.650 MHz, 10% duty) ERP limit directly against the standard text (currently configured conservatively at 14 dBm; Band P reportedly allows up to 500 mW ERP, which must be verified before relying on it). If 10% duty at legal Band P power already satisfies EU single-island and multi-hop workloads, IP backhaul priority drops accordingly.
2. **Gateway Simulation Results:** Quantify EU 1% (`EU868_G1`) and EU 10% (`EU868_G3`) delivery and airtime gains with 1–3 IP gateways prior to drafting wire-exact Stage 1 vectors.
3. **v2 Header & Key-Schedule Encoding:** Finalize exact byte layout, AAD coverage, and key derivations for `mesh_id`, `segment_id`, unified bridge-path record, authenticated crossing budget + freshness timestamp/watermark, and the §3 mesh peering credential (`backhaul_auth_key` / `rendezvous_secret`) in `RFC-0002` v2.
4. **Transport Provenance Ruling:** Confirm Option A (Kestrel-native UDP/Noise or TLS/WireGuard) vs. any external adapter transport under `PROVENANCE.md`.
