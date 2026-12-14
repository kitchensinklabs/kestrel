<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Kestrel Roadmap (Post-v1 / Future Work)

This document tracks scoped future work items that sit beyond the Phase 0–5 core delivery table in [`CHARTER.md`](../CHARTER.md). Items listed here are **not yet scheduled for implementation** unless explicitly promoted by the project owner.

---

## Future Work: IP Backhaul for EU868

**Specification draft:** [`rfcs/RFC-0007-ip-backhaul.md`](../rfcs/RFC-0007-ip-backhaul.md) *(Draft — not for implementation)*  
**Related specs:** [`RFC-0002`](../rfcs/RFC-0002-wire-format.md), [`RFC-0005 §5`](../rfcs/RFC-0005-platform-api-ota.md#5-ip--mqtt-bridge-security), [`RFC-0006`](../rfcs/RFC-0006-ble-piconet-and-gateway-bridging.md)

Optional internet backhaul between LoRa segments (islands) of a mesh to relieve multi-hop relay congestion under strict regional duty-cycle limits (notably EU868 1%, 36 s/h).

- **Prerequisites:**
  - `RFC-0002` v2 wire header adding an authenticated **mesh identity** (`mesh_id`), **RF segment identity** (`segment_id`, shared by overlapping gateways), **one unified authenticated bridge-path record** listing traversed segments across all bridge types (replacing v1's unauthenticated `VIA_BRIDGE` prefix bit), and an **authenticated crossing budget + freshness watermark** so compromised IP peers cannot loop or replay stale frames for LoRa airtime.
  - Fix the pre-existing 60-bucket sliding-hour duty-cycle over-run on `main` (`1.53×` EU 1% cap) before enabling any IP downlink.
- **Stages:**
  1. **Simulate first:** Run EU 1% (`EU868_G1`) and EU 10% (`EU868_G3`) simulations with 1–3 internet gateways to measure real gains.
  2. **Known peers (zero discovery):** Mesh-invite addresses, local LAN, or private VPN (WireGuard / Tailscale) with mutual cryptographic peering proof.
  3. **Blinded DHT discovery (later, strictly opt-in):** Rotating rendezvous keys derived from a revocation-rotatable `rendezvous_secret` (`H(rendezvous_secret || epoch)`) with unlinkable per-epoch signing keys and epoch-boundary overlap, followed by NAT traversal / relay evaluation only if needed.
- **Scope:**
  - Opt-in, mains-powered gateways only (Linux/POSIX host/companion or mains-powered ESP32-P4/ESP32-S3). Never mandatory on battery handhelds or Wi-Fi-less nRF52840/nRF54L boards.
- **Open Questions:**
  - Verify the 869.400–869.650 MHz (`EU868_G3`, 10% duty) ERP limit directly against the authoritative ETSI EN 300 220-2 standard text first (reportedly up to 500 mW ERP; 10% duty may close much of the EU gap without IP infrastructure).
  - Settle the underlying IP transport choice under `PROVENANCE.md` (Kestrel-native authenticated UDP/Noise or TLS/WireGuard vs. any out-of-tree adapter transport).
