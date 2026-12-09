// SPDX-License-Identifier: Apache-2.0 OR MIT

//! RFC-0005 §5 Opaque End-to-End IP/MQTT Bridge Gate (`#![no_std]`, `#![forbid(unsafe_code)]`).
//!
//! Enforces every bridge security invariant without ever holding channel or DM keys:
//! 1. **Mandatory CA-Pinned TLS Configuration:** `BridgeTlsConfig::new` rejects empty or
//!    unpinned CA bundles; insecure/unverified TLS is structurally unrepresentable.
//! 2. **Originator Consent (`imm_flags.ok_to_bridge`):** Both uplink and downlink inspect
//!    bit 4 of immutable byte 7 (`RFC-0002 §2.2`) and reject frames with `ok_to_bridge == false`,
//!    even when the payload is an opaque encrypted DM or group frame.
//! 3. **Zero Synthetic Bridge ACKs & Loop Prevention (`RFC-0005 §5.3`):** Uplinked frames are
//!    recorded in a bounded digest ring so broker echoes are dropped (`OwnUplinkEcho`) and
//!    already-bridged frames (`TRANSIT_VIA_BRIDGE`) are never bounced back uplink.
//! 4. **Downlink Hardening (`RFC-0005 §5.2`):** Downlink frames have `TRANSIT_VIA_BRIDGE`
//!    (`0x01`) set, `hop_limit` clamped to `<= bridge_max_hops` (default `2`), and a strict
//!    per-window rate limit applied — while keeping immutable bytes `6..N` verbatim so
//!    end-to-end `ChaCha20-Poly1305` AAD and Ed25519 signatures verify cleanly on arrival.

use kestrel_core::crypto::blake2s_256;
use kestrel_core::wire::{FrameHeader, LORA_MAX_FRAME_LEN, LORA_MAX_HOPS, TRANSIT_VIA_BRIDGE};

/// Default maximum hop budget for frames injected from an IP/MQTT bridge downlink (`RFC-0005 §5.2`).
pub const DEFAULT_BRIDGE_MAX_HOPS: u8 = 2;

/// Errors returned by the RFC-0005 §5 opaque bridge gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeError {
    /// Invalid or malformed Kestrel v1 wire header.
    InvalidFrame,
    /// Originator cleared `imm_flags.ok_to_bridge`; bridging forbidden.
    NotBridgeable,
    /// Frame already carries `TRANSIT_VIA_BRIDGE`; refusing uplink loop.
    AlreadyBridged,
    /// Broker echoed a frame this bridge recently uplinked (never triggers synthetic ACK).
    OwnUplinkEcho,
    /// Frame arrived on downlink with `hop_limit == 0`.
    HopLimitZero,
    /// Downlink rate limit exceeded (anti-flood DoS protection).
    RateLimited,
    /// Output buffer too small for downlink frame.
    BufferTooSmall,
    /// Invalid TLS broker host, port, or missing CA certificate pin.
    InvalidTlsPolicy,
}

/// Validated CA-pinned TLS policy for an IP/MQTT bridge client (`RFC-0005 §5.1`).
///
/// Insecure TLS (`setInsecure`) is structurally unrepresentable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgeTlsConfig<'a> {
    broker_host: &'a str,
    broker_port: u16,
    ca_cert_pem: &'a [u8],
}

impl<'a> BridgeTlsConfig<'a> {
    /// Validate and construct a CA-pinned TLS configuration (TLS 1.2/1.3 + hostname verify).
    pub fn new(
        broker_host: &'a str,
        broker_port: u16,
        ca_cert_pem: &'a [u8],
    ) -> Result<Self, BridgeError> {
        const PEM_HEADER: &[u8] = b"-----BEGIN CERTIFICATE-----";
        if broker_host.is_empty()
            || broker_host.len() > 253
            || broker_host.bytes().any(|b| b <= 0x20 || b >= 0x7F)
            || broker_port == 0
        {
            return Err(BridgeError::InvalidTlsPolicy);
        }
        if ca_cert_pem.len() < PEM_HEADER.len()
            || !ca_cert_pem
                .windows(PEM_HEADER.len())
                .any(|w| w == PEM_HEADER)
        {
            return Err(BridgeError::InvalidTlsPolicy);
        }
        Ok(Self {
            broker_host,
            broker_port,
            ca_cert_pem,
        })
    }

    /// Validated broker hostname (for SNI + certificate hostname verification).
    #[must_use]
    pub const fn broker_host(&self) -> &'a str {
        self.broker_host
    }

    /// Validated TLS broker port (e.g. `8883`).
    #[must_use]
    pub const fn broker_port(&self) -> u16 {
        self.broker_port
    }

    /// Pinned CA certificate PEM bytes.
    #[must_use]
    pub const fn ca_cert_pem(&self) -> &'a [u8] {
        self.ca_cert_pem
    }
}

#[derive(Clone, Copy)]
struct UplinkRecord {
    used: bool,
    src_id: [u8; 8],
    epoch: u16,
    seq: u32,
    imm_digest_8: [u8; 8],
}

impl UplinkRecord {
    const fn empty() -> Self {
        Self {
            used: false,
            src_id: [0u8; 8],
            epoch: 0,
            seq: 0,
            imm_digest_8: [0u8; 8],
        }
    }
}

/// Zero-heap, key-less opaque IP/MQTT bridge state machine (`RFC-0005 §5`).
pub struct OpaqueBridge<const ECHO_RING: usize = 32> {
    bridge_max_hops: u8,
    max_downlink_per_window: u32,
    window_ms: u64,
    window_initialized: bool,
    window_start_ms: u64,
    downlink_count: u32,
    echo_ring: [UplinkRecord; ECHO_RING],
    echo_cursor: usize,
}

impl<const ECHO_RING: usize> OpaqueBridge<ECHO_RING> {
    /// Construct a new opaque bridge with hop cap (`1..=7`) and downlink rate limit.
    #[must_use]
    pub const fn new(bridge_max_hops: u8, max_downlink_per_window: u32, window_ms: u64) -> Self {
        let clamped_hops = if bridge_max_hops == 0 {
            1
        } else if bridge_max_hops > LORA_MAX_HOPS {
            LORA_MAX_HOPS
        } else {
            bridge_max_hops
        };
        let safe_window = if window_ms == 0 { 1_000 } else { window_ms };
        Self {
            bridge_max_hops: clamped_hops,
            max_downlink_per_window,
            window_ms: safe_window,
            window_initialized: false,
            window_start_ms: 0,
            downlink_count: 0,
            echo_ring: [UplinkRecord::empty(); ECHO_RING],
            echo_cursor: 0,
        }
    }

    /// Configured downlink hop ceiling.
    #[must_use]
    pub const fn bridge_max_hops(&self) -> u8 {
        self.bridge_max_hops
    }

    /// Inspect a raw LoRa wire frame before opaque uplink to an IP/MQTT broker.
    ///
    /// On `Ok(len)`, the caller forwards `frame[..len]` verbatim without modifying
    /// or decrypting any payload bytes.
    pub fn prepare_uplink(&mut self, frame: &[u8]) -> Result<usize, BridgeError> {
        let hdr = FrameHeader::decode(frame, LORA_MAX_FRAME_LEN)
            .map_err(|_| BridgeError::InvalidFrame)?;
        if !hdr.ok_to_bridge {
            return Err(BridgeError::NotBridgeable);
        }
        if (hdr.transit_flags & TRANSIT_VIA_BRIDGE) != 0 {
            return Err(BridgeError::AlreadyBridged);
        }
        let imm_digest_8 = immutable_digest_8(frame)?;
        self.record_uplink(hdr.src_id, hdr.epoch, hdr.seq, imm_digest_8);
        Ok(frame.len())
    }

    /// Validate, echo-filter, rate-limit, and mark a raw broker downlink frame for LoRa TX.
    ///
    /// Preserves immutable header + ciphertext/signature (`frame[6..]`) byte-for-byte while
    /// clamping `hop_limit <= bridge_max_hops`, setting `TRANSIT_VIA_BRIDGE`, and clearing
    /// stale remote `next_hop`/`relay_id` handles.
    pub fn prepare_downlink(
        &mut self,
        frame: &[u8],
        now_ms: u64,
        out: &mut [u8],
    ) -> Result<usize, BridgeError> {
        if out.len() < frame.len() {
            return Err(BridgeError::BufferTooSmall);
        }
        let hdr = FrameHeader::decode(frame, LORA_MAX_FRAME_LEN)
            .map_err(|_| BridgeError::InvalidFrame)?;
        if !hdr.ok_to_bridge {
            return Err(BridgeError::NotBridgeable);
        }
        let imm_digest_8 = immutable_digest_8(frame)?;
        if self.is_own_uplink_echo(hdr.src_id, hdr.epoch, hdr.seq, imm_digest_8) {
            return Err(BridgeError::OwnUplinkEcho);
        }
        if hdr.hop_limit == 0 {
            return Err(BridgeError::HopLimitZero);
        }

        // Rolling monotonic downlink rate-limit window (RFC-0005 §5.2; KST-17: handle now_ms == 0).
        if !self.window_initialized
            || now_ms.saturating_sub(self.window_start_ms) >= self.window_ms
        {
            self.window_initialized = true;
            self.window_start_ms = now_ms;
            self.downlink_count = 0;
        }
        if self.downlink_count >= self.max_downlink_per_window {
            return Err(BridgeError::RateLimited);
        }

        let dst = out
            .get_mut(..frame.len())
            .ok_or(BridgeError::BufferTooSmall)?;
        dst.copy_from_slice(frame);

        let clamped_hops = hdr.hop_limit.min(self.bridge_max_hops);
        if let Some(b0) = dst.get_mut(0) {
            *b0 = clamped_hops;
        }
        if let Some(b1) = dst.get_mut(1) {
            *b1 |= TRANSIT_VIA_BRIDGE;
        }
        // Clear remote next_hop & relay_id handles so local RF mesh uses local handles.
        if let Some(s) = dst.get_mut(2..6) {
            s.fill(0);
        }

        // Re-verify structural validity of emitted downlink frame before counting/returning.
        FrameHeader::decode(dst, LORA_MAX_FRAME_LEN).map_err(|_| BridgeError::InvalidFrame)?;
        self.downlink_count = self.downlink_count.saturating_add(1);
        Ok(frame.len())
    }

    fn record_uplink(&mut self, src_id: [u8; 8], epoch: u16, seq: u32, imm_digest_8: [u8; 8]) {
        if ECHO_RING == 0 {
            return;
        }
        let idx = self.echo_cursor % ECHO_RING;
        if let Some(slot) = self.echo_ring.get_mut(idx) {
            *slot = UplinkRecord {
                used: true,
                src_id,
                epoch,
                seq,
                imm_digest_8,
            };
        }
        self.echo_cursor = self.echo_cursor.wrapping_add(1);
    }

    fn is_own_uplink_echo(
        &self,
        src_id: [u8; 8],
        epoch: u16,
        seq: u32,
        imm_digest_8: [u8; 8],
    ) -> bool {
        self.echo_ring.iter().any(|r| {
            r.used
                && r.src_id == src_id
                && r.epoch == epoch
                && r.seq == seq
                && r.imm_digest_8 == imm_digest_8
        })
    }
}

fn immutable_digest_8(frame: &[u8]) -> Result<[u8; 8], BridgeError> {
    let imm = frame.get(6..).ok_or(BridgeError::InvalidFrame)?;
    let full = blake2s_256(imm);
    let mut out = [0u8; 8];
    out.copy_from_slice(full.get(..8).ok_or(BridgeError::InvalidFrame)?);
    Ok(out)
}
