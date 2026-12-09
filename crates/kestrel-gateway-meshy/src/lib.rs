// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Optional RFC-0006 multi-protocol gateway adapter bridging `meshy`
//! (Meshtastic-compatible `0x2B`, MeshCore-compatible `0x12`, and Kestrel v1 `0x56`)
//! with Kestrel's [`GatewayEnvelope`] (`app_port = 6`) and fail-closed
//! [`BridgePolicyEngine`].
//!
//! This crate isolates all external-protocol interop strictly outside Kestrel's
//! `#![no_std]` core crates (`kestrel-core`, `kestrel-hal`, `kestrel-node`,
//! `kestrel-radio-sx126x`), preserving `PROVENANCE.md` while enabling a Kestrel
//! piconet gateway or companion host to selectively bridge messages between
//! Meshtastic, MeshCore, and Kestrel under Axioms G1–G5.

#![cfg_attr(not(has_meshy_ffi), forbid(unsafe_code))]

use kestrel_core::gateway::{
    net_family, BridgeDecision, BridgeDenyReason, BridgePolicyEngine, BridgePolicyRule, GatewayDir,
    GatewayEnvelope, GatewayError, GatewayPayloadKind, TrustTier, MAX_GATEWAY_PAYLOAD_LEN,
    MAX_NET_TAG_LEN, MAX_ORIGIN_ADDR_LEN, MAX_ORIGIN_LABEL_LEN, MAX_ORIGIN_MSG_ID_LEN,
};

/// Identified LoRa mesh protocol family on a gateway radio.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalProtocol {
    /// Unknown or unrecognized sync word / frame.
    Unknown,
    /// Meshtastic-compatible shared-PSK / PKI LoRa mesh (`sync word 0x2B`).
    Meshtastic,
    /// MeshCore-compatible path-routed LoRa repeater mesh (`sync word 0x12`).
    MeshCore,
    /// Kestrel v1 native protocol (`sync word 0x56`).
    Kestrel,
}

impl ExternalProtocol {
    /// LoRa sync word for this protocol, or `None` for [`Self::Unknown`].
    #[must_use]
    pub const fn sync_word(self) -> Option<u8> {
        match self {
            Self::Unknown => None,
            Self::Meshtastic => Some(0x2B),
            Self::MeshCore => Some(0x12),
            Self::Kestrel => Some(0x56),
        }
    }

    /// Corresponding RFC-0006 `net_family` code, or `None` for [`Self::Unknown`].
    #[must_use]
    pub const fn net_family(self) -> Option<u8> {
        match self {
            Self::Unknown => None,
            Self::Meshtastic => Some(net_family::EXT_LORA_PSK),
            Self::MeshCore => Some(net_family::EXT_LORA_REPEATER),
            Self::Kestrel => Some(net_family::KESTREL),
        }
    }

    /// Map wire discriminator (`0..=3`) back to [`ExternalProtocol`].
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Meshtastic,
            2 => Self::MeshCore,
            3 => Self::Kestrel,
            _ => Self::Unknown,
        }
    }
}

/// Errors returned by external-radio gateway adapters or bridge operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatewayAdapterError {
    /// Underlying `GatewayEnvelope` or policy validation error.
    Gateway(GatewayError),
    /// External RF frame could not be decoded or authenticated.
    DecodeFailed(i32),
    /// Outbound external RF frame could not be encoded.
    EncodeFailed(i32),
    /// Caller buffer is too small for the encoded output.
    BufferTooSmall,
    /// Native `meshy` C++17 library was not linked into this build.
    MeshyNotLinked,
    /// Bridging denied by [`BridgePolicyEngine`].
    PolicyDenied(BridgeDenyReason),
}

impl From<GatewayError> for GatewayAdapterError {
    fn from(e: GatewayError) -> Self {
        Self::Gateway(e)
    }
}

/// Helper to pack an ASCII tag string into Kestrel's fixed `[u8; MAX_NET_TAG_LEN]` format.
pub fn encode_net_tag(tag: &str) -> Result<([u8; MAX_NET_TAG_LEN], u8), GatewayError> {
    let b = tag.as_bytes();
    if b.is_empty() || b.len() > MAX_NET_TAG_LEN {
        return Err(GatewayError::InvalidNetTag);
    }
    if !b.iter().all(|&c| (0x21..=0x7E).contains(&c)) {
        return Err(GatewayError::InvalidNetTag);
    }
    let mut out = [0u8; MAX_NET_TAG_LEN];
    if let Some(dst) = out.get_mut(..b.len()) {
        dst.copy_from_slice(b);
    }
    Ok((out, b.len() as u8))
}

/// Trait implemented by an external LoRa mesh radio adapter (e.g., Meshtastic or MeshCore via `meshy`).
pub trait ExternalRadioAdapter {
    /// RFC-0006 `net_family` identifier (`1 = EXT_LORA_PSK`, `2 = EXT_LORA_REPEATER`, etc.).
    fn net_family(&self) -> u8;

    /// Printable ASCII tag naming this external radio channel/network (e.g., `"mt-lf"`, `"mc-pub"`).
    fn net_tag(&self) -> &str;

    /// Decode a raw external RF frame into a validated [`GatewayEnvelope`] targeted at
    /// `(dst_net_family, dst_net_tag)`. Returns `(envelope, src_ok_to_bridge)`.
    fn decode_rf_to_envelope(
        &mut self,
        raw: &[u8],
        rssi_dbm: i16,
        snr_tenths: i16,
        dst_net_family: u8,
        dst_net_tag: &str,
    ) -> Result<(GatewayEnvelope, bool), GatewayAdapterError>;

    /// Encode an approved [`GatewayEnvelope`] into an outbound external RF frame.
    fn encode_envelope_to_rf(
        &mut self,
        env: &GatewayEnvelope,
        out: &mut [u8],
    ) -> Result<usize, GatewayAdapterError>;
}

/// Outcome of selectively bridging a message through [`MultiProtocolBridge`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgedOutcome {
    /// Policy rule ID that authorized the bridge transfer.
    pub rule_id: u8,
    /// Stamped `GatewayEnvelope` (`bridge_hops` incremented, `transit_mask` updated).
    pub envelope: GatewayEnvelope,
    /// Encoded Deterministic CBOR (`app_port = 6`) bytes ready for Kestrel transport.
    pub cbor_bytes: Vec<u8>,
}

/// Fail-closed multi-protocol gateway coordinator enforcing RFC-0006 Axioms G1–G5.
pub struct MultiProtocolBridge {
    policy: BridgePolicyEngine,
}

impl Default for MultiProtocolBridge {
    fn default() -> Self {
        Self::new()
    }
}

impl MultiProtocolBridge {
    /// Construct a fail-closed bridge (`bridge_master_enabled = false`, `0` rules).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            policy: BridgePolicyEngine::new(),
        }
    }

    /// Borrow the underlying [`BridgePolicyEngine`].
    #[must_use]
    pub const fn policy(&self) -> &BridgePolicyEngine {
        &self.policy
    }

    /// Mutably borrow the underlying [`BridgePolicyEngine`].
    pub fn policy_mut(&mut self) -> &mut BridgePolicyEngine {
        &mut self.policy
    }

    /// Install or update a selective bridge policy rule.
    pub fn upsert_rule(&mut self, rule: BridgePolicyRule) -> Result<(), GatewayError> {
        self.policy.upsert_rule(rule)
    }

    /// Enable or disable the global master bridge switch.
    pub fn set_master_enabled(&mut self, enabled: bool) {
        self.policy.set_master_enabled(enabled);
    }

    /// Ingress an external RF frame into Kestrel as a policy-approved `GatewayEnvelope` CBOR payload.
    pub fn ingress_external_to_kestrel<A: ExternalRadioAdapter>(
        &mut self,
        adapter: &mut A,
        raw_rf: &[u8],
        rssi_dbm: i16,
        snr_tenths: i16,
        kestrel_group_tag: &str,
        now_ms: u64,
    ) -> Result<BridgedOutcome, GatewayAdapterError> {
        let (mut env, ok_to_bridge) = adapter.decode_rf_to_envelope(
            raw_rf,
            rssi_dbm,
            snr_tenths,
            net_family::KESTREL,
            kestrel_group_tag,
        )?;
        env.dir = GatewayDir::InboundFromExternal;
        self.evaluate_and_encode(env, ok_to_bridge, now_ms)
    }

    /// Selectively bridge directly between two external networks (e.g., Meshtastic ↔ MeshCore)
    /// via Kestrel's fail-closed `BridgePolicyEngine`, returning both the stamped
    /// `GatewayEnvelope` and the newly encoded destination RF frame.
    #[allow(clippy::too_many_arguments)]
    pub fn bridge_external_to_external<S: ExternalRadioAdapter, D: ExternalRadioAdapter>(
        &mut self,
        src: &mut S,
        dst: &mut D,
        raw_rf: &[u8],
        rssi_dbm: i16,
        snr_tenths: i16,
        now_ms: u64,
        out_rf: &mut [u8],
    ) -> Result<(BridgedOutcome, usize), GatewayAdapterError> {
        let dst_family = dst.net_family();
        let dst_tag = dst.net_tag().to_string();
        let (mut env, ok_to_bridge) =
            src.decode_rf_to_envelope(raw_rf, rssi_dbm, snr_tenths, dst_family, &dst_tag)?;
        env.dir = GatewayDir::CrossNetworkBridge;
        let outcome = self.evaluate_and_encode(env, ok_to_bridge, now_ms)?;
        let rf_len = dst.encode_envelope_to_rf(&outcome.envelope, out_rf)?;
        Ok((outcome, rf_len))
    }

    /// Egress a native Kestrel text message to an external adapter, enforcing Axiom G3
    /// (`src_ok_to_bridge` must be `true` on the immutable Kestrel wire header).
    #[allow(clippy::too_many_arguments)]
    pub fn egress_kestrel_to_external<D: ExternalRadioAdapter>(
        &mut self,
        dst: &mut D,
        src_kestrel_tag: &str,
        src_node_id: &[u8; 8],
        src_label: &str,
        msg_epoch: u16,
        msg_seq: u32,
        src_ok_to_bridge: bool,
        text: &str,
        now_ms: u64,
        out_rf: &mut [u8],
    ) -> Result<(BridgedOutcome, usize), GatewayAdapterError> {
        let (stag, slen) = encode_net_tag(src_kestrel_tag)?;
        let (dtag, dlen) = encode_net_tag(dst.net_tag())?;
        let mut origin_addr = [0u8; MAX_ORIGIN_ADDR_LEN];
        if let Some(slot) = origin_addr.get_mut(..8) {
            slot.copy_from_slice(src_node_id);
        }
        let mut origin_label = [0u8; MAX_ORIGIN_LABEL_LEN];
        let lbl_bytes = src_label.as_bytes();
        let mut lbl_len = lbl_bytes.len().min(MAX_ORIGIN_LABEL_LEN);
        // Security (KST-18): truncate on valid UTF-8 codepoint boundary.
        while lbl_len > 0 && !src_label.is_char_boundary(lbl_len) {
            lbl_len -= 1;
        }
        if let (Some(slot), Some(src)) = (origin_label.get_mut(..lbl_len), lbl_bytes.get(..lbl_len))
        {
            slot.copy_from_slice(src);
        }
        let mut origin_msg_id = [0u8; MAX_ORIGIN_MSG_ID_LEN];
        if let Some(slot) = origin_msg_id.get_mut(..2) {
            slot.copy_from_slice(&msg_epoch.to_le_bytes());
        }
        if let Some(slot) = origin_msg_id.get_mut(2..6) {
            slot.copy_from_slice(&msg_seq.to_le_bytes());
        }
        let mut payload = [0u8; MAX_GATEWAY_PAYLOAD_LEN];
        let tb = text.as_bytes();
        if tb.len() > MAX_GATEWAY_PAYLOAD_LEN {
            return Err(GatewayAdapterError::BufferTooSmall);
        }
        if let Some(slot) = payload.get_mut(..tb.len()) {
            slot.copy_from_slice(tb);
        }

        let env = GatewayEnvelope {
            dir: GatewayDir::OutboundToExternal,
            src_net_family: net_family::KESTREL,
            src_net_tag: stag,
            src_net_tag_len: slen,
            dst_net_family: dst.net_family(),
            dst_net_tag: dtag,
            dst_net_tag_len: dlen,
            trust_tier: TrustTier::NativeKestrelVerified,
            origin_addr,
            origin_addr_len: 8,
            origin_label,
            origin_label_len: lbl_len as u8,
            origin_msg_id,
            origin_msg_id_len: 6,
            bridge_hops: 0,
            transit_mask: 0,
            payload_kind: GatewayPayloadKind::Text,
            payload,
            payload_len: tb.len() as u16,
            ext_rssi_dbm: None,
            ext_snr_tenths: None,
        };

        let outcome = self.evaluate_and_encode(env, src_ok_to_bridge, now_ms)?;
        let rf_len = dst.encode_envelope_to_rf(&outcome.envelope, out_rf)?;
        Ok((outcome, rf_len))
    }

    fn evaluate_and_encode(
        &mut self,
        mut env: GatewayEnvelope,
        src_ok_to_bridge: bool,
        now_ms: u64,
    ) -> Result<BridgedOutcome, GatewayAdapterError> {
        match self.policy.evaluate(&mut env, src_ok_to_bridge, now_ms) {
            BridgeDecision::Allow { rule_id } => {
                let mut buf = [0u8; 512];
                let len = env.encode_cbor(&mut buf)?;
                let cbor_bytes = buf.get(..len).unwrap_or(&[]).to_vec();
                Ok(BridgedOutcome {
                    rule_id,
                    envelope: env,
                    cbor_bytes,
                })
            }
            BridgeDecision::Deny(reason) => Err(GatewayAdapterError::PolicyDenied(reason)),
        }
    }
}

/// Returns `true` if the native `meshy` C++17 FFI shim was compiled and linked.
#[must_use]
pub const fn has_meshy_ffi() -> bool {
    cfg!(has_meshy_ffi)
}

#[cfg(has_meshy_ffi)]
mod ffi {
    use super::{
        encode_net_tag, ExternalProtocol, ExternalRadioAdapter, GatewayAdapterError, GatewayDir,
        GatewayEnvelope, GatewayPayloadKind, TrustTier, MAX_GATEWAY_PAYLOAD_LEN,
        MAX_ORIGIN_ADDR_LEN, MAX_ORIGIN_LABEL_LEN, MAX_ORIGIN_MSG_ID_LEN,
    };
    use kestrel_core::gateway::net_family;

    #[repr(C)]
    struct MeshyMtSession {
        _private: [u8; 0],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MeshyDecodedExtMsg {
        src_net_family: u8,
        trust_tier: u8,
        ok_to_bridge: u8,
        payload_kind: u8,
        origin_addr: [u8; MAX_ORIGIN_ADDR_LEN],
        origin_addr_len: u8,
        origin_label: [u8; MAX_ORIGIN_LABEL_LEN],
        origin_label_len: u8,
        origin_msg_id: [u8; MAX_ORIGIN_MSG_ID_LEN],
        origin_msg_id_len: u8,
        payload: [u8; MAX_GATEWAY_PAYLOAD_LEN],
        payload_len: u16,
    }

    impl Default for MeshyDecodedExtMsg {
        fn default() -> Self {
            Self {
                src_net_family: 0,
                trust_tier: 0,
                ok_to_bridge: 0,
                payload_kind: 0,
                origin_addr: [0u8; MAX_ORIGIN_ADDR_LEN],
                origin_addr_len: 0,
                origin_label: [0u8; MAX_ORIGIN_LABEL_LEN],
                origin_label_len: 0,
                origin_msg_id: [0u8; MAX_ORIGIN_MSG_ID_LEN],
                origin_msg_id_len: 0,
                payload: [0u8; MAX_GATEWAY_PAYLOAD_LEN],
                payload_len: 0,
            }
        }
    }

    extern "C" {
        fn meshy_gw_identify(
            raw: *const u8,
            len: usize,
            sync_word: u8,
            use_sync_word: u8,
            out_protocol: *mut u8,
            out_well_formed: *mut u8,
        ) -> i32;

        fn meshy_gw_mt_new(node_num: u32) -> *mut MeshyMtSession;
        fn meshy_gw_mt_free(sess: *mut MeshyMtSession);

        fn meshy_gw_mt_rx_frame(
            sess: *mut MeshyMtSession,
            raw: *const u8,
            len: usize,
            rssi_dbm: f32,
            snr_db: f32,
            out_msg: *mut MeshyDecodedExtMsg,
        ) -> i32;

        fn meshy_gw_mt_tx_text(
            sess: *mut MeshyMtSession,
            channel_idx: u8,
            dst_node: u32,
            text: *const u8,
            text_len: usize,
            ok_to_mqtt: u8,
            out_frame: *mut u8,
            out_cap: usize,
            out_len: *mut usize,
        ) -> i32;

        fn meshy_gw_mc_rx_channel_text(
            raw: *const u8,
            len: usize,
            psk: *const u8,
            psk_len: usize,
            out_msg: *mut MeshyDecodedExtMsg,
        ) -> i32;

        fn meshy_gw_mc_tx_channel_text(
            psk: *const u8,
            psk_len: usize,
            timestamp: u32,
            text: *const u8,
            text_len: usize,
            out_frame: *mut u8,
            out_cap: usize,
            out_len: *mut usize,
        ) -> i32;

        fn meshy_gw_ks_verify_beacon(
            frame: *const u8,
            len: usize,
            out_node_id: *mut u8,
            out_ed_pub: *mut u8,
            out_x_pub: *mut u8,
        ) -> i32;

        fn meshy_gw_ks_decode_gateway_envelope(
            cbor: *const u8,
            len: usize,
            out_src_family: *mut u8,
            out_trust_tier: *mut u8,
            out_dedup_key: *mut u8,
        ) -> i32;
    }

    fn msg_to_envelope(
        msg: &MeshyDecodedExtMsg,
        src_tag: &str,
        dst_net_family: u8,
        dst_tag: &str,
        rssi_dbm: i16,
        snr_tenths: i16,
    ) -> Result<(GatewayEnvelope, bool), GatewayAdapterError> {
        let (stag, slen) = encode_net_tag(src_tag)?;
        let (dtag, dlen) = encode_net_tag(dst_tag)?;
        let trust_tier = match msg.trust_tier {
            0 => TrustTier::NativeKestrelVerified,
            1 => TrustTier::ExternalStrongSigned,
            2 => TrustTier::ExternalSharedSecret,
            3 => TrustTier::ExternalUnauthenticated,
            _ => {
                return Err(GatewayAdapterError::Gateway(
                    kestrel_core::gateway::GatewayError::InvalidTrustTier,
                ))
            }
        };
        let payload_kind = match msg.payload_kind {
            0 => GatewayPayloadKind::Text,
            1 => GatewayPayloadKind::Position,
            2 => GatewayPayloadKind::Telemetry,
            3 => GatewayPayloadKind::OpaqueBytes,
            _ => {
                return Err(GatewayAdapterError::Gateway(
                    kestrel_core::gateway::GatewayError::InvalidField,
                ))
            }
        };
        let env = GatewayEnvelope {
            dir: GatewayDir::InboundFromExternal,
            src_net_family: msg.src_net_family,
            src_net_tag: stag,
            src_net_tag_len: slen,
            dst_net_family,
            dst_net_tag: dtag,
            dst_net_tag_len: dlen,
            trust_tier,
            origin_addr: msg.origin_addr,
            origin_addr_len: msg.origin_addr_len,
            origin_label: msg.origin_label,
            origin_label_len: msg.origin_label_len,
            origin_msg_id: msg.origin_msg_id,
            origin_msg_id_len: msg.origin_msg_id_len,
            bridge_hops: 0,
            transit_mask: 0,
            payload_kind,
            payload: msg.payload,
            payload_len: msg.payload_len,
            ext_rssi_dbm: Some(rssi_dbm),
            ext_snr_tenths: Some(snr_tenths),
        };
        env.validate()?;
        Ok((env, msg.ok_to_bridge != 0))
    }

    /// Identify a raw LoRa frame via `meshy::identify()`.
    pub fn meshy_identify_frame(
        raw: &[u8],
        sync_word: Option<u8>,
    ) -> Result<(ExternalProtocol, bool), GatewayAdapterError> {
        let mut proto = 0u8;
        let mut wf = 0u8;
        let rc = unsafe {
            meshy_gw_identify(
                raw.as_ptr(),
                raw.len(),
                sync_word.unwrap_or(0),
                u8::from(sync_word.is_some()),
                &raw mut proto,
                &raw mut wf,
            )
        };
        if rc != 0 {
            return Err(GatewayAdapterError::DecodeFailed(rc));
        }
        Ok((ExternalProtocol::from_u8(proto), wf != 0))
    }

    /// Verified Kestrel v1 beacon identity keys decoded by C++ `meshy::kestrel`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct VerifiedBeaconKeys {
        /// 64-bit cryptographic `NodeId`.
        pub node_id: [u8; 8],
        /// 32-byte Ed25519 verifying key.
        pub ed_pub: [u8; 32],
        /// 32-byte X25519 static public key.
        pub x_pub: [u8; 32],
    }

    /// Verify a Rust-generated Kestrel v1 `BEACON_IDENTITY` frame using C++ `meshy::kestrel`.
    pub fn meshy_verify_kestrel_beacon(
        frame: &[u8],
    ) -> Result<VerifiedBeaconKeys, GatewayAdapterError> {
        let mut nid = [0u8; 8];
        let mut ed = [0u8; 32];
        let mut xp = [0u8; 32];
        let rc = unsafe {
            meshy_gw_ks_verify_beacon(
                frame.as_ptr(),
                frame.len(),
                nid.as_mut_ptr(),
                ed.as_mut_ptr(),
                xp.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(GatewayAdapterError::DecodeFailed(rc));
        }
        Ok(VerifiedBeaconKeys {
            node_id: nid,
            ed_pub: ed,
            x_pub: xp,
        })
    }

    /// Decode a Kestrel `GatewayEnvelope` CBOR payload via C++ `meshy::kestrel`, returning
    /// `(src_net_family, trust_tier, dedup_key)`.
    pub fn meshy_decode_kestrel_gateway_envelope(
        cbor: &[u8],
    ) -> Result<(u8, u8, [u8; 16]), GatewayAdapterError> {
        let mut fam = 0u8;
        let mut tier = 0u8;
        let mut dedup = [0u8; 16];
        let rc = unsafe {
            meshy_gw_ks_decode_gateway_envelope(
                cbor.as_ptr(),
                cbor.len(),
                &raw mut fam,
                &raw mut tier,
                dedup.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(GatewayAdapterError::DecodeFailed(rc));
        }
        Ok((fam, tier, dedup))
    }

    /// Live Meshtastic-compatible gateway radio adapter backed by `meshy::MeshSession`.
    pub struct MeshyMeshtasticAdapter {
        sess: *mut MeshyMtSession,
        net_tag: String,
    }

    impl MeshyMeshtasticAdapter {
        /// Create a new Meshtastic gateway adapter on US915 LongFast default channel.
        pub fn new(node_num: u32, net_tag: &str) -> Result<Self, GatewayAdapterError> {
            let _ = encode_net_tag(net_tag)?;
            let sess = unsafe { meshy_gw_mt_new(node_num) };
            if sess.is_null() {
                return Err(GatewayAdapterError::MeshyNotLinked);
            }
            Ok(Self {
                sess,
                net_tag: net_tag.to_string(),
            })
        }

        /// Build a real broadcast text frame on channel 0 using `meshy::MeshSession::buildTextTx`.
        pub fn build_broadcast_text(
            &mut self,
            text: &str,
            ok_to_mqtt: bool,
            out: &mut [u8],
        ) -> Result<usize, GatewayAdapterError> {
            let mut out_len = 0usize;
            let rc = unsafe {
                meshy_gw_mt_tx_text(
                    self.sess,
                    0,
                    0xFFFF_FFFF,
                    text.as_ptr(),
                    text.len(),
                    u8::from(ok_to_mqtt),
                    out.as_mut_ptr(),
                    out.len(),
                    &raw mut out_len,
                )
            };
            if rc != 0 {
                return Err(GatewayAdapterError::EncodeFailed(rc));
            }
            Ok(out_len)
        }
    }

    impl Drop for MeshyMeshtasticAdapter {
        fn drop(&mut self) {
            if !self.sess.is_null() {
                unsafe { meshy_gw_mt_free(self.sess) };
                self.sess = core::ptr::null_mut();
            }
        }
    }

    impl ExternalRadioAdapter for MeshyMeshtasticAdapter {
        fn net_family(&self) -> u8 {
            net_family::EXT_LORA_PSK
        }

        fn net_tag(&self) -> &str {
            &self.net_tag
        }

        fn decode_rf_to_envelope(
            &mut self,
            raw: &[u8],
            rssi_dbm: i16,
            snr_tenths: i16,
            dst_net_family: u8,
            dst_net_tag: &str,
        ) -> Result<(GatewayEnvelope, bool), GatewayAdapterError> {
            let mut msg = MeshyDecodedExtMsg::default();
            let rc = unsafe {
                meshy_gw_mt_rx_frame(
                    self.sess,
                    raw.as_ptr(),
                    raw.len(),
                    f32::from(rssi_dbm),
                    f32::from(snr_tenths) / 10.0,
                    &raw mut msg,
                )
            };
            if rc != 0 {
                return Err(GatewayAdapterError::DecodeFailed(rc));
            }
            msg_to_envelope(
                &msg,
                &self.net_tag,
                dst_net_family,
                dst_net_tag,
                rssi_dbm,
                snr_tenths,
            )
        }

        fn encode_envelope_to_rf(
            &mut self,
            env: &GatewayEnvelope,
            out: &mut [u8],
        ) -> Result<usize, GatewayAdapterError> {
            let text = format!(
                "[{}]: {}",
                env.origin_label_str(),
                core::str::from_utf8(env.payload_bytes()).unwrap_or("")
            );
            self.build_broadcast_text(&text, true, out)
        }
    }

    /// Live MeshCore-compatible channel gateway adapter backed by `meshy::meshcore`.
    pub struct MeshyMeshCoreAdapter {
        psk: zeroize::Zeroizing<Vec<u8>>,
        net_tag: String,
        tx_timestamp: u32,
    }

    impl MeshyMeshCoreAdapter {
        /// Create a MeshCore channel adapter with a 16- or 32-byte channel PSK.
        pub fn new(
            psk: &[u8],
            net_tag: &str,
            start_timestamp: u32,
        ) -> Result<Self, GatewayAdapterError> {
            let _ = encode_net_tag(net_tag)?;
            if psk.len() != 16 && psk.len() != 32 {
                return Err(GatewayAdapterError::DecodeFailed(-4));
            }
            Ok(Self {
                psk: zeroize::Zeroizing::new(psk.to_vec()),
                net_tag: net_tag.to_string(),
                tx_timestamp: start_timestamp,
            })
        }

        /// Build a real encrypted MeshCore `GRP_TXT` RF frame via `meshy::meshcore`.
        pub fn build_channel_text(
            &mut self,
            sender_and_text: &str,
            out: &mut [u8],
        ) -> Result<usize, GatewayAdapterError> {
            self.tx_timestamp = self.tx_timestamp.saturating_add(1);
            let mut out_len = 0usize;
            let rc = unsafe {
                meshy_gw_mc_tx_channel_text(
                    self.psk.as_ptr(),
                    self.psk.len(),
                    self.tx_timestamp,
                    sender_and_text.as_ptr(),
                    sender_and_text.len(),
                    out.as_mut_ptr(),
                    out.len(),
                    &raw mut out_len,
                )
            };
            if rc != 0 {
                return Err(GatewayAdapterError::EncodeFailed(rc));
            }
            Ok(out_len)
        }
    }

    impl ExternalRadioAdapter for MeshyMeshCoreAdapter {
        fn net_family(&self) -> u8 {
            net_family::EXT_LORA_REPEATER
        }

        fn net_tag(&self) -> &str {
            &self.net_tag
        }

        fn decode_rf_to_envelope(
            &mut self,
            raw: &[u8],
            rssi_dbm: i16,
            snr_tenths: i16,
            dst_net_family: u8,
            dst_net_tag: &str,
        ) -> Result<(GatewayEnvelope, bool), GatewayAdapterError> {
            let mut msg = MeshyDecodedExtMsg::default();
            let rc = unsafe {
                meshy_gw_mc_rx_channel_text(
                    raw.as_ptr(),
                    raw.len(),
                    self.psk.as_ptr(),
                    self.psk.len(),
                    &raw mut msg,
                )
            };
            if rc != 0 {
                return Err(GatewayAdapterError::DecodeFailed(rc));
            }
            msg_to_envelope(
                &msg,
                &self.net_tag,
                dst_net_family,
                dst_net_tag,
                rssi_dbm,
                snr_tenths,
            )
        }

        fn encode_envelope_to_rf(
            &mut self,
            env: &GatewayEnvelope,
            out: &mut [u8],
        ) -> Result<usize, GatewayAdapterError> {
            let body = format!(
                "{}: {}",
                env.origin_label_str(),
                core::str::from_utf8(env.payload_bytes()).unwrap_or("")
            );
            self.build_channel_text(&body, out)
        }
    }
}

#[cfg(has_meshy_ffi)]
pub use ffi::{
    meshy_decode_kestrel_gateway_envelope, meshy_identify_frame, meshy_verify_kestrel_beacon,
    MeshyMeshCoreAdapter, MeshyMeshtasticAdapter, VerifiedBeaconKeys,
};

#[cfg(test)]
mod tests {
    use super::*;
    use kestrel_core::gateway::KIND_MASK_TEXT;

    fn make_rule(
        rule_id: u8,
        src_family: u8,
        src_tag: &str,
        dst_family: u8,
        dst_tag: &str,
        max_trust_tier: u8,
    ) -> BridgePolicyRule {
        let (stag, slen) = encode_net_tag(src_tag).unwrap_or(([0u8; MAX_NET_TAG_LEN], 0));
        let (dtag, dlen) = encode_net_tag(dst_tag).unwrap_or(([0u8; MAX_NET_TAG_LEN], 0));
        BridgePolicyRule {
            rule_id,
            enabled: true,
            src_net_family: src_family,
            src_net_tag: stag,
            src_net_tag_len: slen,
            dst_net_family: dst_family,
            dst_net_tag: dtag,
            dst_net_tag_len: dlen,
            allowed_kinds: KIND_MASK_TEXT,
            max_trust_tier,
            max_bridge_hops: 2,
            max_msgs_per_min: 10,
        }
    }

    struct MockAdapter {
        family: u8,
        tag: String,
        trust_tier: TrustTier,
        last_encoded: Vec<u8>,
    }

    impl ExternalRadioAdapter for MockAdapter {
        fn net_family(&self) -> u8 {
            self.family
        }
        fn net_tag(&self) -> &str {
            &self.tag
        }
        fn decode_rf_to_envelope(
            &mut self,
            raw: &[u8],
            rssi_dbm: i16,
            snr_tenths: i16,
            dst_net_family: u8,
            dst_net_tag: &str,
        ) -> Result<(GatewayEnvelope, bool), GatewayAdapterError> {
            let (stag, slen) = encode_net_tag(&self.tag)?;
            let (dtag, dlen) = encode_net_tag(dst_net_tag)?;
            let mut origin_addr = [0u8; MAX_ORIGIN_ADDR_LEN];
            if let Some(s) = origin_addr.get_mut(..4) {
                s.copy_from_slice(&[0xCA, 0xFE, 0xBA, 0xBE]);
            }
            let mut origin_label = [0u8; MAX_ORIGIN_LABEL_LEN];
            if let Some(s) = origin_label.get_mut(..4) {
                s.copy_from_slice(b"peer");
            }
            let mut origin_msg_id = [0u8; MAX_ORIGIN_MSG_ID_LEN];
            if let Some(s) = origin_msg_id.get_mut(..4) {
                s.copy_from_slice(&[1, 2, 3, 4]);
            }
            let mut payload = [0u8; MAX_GATEWAY_PAYLOAD_LEN];
            let n = raw.len().min(MAX_GATEWAY_PAYLOAD_LEN);
            if let (Some(dst), Some(src)) = (payload.get_mut(..n), raw.get(..n)) {
                dst.copy_from_slice(src);
            }
            Ok((
                GatewayEnvelope {
                    dir: GatewayDir::InboundFromExternal,
                    src_net_family: self.family,
                    src_net_tag: stag,
                    src_net_tag_len: slen,
                    dst_net_family,
                    dst_net_tag: dtag,
                    dst_net_tag_len: dlen,
                    trust_tier: self.trust_tier,
                    origin_addr,
                    origin_addr_len: 4,
                    origin_label,
                    origin_label_len: 4,
                    origin_msg_id,
                    origin_msg_id_len: 4,
                    bridge_hops: 0,
                    transit_mask: 0,
                    payload_kind: GatewayPayloadKind::Text,
                    payload,
                    payload_len: n as u16,
                    ext_rssi_dbm: Some(rssi_dbm),
                    ext_snr_tenths: Some(snr_tenths),
                },
                true,
            ))
        }

        fn encode_envelope_to_rf(
            &mut self,
            env: &GatewayEnvelope,
            out: &mut [u8],
        ) -> Result<usize, GatewayAdapterError> {
            let p = env.payload_bytes();
            if p.len() > out.len() {
                return Err(GatewayAdapterError::BufferTooSmall);
            }
            if let Some(dst) = out.get_mut(..p.len()) {
                dst.copy_from_slice(p);
            }
            self.last_encoded = p.to_vec();
            Ok(p.len())
        }
    }

    #[test]
    fn default_deny_and_axiom_g3_consent_enforced() {
        let mut bridge = MultiProtocolBridge::new();
        let mut mt = MockAdapter {
            family: net_family::EXT_LORA_PSK,
            tag: "mt-lf".to_string(),
            trust_tier: TrustTier::ExternalSharedSecret,
            last_encoded: Vec::new(),
        };

        // Axiom G5: default-deny when master switch is off
        let denied = bridge.ingress_external_to_kestrel(&mut mt, b"hi", -80, 65, "ks-main", 1_000);
        assert_eq!(
            denied,
            Err(GatewayAdapterError::PolicyDenied(
                BridgeDenyReason::MasterDisabled
            ))
        );

        bridge.set_master_enabled(true);
        assert!(bridge
            .upsert_rule(make_rule(
                0,
                net_family::KESTREL,
                "ks-main",
                net_family::EXT_LORA_PSK,
                "mt-lf",
                2
            ))
            .is_ok());

        // Axiom G3: native Kestrel message with ok_to_bridge = false MUST be denied
        let mut rf = [0u8; 255];
        let no_consent = bridge.egress_kestrel_to_external(
            &mut mt,
            "ks-main",
            &[1, 2, 3, 4, 5, 6, 7, 8],
            "Alice",
            1,
            1,
            false,
            "private kestrel msg",
            2_000,
            &mut rf,
        );
        assert_eq!(
            no_consent,
            Err(GatewayAdapterError::PolicyDenied(
                BridgeDenyReason::MissingBridgeConsent
            ))
        );

        // With ok_to_bridge = true, egress succeeds
        let ok = bridge.egress_kestrel_to_external(
            &mut mt,
            "ks-main",
            &[1, 2, 3, 4, 5, 6, 7, 8],
            "Alice",
            1,
            2,
            true,
            "bridgeable kestrel msg",
            3_000,
            &mut rf,
        );
        assert!(ok.is_ok());
        assert_eq!(mt.last_encoded, b"bridgeable kestrel msg");
    }

    #[cfg(has_meshy_ffi)]
    #[test]
    fn real_meshy_meshtastic_to_kestrel_group_and_cpp_verify() {
        use kestrel_core::crypto::{KeyStore, NodeIdentity};
        use kestrel_core::group::{GroupChannel, GroupMode};

        let Ok(mut sender_radio) = MeshyMeshtasticAdapter::new(0x0000_CAFE, "mt-lf") else {
            unreachable!();
        };
        let Ok(mut gateway_radio) = MeshyMeshtasticAdapter::new(0x1234_5678, "mt-lf") else {
            unreachable!();
        };

        let mut rf_buf = [0u8; 255];
        let rf_len = sender_radio
            .build_broadcast_text("Alert from Meshtastic hill node!", true, &mut rf_buf)
            .ok()
            .unwrap_or(0);
        assert!(rf_len > 20);
        assert_eq!(
            meshy_identify_frame(rf_buf.get(..rf_len).unwrap_or(&[]), Some(0x2B)),
            Ok((ExternalProtocol::Meshtastic, true))
        );

        let mut bridge = MultiProtocolBridge::new();
        bridge.set_master_enabled(true);
        assert!(bridge
            .upsert_rule(make_rule(
                0,
                net_family::EXT_LORA_PSK,
                "mt-lf",
                net_family::KESTREL,
                "ks-main",
                2
            ))
            .is_ok());

        let ing = bridge.ingress_external_to_kestrel(
            &mut gateway_radio,
            rf_buf.get(..rf_len).unwrap_or(&[]),
            -84,
            75,
            "ks-main",
            10_000,
        );
        let Ok(outcome) = ing else {
            assert!(ing.is_ok());
            return;
        };
        assert_eq!(outcome.rule_id, 0);
        assert_eq!(outcome.envelope.trust_tier, TrustTier::ExternalSharedSecret);
        assert_eq!(outcome.envelope.bridge_hops, 1);
        assert_eq!(
            outcome.envelope.payload_bytes(),
            b"Alert from Meshtastic hill node!"
        );

        // Cross-verify Rust GatewayEnvelope CBOR inside C++ meshy::kestrel
        assert_eq!(
            meshy_decode_kestrel_gateway_envelope(&outcome.cbor_bytes),
            Ok((
                net_family::EXT_LORA_PSK,
                TrustTier::ExternalSharedSecret as u8,
                outcome.envelope.dedup_key()
            ))
        );

        // Carry GatewayEnvelope CBOR inside an Ed25519-signed Kestrel Mode A group frame
        let Ok(gw_id) = NodeIdentity::from_seeds([0x41u8; 32], [0x42u8; 32]) else {
            unreachable!();
        };
        let mut ks = KeyStore::<4, 4>::new();
        assert!(ks
            .pin_peer(*gw_id.node_id(), *gw_id.ed_pub(), *gw_id.x_pub())
            .is_ok());
        let Ok(mut grp_tx) =
            GroupChannel::<4>::new([0x99u8; 32], GroupMode::SignedSenderKeys, None)
        else {
            unreachable!();
        };
        let Ok(mut grp_rx) =
            GroupChannel::<4>::new([0x99u8; 32], GroupMode::SignedSenderKeys, None)
        else {
            unreachable!();
        };
        assert!(grp_tx
            .set_sender_chain(*gw_id.node_id(), [0x77u8; 32])
            .is_ok());
        assert!(grp_rx
            .set_sender_chain(*gw_id.node_id(), [0x77u8; 32])
            .is_ok());

        let mut ks_frame = [0u8; 255];
        let ks_len = grp_tx
            .encrypt_group(&gw_id, 1, 1, &outcome.cbor_bytes, 3, false, &mut ks_frame)
            .ok()
            .unwrap_or(0);
        let mut pt_out = [0u8; 255];
        let dec = grp_rx.decrypt_group(ks_frame.get(..ks_len).unwrap_or(&[]), &ks, &mut pt_out);
        let pt_len = dec.ok().map_or(0, |d| d.plaintext_len);
        assert_eq!(
            GatewayEnvelope::decode_cbor(pt_out.get(..pt_len).unwrap_or(&[])),
            Ok(outcome.envelope)
        );
    }

    #[cfg(has_meshy_ffi)]
    #[test]
    fn real_meshy_kestrel_beacon_rust_to_cpp_verify() {
        use kestrel_core::crypto::NodeIdentity;

        let Ok(gw_id) = NodeIdentity::from_seeds([0x41u8; 32], [0x42u8; 32]) else {
            unreachable!();
        };
        let mut beacon = [0u8; 255];
        let beacon_len = gw_id
            .build_beacon(1, 1, &[], 3, false, &mut beacon)
            .ok()
            .unwrap_or(0);
        assert_eq!(
            meshy_verify_kestrel_beacon(beacon.get(..beacon_len).unwrap_or(&[])),
            Ok(VerifiedBeaconKeys {
                node_id: *gw_id.node_id(),
                ed_pub: *gw_id.ed_pub(),
                x_pub: *gw_id.x_pub(),
            })
        );
        assert_eq!(
            meshy_identify_frame(beacon.get(..beacon_len).unwrap_or(&[]), Some(0x56)),
            Ok((ExternalProtocol::Kestrel, true))
        );
    }

    #[cfg(has_meshy_ffi)]
    #[test]
    fn real_meshy_selective_cross_mesh_meshtastic_to_meshcore_and_dedup() {
        let Ok(mut origin_mt) = MeshyMeshtasticAdapter::new(0x0000_CAFE, "mt-lf") else {
            unreachable!();
        };
        let Ok(mut ingress_mt) = MeshyMeshtasticAdapter::new(0x1234_5678, "mt-lf") else {
            unreachable!();
        };
        let psk = [0x8Bu8; 16];
        let Ok(mut egress_mc) = MeshyMeshCoreAdapter::new(&psk, "mc-pub", 1_765_137_600) else {
            unreachable!();
        };
        let Ok(mut receiver_mc) = MeshyMeshCoreAdapter::new(&psk, "mc-pub", 1_765_137_600) else {
            unreachable!();
        };

        let mut bridge = MultiProtocolBridge::new();
        bridge.set_master_enabled(true);
        assert!(bridge
            .upsert_rule(make_rule(
                1,
                net_family::EXT_LORA_PSK,
                "mt-lf",
                net_family::EXT_LORA_REPEATER,
                "mc-pub",
                2
            ))
            .is_ok());

        let mut inbound_rf = [0u8; 255];
        let inbound_len = origin_mt
            .build_broadcast_text("Cross-mesh hello!", true, &mut inbound_rf)
            .ok()
            .unwrap_or(0);
        let mut outbound_rf = [0u8; 255];
        let bridged = bridge.bridge_external_to_external(
            &mut ingress_mt,
            &mut egress_mc,
            inbound_rf.get(..inbound_len).unwrap_or(&[]),
            -82,
            80,
            20_000,
            &mut outbound_rf,
        );
        let Ok((outcome, outbound_len)) = bridged else {
            assert!(bridged.is_ok());
            return;
        };
        assert_eq!(outcome.rule_id, 1);
        assert_eq!(
            outcome.envelope.transit_mask,
            1u32 << net_family::EXT_LORA_PSK
        );
        assert_eq!(
            meshy_identify_frame(outbound_rf.get(..outbound_len).unwrap_or(&[]), Some(0x12)),
            Ok((ExternalProtocol::MeshCore, true))
        );

        let rx = receiver_mc.decode_rf_to_envelope(
            outbound_rf.get(..outbound_len).unwrap_or(&[]),
            -75,
            90,
            net_family::KESTREL,
            "ks-main",
        );
        let Ok((env, _)) = rx else {
            assert!(rx.is_ok());
            return;
        };
        assert_eq!(env.payload_bytes(), b"!0000cafe: Cross-mesh hello!");

        // Axiom G4: duplicate bridged frame MUST be rejected
        let Ok(mut fresh_mt) = MeshyMeshtasticAdapter::new(0x1234_5678, "mt-lf") else {
            unreachable!();
        };
        let dup = bridge.bridge_external_to_external(
            &mut fresh_mt,
            &mut egress_mc,
            inbound_rf.get(..inbound_len).unwrap_or(&[]),
            -82,
            80,
            21_000,
            &mut outbound_rf,
        );
        assert_eq!(
            dup,
            Err(GatewayAdapterError::PolicyDenied(
                BridgeDenyReason::DuplicateBridgedFrame
            ))
        );
    }
}
