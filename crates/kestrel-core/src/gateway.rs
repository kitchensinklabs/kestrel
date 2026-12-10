// SPDX-License-Identifier: Apache-2.0 OR MIT

//! RFC-0006 §4–§5 multi-radio gateway envelopes (`app_port = 6`), DM-only
//! gateway control (`app_port = 7`), and fail-closed selective bridging policy
//! engine (`BridgePolicyEngine`, `KENC` magic `KGWP`).
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap allocation, and
//! 100% clean-slate: external network families are represented purely as opaque
//! 1-byte identifiers with zero foreign wire-format code in `kestrel-core`.

use blake2::{Blake2s256, Digest};

use crate::cbor::{validate_deterministic_cbor, CborError, CborReader, CborWriter};
use crate::crypto::{APP_PORT_GATEWAY_CONTROL, APP_PORT_GATEWAY_ENVELOPE};

/// Maximum ASCII byte length of a `src_net_tag` or `dst_net_tag`.
pub const MAX_NET_TAG_LEN: usize = 16;
/// Maximum byte length of an opaque external `origin_addr`.
pub const MAX_ORIGIN_ADDR_LEN: usize = 32;
/// Maximum UTF-8 byte length of a sanitized `origin_label`.
pub const MAX_ORIGIN_LABEL_LEN: usize = 24;
/// Maximum byte length of an `origin_msg_id` deduplication token.
pub const MAX_ORIGIN_MSG_ID_LEN: usize = 16;
/// Minimum byte length of an `origin_msg_id`.
pub const MIN_ORIGIN_MSG_ID_LEN: usize = 4;
/// Maximum payload bytes inside a `GatewayEnvelope` (`256 B` over BLE piconet).
pub const MAX_GATEWAY_PAYLOAD_LEN: usize = 256;
/// Hard ceiling on cross-network `bridge_hops` (`RFC-0006 §1 Axiom G4`).
pub const MAX_BRIDGE_HOPS: u8 = 2;

/// Maximum number of persisted `BridgePolicyRule` entries (`RFC-0006 §5.1`).
pub const MAX_BRIDGE_RULES: usize = 8;
/// Cross-mesh deduplication ring size (`RFC-0006 §5.2`).
pub const GW_DEDUP_RING_SIZE: usize = 64;
/// Cross-mesh deduplication TTL in milliseconds (`10 minutes`).
pub const GW_DEDUP_TTL_MS: u64 = 600_000;
/// Hard upper bound on per-rule token-bucket rate (`30 msgs/min`).
pub const MAX_RULE_MSGS_PER_MIN: u16 = 30;
/// `KENC` v1 storage filename for persisted bridge policy (`RFC-0006 §5.1`).
pub const GW_POLICY_STORAGE_KEY: &str = "gw_pol.bin";
/// Binary persistence magic for `gw_pol.bin`.
pub const GW_POLICY_MAGIC: [u8; 4] = *b"KGWP";
/// Binary persistence format version.
pub const GW_POLICY_FORMAT_VERSION: u8 = 1;
/// Serialized byte length per `BridgePolicyRule` inside `gw_pol.bin`.
pub const BRIDGE_RULE_RECORD_BYTES: usize = 43;
/// Maximum serialized byte length of `gw_pol.bin` (`7 + 8 * 43 = 351 B`).
pub const MAX_GW_POLICY_BLOB_BYTES: usize = 7 + MAX_BRIDGE_RULES * BRIDGE_RULE_RECORD_BYTES;

/// Allowed payload kind bitmask bit: UTF-8 Text (`GatewayPayloadKind::Text`).
pub const KIND_MASK_TEXT: u8 = 1 << 0;
/// Allowed payload kind bitmask bit: Position CBOR.
pub const KIND_MASK_POSITION: u8 = 1 << 1;
/// Allowed payload kind bitmask bit: Telemetry CBOR.
pub const KIND_MASK_TELEMETRY: u8 = 1 << 2;
/// Allowed payload kind bitmask bit: Opaque Bytes (disabled by default).
pub const KIND_MASK_OPAQUE: u8 = 1 << 3;

/// Gateway capability flag: external RX active.
pub const GW_CAP_RX_ACTIVE: u16 = 1 << 0;
/// Gateway capability flag: external TX active.
pub const GW_CAP_TX_ACTIVE: u16 = 1 << 1;
/// Gateway capability flag: bridge master switch enabled.
pub const GW_CAP_BRIDGE_MASTER_ON: u16 = 1 << 2;
/// Gateway capability flag: external protocol adapter ready.
pub const GW_CAP_ADAPTER_READY: u16 = 1 << 3;

/// Mandatory non-downgrade trust classification (`RFC-0006 §4.1`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TrustTier {
    /// Native Kestrel crypto (FORBIDDEN for external origins inside `GatewayEnvelope`).
    NativeKestrelVerified = 0,
    /// External network with gateway-verified per-sender asymmetric signature.
    ExternalStrongSigned = 1,
    /// External network using shared channel PSK / static group secret (spoofable).
    ExternalSharedSecret = 2,
    /// External cleartext or unverified sender key.
    ExternalUnauthenticated = 3,
}

impl TrustTier {
    /// Decode from wire integer (`0..=3`).
    pub fn from_u8(v: u8) -> Result<Self, GatewayError> {
        match v {
            0 => Ok(Self::NativeKestrelVerified),
            1 => Ok(Self::ExternalStrongSigned),
            2 => Ok(Self::ExternalSharedSecret),
            3 => Ok(Self::ExternalUnauthenticated),
            _ => Err(GatewayError::InvalidTrustTier),
        }
    }

    /// Short UI indicator suffix (`RFC-0006 §7.1`).
    #[must_use]
    pub const fn badge_marker(self) -> char {
        match self {
            Self::NativeKestrelVerified => '*',
            Self::ExternalStrongSigned => '+',
            Self::ExternalSharedSecret => '~',
            Self::ExternalUnauthenticated => '!',
        }
    }
}

/// Clean-slate opaque external network family identifiers (`RFC-0006 §4.2`).
pub mod net_family {
    /// Native Kestrel mesh (`RFC-0002..0005`).
    pub const KESTREL: u8 = 0;
    /// External shared-PSK sub-GHz LoRa broadcast mesh adapter.
    pub const EXT_LORA_PSK: u8 = 1;
    /// External path-routed sub-GHz LoRa repeater/room-server adapter.
    pub const EXT_LORA_REPEATER: u8 = 2;
    /// External transport-agnostic cryptographic internetwork adapter.
    pub const EXT_CRYPTO_NET: u8 = 3;
    /// External packet radio / AX.25 adapter.
    pub const EXT_PACKET_RADIO: u8 = 4;
}

/// Envelope transfer direction (`RFC-0006 §4.3`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatewayDir {
    /// External network -> Gateway -> Kestrel handheld/group.
    InboundFromExternal = 0,
    /// Kestrel handheld/group -> Gateway -> External network.
    OutboundToExternal = 1,
    /// External network A -> Gateway/Hub -> External network B.
    CrossNetworkBridge = 2,
}

impl GatewayDir {
    fn from_u8(v: u8) -> Result<Self, GatewayError> {
        match v {
            0 => Ok(Self::InboundFromExternal),
            1 => Ok(Self::OutboundToExternal),
            2 => Ok(Self::CrossNetworkBridge),
            _ => Err(GatewayError::InvalidField),
        }
    }
}

/// Payload representation inside `GatewayEnvelope` (`RFC-0006 §4.3`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatewayPayloadKind {
    /// UTF-8 text message (encoded as CBOR `tstr`).
    Text = 0,
    /// Position Deterministic CBOR blob (encoded as CBOR `bstr`).
    Position = 1,
    /// Telemetry Deterministic CBOR blob (encoded as CBOR `bstr`).
    Telemetry = 2,
    /// Opaque bytes (encoded as CBOR `bstr`).
    OpaqueBytes = 3,
}

impl GatewayPayloadKind {
    fn from_u8(v: u8) -> Result<Self, GatewayError> {
        match v {
            0 => Ok(Self::Text),
            1 => Ok(Self::Position),
            2 => Ok(Self::Telemetry),
            3 => Ok(Self::OpaqueBytes),
            _ => Err(GatewayError::InvalidField),
        }
    }

    /// Corresponding bit in `BridgePolicyRule::allowed_kinds`.
    #[must_use]
    pub const fn mask_bit(self) -> u8 {
        1u8 << (self as u8)
    }
}

/// Errors produced by `GatewayEnvelope`, `GatewayControl`, or `BridgePolicyEngine` codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatewayError {
    /// Underlying Deterministic CBOR error.
    Cbor(CborError),
    /// Output buffer too small.
    BufferTooSmall,
    /// Unexpected `app_port` (not 6 or 7).
    WrongAppPort,
    /// Axiom G1 violation: `trust_tier == 0` for external origin or out of range.
    InvalidTrustTier,
    /// Axiom G4 violation: `bridge_hops > MAX_BRIDGE_HOPS`.
    BridgeHopLimitExceeded,
    /// Invalid network tag (empty, > 16 B, or non-printable ASCII).
    InvalidNetTag,
    /// Invalid origin label (> 24 B, non-UTF-8, or contains control characters).
    InvalidOriginLabel,
    /// Invalid field value, missing mandatory key, or length out of bounds.
    InvalidField,
    /// Persisted policy blob corrupt or unsupported version.
    CorruptPolicyBlob,
    /// Rule table full (`MAX_BRIDGE_RULES = 8`).
    RuleTableFull,
}

impl From<CborError> for GatewayError {
    fn from(err: CborError) -> Self {
        Self::Cbor(err)
    }
}

fn validate_net_tag(tag: &str) -> Result<(), GatewayError> {
    let b = tag.as_bytes();
    if b.is_empty() || b.len() > MAX_NET_TAG_LEN {
        return Err(GatewayError::InvalidNetTag);
    }
    if !b
        .iter()
        .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
    {
        return Err(GatewayError::InvalidNetTag);
    }
    Ok(())
}

fn validate_rule_src_net_tag(tag: &str) -> Result<(), GatewayError> {
    if tag == "*" {
        return Ok(());
    }
    validate_net_tag(tag)
}

const fn family_transit_bit(family: u8) -> u32 {
    // RFC-0006 §5.2 (`KA-34`): private families >= 32 map to bit 31 (`1 << min(family, 31)`)
    // so loop detection stays active for private external network families 128..=255.
    let shift = if family < 32 { family } else { 31 };
    1u32 << shift
}

fn validate_origin_label(label: &str) -> Result<(), GatewayError> {
    let b = label.as_bytes();
    if b.len() > MAX_ORIGIN_LABEL_LEN {
        return Err(GatewayError::InvalidOriginLabel);
    }
    if b.iter().any(|&c| c < 0x20 || c == 0x7F) {
        return Err(GatewayError::InvalidOriginLabel);
    }
    Ok(())
}

fn copy_bounded<const N: usize>(src: &[u8]) -> Result<([u8; N], u8), GatewayError> {
    if src.len() > N {
        return Err(GatewayError::InvalidField);
    }
    let mut buf = [0u8; N];
    if let Some(dst) = buf.get_mut(..src.len()) {
        dst.copy_from_slice(src);
    }
    Ok((buf, src.len() as u8))
}

/// Fixed-capacity, zero-heap `GatewayEnvelope` (`app_port = 6`, `RFC-0006 §4.3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayEnvelope {
    /// Transfer direction.
    pub dir: GatewayDir,
    /// Source `NetworkFamily` (`0 = Kestrel`, `1..=255 = external adapter`).
    pub src_net_family: u8,
    /// Printable ASCII source network/channel tag (`1..=16` bytes).
    pub src_net_tag: [u8; MAX_NET_TAG_LEN],
    /// Active length of `src_net_tag`.
    pub src_net_tag_len: u8,
    /// Destination `NetworkFamily`.
    pub dst_net_family: u8,
    /// Printable ASCII destination network/channel tag (`1..=16` bytes).
    pub dst_net_tag: [u8; MAX_NET_TAG_LEN],
    /// Active length of `dst_net_tag`.
    pub dst_net_tag_len: u8,
    /// Non-downgrade provenance trust tier (`1..=3` for external origin; NEVER `0`).
    pub trust_tier: TrustTier,
    /// Opaque sender address/key hash on the origin network (`1..=32` bytes).
    pub origin_addr: [u8; MAX_ORIGIN_ADDR_LEN],
    /// Active length of `origin_addr`.
    pub origin_addr_len: u8,
    /// Sanitized UTF-8 sender label (`0..=24` bytes, no control characters).
    pub origin_label: [u8; MAX_ORIGIN_LABEL_LEN],
    /// Active length of `origin_label`.
    pub origin_label_len: u8,
    /// Origin message ID or content hash (`4..=16` bytes).
    pub origin_msg_id: [u8; MAX_ORIGIN_MSG_ID_LEN],
    /// Active length of `origin_msg_id`.
    pub origin_msg_id_len: u8,
    /// Cross-network hop count (`0..=2`).
    pub bridge_hops: u8,
    /// Bitmask of `NetworkFamily` IDs already traversed.
    pub transit_mask: u32,
    /// Payload representation.
    pub payload_kind: GatewayPayloadKind,
    /// Payload bytes (valid UTF-8 when `payload_kind == Text`).
    pub payload: [u8; MAX_GATEWAY_PAYLOAD_LEN],
    /// Active byte length of `payload`.
    pub payload_len: u16,
    /// Optional external-PHY RX RSSI in dBm.
    pub ext_rssi_dbm: Option<i16>,
    /// Optional external-PHY RX SNR in tenths of dB.
    pub ext_snr_tenths: Option<i16>,
}

impl GatewayEnvelope {
    /// Borrow `src_net_tag` as a `&str`.
    #[must_use]
    pub fn src_net_tag_str(&self) -> &str {
        let len = usize::from(self.src_net_tag_len).min(MAX_NET_TAG_LEN);
        self.src_net_tag
            .get(..len)
            .and_then(|s| core::str::from_utf8(s).ok())
            .unwrap_or("")
    }

    /// Borrow `dst_net_tag` as a `&str`.
    #[must_use]
    pub fn dst_net_tag_str(&self) -> &str {
        let len = usize::from(self.dst_net_tag_len).min(MAX_NET_TAG_LEN);
        self.dst_net_tag
            .get(..len)
            .and_then(|s| core::str::from_utf8(s).ok())
            .unwrap_or("")
    }

    /// Borrow `origin_label` as a `&str`.
    #[must_use]
    pub fn origin_label_str(&self) -> &str {
        let len = usize::from(self.origin_label_len).min(MAX_ORIGIN_LABEL_LEN);
        self.origin_label
            .get(..len)
            .and_then(|s| core::str::from_utf8(s).ok())
            .unwrap_or("")
    }

    /// Borrow active `origin_addr` bytes.
    #[must_use]
    pub fn origin_addr_bytes(&self) -> &[u8] {
        let len = usize::from(self.origin_addr_len).min(MAX_ORIGIN_ADDR_LEN);
        self.origin_addr.get(..len).unwrap_or(&[])
    }

    /// Borrow active `origin_msg_id` bytes.
    #[must_use]
    pub fn origin_msg_id_bytes(&self) -> &[u8] {
        let len = usize::from(self.origin_msg_id_len).min(MAX_ORIGIN_MSG_ID_LEN);
        self.origin_msg_id.get(..len).unwrap_or(&[])
    }

    /// Borrow active `payload` bytes.
    #[must_use]
    pub fn payload_bytes(&self) -> &[u8] {
        let len = usize::from(self.payload_len).min(MAX_GATEWAY_PAYLOAD_LEN);
        self.payload.get(..len).unwrap_or(&[])
    }

    /// Validate all RFC-0006 §4.3 invariants (Axioms G1 and G4).
    pub fn validate(&self) -> Result<(), GatewayError> {
        // Axiom G1: External and cross-network envelopes can never claim NativeKestrelVerified,
        // and InboundFromExternal envelopes must originate from an external network family (1..=255).
        if (self.src_net_family != net_family::KESTREL
            || self.dir == GatewayDir::InboundFromExternal
            || self.dir == GatewayDir::CrossNetworkBridge)
            && self.trust_tier == TrustTier::NativeKestrelVerified
        {
            return Err(GatewayError::InvalidTrustTier);
        }
        if self.dir == GatewayDir::InboundFromExternal && self.src_net_family == net_family::KESTREL
        {
            return Err(GatewayError::InvalidField);
        }
        if self.bridge_hops > MAX_BRIDGE_HOPS {
            return Err(GatewayError::BridgeHopLimitExceeded);
        }
        let src_tag = self
            .src_net_tag
            .get(..usize::from(self.src_net_tag_len))
            .and_then(|s| core::str::from_utf8(s).ok())
            .ok_or(GatewayError::InvalidNetTag)?;
        validate_net_tag(src_tag)?;
        let dst_tag = self
            .dst_net_tag
            .get(..usize::from(self.dst_net_tag_len))
            .and_then(|s| core::str::from_utf8(s).ok())
            .ok_or(GatewayError::InvalidNetTag)?;
        validate_net_tag(dst_tag)?;
        let orig_lbl = self
            .origin_label
            .get(..usize::from(self.origin_label_len))
            .and_then(|s| core::str::from_utf8(s).ok())
            .ok_or(GatewayError::InvalidOriginLabel)?;
        validate_origin_label(orig_lbl)?;
        let addr_len = usize::from(self.origin_addr_len);
        if addr_len == 0 || addr_len > MAX_ORIGIN_ADDR_LEN {
            return Err(GatewayError::InvalidField);
        }
        let mid_len = usize::from(self.origin_msg_id_len);
        if !(MIN_ORIGIN_MSG_ID_LEN..=MAX_ORIGIN_MSG_ID_LEN).contains(&mid_len) {
            return Err(GatewayError::InvalidField);
        }
        let plen = usize::from(self.payload_len);
        if plen > MAX_GATEWAY_PAYLOAD_LEN {
            return Err(GatewayError::InvalidField);
        }
        if self.payload_kind == GatewayPayloadKind::Text {
            let pslice = self.payload.get(..plen).ok_or(GatewayError::InvalidField)?;
            if core::str::from_utf8(pslice).is_err() {
                return Err(GatewayError::Cbor(CborError::InvalidUtf8));
            }
        }
        Ok(())
    }

    /// Encode as an RFC-0002 outer payload map `{ 0: 6, 1: <GatewayEnvelope map> }`.
    pub fn encode_cbor(&self, out: &mut [u8]) -> Result<usize, GatewayError> {
        self.validate()?;
        let mut pairs = 13usize;
        if self.ext_rssi_dbm.is_some() {
            pairs += 1;
        }
        if self.ext_snr_tenths.is_some() {
            pairs += 1;
        }
        let mut w = CborWriter::new(out);
        w.write_map_header(2)?;
        w.write_uint(0)?;
        w.write_uint(APP_PORT_GATEWAY_ENVELOPE)?;
        w.write_uint(1)?;
        w.write_map_header(pairs)?;

        w.write_uint(0)?;
        w.write_uint(u64::from(self.dir as u8))?;
        w.write_uint(1)?;
        w.write_uint(u64::from(self.src_net_family))?;
        w.write_uint(2)?;
        w.write_tstr(self.src_net_tag_str())?;
        w.write_uint(3)?;
        w.write_uint(u64::from(self.dst_net_family))?;
        w.write_uint(4)?;
        w.write_tstr(self.dst_net_tag_str())?;
        w.write_uint(5)?;
        w.write_uint(u64::from(self.trust_tier as u8))?;
        w.write_uint(6)?;
        w.write_bstr(self.origin_addr_bytes())?;
        w.write_uint(7)?;
        w.write_tstr(self.origin_label_str())?;
        w.write_uint(8)?;
        w.write_bstr(self.origin_msg_id_bytes())?;
        w.write_uint(9)?;
        w.write_uint(u64::from(self.bridge_hops))?;
        w.write_uint(10)?;
        w.write_uint(u64::from(self.transit_mask))?;
        w.write_uint(11)?;
        w.write_uint(u64::from(self.payload_kind as u8))?;
        w.write_uint(12)?;
        if self.payload_kind == GatewayPayloadKind::Text {
            let text = core::str::from_utf8(self.payload_bytes())
                .map_err(|_| GatewayError::Cbor(CborError::InvalidUtf8))?;
            w.write_tstr(text)?;
        } else {
            w.write_bstr(self.payload_bytes())?;
        }
        if let Some(rssi) = self.ext_rssi_dbm {
            w.write_uint(13)?;
            w.write_int(i64::from(rssi))?;
        }
        if let Some(snr) = self.ext_snr_tenths {
            w.write_uint(14)?;
            w.write_int(i64::from(snr))?;
        }
        Ok(w.len())
    }

    /// Strictly decode and validate `{ 0: 6, 1: <GatewayEnvelope map> }` Deterministic CBOR.
    pub fn decode_cbor(buf: &[u8]) -> Result<Self, GatewayError> {
        validate_deterministic_cbor(buf)?;
        let mut r = CborReader::new(buf);
        let outer_pairs = r.read_map_len()?;
        if outer_pairs < 2 {
            return Err(GatewayError::InvalidField);
        }
        if r.read_uint()? != 0 {
            return Err(GatewayError::InvalidField);
        }
        if r.read_uint()? != APP_PORT_GATEWAY_ENVELOPE {
            return Err(GatewayError::WrongAppPort);
        }
        if r.read_uint()? != 1 {
            return Err(GatewayError::InvalidField);
        }
        let inner_pairs = r.read_map_len()?;
        if !(13..=15).contains(&inner_pairs) {
            return Err(GatewayError::InvalidField);
        }

        let dir = read_key_u8(&mut r, 0).and_then(GatewayDir::from_u8)?;
        let src_net_family = read_key_u8(&mut r, 1)?;
        let (src_net_tag, src_net_tag_len) = read_key_tag(&mut r, 2)?;
        let dst_net_family = read_key_u8(&mut r, 3)?;
        let (dst_net_tag, dst_net_tag_len) = read_key_tag(&mut r, 4)?;
        let trust_tier = read_key_u8(&mut r, 5).and_then(TrustTier::from_u8)?;
        if r.read_uint()? != 6 {
            return Err(GatewayError::InvalidField);
        }
        let (origin_addr, origin_addr_len) = copy_bounded::<MAX_ORIGIN_ADDR_LEN>(r.read_bytes()?)?;
        if r.read_uint()? != 7 {
            return Err(GatewayError::InvalidField);
        }
        let lbl_str = r.read_text()?;
        validate_origin_label(lbl_str)?;
        let (origin_label, origin_label_len) =
            copy_bounded::<MAX_ORIGIN_LABEL_LEN>(lbl_str.as_bytes())?;
        if r.read_uint()? != 8 {
            return Err(GatewayError::InvalidField);
        }
        let (origin_msg_id, origin_msg_id_len) =
            copy_bounded::<MAX_ORIGIN_MSG_ID_LEN>(r.read_bytes()?)?;
        let bridge_hops = read_key_u8(&mut r, 9)?;
        if r.read_uint()? != 10 {
            return Err(GatewayError::InvalidField);
        }
        let transit_mask = u32::try_from(r.read_uint()?).map_err(|_| GatewayError::InvalidField)?;
        let payload_kind = read_key_u8(&mut r, 11).and_then(GatewayPayloadKind::from_u8)?;
        let pbytes = decode_envelope_payload(&mut r, payload_kind)?;
        let mut payload = [0u8; MAX_GATEWAY_PAYLOAD_LEN];
        if let Some(dst) = payload.get_mut(..pbytes.len()) {
            dst.copy_from_slice(pbytes);
        }
        let payload_len = pbytes.len() as u16;

        let (ext_rssi_dbm, ext_snr_tenths) = decode_optional_rf_meta(&mut r, inner_pairs)?;
        for _ in 2..outer_pairs {
            let _k = r.read_uint()?;
            r.validate_item(1)?;
        }
        r.finish()?;

        let env = Self {
            dir,
            src_net_family,
            src_net_tag,
            src_net_tag_len,
            dst_net_family,
            dst_net_tag,
            dst_net_tag_len,
            trust_tier,
            origin_addr,
            origin_addr_len,
            origin_label,
            origin_label_len,
            origin_msg_id,
            origin_msg_id_len,
            bridge_hops,
            transit_mask,
            payload_kind,
            payload,
            payload_len,
            ext_rssi_dbm,
            ext_snr_tenths,
        };
        env.validate()?;
        Ok(env)
    }

    /// Compute the canonical 16-byte `BLAKE2s-256` cross-mesh deduplication key (`RFC-0006 §5.2`).
    #[must_use]
    pub fn dedup_key(&self) -> [u8; 16] {
        let mut ph = Blake2s256::new();
        ph.update(self.payload_bytes());
        let payload_hash = ph.finalize();

        let mut h = Blake2s256::new();
        h.update(b"kestrel-v1-gw-dedup");
        h.update([self.src_net_family]);
        h.update(self.origin_msg_id_bytes());
        h.update(payload_hash.as_slice());
        let digest = h.finalize();
        let mut out = [0u8; 16];
        if let Some(src) = digest.as_slice().get(..16) {
            out.copy_from_slice(src);
        }
        out
    }
}

fn read_key_u8(r: &mut CborReader<'_>, expected_key: u64) -> Result<u8, GatewayError> {
    if r.read_uint()? != expected_key {
        return Err(GatewayError::InvalidField);
    }
    u8::try_from(r.read_uint()?).map_err(|_| GatewayError::InvalidField)
}

fn read_key_tag(
    r: &mut CborReader<'_>,
    expected_key: u64,
) -> Result<([u8; MAX_NET_TAG_LEN], u8), GatewayError> {
    if r.read_uint()? != expected_key {
        return Err(GatewayError::InvalidField);
    }
    let s = r.read_text()?;
    validate_net_tag(s)?;
    copy_bounded::<MAX_NET_TAG_LEN>(s.as_bytes())
}

fn decode_envelope_payload<'a>(
    r: &mut CborReader<'a>,
    kind: GatewayPayloadKind,
) -> Result<&'a [u8], GatewayError> {
    if r.read_uint()? != 12 {
        return Err(GatewayError::InvalidField);
    }
    let pbytes = if kind == GatewayPayloadKind::Text {
        r.read_text()?.as_bytes()
    } else {
        r.read_bytes()?
    };
    if pbytes.len() > MAX_GATEWAY_PAYLOAD_LEN {
        return Err(GatewayError::InvalidField);
    }
    Ok(pbytes)
}

fn decode_optional_rf_meta(
    r: &mut CborReader<'_>,
    inner_pairs: usize,
) -> Result<(Option<i16>, Option<i16>), GatewayError> {
    let mut ext_rssi_dbm = None;
    let mut ext_snr_tenths = None;
    for _ in 13..inner_pairs {
        match r.read_uint()? {
            13 => {
                let v = i16::try_from(r.read_int()?).map_err(|_| GatewayError::InvalidField)?;
                ext_rssi_dbm = Some(v);
            }
            14 => {
                let v = i16::try_from(r.read_int()?).map_err(|_| GatewayError::InvalidField)?;
                ext_snr_tenths = Some(v);
            }
            _ => return Err(GatewayError::InvalidField),
        }
    }
    Ok((ext_rssi_dbm, ext_snr_tenths))
}

/// DM-only `GatewayControl` operation discriminator (`app_port = 7`, `RFC-0006 §4.4`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatewayControlOp {
    /// Read-only gateway capability query.
    QueryCaps = 0,
    /// Capability report reply.
    CapsReport = 1,
    /// Read-only list of bridge policy rules.
    ListRules = 2,
    /// Bridge policy rule list reply.
    RulesReport = 3,
    /// Mutating: insert/update a bridge rule (requires `AdminController` + challenge).
    UpsertRule = 4,
    /// Mutating: delete a bridge rule (requires `AdminController` + challenge).
    DeleteRule = 5,
    /// Mutating: toggle master bridge switch (requires `AdminController` + challenge).
    SetBridgeMaster = 6,
}

impl GatewayControlOp {
    /// Decode from wire `u8`.
    pub fn from_u8(v: u8) -> Result<Self, GatewayError> {
        match v {
            0 => Ok(Self::QueryCaps),
            1 => Ok(Self::CapsReport),
            2 => Ok(Self::ListRules),
            3 => Ok(Self::RulesReport),
            4 => Ok(Self::UpsertRule),
            5 => Ok(Self::DeleteRule),
            6 => Ok(Self::SetBridgeMaster),
            _ => Err(GatewayError::InvalidField),
        }
    }

    /// Returns `true` if this op mutates gateway state and requires a 1-use admin challenge.
    #[must_use]
    pub const fn requires_admin_challenge(self) -> bool {
        matches!(
            self,
            Self::UpsertRule | Self::DeleteRule | Self::SetBridgeMaster
        )
    }
}

/// Gateway capability & health report (`GatewayControlOp::CapsReport`, `RFC-0006 §4.4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GatewayCapsReport {
    /// Attached external `NetworkFamily`.
    pub ext_net_family: u8,
    /// Attached external network tag (`1..=16` ASCII bytes).
    pub ext_net_tag: [u8; MAX_NET_TAG_LEN],
    /// Active length of `ext_net_tag`.
    pub ext_net_tag_len: u8,
    /// Capability bitmask (`GW_CAP_*`).
    pub cap_flags: u16,
    /// External RF center frequency in Hz.
    pub rf_freq_hz: u32,
    /// Active bridge policy rules (`0..=8`).
    pub active_rules: u8,
    /// Current outbound gateway TX queue depth.
    pub tx_queue_depth: u16,
    /// Total frames bridged inbound from external network.
    pub bridged_rx_count: u32,
    /// Total frames bridged outbound to external network.
    pub bridged_tx_count: u32,
    /// Total frames rejected by `BridgePolicyEngine`.
    pub policy_drop_count: u32,
}

impl GatewayCapsReport {
    /// Encode as a DM-only `app_port = 7` `CapsReport` Deterministic CBOR payload.
    pub fn encode_cbor(&self, out: &mut [u8]) -> Result<usize, GatewayError> {
        let tag = self
            .ext_net_tag
            .get(..usize::from(self.ext_net_tag_len))
            .and_then(|s| core::str::from_utf8(s).ok())
            .ok_or(GatewayError::InvalidNetTag)?;
        validate_net_tag(tag)?;

        let mut w = CborWriter::new(out);
        w.write_map_header(2)?;
        w.write_uint(0)?;
        w.write_uint(APP_PORT_GATEWAY_CONTROL)?;
        w.write_uint(1)?;
        w.write_map_header(2)?;
        w.write_uint(0)?;
        w.write_uint(u64::from(GatewayControlOp::CapsReport as u8))?;
        w.write_uint(2)?;
        w.write_map_header(9)?;
        w.write_uint(0)?;
        w.write_uint(u64::from(self.ext_net_family))?;
        w.write_uint(1)?;
        w.write_tstr(tag)?;
        w.write_uint(2)?;
        w.write_uint(u64::from(self.cap_flags))?;
        w.write_uint(3)?;
        w.write_uint(u64::from(self.rf_freq_hz))?;
        w.write_uint(4)?;
        w.write_uint(u64::from(self.active_rules))?;
        w.write_uint(5)?;
        w.write_uint(u64::from(self.tx_queue_depth))?;
        w.write_uint(6)?;
        w.write_uint(u64::from(self.bridged_rx_count))?;
        w.write_uint(7)?;
        w.write_uint(u64::from(self.bridged_tx_count))?;
        w.write_uint(8)?;
        w.write_uint(u64::from(self.policy_drop_count))?;
        Ok(w.len())
    }

    /// Decode a DM-only `app_port = 7` `CapsReport` Deterministic CBOR payload.
    pub fn decode_cbor(buf: &[u8]) -> Result<Self, GatewayError> {
        validate_deterministic_cbor(buf)?;
        let mut r = CborReader::new(buf);
        if r.read_map_len()? != 2 || r.read_uint()? != 0 {
            return Err(GatewayError::InvalidField);
        }
        if r.read_uint()? != APP_PORT_GATEWAY_CONTROL {
            return Err(GatewayError::WrongAppPort);
        }
        if r.read_uint()? != 1 || r.read_map_len()? != 2 {
            return Err(GatewayError::InvalidField);
        }
        let op = read_key_u8(&mut r, 0).and_then(GatewayControlOp::from_u8)?;
        if op != GatewayControlOp::CapsReport || r.read_uint()? != 2 || r.read_map_len()? != 9 {
            return Err(GatewayError::InvalidField);
        }
        let ext_net_family = read_key_u8(&mut r, 0)?;
        let (ext_net_tag, ext_net_tag_len) = read_key_tag(&mut r, 1)?;
        if r.read_uint()? != 2 {
            return Err(GatewayError::InvalidField);
        }
        let cap_flags = u16::try_from(r.read_uint()?).map_err(|_| GatewayError::InvalidField)?;
        if r.read_uint()? != 3 {
            return Err(GatewayError::InvalidField);
        }
        let rf_freq_hz = u32::try_from(r.read_uint()?).map_err(|_| GatewayError::InvalidField)?;
        let active_rules = read_key_u8(&mut r, 4)?;
        if r.read_uint()? != 5 {
            return Err(GatewayError::InvalidField);
        }
        let tx_queue_depth =
            u16::try_from(r.read_uint()?).map_err(|_| GatewayError::InvalidField)?;
        if r.read_uint()? != 6 {
            return Err(GatewayError::InvalidField);
        }
        let inbound_cnt = u32::try_from(r.read_uint()?).map_err(|_| GatewayError::InvalidField)?;
        if r.read_uint()? != 7 {
            return Err(GatewayError::InvalidField);
        }
        let outbound_cnt = u32::try_from(r.read_uint()?).map_err(|_| GatewayError::InvalidField)?;
        if r.read_uint()? != 8 {
            return Err(GatewayError::InvalidField);
        }
        let policy_drop_count =
            u32::try_from(r.read_uint()?).map_err(|_| GatewayError::InvalidField)?;
        r.finish()?;
        Ok(Self {
            ext_net_family,
            ext_net_tag,
            ext_net_tag_len,
            cap_flags,
            rf_freq_hz,
            active_rules,
            tx_queue_depth,
            bridged_rx_count: inbound_cnt,
            bridged_tx_count: outbound_cnt,
            policy_drop_count,
        })
    }
}

/// Selective cross-network bridge rule (`RFC-0006 §5.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgePolicyRule {
    /// Unique rule ID (`0..=7`).
    pub rule_id: u8,
    /// Active flag.
    pub enabled: bool,
    /// Required source `NetworkFamily`.
    pub src_net_family: u8,
    /// Required source tag (or `"*"` wildcard only when `src_net_family != KESTREL`).
    pub src_net_tag: [u8; MAX_NET_TAG_LEN],
    /// Active byte length of `src_net_tag`.
    pub src_net_tag_len: u8,
    /// Required destination `NetworkFamily` (`!= src_net_family`).
    pub dst_net_family: u8,
    /// Exact destination network/group tag (wildcards forbidden).
    pub dst_net_tag: [u8; MAX_NET_TAG_LEN],
    /// Active byte length of `dst_net_tag`.
    pub dst_net_tag_len: u8,
    /// Allowed payload kinds bitmask (`KIND_MASK_*`).
    pub allowed_kinds: u8,
    /// Lowest acceptable trust tier (`1..=3`; higher number = lower trust).
    pub max_trust_tier: u8,
    /// Maximum allowed `bridge_hops` (`1` default, hard-clamped to `<= 2`).
    pub max_bridge_hops: u8,
    /// Per-rule token-bucket limit in messages/minute (`1..=30`).
    pub max_msgs_per_min: u16,
}

impl BridgePolicyRule {
    /// Validate rule invariants before installation.
    pub fn validate(&self) -> Result<(), GatewayError> {
        if usize::from(self.rule_id) >= MAX_BRIDGE_RULES {
            return Err(GatewayError::InvalidField);
        }
        if self.src_net_family == self.dst_net_family {
            return Err(GatewayError::InvalidField);
        }
        let stag = self.src_tag_str()?;
        validate_rule_src_net_tag(stag)?;
        if stag == "*" && self.src_net_family == net_family::KESTREL {
            return Err(GatewayError::InvalidNetTag);
        }
        let dtag = self.dst_tag_str()?;
        validate_net_tag(dtag)?;
        if dtag == "*" {
            return Err(GatewayError::InvalidNetTag);
        }
        if !(1..=3).contains(&self.max_trust_tier) {
            return Err(GatewayError::InvalidTrustTier);
        }
        if self.max_bridge_hops == 0 || self.max_bridge_hops > MAX_BRIDGE_HOPS {
            return Err(GatewayError::BridgeHopLimitExceeded);
        }
        if self.max_msgs_per_min == 0 || self.max_msgs_per_min > MAX_RULE_MSGS_PER_MIN {
            return Err(GatewayError::InvalidField);
        }
        Ok(())
    }

    fn src_tag_str(&self) -> Result<&str, GatewayError> {
        self.src_net_tag
            .get(..usize::from(self.src_net_tag_len))
            .and_then(|s| core::str::from_utf8(s).ok())
            .ok_or(GatewayError::InvalidNetTag)
    }

    fn dst_tag_str(&self) -> Result<&str, GatewayError> {
        self.dst_net_tag
            .get(..usize::from(self.dst_net_tag_len))
            .and_then(|s| core::str::from_utf8(s).ok())
            .ok_or(GatewayError::InvalidNetTag)
    }

    fn matches(&self, env: &GatewayEnvelope) -> bool {
        if !self.enabled
            || self.src_net_family != env.src_net_family
            || self.dst_net_family != env.dst_net_family
        {
            return false;
        }
        let Ok(stag) = self.src_tag_str() else {
            return false;
        };
        let Ok(dtag) = self.dst_tag_str() else {
            return false;
        };
        if stag != "*" && stag != env.src_net_tag_str() {
            return false;
        }
        if dtag != env.dst_net_tag_str() {
            return false;
        }
        if (self.allowed_kinds & env.payload_kind.mask_bit()) == 0 {
            return false;
        }
        if env.src_net_family != net_family::KESTREL && (env.trust_tier as u8) > self.max_trust_tier
        {
            return false;
        }
        env.bridge_hops < self.max_bridge_hops
    }
}

/// Concrete fail-closed denial reason from [`BridgePolicyEngine::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeDenyReason {
    /// Global `bridge_master_enabled` is `false`.
    MasterDisabled,
    /// Envelope failed RFC-0006 §4.3 validation (e.g., `trust_tier == 0` on external frame).
    InvalidEnvelope,
    /// Axiom G3: native Kestrel source lacks immutable `ok_to_bridge = 1`.
    MissingBridgeConsent,
    /// Axiom G4: `bridge_hops >= MAX_BRIDGE_HOPS`.
    HopCapExceeded,
    /// Axiom G4: destination network family already present in `transit_mask`.
    NetworkLoopDetected,
    /// No enabled `BridgePolicyRule` matched `(src, dst, kind, trust_tier, hops)`.
    NoMatchingRule,
    /// Axiom G4: 16-byte `BLAKE2s-256` dedup key already seen within TTL.
    DuplicateBridgedFrame,
    /// Per-rule token bucket exhausted (silent drop; zero cross-mesh NAK).
    RateLimited,
}

/// Outcome of [`BridgePolicyEngine::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeDecision {
    /// Approved by `rule_id`; caller's envelope has been stamped with incremented `bridge_hops`
    /// and updated `transit_mask`.
    Allow {
        /// Matching policy rule ID.
        rule_id: u8,
    },
    /// Rejected fail-closed.
    Deny(BridgeDenyReason),
}

#[derive(Debug, Clone, Copy)]
struct DedupEntry {
    valid: bool,
    key: [u8; 16],
    seen_ms: u64,
}

impl DedupEntry {
    const fn empty() -> Self {
        Self {
            valid: false,
            key: [0u8; 16],
            seen_ms: 0,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct RuleBucket {
    /// Scaled tokens (`1000` units = 1 message token) for exact integer refill without floats.
    milli_tokens: u32,
    last_refill_ms: u64,
    initialized: bool,
}

impl RuleBucket {
    const fn empty() -> Self {
        Self {
            milli_tokens: 0,
            last_refill_ms: 0,
            initialized: false,
        }
    }
}

/// Zero-heap, fail-closed selective cross-network bridging policy engine (`RFC-0006 §5`).
pub struct BridgePolicyEngine {
    bridge_master_enabled: bool,
    rules: [Option<BridgePolicyRule>; MAX_BRIDGE_RULES],
    buckets: [RuleBucket; MAX_BRIDGE_RULES],
    dedup: [DedupEntry; GW_DEDUP_RING_SIZE],
    dedup_cursor: usize,
    policy_drop_count: u32,
    bridged_allow_count: u32,
}

impl Default for BridgePolicyEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl BridgePolicyEngine {
    /// Construct a fail-closed policy engine (`bridge_master_enabled = false`, `0` rules).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bridge_master_enabled: false,
            rules: [None; MAX_BRIDGE_RULES],
            buckets: [RuleBucket::empty(); MAX_BRIDGE_RULES],
            dedup: [DedupEntry::empty(); GW_DEDUP_RING_SIZE],
            dedup_cursor: 0,
            policy_drop_count: 0,
            bridged_allow_count: 0,
        }
    }

    /// Whether global selective bridging is enabled.
    #[must_use]
    pub const fn is_master_enabled(&self) -> bool {
        self.bridge_master_enabled
    }

    /// Enable or disable the global selective bridging master switch.
    pub fn set_master_enabled(&mut self, enabled: bool) {
        self.bridge_master_enabled = enabled;
    }

    /// Count of installed rules.
    #[must_use]
    pub fn rule_count(&self) -> u8 {
        self.rules.iter().filter(|r| r.is_some()).count() as u8
    }

    /// Total frames approved by policy.
    #[must_use]
    pub const fn bridged_allow_count(&self) -> u32 {
        self.bridged_allow_count
    }

    /// Total frames denied by policy.
    #[must_use]
    pub const fn policy_drop_count(&self) -> u32 {
        self.policy_drop_count
    }

    /// Insert or replace a validated rule by `rule.rule_id`.
    pub fn upsert_rule(&mut self, rule: BridgePolicyRule) -> Result<(), GatewayError> {
        rule.validate()?;
        let idx = usize::from(rule.rule_id);
        let Some(slot) = self.rules.get_mut(idx) else {
            return Err(GatewayError::RuleTableFull);
        };
        *slot = Some(rule);
        if let Some(b) = self.buckets.get_mut(idx) {
            *b = RuleBucket::empty();
        }
        Ok(())
    }

    /// Remove a rule by `rule_id`.
    pub fn delete_rule(&mut self, rule_id: u8) -> bool {
        let idx = usize::from(rule_id);
        if let Some(slot) = self.rules.get_mut(idx) {
            let had = slot.is_some();
            *slot = None;
            if let Some(b) = self.buckets.get_mut(idx) {
                *b = RuleBucket::empty();
            }
            return had;
        }
        false
    }

    /// Borrow a rule by `rule_id`.
    #[must_use]
    pub fn get_rule(&self, rule_id: u8) -> Option<&BridgePolicyRule> {
        self.rules
            .get(usize::from(rule_id))
            .and_then(Option::as_ref)
    }

    /// Evaluate and, if allowed, stamp `env` (`bridge_hops += 1`, `transit_mask |= 1 << src`).
    pub fn evaluate(
        &mut self,
        env: &mut GatewayEnvelope,
        src_ok_to_bridge: bool,
        now_ms: u64,
    ) -> BridgeDecision {
        if !self.bridge_master_enabled {
            self.policy_drop_count = self.policy_drop_count.saturating_add(1);
            return BridgeDecision::Deny(BridgeDenyReason::MasterDisabled);
        }
        if env.validate().is_err() {
            self.policy_drop_count = self.policy_drop_count.saturating_add(1);
            return BridgeDecision::Deny(BridgeDenyReason::InvalidEnvelope);
        }
        if env.src_net_family == net_family::KESTREL && !src_ok_to_bridge {
            self.policy_drop_count = self.policy_drop_count.saturating_add(1);
            return BridgeDecision::Deny(BridgeDenyReason::MissingBridgeConsent);
        }
        if env.bridge_hops >= MAX_BRIDGE_HOPS {
            self.policy_drop_count = self.policy_drop_count.saturating_add(1);
            return BridgeDecision::Deny(BridgeDenyReason::HopCapExceeded);
        }
        let dst_bit = family_transit_bit(env.dst_net_family);
        if dst_bit != 0 && (env.transit_mask & dst_bit) != 0 {
            self.policy_drop_count = self.policy_drop_count.saturating_add(1);
            return BridgeDecision::Deny(BridgeDenyReason::NetworkLoopDetected);
        }

        let mut matched: Option<(usize, u8, u16)> = None;
        for (idx, maybe_rule) in self.rules.iter().enumerate() {
            if let Some(rule) = maybe_rule {
                if rule.matches(env) {
                    matched = Some((idx, rule.rule_id, rule.max_msgs_per_min));
                    break;
                }
            }
        }
        let Some((idx, rule_id, max_per_min)) = matched else {
            self.policy_drop_count = self.policy_drop_count.saturating_add(1);
            return BridgeDecision::Deny(BridgeDenyReason::NoMatchingRule);
        };

        let dkey = env.dedup_key();
        if self.is_duplicate(&dkey, now_ms) {
            self.policy_drop_count = self.policy_drop_count.saturating_add(1);
            return BridgeDecision::Deny(BridgeDenyReason::DuplicateBridgedFrame);
        }

        if !self.consume_rule_token(idx, max_per_min, now_ms) {
            self.policy_drop_count = self.policy_drop_count.saturating_add(1);
            return BridgeDecision::Deny(BridgeDenyReason::RateLimited);
        }

        self.insert_dedup(dkey, now_ms);
        env.bridge_hops = env.bridge_hops.saturating_add(1);
        env.transit_mask |= family_transit_bit(env.src_net_family);
        self.bridged_allow_count = self.bridged_allow_count.saturating_add(1);
        BridgeDecision::Allow { rule_id }
    }

    fn is_duplicate(&self, key: &[u8; 16], now_ms: u64) -> bool {
        self.dedup.iter().any(|e| {
            e.valid && now_ms.saturating_sub(e.seen_ms) <= GW_DEDUP_TTL_MS && &e.key == key
        })
    }

    fn insert_dedup(&mut self, key: [u8; 16], now_ms: u64) {
        if let Some(slot) = self.dedup.get_mut(self.dedup_cursor) {
            *slot = DedupEntry {
                valid: true,
                key,
                seen_ms: now_ms,
            };
        }
        self.dedup_cursor = (self.dedup_cursor + 1) % GW_DEDUP_RING_SIZE;
    }

    fn consume_rule_token(&mut self, idx: usize, max_per_min: u16, now_ms: u64) -> bool {
        let Some(bucket) = self.buckets.get_mut(idx) else {
            return false;
        };
        let cap_milli = u32::from(max_per_min).saturating_mul(1_000);
        if bucket.initialized {
            let elapsed_ms = now_ms.saturating_sub(bucket.last_refill_ms);
            // refill = elapsed_ms * max_per_min * 1000 / 60_000 = elapsed_ms * max_per_min / 60
            let added = elapsed_ms.saturating_mul(u64::from(max_per_min)) / 60;
            if added > 0 {
                let add_u32 = u32::try_from(added).unwrap_or(u32::MAX);
                bucket.milli_tokens = bucket.milli_tokens.saturating_add(add_u32).min(cap_milli);
                bucket.last_refill_ms = now_ms;
            }
        } else {
            bucket.milli_tokens = cap_milli;
            bucket.last_refill_ms = now_ms;
            bucket.initialized = true;
        }
        if bucket.milli_tokens < 1_000 {
            return false;
        }
        bucket.milli_tokens -= 1_000;
        true
    }

    /// Serialize policy state into a deterministic binary blob for `KENC` flash (`gw_pol.bin`).
    pub fn encode_policy_blob(&self, out: &mut [u8]) -> Result<usize, GatewayError> {
        let count = self.rule_count();
        let total = 7 + usize::from(count) * BRIDGE_RULE_RECORD_BYTES;
        if out.len() < total {
            return Err(GatewayError::BufferTooSmall);
        }
        if let Some(hdr) = out.get_mut(..7) {
            if let Some(m) = hdr.get_mut(..4) {
                m.copy_from_slice(&GW_POLICY_MAGIC);
            }
            if let Some(v) = hdr.get_mut(4) {
                *v = GW_POLICY_FORMAT_VERSION;
            }
            if let Some(en) = hdr.get_mut(5) {
                *en = u8::from(self.bridge_master_enabled);
            }
            if let Some(cnt) = hdr.get_mut(6) {
                *cnt = count;
            }
        }
        let mut off = 7usize;
        for rule in self.rules.iter().flatten() {
            let Some(rec) = out.get_mut(off..off + BRIDGE_RULE_RECORD_BYTES) else {
                return Err(GatewayError::BufferTooSmall);
            };
            encode_rule_record(rule, rec);
            off += BRIDGE_RULE_RECORD_BYTES;
        }
        Ok(off)
    }

    /// Restore policy state from a `KENC`-authenticated binary blob (`gw_pol.bin`).
    pub fn decode_policy_blob(blob: &[u8]) -> Result<Self, GatewayError> {
        if blob.len() < 7 {
            return Err(GatewayError::CorruptPolicyBlob);
        }
        if blob.get(..4) != Some(GW_POLICY_MAGIC.as_slice()) {
            return Err(GatewayError::CorruptPolicyBlob);
        }
        if blob.get(4).copied() != Some(GW_POLICY_FORMAT_VERSION) {
            return Err(GatewayError::CorruptPolicyBlob);
        }
        let master_byte = *blob.get(5).ok_or(GatewayError::CorruptPolicyBlob)?;
        if master_byte > 1 {
            return Err(GatewayError::CorruptPolicyBlob);
        }
        let count = usize::from(*blob.get(6).ok_or(GatewayError::CorruptPolicyBlob)?);
        if count > MAX_BRIDGE_RULES || blob.len() != 7 + count * BRIDGE_RULE_RECORD_BYTES {
            return Err(GatewayError::CorruptPolicyBlob);
        }
        let mut engine = Self::new();
        engine.bridge_master_enabled = master_byte == 1;
        for idx in 0..count {
            let off = 7 + idx * BRIDGE_RULE_RECORD_BYTES;
            let rec = blob
                .get(off..off + BRIDGE_RULE_RECORD_BYTES)
                .ok_or(GatewayError::CorruptPolicyBlob)?;
            let rule = decode_rule_record(rec)?;
            engine.upsert_rule(rule)?;
        }
        Ok(engine)
    }
}

fn encode_rule_record(rule: &BridgePolicyRule, rec: &mut [u8]) {
    rec.fill(0);
    if let Some(b) = rec.first_mut() {
        *b = rule.rule_id;
    }
    if let Some(b) = rec.get_mut(1) {
        *b = u8::from(rule.enabled);
    }
    if let Some(b) = rec.get_mut(2) {
        *b = rule.src_net_family;
    }
    if let Some(b) = rec.get_mut(3) {
        *b = rule.src_net_tag_len;
    }
    if let Some(s) = rec.get_mut(4..20) {
        s.copy_from_slice(&rule.src_net_tag);
    }
    if let Some(b) = rec.get_mut(20) {
        *b = rule.dst_net_family;
    }
    if let Some(b) = rec.get_mut(21) {
        *b = rule.dst_net_tag_len;
    }
    if let Some(s) = rec.get_mut(22..38) {
        s.copy_from_slice(&rule.dst_net_tag);
    }
    if let Some(b) = rec.get_mut(38) {
        *b = rule.allowed_kinds;
    }
    if let Some(b) = rec.get_mut(39) {
        *b = rule.max_trust_tier;
    }
    if let Some(b) = rec.get_mut(40) {
        *b = rule.max_bridge_hops;
    }
    if let Some(s) = rec.get_mut(41..43) {
        s.copy_from_slice(&rule.max_msgs_per_min.to_le_bytes());
    }
}

fn decode_rule_record(rec: &[u8]) -> Result<BridgePolicyRule, GatewayError> {
    if rec.len() != BRIDGE_RULE_RECORD_BYTES {
        return Err(GatewayError::CorruptPolicyBlob);
    }
    let rule_id = *rec.first().ok_or(GatewayError::CorruptPolicyBlob)?;
    let en = *rec.get(1).ok_or(GatewayError::CorruptPolicyBlob)?;
    if en > 1 {
        return Err(GatewayError::CorruptPolicyBlob);
    }
    let src_net_family = *rec.get(2).ok_or(GatewayError::CorruptPolicyBlob)?;
    let src_net_tag_len = *rec.get(3).ok_or(GatewayError::CorruptPolicyBlob)?;
    let mut src_net_tag = [0u8; MAX_NET_TAG_LEN];
    src_net_tag.copy_from_slice(rec.get(4..20).ok_or(GatewayError::CorruptPolicyBlob)?);
    let dst_net_family = *rec.get(20).ok_or(GatewayError::CorruptPolicyBlob)?;
    let dst_net_tag_len = *rec.get(21).ok_or(GatewayError::CorruptPolicyBlob)?;
    let mut dst_net_tag = [0u8; MAX_NET_TAG_LEN];
    dst_net_tag.copy_from_slice(rec.get(22..38).ok_or(GatewayError::CorruptPolicyBlob)?);
    let allowed_kinds = *rec.get(38).ok_or(GatewayError::CorruptPolicyBlob)?;
    let max_trust_tier = *rec.get(39).ok_or(GatewayError::CorruptPolicyBlob)?;
    let max_bridge_hops = *rec.get(40).ok_or(GatewayError::CorruptPolicyBlob)?;
    let max_msgs_per_min = u16::from_le_bytes([
        *rec.get(41).ok_or(GatewayError::CorruptPolicyBlob)?,
        *rec.get(42).ok_or(GatewayError::CorruptPolicyBlob)?,
    ]);
    let rule = BridgePolicyRule {
        rule_id,
        enabled: en == 1,
        src_net_family,
        src_net_tag,
        src_net_tag_len,
        dst_net_family,
        dst_net_tag,
        dst_net_tag_len,
        allowed_kinds,
        max_trust_tier,
        max_bridge_hops,
        max_msgs_per_min,
    };
    rule.validate()?;
    Ok(rule)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_tag(s: &str) -> ([u8; MAX_NET_TAG_LEN], u8) {
        let mut buf = [0u8; MAX_NET_TAG_LEN];
        let b = s.as_bytes();
        let len = b.len().min(MAX_NET_TAG_LEN);
        if let (Some(dst), Some(src)) = (buf.get_mut(..len), b.get(..len)) {
            dst.copy_from_slice(src);
        }
        (buf, len as u8)
    }

    fn sample_inbound_envelope() -> GatewayEnvelope {
        let (stag, slen) = mk_tag("ext-lf");
        let (dtag, dlen) = mk_tag("ks-bench");
        let mut addr = [0u8; MAX_ORIGIN_ADDR_LEN];
        if let Some(a) = addr.get_mut(..4) {
            a.copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        }
        let mut label = [0u8; MAX_ORIGIN_LABEL_LEN];
        let lbl = b"alice-ext";
        if let Some(l) = label.get_mut(..lbl.len()) {
            l.copy_from_slice(lbl);
        }
        let mut mid = [0u8; MAX_ORIGIN_MSG_ID_LEN];
        if let Some(m) = mid.get_mut(..8) {
            m.copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        }
        let mut payload = [0u8; MAX_GATEWAY_PAYLOAD_LEN];
        let msg = b"hello from external radio";
        if let Some(p) = payload.get_mut(..msg.len()) {
            p.copy_from_slice(msg);
        }
        GatewayEnvelope {
            dir: GatewayDir::InboundFromExternal,
            src_net_family: net_family::EXT_LORA_PSK,
            src_net_tag: stag,
            src_net_tag_len: slen,
            dst_net_family: net_family::KESTREL,
            dst_net_tag: dtag,
            dst_net_tag_len: dlen,
            trust_tier: TrustTier::ExternalSharedSecret,
            origin_addr: addr,
            origin_addr_len: 4,
            origin_label: label,
            origin_label_len: lbl.len() as u8,
            origin_msg_id: mid,
            origin_msg_id_len: 8,
            bridge_hops: 0,
            transit_mask: 0,
            payload_kind: GatewayPayloadKind::Text,
            payload,
            payload_len: msg.len() as u16,
            ext_rssi_dbm: Some(-78),
            ext_snr_tenths: Some(85),
        }
    }

    #[test]
    fn gateway_envelope_round_trip_and_axiom_g1_rejection() {
        let env = sample_inbound_envelope();
        let mut buf = [0u8; 384];
        let len = env.encode_cbor(&mut buf).ok().unwrap_or(0);
        assert!(len > 20);
        let decoded = GatewayEnvelope::decode_cbor(buf.get(..len).unwrap_or(&[]));
        assert_eq!(decoded, Ok(env.clone()));

        // Axiom G1: external origin claiming NativeKestrelVerified (0) MUST fail
        let mut forged = env;
        forged.trust_tier = TrustTier::NativeKestrelVerified;
        assert_eq!(forged.validate(), Err(GatewayError::InvalidTrustTier));
        assert_eq!(
            forged.encode_cbor(&mut buf),
            Err(GatewayError::InvalidTrustTier)
        );
    }

    #[test]
    fn gateway_caps_report_round_trip() {
        let (tag, len) = mk_tag("ext-us915");
        let caps = GatewayCapsReport {
            ext_net_family: net_family::EXT_LORA_REPEATER,
            ext_net_tag: tag,
            ext_net_tag_len: len,
            cap_flags: GW_CAP_RX_ACTIVE | GW_CAP_TX_ACTIVE | GW_CAP_ADAPTER_READY,
            rf_freq_hz: 910_525_000,
            active_rules: 2,
            tx_queue_depth: 1,
            bridged_rx_count: 14,
            bridged_tx_count: 7,
            policy_drop_count: 3,
        };
        let mut buf = [0u8; 128];
        let n = caps.encode_cbor(&mut buf).ok().unwrap_or(0);
        assert!(n > 10);
        assert_eq!(
            GatewayCapsReport::decode_cbor(buf.get(..n).unwrap_or(&[])),
            Ok(caps)
        );
    }

    #[test]
    fn bridge_policy_enforces_consent_loops_dedup_ratelimit_and_persistence() {
        let mut eng = BridgePolicyEngine::new();
        let mut env = sample_inbound_envelope();

        // Fail-closed by default
        assert_eq!(
            eng.evaluate(&mut env, true, 1_000),
            BridgeDecision::Deny(BridgeDenyReason::MasterDisabled)
        );

        let (stag, slen) = mk_tag("ext-lf");
        let (dtag, dlen) = mk_tag("ks-bench");
        let rule_in = BridgePolicyRule {
            rule_id: 0,
            enabled: true,
            src_net_family: net_family::EXT_LORA_PSK,
            src_net_tag: stag,
            src_net_tag_len: slen,
            dst_net_family: net_family::KESTREL,
            dst_net_tag: dtag,
            dst_net_tag_len: dlen,
            allowed_kinds: KIND_MASK_TEXT,
            max_trust_tier: TrustTier::ExternalSharedSecret as u8,
            max_bridge_hops: 1,
            max_msgs_per_min: 2,
        };
        assert_eq!(eng.upsert_rule(rule_in), Ok(()));
        eng.set_master_enabled(true);

        // First inbound frame passes & gets stamped
        assert_eq!(
            eng.evaluate(&mut env, false, 1_000),
            BridgeDecision::Allow { rule_id: 0 }
        );
        assert_eq!(env.bridge_hops, 1);
        assert_eq!(env.transit_mask, 1 << net_family::EXT_LORA_PSK);

        // Exact duplicate denied (Axiom G4)
        let mut dup = sample_inbound_envelope();
        assert_eq!(
            eng.evaluate(&mut dup, false, 2_000),
            BridgeDecision::Deny(BridgeDenyReason::DuplicateBridgedFrame)
        );

        // Network loop denied (Axiom G4)
        let mut looped = sample_inbound_envelope();
        if let Some(m0) = looped.origin_msg_id.first_mut() {
            *m0 = 0x99;
        }
        looped.transit_mask = 1 << net_family::KESTREL;
        assert_eq!(
            eng.evaluate(&mut looped, false, 3_000),
            BridgeDecision::Deny(BridgeDenyReason::NetworkLoopDetected)
        );

        // Rate limit: 2nd unique passes, 3rd within same second denied
        let mut env2 = sample_inbound_envelope();
        if let Some(m0) = env2.origin_msg_id.first_mut() {
            *m0 = 0x22;
        }
        assert_eq!(
            eng.evaluate(&mut env2, false, 3_000),
            BridgeDecision::Allow { rule_id: 0 }
        );
        let mut env3 = sample_inbound_envelope();
        if let Some(m0) = env3.origin_msg_id.first_mut() {
            *m0 = 0x33;
        }
        assert_eq!(
            eng.evaluate(&mut env3, false, 3_500),
            BridgeDecision::Deny(BridgeDenyReason::RateLimited)
        );
        // After 31 seconds (rate 2/min -> 1 token every 30s), refills 1 token
        assert_eq!(
            eng.evaluate(&mut env3, false, 34_500),
            BridgeDecision::Allow { rule_id: 0 }
        );
    }

    #[test]
    fn bridge_policy_enforces_kestrel_egress_consent_and_persistence() {
        let mut eng = BridgePolicyEngine::new();
        let (stag, slen) = mk_tag("ext-lf");
        let (dtag, dlen) = mk_tag("ks-bench");
        let rule_in = BridgePolicyRule {
            rule_id: 0,
            enabled: true,
            src_net_family: net_family::EXT_LORA_PSK,
            src_net_tag: stag,
            src_net_tag_len: slen,
            dst_net_family: net_family::KESTREL,
            dst_net_tag: dtag,
            dst_net_tag_len: dlen,
            allowed_kinds: KIND_MASK_TEXT,
            max_trust_tier: TrustTier::ExternalSharedSecret as u8,
            max_bridge_hops: 1,
            max_msgs_per_min: 2,
        };
        let rule_out = BridgePolicyRule {
            rule_id: 1,
            enabled: true,
            src_net_family: net_family::KESTREL,
            src_net_tag: dtag,
            src_net_tag_len: dlen,
            dst_net_family: net_family::EXT_LORA_PSK,
            dst_net_tag: stag,
            dst_net_tag_len: slen,
            allowed_kinds: KIND_MASK_TEXT,
            max_trust_tier: TrustTier::ExternalSharedSecret as u8,
            max_bridge_hops: 1,
            max_msgs_per_min: 6,
        };
        assert_eq!(eng.upsert_rule(rule_in), Ok(()));
        assert_eq!(eng.upsert_rule(rule_out), Ok(()));
        eng.set_master_enabled(true);

        // Axiom G3: Kestrel -> External MUST have ok_to_bridge = true
        let mut out_env = sample_inbound_envelope();
        out_env.dir = GatewayDir::OutboundToExternal;
        out_env.src_net_family = net_family::KESTREL;
        out_env.src_net_tag = dtag;
        out_env.src_net_tag_len = dlen;
        out_env.dst_net_family = net_family::EXT_LORA_PSK;
        out_env.dst_net_tag = stag;
        out_env.dst_net_tag_len = slen;
        out_env.trust_tier = TrustTier::NativeKestrelVerified;
        assert_eq!(
            eng.evaluate(&mut out_env, false, 40_000),
            BridgeDecision::Deny(BridgeDenyReason::MissingBridgeConsent)
        );
        assert_eq!(
            eng.evaluate(&mut out_env, true, 40_000),
            BridgeDecision::Allow { rule_id: 1 }
        );

        // KENC persistence blob round-trip
        let mut blob = [0u8; MAX_GW_POLICY_BLOB_BYTES];
        let blen = eng.encode_policy_blob(&mut blob).ok().unwrap_or(0);
        assert_eq!(blen, 7 + 2 * BRIDGE_RULE_RECORD_BYTES);
        let restored = BridgePolicyEngine::decode_policy_blob(blob.get(..blen).unwrap_or(&[]));
        assert!(restored.is_ok());
        if let Ok(r) = restored {
            assert!(r.is_master_enabled());
            assert_eq!(r.rule_count(), 2);
            assert_eq!(r.get_rule(0), Some(&rule_in));
            assert_eq!(r.get_rule(1), Some(&rule_out));
        }
    }
}
