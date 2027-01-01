// SPDX-License-Identifier: Apache-2.0 OR MIT

//! RFC-0006 §3 encrypted BLE piconet wire framing (`KS-BLE-1`).
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap allocation.
//! Provides deterministic `BLAKE2s-128` GATT UUID constants, the 40-byte
//! `KS_PICONET_INFO` discovery record codec, and the bounded 4-byte chunk
//! framer/reassembler for BLE ATT_MTU sizes from 23 B (`20 B` payload) to 512 B.

use ed25519_dalek::{Signature, VerifyingKey};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::crypto::{
    blake2s_256_parts, derive_node_id, hmac_blake2s_parts, is_low_order_x25519, x25519_dh,
    NodeIdentity,
};
use crate::routing::RelaySeenRing;
use crate::wire::{FrameHeader, FrameType, HEADER_LEN, LORA_MAX_FRAME_LEN};

/// `KS-BLE-1` framing protocol version byte.
pub const KS_BLE_PROTO_VERSION: u8 = 0x01;

/// Maximum Kestrel wire frame length carried over BLE piconet (`RFC-0006 §3.3`).
pub const BLE_MAX_FRAME_LEN: usize = 512;

/// Fixed chunk header length (`flags(1) || msg_seq(1) || len_or_offset(2)`).
pub const BLE_CHUNK_HDR_LEN: usize = 4;

/// Minimum BLE ATT payload capacity (BLE 4.2 default ATT_MTU=23 -> 20 B payload).
pub const BLE_MIN_ATT_PAYLOAD: usize = 20;

/// Partial frame reassembly timeout in milliseconds (`RFC-0006 §3.3`).
pub const BLE_REASSEMBLY_TIMEOUT_MS: u64 = 2_000;

/// Fixed byte length of the `KS_PICONET_INFO` GATT discovery record (`RFC-0006 §3.2`).
pub const PICONET_INFO_LEN: usize = 40;

/// Maximum concurrent BLE piconet peripherals per handheld (`RFC-0006 §3.3`).
pub const MAX_PICONET_PEERS: usize = 4;

/// Maximum BLE piconet forwarded frames per second (`RFC-0006 §2.3.3`).
pub const MAX_PICONET_FRAMES_PER_SEC: u16 = 20;

/// Default TTL for BLE piconet forwarding deduplication (`60 s`).
pub const PICONET_SEEN_TTL_MS: u64 = 60_000;

/// Shorter BLE piconet dedup window for acknowledged DM retries (`2.5 s`), matching LoRa retry pacing.
pub const PICONET_DM_RETRY_TTL_MS: u64 = 2_500;

/// Magic header for `KS-BLE-1` live mutual X25519+Ed25519 link-auth frames (`BleChannel::LinkAuth`).
pub const BLE_LINK_AUTH_MAGIC: [u8; 4] = *b"KSLA";

/// Protocol version byte for `BleLinkAuthMsg` v2 (ephemeral X25519 + Ed25519 link-bound auth).
pub const BLE_LINK_AUTH_VER: u8 = 0x02;

/// Signed capability flag inside `BleLinkHello`: sender has no LoRa radio (radio-less hub/handheld).
pub const BLE_LINK_FLAG_RADIO_LESS: u8 = 0x01;

/// Exact byte length of a `BleLinkAuthMsg::Init` payload.
pub const BLE_LINK_AUTH_INIT_LEN: usize = 99;

/// Exact byte length of a `BleLinkAuthMsg::Resp` payload.
pub const BLE_LINK_AUTH_RESP_LEN: usize = 163;

/// Exact byte length of a `BleLinkAuthMsg::Confirm` payload.
pub const BLE_LINK_AUTH_CONFIRM_LEN: usize = 86;

/// Magic header for MAC-authenticated `KS-BLE-1` frames (`BleChannel::AuthWire`).
pub const BLE_AUTH_FRAME_MAGIC: [u8; 4] = *b"KSLF";

/// Protocol version byte for `KSLF` authenticated BLE wire envelopes.
pub const BLE_AUTH_FRAME_VER: u8 = 0x01;

/// Fixed `KSLF` envelope header length (`magic(4) || ver(1) || flags(1) || seq(4) || origin_mesh(4) || vouched_src(8)`).
pub const BLE_AUTH_ENV_HDR_LEN: usize = 22;

/// Truncated HMAC-BLAKE2s-256 authentication tag length in bytes (`128-bit` security).
pub const BLE_AUTH_ENV_MAC_LEN: usize = 16;

/// Total overhead bytes added by a `KSLF` authenticated BLE envelope (`38 B`).
pub const BLE_AUTH_ENV_OVERHEAD: usize = BLE_AUTH_ENV_HDR_LEN + BLE_AUTH_ENV_MAC_LEN;

/// Maximum buffer capacity for a `KSLF`-wrapped LoRa-sized frame (`255 + 38 = 293`, rounded to `320`).
pub const BLE_AUTH_MAX_FRAME_LEN: usize = 320;

/// `KSLF` flag bit 0: frame originated on a non-LoRa node or verified radio-less handheld (never on LoRa).
pub const BLE_ENV_FLAG_ORIG_NON_LORA: u8 = 0x01;

/// `KSLF` flag bit 1: `vouched_src_id` carries a handheld ID link-authenticated by this radio-less hub.
pub const BLE_ENV_FLAG_HAS_VOUCHED_SRC: u8 = 0x02;

const BLE_LINK_AUTH_OP_INIT: u8 = 0x01;
const BLE_LINK_AUTH_OP_RESP: u8 = 0x02;
const BLE_LINK_AUTH_OP_CONFIRM: u8 = 0x03;

const BLE_LINK_TRANSCRIPT_DOMAIN: &[u8] = b"kestrel-v2-ble-link-auth-transcript";
const BLE_LINK_KEY_I2R_DOMAIN: &[u8] = b"kestrel-v2-ble-link-key-i2r";
const BLE_LINK_KEY_R2I_DOMAIN: &[u8] = b"kestrel-v2-ble-link-key-r2i";
const BLE_KSLF_MAC_DOMAIN: &[u8] = b"kestrel-v1-kslf-mac";

/// Deterministic 128-bit GATT Service UUID (`BLAKE2s-128("kestrel-v1-ble-piconet-service")`, RFC 4122).
pub const BLE_PICONET_SERVICE_UUID: [u8; 16] = [
    0x61, 0x00, 0x6c, 0x13, 0xf5, 0xe0, 0x44, 0x62, 0xa5, 0xb0, 0x41, 0x42, 0x25, 0x8f, 0x33, 0x3c,
];

/// Deterministic 128-bit GATT TX Characteristic UUID (`BLAKE2s-128("kestrel-v1-ble-piconet-tx")`).
pub const BLE_PICONET_TX_UUID: [u8; 16] = [
    0x20, 0x68, 0x04, 0xd9, 0x4d, 0xff, 0x42, 0x67, 0xb2, 0x3b, 0x33, 0xdb, 0xa0, 0x03, 0xc9, 0xa5,
];

/// Deterministic 128-bit GATT RX Characteristic UUID (`BLAKE2s-128("kestrel-v1-ble-piconet-rx")`).
pub const BLE_PICONET_RX_UUID: [u8; 16] = [
    0x19, 0x6f, 0xb5, 0xe0, 0x40, 0x54, 0x44, 0x60, 0x8d, 0x73, 0x85, 0x57, 0x0c, 0x63, 0xfe, 0xed,
];

/// Deterministic 128-bit GATT Info Characteristic UUID (`BLAKE2s-128("kestrel-v1-ble-piconet-info")`).
pub const BLE_PICONET_INFO_UUID: [u8; 16] = [
    0x0e, 0x58, 0x73, 0xc9, 0xe0, 0x74, 0x4d, 0xa4, 0x95, 0xf1, 0x91, 0x96, 0x45, 0x64, 0x9b, 0x10,
];

/// `KS_PICONET_INFO` role flag: primary handheld UI node.
pub const ROLE_FLAG_HANDHELD: u16 = 1 << 0;
/// `KS_PICONET_INFO` role flag: RF mesh router/backbone node.
pub const ROLE_FLAG_ROUTER: u16 = 1 << 1;
/// `KS_PICONET_INFO` role flag: multi-radio external-network gateway node.
pub const ROLE_FLAG_GATEWAY: u16 = 1 << 2;
/// `KS_PICONET_INFO` role flag: selective cross-network bridge master switch enabled.
pub const ROLE_FLAG_BRIDGE_ENABLED: u16 = 1 << 3;
/// `KS_PICONET_INFO` role flag: BLE 5.3 LESC + MITM required by policy.
pub const ROLE_FLAG_LESC_REQUIRED: u16 = 1 << 4;

const CHUNK_FLAG_START: u8 = 0x01;
const CHUNK_FLAG_END: u8 = 0x02;
const CHUNK_CHAN_SHIFT: u8 = 2;
const CHUNK_CHAN_MASK: u8 = 0x03;
const CHUNK_RESERVED_MASK: u8 = 0xF0;

/// Logical multiplexed channel inside `KS-BLE-1` (`RFC-0006 §3.3`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BleChannel {
    /// Complete RFC-0002 Kestrel wire frame (unauthenticated legacy/interop channel).
    KestrelWire = 0,
    /// RFC-0005 §2.1 Companion `Noise_XX`/`Noise_IK` control frame.
    CompanionNoise = 1,
    /// RFC-0006 §3.4 Ephemeral X25519 + Ed25519 BLE link-identity handshake (`KSLA` v2).
    LinkAuth = 2,
    /// RFC-0006 §3.4 Link-keyed MAC-authenticated Kestrel wire envelope (`KSLF` v1).
    AuthWire = 3,
}

impl BleChannel {
    fn from_bits(bits: u8) -> Result<Self, BleFrameError> {
        match bits {
            0 => Ok(Self::KestrelWire),
            1 => Ok(Self::CompanionNoise),
            2 => Ok(Self::LinkAuth),
            3 => Ok(Self::AuthWire),
            _ => Err(BleFrameError::InvalidFlags),
        }
    }
}

/// Errors returned by `KS-BLE-1` framing, reassembly, or discovery record parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BleFrameError {
    /// Frame or record length violates protocol bounds.
    InvalidLength,
    /// Unsupported protocol version byte.
    UnsupportedVersion,
    /// Output buffer too small.
    BufferTooSmall,
    /// Reserved flag bits set or unknown channel ID.
    InvalidFlags,
    /// Continuation chunk arrived without an active frame or with mismatched `msg_seq`/offset.
    UnexpectedChunk,
    /// ATT payload capacity is below `BLE_MIN_ATT_PAYLOAD` (20 bytes).
    MtuTooSmall,
    /// Partial reassembly exceeded `BLE_REASSEMBLY_TIMEOUT_MS`.
    ReassemblyTimeout,
}

/// Static 40-byte `KS_PICONET_INFO` GATT discovery record (`RFC-0006 §3.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PiconetInfoRecord {
    /// Framing protocol version (`KS_BLE_PROTO_VERSION = 0x01`).
    pub proto_ver: u8,
    /// Node's public 64-bit Kestrel `NodeId`.
    pub node_id: [u8; 8],
    /// Capability/role bitmask (`ROLE_FLAG_*`).
    pub role_flags: u16,
    /// Bitmask of external `NetworkFamily` IDs served by this node (`0` if pure Kestrel).
    pub gw_family_mask: u32,
    /// Maximum Kestrel wire frame length accepted (`255..=512`).
    pub max_frame_len: u16,
}

impl PiconetInfoRecord {
    /// Encode into the canonical 40-byte little-endian GATT characteristic value.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, BleFrameError> {
        if out.len() < PICONET_INFO_LEN {
            return Err(BleFrameError::BufferTooSmall);
        }
        let max_len = usize::from(self.max_frame_len);
        if !(HEADER_LEN..=BLE_MAX_FRAME_LEN).contains(&max_len) {
            return Err(BleFrameError::InvalidLength);
        }
        let Some(dst) = out.get_mut(..PICONET_INFO_LEN) else {
            return Err(BleFrameError::BufferTooSmall);
        };
        dst.fill(0);
        if let Some(v) = dst.first_mut() {
            *v = self.proto_ver;
        }
        if let Some(nid) = dst.get_mut(1..9) {
            nid.copy_from_slice(&self.node_id);
        }
        if let Some(rf) = dst.get_mut(9..11) {
            rf.copy_from_slice(&self.role_flags.to_le_bytes());
        }
        if let Some(gm) = dst.get_mut(11..15) {
            gm.copy_from_slice(&self.gw_family_mask.to_le_bytes());
        }
        if let Some(ml) = dst.get_mut(15..17) {
            ml.copy_from_slice(&self.max_frame_len.to_le_bytes());
        }
        Ok(PICONET_INFO_LEN)
    }

    /// Decode a 40-byte little-endian `KS_PICONET_INFO` GATT value.
    pub fn decode(raw: &[u8]) -> Result<Self, BleFrameError> {
        if raw.len() != PICONET_INFO_LEN {
            return Err(BleFrameError::InvalidLength);
        }
        let proto_ver = *raw.first().ok_or(BleFrameError::InvalidLength)?;
        if proto_ver != KS_BLE_PROTO_VERSION {
            return Err(BleFrameError::UnsupportedVersion);
        }
        let mut node_id = [0u8; 8];
        node_id.copy_from_slice(raw.get(1..9).ok_or(BleFrameError::InvalidLength)?);
        let role_flags = u16::from_le_bytes([
            *raw.get(9).ok_or(BleFrameError::InvalidLength)?,
            *raw.get(10).ok_or(BleFrameError::InvalidLength)?,
        ]);
        let gw_family_mask = u32::from_le_bytes([
            *raw.get(11).ok_or(BleFrameError::InvalidLength)?,
            *raw.get(12).ok_or(BleFrameError::InvalidLength)?,
            *raw.get(13).ok_or(BleFrameError::InvalidLength)?,
            *raw.get(14).ok_or(BleFrameError::InvalidLength)?,
        ]);
        let max_frame_len = u16::from_le_bytes([
            *raw.get(15).ok_or(BleFrameError::InvalidLength)?,
            *raw.get(16).ok_or(BleFrameError::InvalidLength)?,
        ]);
        let max_len = usize::from(max_frame_len);
        if !(HEADER_LEN..=BLE_MAX_FRAME_LEN).contains(&max_len) {
            return Err(BleFrameError::InvalidLength);
        }
        Ok(Self {
            proto_ver,
            node_id,
            role_flags,
            gw_family_mask,
            max_frame_len,
        })
    }
}

/// Zero-heap `KS-BLE-1` outbound chunker (`RFC-0006 §3.3`).
#[derive(Debug, Clone, Copy)]
pub struct BleChunkFramer<'a> {
    chan: BleChannel,
    msg_seq: u8,
    frame: &'a [u8],
    offset: usize,
    max_payload_per_chunk: usize,
}

impl<'a> BleChunkFramer<'a> {
    /// Prepare to split `frame` into `KS-BLE-1` chunks fitting within `att_payload_cap` bytes.
    pub fn new(
        chan: BleChannel,
        msg_seq: u8,
        frame: &'a [u8],
        att_payload_cap: usize,
    ) -> Result<Self, BleFrameError> {
        if att_payload_cap < BLE_MIN_ATT_PAYLOAD {
            return Err(BleFrameError::MtuTooSmall);
        }
        if frame.is_empty() || frame.len() > BLE_MAX_FRAME_LEN {
            return Err(BleFrameError::InvalidLength);
        }
        if chan == BleChannel::KestrelWire && frame.len() < HEADER_LEN {
            return Err(BleFrameError::InvalidLength);
        }
        if chan == BleChannel::AuthWire && frame.len() < BLE_AUTH_ENV_OVERHEAD + HEADER_LEN {
            return Err(BleFrameError::InvalidLength);
        }
        Ok(Self {
            chan,
            msg_seq,
            frame,
            offset: 0,
            max_payload_per_chunk: att_payload_cap - BLE_CHUNK_HDR_LEN,
        })
    }

    /// Encode the next GATT chunk into `out`, returning `Ok(Some(len))` or `Ok(None)` when finished.
    pub fn next_chunk(&mut self, out: &mut [u8]) -> Result<Option<usize>, BleFrameError> {
        if self.offset >= self.frame.len() {
            return Ok(None);
        }
        let rem = self.frame.len() - self.offset;
        let take = rem.min(self.max_payload_per_chunk);
        let needed = BLE_CHUNK_HDR_LEN + take;
        if out.len() < needed {
            return Err(BleFrameError::BufferTooSmall);
        }
        let is_start = self.offset == 0;
        let is_end = self.offset + take == self.frame.len();
        let mut flags = ((self.chan as u8) & CHUNK_CHAN_MASK) << CHUNK_CHAN_SHIFT;
        if is_start {
            flags |= CHUNK_FLAG_START;
        }
        if is_end {
            flags |= CHUNK_FLAG_END;
        }
        let len_or_off = if is_start {
            self.frame.len() as u16
        } else {
            self.offset as u16
        };
        let lo_bytes = len_or_off.to_le_bytes();
        if let Some(b0) = out.first_mut() {
            *b0 = flags;
        }
        if let Some(b1) = out.get_mut(1) {
            *b1 = self.msg_seq;
        }
        if let Some(b2) = out.get_mut(2) {
            *b2 = lo_bytes[0];
        }
        if let Some(b3) = out.get_mut(3) {
            *b3 = lo_bytes[1];
        }
        let Some(src) = self.frame.get(self.offset..self.offset + take) else {
            return Err(BleFrameError::InvalidLength);
        };
        let Some(dst) = out.get_mut(BLE_CHUNK_HDR_LEN..needed) else {
            return Err(BleFrameError::BufferTooSmall);
        };
        dst.copy_from_slice(src);
        self.offset += take;
        Ok(Some(needed))
    }
}

/// Completed frame metadata returned by [`BleChunkReassembler::push_chunk`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReassembledFrame {
    /// Multiplexed channel (`KestrelWire` or `CompanionNoise`).
    pub chan: BleChannel,
    /// Chunk stream sequence byte.
    pub msg_seq: u8,
    /// Exact byte length of the reassembled frame copied into caller's output slice.
    pub len: usize,
}

/// Zero-heap per-connection `KS-BLE-1` frame reassembler (defaults to `512 B` static buffer;
/// callers that only accept `BLE_AUTH_MAX_FRAME_LEN` (`320 B`) may instantiate
/// `BleChunkReassembler<BLE_AUTH_MAX_FRAME_LEN>` to save `192 B` per connection slot).
pub struct BleChunkReassembler<const MAX_LEN: usize = BLE_MAX_FRAME_LEN> {
    active: bool,
    chan: BleChannel,
    msg_seq: u8,
    total_len: usize,
    cursor: usize,
    started_ms: u64,
    buf: [u8; MAX_LEN],
}

impl<const MAX_LEN: usize> Default for BleChunkReassembler<MAX_LEN> {
    fn default() -> Self {
        Self::new_bounded()
    }
}

impl BleChunkReassembler<BLE_MAX_FRAME_LEN> {
    /// Create an empty, zeroed reassembler slot with the default `BLE_MAX_FRAME_LEN` (512 B) cap.
    #[must_use]
    pub const fn new() -> Self {
        Self::new_bounded()
    }
}

impl<const MAX_LEN: usize> BleChunkReassembler<MAX_LEN> {
    /// Create an empty, zeroed reassembler slot bounded to `MAX_LEN` bytes.
    #[must_use]
    pub const fn new_bounded() -> Self {
        Self {
            active: false,
            chan: BleChannel::KestrelWire,
            msg_seq: 0,
            total_len: 0,
            cursor: 0,
            started_ms: 0,
            buf: [0u8; MAX_LEN],
        }
    }

    /// Abort any in-progress partial frame and zeroize the staging buffer.
    pub fn reset(&mut self) {
        self.active = false;
        self.msg_seq = 0;
        self.total_len = 0;
        self.cursor = 0;
        self.started_ms = 0;
        self.buf.zeroize();
    }

    /// Expire an incomplete partial frame if `now_ms - started_ms > BLE_REASSEMBLY_TIMEOUT_MS`.
    pub fn expire_if_stale(&mut self, now_ms: u64) -> bool {
        if self.active && now_ms.saturating_sub(self.started_ms) > BLE_REASSEMBLY_TIMEOUT_MS {
            self.reset();
            return true;
        }
        false
    }

    /// Process one incoming GATT chunk.
    ///
    /// On completion (`END` received and `cursor == total_len`), copies the frame into `frame_out`,
    /// zeroizes internal staging state, and returns `Ok(Some(ReassembledFrame))`.
    pub fn push_chunk(
        &mut self,
        chunk: &[u8],
        now_ms: u64,
        frame_out: &mut [u8],
    ) -> Result<Option<ReassembledFrame>, BleFrameError> {
        let _ = self.expire_if_stale(now_ms);
        if chunk.len() <= BLE_CHUNK_HDR_LEN {
            self.reset();
            return Err(BleFrameError::InvalidLength);
        }
        let flags = *chunk.first().ok_or(BleFrameError::InvalidLength)?;
        if (flags & CHUNK_RESERVED_MASK) != 0 {
            self.reset();
            return Err(BleFrameError::InvalidFlags);
        }
        let chan = match BleChannel::from_bits((flags >> CHUNK_CHAN_SHIFT) & CHUNK_CHAN_MASK) {
            Ok(c) => c,
            Err(e) => {
                self.reset();
                return Err(e);
            }
        };
        let is_start = (flags & CHUNK_FLAG_START) != 0;
        let is_end = (flags & CHUNK_FLAG_END) != 0;
        let msg_seq = *chunk.get(1).ok_or(BleFrameError::InvalidLength)?;
        let len_or_off = usize::from(u16::from_le_bytes([
            *chunk.get(2).ok_or(BleFrameError::InvalidLength)?,
            *chunk.get(3).ok_or(BleFrameError::InvalidLength)?,
        ]));
        let payload = chunk
            .get(BLE_CHUNK_HDR_LEN..)
            .ok_or(BleFrameError::InvalidLength)?;

        if is_start {
            let min_len = match chan {
                BleChannel::KestrelWire => HEADER_LEN,
                BleChannel::AuthWire => BLE_AUTH_ENV_OVERHEAD + HEADER_LEN,
                BleChannel::CompanionNoise | BleChannel::LinkAuth => 1,
            };
            let max_allowed = MAX_LEN.min(BLE_MAX_FRAME_LEN);
            if len_or_off < min_len || len_or_off > max_allowed || payload.len() > len_or_off {
                self.reset();
                return Err(BleFrameError::InvalidLength);
            }
            self.reset();
            self.active = true;
            self.chan = chan;
            self.msg_seq = msg_seq;
            self.total_len = len_or_off;
            self.started_ms = now_ms;
        } else {
            if !self.active
                || self.chan != chan
                || self.msg_seq != msg_seq
                || len_or_off != self.cursor
            {
                self.reset();
                return Err(BleFrameError::UnexpectedChunk);
            }
            if payload.len() > self.total_len.saturating_sub(self.cursor) {
                self.reset();
                return Err(BleFrameError::InvalidLength);
            }
        }

        let end = self.cursor + payload.len();
        let Some(dst) = self.buf.get_mut(self.cursor..end) else {
            self.reset();
            return Err(BleFrameError::InvalidLength);
        };
        dst.copy_from_slice(payload);
        self.cursor = end;

        if !is_end {
            if self.cursor >= self.total_len {
                self.reset();
                return Err(BleFrameError::InvalidLength);
            }
            return Ok(None);
        }

        if self.cursor != self.total_len {
            self.reset();
            return Err(BleFrameError::InvalidLength);
        }
        if frame_out.len() < self.total_len {
            self.reset();
            return Err(BleFrameError::BufferTooSmall);
        }
        let len = self.total_len;
        let out_chan = self.chan;
        let out_seq = self.msg_seq;
        if let (Some(src), Some(dst)) = (self.buf.get(..len), frame_out.get_mut(..len)) {
            dst.copy_from_slice(src);
        }
        self.reset();
        Ok(Some(ReassembledFrame {
            chan: out_chan,
            msg_seq: out_seq,
            len,
        }))
    }
}

/// RFC-0006 §2.3.3 BLE piconet fairness rate limiter (strictly independent of LoRa limiters).
#[derive(Debug, Clone, Copy)]
pub struct PiconetRateLimiter {
    window_start_ms: u64,
    count: u16,
    max_per_sec: u16,
    initialized: bool,
}

impl Default for PiconetRateLimiter {
    fn default() -> Self {
        Self::new(MAX_PICONET_FRAMES_PER_SEC)
    }
}

impl PiconetRateLimiter {
    /// Create a piconet rate limiter permitting at most `max_per_sec` frames per 1,000 ms window.
    #[must_use]
    pub const fn new(max_per_sec: u16) -> Self {
        Self {
            window_start_ms: 0,
            count: 0,
            max_per_sec,
            initialized: false,
        }
    }

    /// Returns `true` if another BLE piconet frame may be forwarded at `now_ms`.
    pub fn allow(&mut self, now_ms: u64) -> bool {
        if self.max_per_sec == 0 {
            return false;
        }
        if !self.initialized || now_ms.saturating_sub(self.window_start_ms) >= 1_000 {
            self.window_start_ms = now_ms;
            self.count = 1;
            self.initialized = true;
            return true;
        }
        if self.count < self.max_per_sec {
            self.count = self.count.saturating_add(1);
            true
        } else {
            false
        }
    }
}

#[derive(Clone, Copy)]
struct PiconetSeenEntry {
    used: bool,
    digest: [u8; 12],
    /// Millisecond offset from `PiconetSeenRing::base_ms`.
    last_delta_ms: u32,
}

// Reclaim 4 B per slot (256 B across CAP=64) on both 32-bit ARM and 64-bit host targets
// while preserving exact 64-bit monotonic timestamp semantics via `PiconetSeenRing::base_ms`.
const _: () = assert!(
    core::mem::size_of::<PiconetSeenEntry>() == 20
        && core::mem::align_of::<PiconetSeenEntry>() == 4
);

impl PiconetSeenEntry {
    const fn empty() -> Self {
        Self {
            used: false,
            digest: [0u8; 12],
            last_delta_ms: 0,
        }
    }
}

const PICONET_SEEN_REBASE_SPAN_MS: u64 = 1u64 << 30;

/// Separate zero-heap BLE forwarding deduplication ring (independent of LoRa `RelaySeenRing`).
pub struct PiconetSeenRing<const CAP: usize> {
    entries: [PiconetSeenEntry; CAP],
    len: usize,
    ttl_ms: u64,
    base_ms: u64,
}

impl<const CAP: usize> PiconetSeenRing<CAP> {
    /// Construct an empty BLE piconet deduplication ring with `ttl_ms` expiry.
    #[must_use]
    pub const fn new(ttl_ms: u64) -> Self {
        Self {
            entries: [PiconetSeenEntry::empty(); CAP],
            len: 0,
            ttl_ms,
            base_ms: 0,
        }
    }

    fn rebase_if_needed(&mut self, now_ms: u64) {
        if self.len == 0 {
            self.base_ms = now_ms;
            return;
        }
        if now_ms < self.base_ms {
            let shift = self.base_ms - now_ms;
            if shift < PICONET_SEEN_REBASE_SPAN_MS {
                let shift32 = shift as u32;
                for i in 0..self.len {
                    if let Some(e) = self.entries.get_mut(i) {
                        e.last_delta_ms = e.last_delta_ms.saturating_add(shift32);
                    }
                }
                self.base_ms = now_ms;
            }
            return;
        }
        if now_ms.saturating_sub(self.base_ms) < PICONET_SEEN_REBASE_SPAN_MS {
            return;
        }
        let old_base = self.base_ms;
        let retain_span = self.ttl_ms.min(PICONET_SEEN_REBASE_SPAN_MS / 2);
        let new_base = now_ms.saturating_sub(retain_span);
        let mut write = 0usize;
        for read in 0..self.len {
            let Some(mut e) = self.entries.get(read).copied() else {
                break;
            };
            if !e.used {
                continue;
            }
            let abs_last = old_base.saturating_add(u64::from(e.last_delta_ms));
            if now_ms.saturating_sub(abs_last) >= self.ttl_ms {
                continue;
            }
            #[allow(clippy::cast_possible_truncation)]
            {
                e.last_delta_ms = abs_last.saturating_sub(new_base).min(u64::from(u32::MAX)) as u32;
            }
            if let Some(dst) = self.entries.get_mut(write) {
                *dst = e;
            }
            write += 1;
        }
        for i in write..self.len {
            if let Some(dst) = self.entries.get_mut(i) {
                *dst = PiconetSeenEntry::empty();
            }
        }
        self.len = write;
        self.base_ms = if write == 0 { now_ms } else { new_base };
    }

    /// Record `frame` if not seen within its dedup TTL and return `true` when it should be forwarded.
    ///
    /// Acknowledged reliable DM retries (`DmData` with `want_ack`) use a shorter retry window
    /// (`PICONET_DM_RETRY_TTL_MS = 2.5 s`) matching LoRa retry pacing so BLE-only mesh retries
    /// are not suppressed for a full 60 s.
    pub fn allow_forward(&mut self, frame: &[u8], now_ms: u64) -> bool {
        let Some(digest) = RelaySeenRing::<1>::frame_digest(frame) else {
            return false;
        };
        let eff_ttl = match FrameHeader::decode(frame, BLE_MAX_FRAME_LEN) {
            Ok(h) if h.frame_type == FrameType::DmData && h.want_ack => {
                self.ttl_ms.min(PICONET_DM_RETRY_TTL_MS)
            }
            _ => self.ttl_ms,
        };
        self.rebase_if_needed(now_ms);
        let base_ms = self.base_ms;
        #[allow(clippy::cast_possible_truncation)]
        let now_delta = now_ms.saturating_sub(base_ms).min(u64::from(u32::MAX)) as u32;
        for i in 0..self.len {
            if let Some(e) = self.entries.get_mut(i) {
                if e.used && e.digest == digest {
                    let abs_last = base_ms.saturating_add(u64::from(e.last_delta_ms));
                    if now_ms.saturating_sub(abs_last) >= eff_ttl {
                        e.last_delta_ms = now_delta;
                        return true;
                    }
                    return false;
                }
            }
        }
        if CAP == 0 {
            return true;
        }
        if self.len >= CAP {
            self.entries.copy_within(1.., 0);
            self.len = CAP - 1;
        }
        if let Some(slot) = self.entries.get_mut(self.len) {
            *slot = PiconetSeenEntry {
                used: true,
                digest,
                last_delta_ms: now_delta,
            };
            self.len += 1;
        }
        true
    }
}

/// Derive the deterministic non-zero default `mesh_id` for a LoRa radio profile.
#[must_use]
pub fn derive_rf_mesh_id(freq_hz: u32, bw_khz: u16, sf: u8, cr: u8, sync_word: u16) -> u32 {
    let digest = blake2s_256_parts(&[
        b"kestrel-rf-mesh-v1",
        &freq_hz.to_le_bytes(),
        &bw_khz.to_le_bytes(),
        &[sf, cr],
        &sync_word.to_le_bytes(),
    ]);
    let id = u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]);
    if id == 0 {
        1
    } else {
        id
    }
}

/// Derive a non-zero default `mesh_id` for a radio-less (BLE-only) board so `mesh_id == 0`
/// is never overloaded as a wildcard or radio-less indicator.
#[must_use]
pub fn derive_ble_mesh_id(node_id: &[u8; 8]) -> u32 {
    let digest = blake2s_256_parts(&[b"kestrel-ble-mesh-v1", node_id]);
    let id = u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]);
    if id == 0 {
        1
    } else {
        id
    }
}

/// Signed endpoint identity, ephemeral X25519 key, and capability record exchanged in `KSLA` v2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BleLinkHello {
    /// Endpoint's self-certifying 64-bit Kestrel `NodeId` (`BLAKE2s-256(ed_pub)[0..8]`).
    pub node_id: [u8; 8],
    /// Endpoint's 32-byte Ed25519 verifying key.
    pub ed_pub: [u8; 32],
    /// Fresh per-connection 32-byte X25519 ephemeral public key.
    pub eph_pub: [u8; 32],
    /// Fresh per-connection 128-bit CSPRNG nonce.
    pub nonce: [u8; 16],
    /// Signed capability flags (`BLE_LINK_FLAG_RADIO_LESS`, reserved bits must be 0).
    pub flags: u8,
    /// Non-zero owner or radio-profile mesh identifier bound into the signed transcript.
    pub mesh_id: u32,
}

impl BleLinkHello {
    /// Returns `true` when this endpoint cryptographically declared itself radio-less (`no LoRa`).
    #[must_use]
    pub const fn is_radio_less(&self) -> bool {
        (self.flags & BLE_LINK_FLAG_RADIO_LESS) != 0
    }

    fn encode_body(&self, dst: &mut [u8]) -> Result<(), BleFrameError> {
        if dst.len() < 93 {
            return Err(BleFrameError::BufferTooSmall);
        }
        if (self.flags & !BLE_LINK_FLAG_RADIO_LESS) != 0 || self.mesh_id == 0 {
            return Err(BleFrameError::InvalidFlags);
        }
        if let Some(s) = dst.get_mut(0..8) {
            s.copy_from_slice(&self.node_id);
        }
        if let Some(s) = dst.get_mut(8..40) {
            s.copy_from_slice(&self.ed_pub);
        }
        if let Some(s) = dst.get_mut(40..72) {
            s.copy_from_slice(&self.eph_pub);
        }
        if let Some(s) = dst.get_mut(72..88) {
            s.copy_from_slice(&self.nonce);
        }
        if let Some(b) = dst.get_mut(88) {
            *b = self.flags;
        }
        if let Some(s) = dst.get_mut(89..93) {
            s.copy_from_slice(&self.mesh_id.to_le_bytes());
        }
        Ok(())
    }

    fn decode_body(src: &[u8]) -> Result<Self, BleFrameError> {
        if src.len() < 93 {
            return Err(BleFrameError::InvalidLength);
        }
        let mut node_id = [0u8; 8];
        let mut ed_pub = [0u8; 32];
        let mut eph_pub = [0u8; 32];
        let mut nonce = [0u8; 16];
        node_id.copy_from_slice(src.get(0..8).ok_or(BleFrameError::InvalidLength)?);
        ed_pub.copy_from_slice(src.get(8..40).ok_or(BleFrameError::InvalidLength)?);
        eph_pub.copy_from_slice(src.get(40..72).ok_or(BleFrameError::InvalidLength)?);
        nonce.copy_from_slice(src.get(72..88).ok_or(BleFrameError::InvalidLength)?);
        let flags = *src.get(88).ok_or(BleFrameError::InvalidLength)?;
        if (flags & !BLE_LINK_FLAG_RADIO_LESS) != 0 {
            return Err(BleFrameError::InvalidFlags);
        }
        let mesh_id = u32::from_le_bytes([
            *src.get(89).ok_or(BleFrameError::InvalidLength)?,
            *src.get(90).ok_or(BleFrameError::InvalidLength)?,
            *src.get(91).ok_or(BleFrameError::InvalidLength)?,
            *src.get(92).ok_or(BleFrameError::InvalidLength)?,
        ]);
        if mesh_id == 0 {
            return Err(BleFrameError::InvalidFlags);
        }
        Ok(Self {
            node_id,
            ed_pub,
            eph_pub,
            nonce,
            flags,
            mesh_id,
        })
    }

    fn validate_crypto(&self) -> bool {
        if self.node_id.iter().all(|&b| b == 0)
            || self.nonce.iter().all(|&b| b == 0)
            || (self.flags & !BLE_LINK_FLAG_RADIO_LESS) != 0
            || self.mesh_id == 0
            || is_low_order_x25519(&self.eph_pub)
        {
            return false;
        }
        derive_node_id(&self.ed_pub).is_ok_and(|d| d == self.node_id)
    }
}

/// Mutual 1.5-RTT ephemeral X25519 + Ed25519 BLE link-authentication message (`KSLA` v2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BleLinkAuthMsg {
    /// Msg 1 (Initiator -> Responder): ephemeral X25519 key, nonce, signed-capability hello.
    Init(BleLinkHello),
    /// Msg 2 (Responder -> Initiator): responder hello + strict Ed25519 signature over transcript.
    Resp {
        /// Responder's hello record.
        hello: BleLinkHello,
        /// Strict Ed25519 signature over `H_transcript || b"R"`.
        ed_sig: [u8; 64],
    },
    /// Msg 3 (Initiator -> Responder): strict Ed25519 confirmation signature over transcript.
    Confirm {
        /// Initiator's 64-bit `NodeId`.
        initiator_id: [u8; 8],
        /// Responder's 64-bit `NodeId`.
        responder_id: [u8; 8],
        /// Strict Ed25519 signature over `H_transcript || b"I"`.
        ed_sig: [u8; 64],
    },
}

/// Per-connection directional HMAC-BLAKE2s link keys derived from `KSLA` v2 (`Zeroize` on drop).
#[derive(Clone, Zeroize)]
#[zeroize(drop)]
pub struct BleLinkSessionKeys {
    /// Directional MAC key for frames transmitted by the local node on this slot.
    pub tx_key: [u8; 32],
    /// Directional MAC key for frames received from the peer on this slot.
    pub rx_key: [u8; 32],
}

/// Compute the 32-byte BLAKE2s-256 handshake transcript binding both endpoints, ephemeral keys,
/// nonces, `radio_less` flags, and `mesh_id`s.
#[must_use]
pub fn ble_link_transcript_hash(init: &BleLinkHello, resp: &BleLinkHello) -> [u8; 32] {
    let mut ib = [0u8; 93];
    let mut rb = [0u8; 93];
    let _ = init.encode_body(&mut ib);
    let _ = resp.encode_body(&mut rb);
    blake2s_256_parts(&[BLE_LINK_TRANSCRIPT_DOMAIN, &ib, &rb])
}

fn ble_link_sig_input(transcript: &[u8; 32], role_tag: u8) -> [u8; 33] {
    let mut out = [0u8; 33];
    if let Some(s) = out.get_mut(..32) {
        s.copy_from_slice(transcript);
    }
    if let Some(b) = out.get_mut(32) {
        *b = role_tag;
    }
    out
}

impl BleLinkAuthMsg {
    /// Returns `true` if `raw` begins with the 4-byte `BLE_LINK_AUTH_MAGIC` prefix.
    #[must_use]
    pub fn is_link_auth(raw: &[u8]) -> bool {
        raw.get(..4) == Some(BLE_LINK_AUTH_MAGIC.as_slice())
    }

    /// Sign a `Resp` message as the Responder for `peer_init` and `local_resp`.
    #[must_use]
    pub fn build_resp(
        identity: &NodeIdentity,
        peer_init: &BleLinkHello,
        local_resp: BleLinkHello,
    ) -> Self {
        let th = ble_link_transcript_hash(peer_init, &local_resp);
        let msg = ble_link_sig_input(&th, b'R');
        let ed_sig = identity.sign(&msg);
        Self::Resp {
            hello: local_resp,
            ed_sig,
        }
    }

    /// Sign a `Confirm` message as the Initiator for `local_init` and `peer_resp`.
    #[must_use]
    pub fn build_confirm(
        identity: &NodeIdentity,
        local_init: &BleLinkHello,
        peer_resp: &BleLinkHello,
    ) -> Self {
        let th = ble_link_transcript_hash(local_init, peer_resp);
        let msg = ble_link_sig_input(&th, b'I');
        let ed_sig = identity.sign(&msg);
        Self::Confirm {
            initiator_id: local_init.node_id,
            responder_id: peer_resp.node_id,
            ed_sig,
        }
    }

    /// Encode this `KSLA` v2 link-auth message into `out`.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, BleFrameError> {
        match *self {
            Self::Init(ref hello) => {
                if out.len() < BLE_LINK_AUTH_INIT_LEN {
                    return Err(BleFrameError::BufferTooSmall);
                }
                if let Some(s) = out.get_mut(0..4) {
                    s.copy_from_slice(&BLE_LINK_AUTH_MAGIC);
                }
                if let Some(b) = out.get_mut(4) {
                    *b = BLE_LINK_AUTH_VER;
                }
                if let Some(b) = out.get_mut(5) {
                    *b = BLE_LINK_AUTH_OP_INIT;
                }
                let body = out.get_mut(6..99).ok_or(BleFrameError::BufferTooSmall)?;
                hello.encode_body(body)?;
                Ok(BLE_LINK_AUTH_INIT_LEN)
            }
            Self::Resp { ref hello, ed_sig } => {
                if out.len() < BLE_LINK_AUTH_RESP_LEN {
                    return Err(BleFrameError::BufferTooSmall);
                }
                if let Some(s) = out.get_mut(0..4) {
                    s.copy_from_slice(&BLE_LINK_AUTH_MAGIC);
                }
                if let Some(b) = out.get_mut(4) {
                    *b = BLE_LINK_AUTH_VER;
                }
                if let Some(b) = out.get_mut(5) {
                    *b = BLE_LINK_AUTH_OP_RESP;
                }
                let body = out.get_mut(6..99).ok_or(BleFrameError::BufferTooSmall)?;
                hello.encode_body(body)?;
                if let Some(s) = out.get_mut(99..163) {
                    s.copy_from_slice(&ed_sig);
                }
                Ok(BLE_LINK_AUTH_RESP_LEN)
            }
            Self::Confirm {
                initiator_id,
                responder_id,
                ed_sig,
            } => {
                if out.len() < BLE_LINK_AUTH_CONFIRM_LEN {
                    return Err(BleFrameError::BufferTooSmall);
                }
                if let Some(s) = out.get_mut(0..4) {
                    s.copy_from_slice(&BLE_LINK_AUTH_MAGIC);
                }
                if let Some(b) = out.get_mut(4) {
                    *b = BLE_LINK_AUTH_VER;
                }
                if let Some(b) = out.get_mut(5) {
                    *b = BLE_LINK_AUTH_OP_CONFIRM;
                }
                if let Some(s) = out.get_mut(6..14) {
                    s.copy_from_slice(&initiator_id);
                }
                if let Some(s) = out.get_mut(14..22) {
                    s.copy_from_slice(&responder_id);
                }
                if let Some(s) = out.get_mut(22..86) {
                    s.copy_from_slice(&ed_sig);
                }
                Ok(BLE_LINK_AUTH_CONFIRM_LEN)
            }
        }
    }

    /// Decode a `KSLA` v2 link-auth message from `raw`.
    pub fn decode(raw: &[u8]) -> Result<Self, BleFrameError> {
        if raw.len() < 6 || !Self::is_link_auth(raw) {
            return Err(BleFrameError::InvalidLength);
        }
        if raw.get(4).copied() != Some(BLE_LINK_AUTH_VER) {
            return Err(BleFrameError::UnsupportedVersion);
        }
        match raw.get(5).copied() {
            Some(BLE_LINK_AUTH_OP_INIT) => {
                if raw.len() != BLE_LINK_AUTH_INIT_LEN {
                    return Err(BleFrameError::InvalidLength);
                }
                let body = raw.get(6..99).ok_or(BleFrameError::InvalidLength)?;
                Ok(Self::Init(BleLinkHello::decode_body(body)?))
            }
            Some(BLE_LINK_AUTH_OP_RESP) => {
                if raw.len() != BLE_LINK_AUTH_RESP_LEN {
                    return Err(BleFrameError::InvalidLength);
                }
                let body = raw.get(6..99).ok_or(BleFrameError::InvalidLength)?;
                let hello = BleLinkHello::decode_body(body)?;
                let mut ed_sig = [0u8; 64];
                ed_sig.copy_from_slice(raw.get(99..163).ok_or(BleFrameError::InvalidLength)?);
                Ok(Self::Resp { hello, ed_sig })
            }
            Some(BLE_LINK_AUTH_OP_CONFIRM) => {
                if raw.len() != BLE_LINK_AUTH_CONFIRM_LEN {
                    return Err(BleFrameError::InvalidLength);
                }
                let mut initiator_id = [0u8; 8];
                let mut responder_id = [0u8; 8];
                let mut ed_sig = [0u8; 64];
                initiator_id.copy_from_slice(raw.get(6..14).ok_or(BleFrameError::InvalidLength)?);
                responder_id.copy_from_slice(raw.get(14..22).ok_or(BleFrameError::InvalidLength)?);
                ed_sig.copy_from_slice(raw.get(22..86).ok_or(BleFrameError::InvalidLength)?);
                Ok(Self::Confirm {
                    initiator_id,
                    responder_id,
                    ed_sig,
                })
            }
            _ => Err(BleFrameError::InvalidFlags),
        }
    }
}

/// Initiator-side verification of `BleLinkAuthMsg::Resp` + ephemeral X25519 directional key derivation.
#[must_use]
pub fn verify_ble_link_resp_and_derive(
    local_init: &BleLinkHello,
    local_eph_priv: &[u8; 32],
    peer_resp: &BleLinkHello,
    resp_sig: &[u8; 64],
) -> Option<BleLinkSessionKeys> {
    if !local_init.validate_crypto()
        || !peer_resp.validate_crypto()
        || local_init.node_id == peer_resp.node_id
    {
        return None;
    }
    let vk = VerifyingKey::from_bytes(&peer_resp.ed_pub).ok()?;
    let th = ble_link_transcript_hash(local_init, peer_resp);
    let sig_in = ble_link_sig_input(&th, b'R');
    let sig = Signature::from_bytes(resp_sig);
    vk.verify_strict(&sig_in, &sig).ok()?;

    let mut shared = x25519_dh(local_eph_priv, &peer_resp.eph_pub).ok()?;
    let tx_key = blake2s_256_parts(&[BLE_LINK_KEY_I2R_DOMAIN, &shared, &th]);
    let rx_key = blake2s_256_parts(&[BLE_LINK_KEY_R2I_DOMAIN, &shared, &th]);
    shared.zeroize();
    Some(BleLinkSessionKeys { tx_key, rx_key })
}

/// Responder-side verification of `BleLinkAuthMsg::Confirm` + ephemeral X25519 directional key derivation.
#[must_use]
pub fn verify_ble_link_confirm_and_derive(
    peer_init: &BleLinkHello,
    local_resp: &BleLinkHello,
    local_eph_priv: &[u8; 32],
    confirm_initiator_id: &[u8; 8],
    confirm_responder_id: &[u8; 8],
    init_sig: &[u8; 64],
) -> Option<BleLinkSessionKeys> {
    if !peer_init.validate_crypto()
        || !local_resp.validate_crypto()
        || peer_init.node_id == local_resp.node_id
        || confirm_initiator_id != &peer_init.node_id
        || confirm_responder_id != &local_resp.node_id
    {
        return None;
    }
    let vk = VerifyingKey::from_bytes(&peer_init.ed_pub).ok()?;
    let th = ble_link_transcript_hash(peer_init, local_resp);
    let sig_in = ble_link_sig_input(&th, b'I');
    let sig = Signature::from_bytes(init_sig);
    vk.verify_strict(&sig_in, &sig).ok()?;

    let mut shared = x25519_dh(local_eph_priv, &peer_init.eph_pub).ok()?;
    let tx_key = blake2s_256_parts(&[BLE_LINK_KEY_R2I_DOMAIN, &shared, &th]);
    let rx_key = blake2s_256_parts(&[BLE_LINK_KEY_I2R_DOMAIN, &shared, &th]);
    shared.zeroize();
    Some(BleLinkSessionKeys { tx_key, rx_key })
}

/// Per-frame authenticated link metadata carried inside a `KSLF` envelope (`BleChannel::AuthWire`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BleAuthFrameMeta {
    /// True ONLY if this frame originated on a non-LoRa node or verified radio-less handheld
    /// (never set when forwarding a frame received from LoRa).
    pub orig_non_lora: bool,
    /// Strictly monotonic per-connection frame sequence number (`>= 1`).
    pub seq: u32,
    /// Origin mesh identifier (deny-only until v2 wire headers authenticate it end-to-end).
    pub origin_mesh_id: u32,
    /// Optional handheld `NodeId` vouched by a verified radio-less hub as link-authenticated on its slot.
    pub vouched_src_id: Option<[u8; 8]>,
}

/// Returns `true` if `raw` begins with the 4-byte `BLE_AUTH_FRAME_MAGIC` (`KSLF`) prefix.
#[must_use]
pub fn is_ble_auth_frame(raw: &[u8]) -> bool {
    raw.get(..4) == Some(BLE_AUTH_FRAME_MAGIC.as_slice())
}

/// Seal a Kestrel wire frame into a MAC-authenticated `KSLF` v1 envelope under `tx_key`.
pub fn seal_ble_auth_frame(
    tx_key: &[u8; 32],
    meta: &BleAuthFrameMeta,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, BleFrameError> {
    if meta.seq == 0
        || payload.len() < HEADER_LEN
        || payload.len() > LORA_MAX_FRAME_LEN
        || payload.len() + BLE_AUTH_ENV_OVERHEAD > BLE_MAX_FRAME_LEN
    {
        return Err(BleFrameError::InvalidLength);
    }
    let total = BLE_AUTH_ENV_OVERHEAD + payload.len();
    if out.len() < total {
        return Err(BleFrameError::BufferTooSmall);
    }
    let mut flags = 0u8;
    if meta.orig_non_lora {
        flags |= BLE_ENV_FLAG_ORIG_NON_LORA;
    }
    let vouched_bytes = match meta.vouched_src_id {
        Some(id) => {
            if id.iter().all(|&b| b == 0) {
                return Err(BleFrameError::InvalidFlags);
            }
            flags |= BLE_ENV_FLAG_HAS_VOUCHED_SRC;
            id
        }
        None => [0u8; 8],
    };
    if let Some(s) = out.get_mut(0..4) {
        s.copy_from_slice(&BLE_AUTH_FRAME_MAGIC);
    }
    if let Some(b) = out.get_mut(4) {
        *b = BLE_AUTH_FRAME_VER;
    }
    if let Some(b) = out.get_mut(5) {
        *b = flags;
    }
    if let Some(s) = out.get_mut(6..10) {
        s.copy_from_slice(&meta.seq.to_le_bytes());
    }
    if let Some(s) = out.get_mut(10..14) {
        s.copy_from_slice(&meta.origin_mesh_id.to_le_bytes());
    }
    if let Some(s) = out.get_mut(14..22) {
        s.copy_from_slice(&vouched_bytes);
    }
    let body_end = BLE_AUTH_ENV_HDR_LEN + payload.len();
    if let Some(dst) = out.get_mut(BLE_AUTH_ENV_HDR_LEN..body_end) {
        dst.copy_from_slice(payload);
    }
    let auth_slice = out.get(..body_end).ok_or(BleFrameError::BufferTooSmall)?;
    let full_mac = hmac_blake2s_parts(tx_key, &[BLE_KSLF_MAC_DOMAIN, auth_slice]);
    if let Some(dst) = out.get_mut(body_end..total) {
        dst.copy_from_slice(&full_mac[..BLE_AUTH_ENV_MAC_LEN]);
    }
    Ok(total)
}

/// Verify and unwrap a `KSLF` v1 envelope under `rx_key`, enforcing strict monotonic `seq > last_rx_seq`.
pub fn open_ble_auth_frame(
    rx_key: &[u8; 32],
    last_rx_seq: u32,
    raw: &[u8],
    payload_out: &mut [u8],
) -> Result<(BleAuthFrameMeta, usize), BleFrameError> {
    if raw.len() < BLE_AUTH_ENV_OVERHEAD + HEADER_LEN || !is_ble_auth_frame(raw) {
        return Err(BleFrameError::InvalidLength);
    }
    if raw.get(4).copied() != Some(BLE_AUTH_FRAME_VER) {
        return Err(BleFrameError::UnsupportedVersion);
    }
    let flags = *raw.get(5).ok_or(BleFrameError::InvalidLength)?;
    let allowed_flags = BLE_ENV_FLAG_ORIG_NON_LORA | BLE_ENV_FLAG_HAS_VOUCHED_SRC;
    if (flags & !allowed_flags) != 0 {
        return Err(BleFrameError::InvalidFlags);
    }
    let seq = u32::from_le_bytes([
        *raw.get(6).ok_or(BleFrameError::InvalidLength)?,
        *raw.get(7).ok_or(BleFrameError::InvalidLength)?,
        *raw.get(8).ok_or(BleFrameError::InvalidLength)?,
        *raw.get(9).ok_or(BleFrameError::InvalidLength)?,
    ]);
    if seq == 0 || seq <= last_rx_seq {
        return Err(BleFrameError::UnexpectedChunk);
    }
    let origin_mesh_id = u32::from_le_bytes([
        *raw.get(10).ok_or(BleFrameError::InvalidLength)?,
        *raw.get(11).ok_or(BleFrameError::InvalidLength)?,
        *raw.get(12).ok_or(BleFrameError::InvalidLength)?,
        *raw.get(13).ok_or(BleFrameError::InvalidLength)?,
    ]);
    let mut vouched = [0u8; 8];
    vouched.copy_from_slice(raw.get(14..22).ok_or(BleFrameError::InvalidLength)?);
    let has_vouched = (flags & BLE_ENV_FLAG_HAS_VOUCHED_SRC) != 0;
    let vouched_src_id = if has_vouched {
        if vouched.iter().all(|&b| b == 0) {
            return Err(BleFrameError::InvalidFlags);
        }
        Some(vouched)
    } else {
        if !vouched.iter().all(|&b| b == 0) {
            return Err(BleFrameError::InvalidFlags);
        }
        None
    };

    let body_end = raw.len() - BLE_AUTH_ENV_MAC_LEN;
    let payload_len = body_end - BLE_AUTH_ENV_HDR_LEN;
    if !(HEADER_LEN..=LORA_MAX_FRAME_LEN).contains(&payload_len) {
        return Err(BleFrameError::InvalidLength);
    }
    let auth_slice = raw.get(..body_end).ok_or(BleFrameError::InvalidLength)?;
    let rx_mac = raw.get(body_end..).ok_or(BleFrameError::InvalidLength)?;
    let expected_mac = hmac_blake2s_parts(rx_key, &[BLE_KSLF_MAC_DOMAIN, auth_slice]);
    if !bool::from(rx_mac.ct_eq(&expected_mac[..BLE_AUTH_ENV_MAC_LEN])) {
        return Err(BleFrameError::InvalidFlags);
    }
    if payload_out.len() < payload_len {
        return Err(BleFrameError::BufferTooSmall);
    }
    if let (Some(src), Some(dst)) = (
        raw.get(BLE_AUTH_ENV_HDR_LEN..body_end),
        payload_out.get_mut(..payload_len),
    ) {
        dst.copy_from_slice(src);
    }
    Ok((
        BleAuthFrameMeta {
            orig_non_lora: (flags & BLE_ENV_FLAG_ORIG_NON_LORA) != 0,
            seq,
            origin_mesh_id,
            vouched_src_id,
        },
        payload_len,
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn piconet_info_record_round_trip() {
        let rec = PiconetInfoRecord {
            proto_ver: KS_BLE_PROTO_VERSION,
            node_id: [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
            role_flags: ROLE_FLAG_HANDHELD | ROLE_FLAG_GATEWAY | ROLE_FLAG_LESC_REQUIRED,
            gw_family_mask: (1 << 1) | (1 << 3),
            max_frame_len: 512,
        };
        let mut raw = [0u8; PICONET_INFO_LEN];
        assert_eq!(rec.encode(&mut raw), Ok(PICONET_INFO_LEN));
        let decoded = PiconetInfoRecord::decode(&raw);
        assert_eq!(decoded, Ok(rec));

        // Corrupt version byte -> rejected
        if let Some(v) = raw.first_mut() {
            *v = 0x02;
        }
        assert_eq!(
            PiconetInfoRecord::decode(&raw),
            Err(BleFrameError::UnsupportedVersion)
        );
    }

    #[test]
    fn uuids_have_rfc4122_version_and_variant_bits() {
        for uuid in [
            BLE_PICONET_SERVICE_UUID,
            BLE_PICONET_TX_UUID,
            BLE_PICONET_RX_UUID,
            BLE_PICONET_INFO_UUID,
        ] {
            assert_eq!(uuid.get(6).map(|b| b & 0xF0), Some(0x40));
            assert_eq!(uuid.get(8).map(|b| b & 0xC0), Some(0x80));
        }
    }

    #[test]
    fn chunks_and_reassembles_across_min_and_large_mtu() {
        let mut frame = [0u8; 300];
        for (idx, b) in frame.iter_mut().enumerate() {
            *b = (idx.wrapping_mul(37).wrapping_add(11)) as u8;
        }

        for mtu_payload in [20usize, 64, 244, 512] {
            let framer_res = BleChunkFramer::new(BleChannel::KestrelWire, 42, &frame, mtu_payload);
            assert!(framer_res.is_ok());
            if let Ok(mut framer) = framer_res {
                let mut rx = BleChunkReassembler::new();
                let mut chunk_buf = [0u8; 516];
                let mut out = [0u8; BLE_MAX_FRAME_LEN];
                let mut done = None;
                while let Ok(Some(clen)) = framer.next_chunk(&mut chunk_buf) {
                    if let Some(chunk) = chunk_buf.get(..clen) {
                        let res = rx.push_chunk(chunk, 1_000, &mut out);
                        assert!(res.is_ok());
                        if let Ok(Some(meta)) = res {
                            done = Some(meta);
                        }
                    }
                }
                assert_eq!(
                    done,
                    Some(ReassembledFrame {
                        chan: BleChannel::KestrelWire,
                        msg_seq: 42,
                        len: 300,
                    })
                );
                assert_eq!(out.get(..300), Some(frame.as_slice()));
            }
        }
    }

    #[test]
    fn rejects_bad_offset_timeout_and_reserved_flags() {
        let frame = [0xABu8; 48];
        let framer_res = BleChunkFramer::new(BleChannel::KestrelWire, 7, &frame, 20);
        assert!(framer_res.is_ok());
        let Ok(mut framer) = framer_res else {
            return;
        };
        let mut c0 = [0u8; 20];
        let mut c1 = [0u8; 20];
        let l0 = framer.next_chunk(&mut c0).ok().flatten().unwrap_or(0);
        let l1 = framer.next_chunk(&mut c1).ok().flatten().unwrap_or(0);
        assert!(l0 > 4 && l1 > 4);

        let mut rx = BleChunkReassembler::new();
        let mut out = [0u8; BLE_MAX_FRAME_LEN];
        assert_eq!(
            rx.push_chunk(c0.get(..l0).unwrap_or(&[]), 100, &mut out),
            Ok(None)
        );

        // Tamper continuation offset -> UnexpectedChunk + buffer zeroized
        let mut bad_c1 = c1;
        if let Some(b2) = bad_c1.get_mut(2) {
            *b2 = 99;
        }
        assert_eq!(
            rx.push_chunk(bad_c1.get(..l1).unwrap_or(&[]), 150, &mut out),
            Err(BleFrameError::UnexpectedChunk)
        );
        assert!(rx.buf.iter().all(|&b| b == 0));

        // Timeout expiry check
        assert_eq!(
            rx.push_chunk(c0.get(..l0).unwrap_or(&[]), 500, &mut out),
            Ok(None)
        );
        assert_eq!(
            rx.push_chunk(
                c1.get(..l1).unwrap_or(&[]),
                500 + BLE_REASSEMBLY_TIMEOUT_MS + 1,
                &mut out
            ),
            Err(BleFrameError::UnexpectedChunk)
        );

        // Reserved high flag bit -> InvalidFlags
        let mut bad_flags = c0;
        if let Some(b0) = bad_flags.first_mut() {
            *b0 |= 0x80;
        }
        assert_eq!(
            rx.push_chunk(bad_flags.get(..l0).unwrap_or(&[]), 600, &mut out),
            Err(BleFrameError::InvalidFlags)
        );
    }

    #[test]
    fn piconet_rate_limiter_enforces_20_per_sec_independently() {
        let mut lim = PiconetRateLimiter::default();
        for _ in 0..MAX_PICONET_FRAMES_PER_SEC {
            assert!(lim.allow(1_000));
        }
        assert!(!lim.allow(1_500));
        assert!(lim.allow(2_000));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn ble_link_auth_v2_ephemeral_dh_and_kslf_mac_reject_mitm_and_replay() {
        use crate::crypto::x25519_public;

        let alice = NodeIdentity::from_seeds([0x11; 32], [0x22; 32]).unwrap();
        let bob = NodeIdentity::from_seeds([0x33; 32], [0x44; 32]).unwrap();
        let a_eph_sk = [0x51; 32];
        let b_eph_sk = [0x62; 32];
        let a_hello = BleLinkHello {
            node_id: *alice.node_id(),
            ed_pub: *alice.ed_pub(),
            eph_pub: x25519_public(&a_eph_sk).unwrap(),
            nonce: [0xA1; 16],
            flags: BLE_LINK_FLAG_RADIO_LESS,
            mesh_id: derive_ble_mesh_id(alice.node_id()),
        };
        let b_hello = BleLinkHello {
            node_id: *bob.node_id(),
            ed_pub: *bob.ed_pub(),
            eph_pub: x25519_public(&b_eph_sk).unwrap(),
            nonce: [0xB2; 16],
            flags: 0,
            mesh_id: derive_rf_mesh_id(917_250_000, 500, 9, 5, 0x5464),
        };

        let mut buf = [0u8; 256];
        let ilen = BleLinkAuthMsg::Init(a_hello).encode(&mut buf).unwrap();
        assert_eq!(ilen, BLE_LINK_AUTH_INIT_LEN);
        assert_eq!(
            BleLinkAuthMsg::decode(&buf[..ilen]),
            Ok(BleLinkAuthMsg::Init(a_hello))
        );

        let resp_msg = BleLinkAuthMsg::build_resp(&bob, &a_hello, b_hello);
        let rlen = resp_msg.encode(&mut buf).unwrap();
        assert_eq!(rlen, BLE_LINK_AUTH_RESP_LEN);
        let BleLinkAuthMsg::Resp {
            hello: dec_b,
            ed_sig: b_sig,
        } = BleLinkAuthMsg::decode(&buf[..rlen]).unwrap()
        else {
            panic!("expected Resp");
        };

        let a_keys = verify_ble_link_resp_and_derive(&a_hello, &a_eph_sk, &dec_b, &b_sig).unwrap();

        let conf_msg = BleLinkAuthMsg::build_confirm(&alice, &a_hello, &dec_b);
        let clen = conf_msg.encode(&mut buf).unwrap();
        assert_eq!(clen, BLE_LINK_AUTH_CONFIRM_LEN);
        let BleLinkAuthMsg::Confirm {
            initiator_id,
            responder_id,
            ed_sig: a_sig,
        } = BleLinkAuthMsg::decode(&buf[..clen]).unwrap()
        else {
            panic!("expected Confirm");
        };

        let b_keys = verify_ble_link_confirm_and_derive(
            &a_hello,
            &b_hello,
            &b_eph_sk,
            &initiator_id,
            &responder_id,
            &a_sig,
        )
        .unwrap();

        // Directional keys match symmetrically and never equal each other (anti-reflection).
        assert_eq!(a_keys.tx_key, b_keys.rx_key);
        assert_eq!(a_keys.rx_key, b_keys.tx_key);
        assert_ne!(a_keys.tx_key, a_keys.rx_key);

        // Tampering signed capability flag (`radio_less`) or `mesh_id` fails signature verification.
        let mut tampered_a = a_hello;
        tampered_a.flags = 0;
        assert!(verify_ble_link_confirm_and_derive(
            &tampered_a,
            &b_hello,
            &b_eph_sk,
            &initiator_id,
            &responder_id,
            &a_sig
        )
        .is_none());

        // Seal & open KSLF authenticated envelope.
        let payload = [0x42u8; 48];
        let meta = BleAuthFrameMeta {
            orig_non_lora: true,
            seq: 1,
            origin_mesh_id: a_hello.mesh_id,
            vouched_src_id: Some([0x77; 8]),
        };
        let mut env = [0u8; BLE_AUTH_MAX_FRAME_LEN];
        let elen = seal_ble_auth_frame(&a_keys.tx_key, &meta, &payload, &mut env).unwrap();
        assert_eq!(elen, payload.len() + BLE_AUTH_ENV_OVERHEAD);
        assert!(is_ble_auth_frame(&env[..elen]));

        let mut out = [0u8; LORA_MAX_FRAME_LEN];
        let (rx_meta, rx_len) =
            open_ble_auth_frame(&b_keys.rx_key, 0, &env[..elen], &mut out).unwrap();
        assert_eq!(rx_meta, meta);
        assert_eq!(&out[..rx_len], &payload);

        // Reflection back to sender fails (directional key mismatch).
        assert!(open_ble_auth_frame(&a_keys.rx_key, 0, &env[..elen], &mut out).is_err());
        // Replay (seq <= last_rx_seq) fails.
        assert!(open_ble_auth_frame(&b_keys.rx_key, 1, &env[..elen], &mut out).is_err());
        // Bit flip in metadata (vouched_src_id or orig_non_lora) fails MAC check.
        let mut bad_env = env;
        bad_env[5] ^= BLE_ENV_FLAG_ORIG_NON_LORA;
        assert!(open_ble_auth_frame(&b_keys.rx_key, 0, &bad_env[..elen], &mut out).is_err());

        // AuthWire chunks cleanly across min ATT MTU.
        let mut framer =
            BleChunkFramer::new(BleChannel::AuthWire, 9, &env[..elen], BLE_MIN_ATT_PAYLOAD)
                .unwrap();
        let mut reasm = BleChunkReassembler::new();
        let mut chunk = [0u8; 20];
        let mut reasm_out = [0u8; BLE_MAX_FRAME_LEN];
        let mut got = None;
        while let Ok(Some(n)) = framer.next_chunk(&mut chunk) {
            if let Ok(Some(m)) = reasm.push_chunk(&chunk[..n], 1_000, &mut reasm_out) {
                got = Some(m);
            }
        }
        assert_eq!(
            got.map(|m| (m.chan, m.len)),
            Some((BleChannel::AuthWire, elen))
        );
        assert_eq!(&reasm_out[..elen], &env[..elen]);
    }

    #[test]
    fn ble_chunk_reassembler_bounded_cap_accepts_320_and_rejects_321() {
        let mut reasm = BleChunkReassembler::<BLE_AUTH_MAX_FRAME_LEN>::new_bounded();
        assert_eq!(
            core::mem::size_of_val(&reasm),
            core::mem::size_of::<BleChunkReassembler<BLE_AUTH_MAX_FRAME_LEN>>()
        );
        assert!(
            core::mem::size_of::<BleChunkReassembler<BLE_AUTH_MAX_FRAME_LEN>>()
                < core::mem::size_of::<BleChunkReassembler>()
        );
        let ok_frame = [0x5Au8; BLE_AUTH_MAX_FRAME_LEN];
        let mut framer =
            BleChunkFramer::new(BleChannel::KestrelWire, 1, &ok_frame, BLE_MIN_ATT_PAYLOAD)
                .unwrap();
        let mut chunk = [0u8; 20];
        let mut out = [0u8; BLE_AUTH_MAX_FRAME_LEN];
        let mut got = None;
        while let Ok(Some(n)) = framer.next_chunk(&mut chunk) {
            if let Ok(Some(m)) = reasm.push_chunk(&chunk[..n], 100, &mut out) {
                got = Some(m);
            }
        }
        assert_eq!(
            got.map(|m| (m.chan, m.len)),
            Some((BleChannel::KestrelWire, BLE_AUTH_MAX_FRAME_LEN))
        );
        assert_eq!(&out[..], &ok_frame[..]);

        // Frame of 321 bytes MUST be rejected by BleChunkReassembler<320> without panic.
        let too_big = [0xA5u8; BLE_AUTH_MAX_FRAME_LEN + 1];
        let mut framer_big =
            BleChunkFramer::new(BleChannel::KestrelWire, 2, &too_big, BLE_MIN_ATT_PAYLOAD).unwrap();
        let mut err = None;
        while let Ok(Some(n)) = framer_big.next_chunk(&mut chunk) {
            if let Err(e) = reasm.push_chunk(&chunk[..n], 200, &mut out) {
                err = Some(e);
                break;
            }
        }
        assert_eq!(err, Some(BleFrameError::InvalidLength));
    }

    #[test]
    fn piconet_seen_ring_u32_delta_rebase_preserves_ttl_across_64bit_spans() {
        let mut ring = PiconetSeenRing::<8>::new(30_000);
        let mk_grp = |seq: u32| {
            let mut f = [0u8; 40];
            let hdr = FrameHeader {
                hop_limit: 3,
                hop_start: 3,
                frame_type: FrameType::GroupData,
                want_ack: false,
                is_broadcast: true,
                ok_to_bridge: false,
                qos_class: 0,
                transit_flags: 0,
                next_hop: 0,
                relay_id: 0x2222,
                src_id: [1, 2, 3, 4, 5, 6, 7, 8],
                dst_tag: [0; 4],
                epoch: 1,
                seq,
            };
            assert!(hdr.encode(&mut f).is_ok());
            f[30] = (seq & 0xFF) as u8;
            f
        };
        let f1 = mk_grp(1);
        let f2 = mk_grp(2);
        let f3 = mk_grp(3);
        assert!(ring.allow_forward(&f1, 1_000));
        let t_near = (1u64 << 30) - 5_000;
        assert!(ring.allow_forward(&f2, t_near));
        // Rebase across 2^30 ms: f2 (6 s old) stays suppressed; f1 (> 30 s old) re-admits.
        let t_after = (1u64 << 30) + 1_000;
        assert!(ring.allow_forward(&f3, t_after));
        assert!(!ring.allow_forward(&f2, t_after + 500));
        assert!(ring.allow_forward(&f1, t_after + 500));
        // Rollover past u32::MAX (49.7 days).
        let t_wrap = u64::from(u32::MAX) - 1_000;
        assert!(ring.allow_forward(&f2, t_wrap));
        assert!(!ring.allow_forward(&f2, t_wrap + 5_000));
        assert!(ring.allow_forward(&f2, t_wrap + 31_000));

        // Rebase mutant-killer (`@claude` 1798771543770): populated ring at `base + 2^33`.
        let mut ring_far = PiconetSeenRing::<8>::new(30_000);
        let f_early = mk_grp(10);
        let f_far = mk_grp(11);
        assert!(ring_far.allow_forward(&f_early, 1_000));
        let t_far = 1_000 + (1u64 << 33);
        assert!(ring_far.allow_forward(&f_far, t_far));
        assert!(
            !ring_far.allow_forward(&f_far, t_far + 1_000),
            "PiconetSeenRing: entry inserted at base + 2^33 into populated ring must stay suppressed 1 s later"
        );
        assert!(ring_far.allow_forward(&f_far, t_far + 31_000));
    }
}
