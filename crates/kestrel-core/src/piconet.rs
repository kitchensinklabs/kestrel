// SPDX-License-Identifier: Apache-2.0 OR MIT

//! RFC-0006 §3 encrypted BLE piconet wire framing (`KS-BLE-1`).
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap allocation.
//! Provides deterministic `BLAKE2s-128` GATT UUID constants, the 40-byte
//! `KS_PICONET_INFO` discovery record codec, and the bounded 4-byte chunk
//! framer/reassembler for BLE ATT_MTU sizes from 23 B (`20 B` payload) to 512 B.

use ed25519_dalek::{Signature, VerifyingKey};
use zeroize::Zeroize;

use crate::crypto::{derive_node_id, NodeIdentity};
use crate::routing::RelaySeenRing;
use crate::wire::HEADER_LEN;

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

/// Magic header for `KS-BLE-1` live Ed25519 link-auth frames (`BleChannel::LinkAuth`).
pub const BLE_LINK_AUTH_MAGIC: [u8; 4] = *b"KSLA";

/// Protocol version byte for `BleLinkAuthMsg`.
pub const BLE_LINK_AUTH_VER: u8 = 0x01;

/// Exact byte length of a `BleLinkAuthMsg::Challenge` payload.
pub const BLE_LINK_AUTH_CHALLENGE_LEN: usize = 30;

/// Exact byte length of a `BleLinkAuthMsg::Response` payload.
pub const BLE_LINK_AUTH_RESPONSE_LEN: usize = 126;

/// Domain separation label for live BLE link-identity signatures (`RFC-0006 §3.4`).
pub const BLE_LINK_AUTH_DOMAIN: &[u8; 24] = b"kestrel-v1-ble-link-auth";

const BLE_LINK_AUTH_OP_CHALLENGE: u8 = 0x01;
const BLE_LINK_AUTH_OP_RESPONSE: u8 = 0x02;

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
    /// Complete RFC-0002 Kestrel wire frame (`Noise_IK` DM, Mode A Group, Beacon, ACK, LinkControl).
    KestrelWire = 0,
    /// RFC-0005 §2.1 Companion `Noise_XX`/`Noise_IK` control frame.
    CompanionNoise = 1,
    /// RFC-0006 §3.4 1-RTT Ed25519 BLE link-identity challenge-response frame.
    LinkAuth = 2,
}

impl BleChannel {
    fn from_bits(bits: u8) -> Result<Self, BleFrameError> {
        match bits {
            0 => Ok(Self::KestrelWire),
            1 => Ok(Self::CompanionNoise),
            2 => Ok(Self::LinkAuth),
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

/// Zero-heap per-connection `KS-BLE-1` frame reassembler (`512 B` static buffer).
pub struct BleChunkReassembler {
    active: bool,
    chan: BleChannel,
    msg_seq: u8,
    total_len: usize,
    cursor: usize,
    started_ms: u64,
    buf: [u8; BLE_MAX_FRAME_LEN],
}

impl Default for BleChunkReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl BleChunkReassembler {
    /// Create an empty, zeroed reassembler slot.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            active: false,
            chan: BleChannel::KestrelWire,
            msg_seq: 0,
            total_len: 0,
            cursor: 0,
            started_ms: 0,
            buf: [0u8; BLE_MAX_FRAME_LEN],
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
            let min_len = if chan == BleChannel::KestrelWire {
                HEADER_LEN
            } else {
                1
            };
            if len_or_off < min_len || len_or_off > BLE_MAX_FRAME_LEN || payload.len() > len_or_off
            {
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
    last_ms: u64,
}

impl PiconetSeenEntry {
    const fn empty() -> Self {
        Self {
            used: false,
            digest: [0u8; 12],
            last_ms: 0,
        }
    }
}

/// Separate zero-heap BLE forwarding deduplication ring (independent of LoRa `RelaySeenRing`).
pub struct PiconetSeenRing<const CAP: usize> {
    entries: [PiconetSeenEntry; CAP],
    len: usize,
    ttl_ms: u64,
}

impl<const CAP: usize> PiconetSeenRing<CAP> {
    /// Construct an empty BLE piconet deduplication ring with `ttl_ms` expiry.
    #[must_use]
    pub const fn new(ttl_ms: u64) -> Self {
        Self {
            entries: [PiconetSeenEntry::empty(); CAP],
            len: 0,
            ttl_ms,
        }
    }

    /// Record `frame` if not seen within `ttl_ms` and return `true` when it should be forwarded.
    pub fn allow_forward(&mut self, frame: &[u8], now_ms: u64) -> bool {
        let Some(digest) = RelaySeenRing::<1>::frame_digest(frame) else {
            return false;
        };
        for i in 0..self.len {
            if let Some(e) = self.entries.get_mut(i) {
                if e.used && e.digest == digest {
                    if now_ms.saturating_sub(e.last_ms) >= self.ttl_ms {
                        e.last_ms = now_ms;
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
                last_ms: now_ms,
            };
            self.len += 1;
        }
        true
    }
}

/// Live 1-RTT Ed25519 BLE link-identity challenge-response message (`RFC-0006 §3.4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BleLinkAuthMsg {
    /// Fresh per-connection CSPRNG challenge emitted upon BLE connect.
    Challenge {
        /// Challenger's 64-bit Kestrel `NodeId`.
        challenger_id: [u8; 8],
        /// Fresh 128-bit CSPRNG challenge nonce bound to the challenger's slot.
        nonce: [u8; 16],
    },
    /// Signed response proving live possession of `responder_id`'s Ed25519 private key.
    Response {
        /// Responder's 64-bit Kestrel `NodeId` (`BLAKE2s-256(ed_pub)[0..8]`).
        responder_id: [u8; 8],
        /// Echoed 128-bit challenge nonce.
        nonce: [u8; 16],
        /// Responder's 32-byte Ed25519 public verifying key.
        ed_pub: [u8; 32],
        /// Strict Ed25519 signature over `BLE_LINK_AUTH_DOMAIN || nonce || responder_id || challenger_id`.
        ed_sig: [u8; 64],
    },
}

/// Build the canonical 56-byte signing transcript for `BleLinkAuthMsg::Response`.
#[must_use]
pub fn ble_link_auth_signing_input(
    nonce: &[u8; 16],
    responder_id: &[u8; 8],
    challenger_id: &[u8; 8],
) -> [u8; 56] {
    let mut msg = [0u8; 56];
    if let Some(s) = msg.get_mut(0..24) {
        s.copy_from_slice(BLE_LINK_AUTH_DOMAIN);
    }
    if let Some(s) = msg.get_mut(24..40) {
        s.copy_from_slice(nonce);
    }
    if let Some(s) = msg.get_mut(40..48) {
        s.copy_from_slice(responder_id);
    }
    if let Some(s) = msg.get_mut(48..56) {
        s.copy_from_slice(challenger_id);
    }
    msg
}

impl BleLinkAuthMsg {
    /// Returns `true` if `raw` begins with the 4-byte `BLE_LINK_AUTH_MAGIC` prefix.
    #[must_use]
    pub fn is_link_auth(raw: &[u8]) -> bool {
        raw.get(..4) == Some(BLE_LINK_AUTH_MAGIC.as_slice())
    }

    /// Construct a signed `Response` proving `identity` controls its Ed25519 key for `(nonce, challenger_id)`.
    #[must_use]
    pub fn build_response(
        identity: &NodeIdentity,
        challenger_id: [u8; 8],
        nonce: [u8; 16],
    ) -> Self {
        let responder_id = *identity.node_id();
        let signing_input = ble_link_auth_signing_input(&nonce, &responder_id, &challenger_id);
        let ed_sig = identity.sign(&signing_input);
        Self::Response {
            responder_id,
            nonce,
            ed_pub: *identity.ed_pub(),
            ed_sig,
        }
    }

    /// Encode this link-auth message into `out`.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, BleFrameError> {
        match *self {
            Self::Challenge {
                challenger_id,
                nonce,
            } => {
                if out.len() < BLE_LINK_AUTH_CHALLENGE_LEN {
                    return Err(BleFrameError::BufferTooSmall);
                }
                if let Some(s) = out.get_mut(0..4) {
                    s.copy_from_slice(&BLE_LINK_AUTH_MAGIC);
                }
                if let Some(b) = out.get_mut(4) {
                    *b = BLE_LINK_AUTH_VER;
                }
                if let Some(b) = out.get_mut(5) {
                    *b = BLE_LINK_AUTH_OP_CHALLENGE;
                }
                if let Some(s) = out.get_mut(6..14) {
                    s.copy_from_slice(&challenger_id);
                }
                if let Some(s) = out.get_mut(14..30) {
                    s.copy_from_slice(&nonce);
                }
                Ok(BLE_LINK_AUTH_CHALLENGE_LEN)
            }
            Self::Response {
                responder_id,
                nonce,
                ed_pub,
                ed_sig,
            } => {
                if out.len() < BLE_LINK_AUTH_RESPONSE_LEN {
                    return Err(BleFrameError::BufferTooSmall);
                }
                if let Some(s) = out.get_mut(0..4) {
                    s.copy_from_slice(&BLE_LINK_AUTH_MAGIC);
                }
                if let Some(b) = out.get_mut(4) {
                    *b = BLE_LINK_AUTH_VER;
                }
                if let Some(b) = out.get_mut(5) {
                    *b = BLE_LINK_AUTH_OP_RESPONSE;
                }
                if let Some(s) = out.get_mut(6..14) {
                    s.copy_from_slice(&responder_id);
                }
                if let Some(s) = out.get_mut(14..30) {
                    s.copy_from_slice(&nonce);
                }
                if let Some(s) = out.get_mut(30..62) {
                    s.copy_from_slice(&ed_pub);
                }
                if let Some(s) = out.get_mut(62..126) {
                    s.copy_from_slice(&ed_sig);
                }
                Ok(BLE_LINK_AUTH_RESPONSE_LEN)
            }
        }
    }

    /// Decode a `BleLinkAuthMsg` from `raw`.
    pub fn decode(raw: &[u8]) -> Result<Self, BleFrameError> {
        if raw.len() < 6 || !Self::is_link_auth(raw) {
            return Err(BleFrameError::InvalidLength);
        }
        if raw.get(4).copied() != Some(BLE_LINK_AUTH_VER) {
            return Err(BleFrameError::UnsupportedVersion);
        }
        match raw.get(5).copied() {
            Some(BLE_LINK_AUTH_OP_CHALLENGE) => {
                if raw.len() != BLE_LINK_AUTH_CHALLENGE_LEN {
                    return Err(BleFrameError::InvalidLength);
                }
                let mut challenger_id = [0u8; 8];
                let mut nonce = [0u8; 16];
                challenger_id.copy_from_slice(raw.get(6..14).ok_or(BleFrameError::InvalidLength)?);
                nonce.copy_from_slice(raw.get(14..30).ok_or(BleFrameError::InvalidLength)?);
                Ok(Self::Challenge {
                    challenger_id,
                    nonce,
                })
            }
            Some(BLE_LINK_AUTH_OP_RESPONSE) => {
                if raw.len() != BLE_LINK_AUTH_RESPONSE_LEN {
                    return Err(BleFrameError::InvalidLength);
                }
                let mut responder_id = [0u8; 8];
                let mut nonce = [0u8; 16];
                let mut ed_pub = [0u8; 32];
                let mut ed_sig = [0u8; 64];
                responder_id.copy_from_slice(raw.get(6..14).ok_or(BleFrameError::InvalidLength)?);
                nonce.copy_from_slice(raw.get(14..30).ok_or(BleFrameError::InvalidLength)?);
                ed_pub.copy_from_slice(raw.get(30..62).ok_or(BleFrameError::InvalidLength)?);
                ed_sig.copy_from_slice(raw.get(62..126).ok_or(BleFrameError::InvalidLength)?);
                Ok(Self::Response {
                    responder_id,
                    nonce,
                    ed_pub,
                    ed_sig,
                })
            }
            _ => Err(BleFrameError::InvalidFlags),
        }
    }
}

/// Strictly verify a peer's `BleLinkAuthMsg::Response` against our local `challenger_id` and
/// single-use `expected_nonce` (`RFC-0006 §3.4`).
#[must_use]
pub fn verify_ble_link_auth_response(
    expected_challenger_id: &[u8; 8],
    expected_nonce: &[u8; 16],
    responder_id: &[u8; 8],
    nonce: &[u8; 16],
    ed_pub: &[u8; 32],
    ed_sig: &[u8; 64],
) -> bool {
    if nonce != expected_nonce || responder_id == expected_challenger_id {
        return false;
    }
    if responder_id.iter().all(|&b| b == 0) {
        return false;
    }
    let Ok(derived) = derive_node_id(ed_pub) else {
        return false;
    };
    if &derived != responder_id {
        return false;
    }
    let Ok(vk) = VerifyingKey::from_bytes(ed_pub) else {
        return false;
    };
    let sig = Signature::from_bytes(ed_sig);
    let signing_input = ble_link_auth_signing_input(nonce, responder_id, expected_challenger_id);
    vk.verify_strict(&signing_input, &sig).is_ok()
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
    fn ble_link_auth_challenge_response_strictly_verifies_and_rejects_forgeries() {
        let alice = NodeIdentity::from_seeds([0x11; 32], [0x22; 32]).unwrap();
        let bob = NodeIdentity::from_seeds([0x33; 32], [0x44; 32]).unwrap();
        let nonce = [0xA5u8; 16];

        let chal = BleLinkAuthMsg::Challenge {
            challenger_id: *alice.node_id(),
            nonce,
        };
        let mut buf = [0u8; 160];
        let clen = chal.encode(&mut buf).unwrap();
        assert_eq!(clen, BLE_LINK_AUTH_CHALLENGE_LEN);
        assert!(BleLinkAuthMsg::is_link_auth(&buf[..clen]));
        assert_eq!(BleLinkAuthMsg::decode(&buf[..clen]), Ok(chal));

        let resp = BleLinkAuthMsg::build_response(&bob, *alice.node_id(), nonce);
        let rlen = resp.encode(&mut buf).unwrap();
        assert_eq!(rlen, BLE_LINK_AUTH_RESPONSE_LEN);
        let decoded = BleLinkAuthMsg::decode(&buf[..rlen]).unwrap();
        assert_eq!(decoded, resp);

        let BleLinkAuthMsg::Response {
            responder_id,
            nonce: r_nonce,
            ed_pub,
            ed_sig,
        } = decoded
        else {
            panic!("expected Response");
        };
        assert!(verify_ble_link_auth_response(
            alice.node_id(),
            &nonce,
            &responder_id,
            &r_nonce,
            &ed_pub,
            &ed_sig
        ));
        let mut wrong_nonce = nonce;
        wrong_nonce[0] ^= 1;
        assert!(!verify_ble_link_auth_response(
            alice.node_id(),
            &wrong_nonce,
            &responder_id,
            &r_nonce,
            &ed_pub,
            &ed_sig
        ));
        assert!(!verify_ble_link_auth_response(
            &[0x99; 8],
            &nonce,
            &responder_id,
            &r_nonce,
            &ed_pub,
            &ed_sig
        ));
        let self_resp = BleLinkAuthMsg::build_response(&alice, *alice.node_id(), nonce);
        if let BleLinkAuthMsg::Response {
            responder_id: sid,
            nonce: sn,
            ed_pub: sp,
            ed_sig: ss,
        } = self_resp
        {
            assert!(!verify_ble_link_auth_response(
                alice.node_id(),
                &nonce,
                &sid,
                &sn,
                &sp,
                &ss
            ));
        }
        let mut bad_sig = ed_sig;
        bad_sig[0] ^= 0x80;
        assert!(!verify_ble_link_auth_response(
            alice.node_id(),
            &nonce,
            &responder_id,
            &r_nonce,
            &ed_pub,
            &bad_sig
        ));
        let mut framer =
            BleChunkFramer::new(BleChannel::LinkAuth, 1, &buf[..rlen], BLE_MIN_ATT_PAYLOAD)
                .unwrap();
        let mut reasm = BleChunkReassembler::new();
        let mut chunk = [0u8; 20];
        let mut out = [0u8; BLE_MAX_FRAME_LEN];
        let mut got = None;
        while let Ok(Some(n)) = framer.next_chunk(&mut chunk) {
            if let Ok(Some(m)) = reasm.push_chunk(&chunk[..n], 1_000, &mut out) {
                got = Some(m);
            }
        }
        assert_eq!(
            got.map(|m| (m.chan, m.len)),
            Some((BleChannel::LinkAuth, rlen))
        );
        assert_eq!(&out[..rlen], &buf[..rlen]);
    }
}
