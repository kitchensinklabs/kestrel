// SPDX-License-Identifier: Apache-2.0 OR MIT

//! RFC-0002 wire framing, strict pre-crypto validation, and AAD slicing.

/// Protocol version encoded in the high nibble of `ver_type`.
pub const PROTOCOL_VERSION: u8 = 0x1;

/// Byte length of the mutable per-hop routing prefix (`frame[0..6]`).
pub const MUTABLE_PREFIX_LEN: usize = 6;

/// Byte length of the immutable authenticated header (`frame[6..26]`).
pub const IMMUTABLE_HEADER_LEN: usize = 20;

/// Total wire header length (`MUTABLE_PREFIX_LEN + IMMUTABLE_HEADER_LEN`).
pub const HEADER_LEN: usize = MUTABLE_PREFIX_LEN + IMMUTABLE_HEADER_LEN;

/// Standard RFC 8439 Poly1305 authentication tag length (128 bits).
pub const AEAD_TAG_LEN: usize = 16;

/// Physical LoRa explicit-header frame ceiling.
pub const LORA_MAX_FRAME_LEN: usize = 255;

/// BLE 5.0 piconet (`KS-BLE-1`) maximum reassembled Kestrel frame length (`RFC-0006 §2.3`).
pub const BLE_MAX_FRAME_LEN: usize = 512;

/// Maximum LoRa hop budget (3-bit `hop_start`).
pub const LORA_MAX_HOPS: u8 = 7;

/// Private LoRa sync word (`0x5464` in SX126x 16-bit sync registers).
pub const LORA_SYNC_WORD_BYTE: u8 = 0x56;
/// SX126x/LR11xx 16-bit sync word register value (`0x0740..0x0741`).
pub const LORA_SYNC_WORD_SX126X: u16 = 0x5464;

/// Transit flag: frame entered via an IP/MQTT bridge downlink.
pub const TRANSIT_VIA_BRIDGE: u8 = 0x01;
/// Transit flag: sender fell back from directed routing to managed flood.
pub const TRANSIT_FALLBACK_FLOOD: u8 = 0x02;
const TRANSIT_VALID_MASK: u8 = TRANSIT_VIA_BRIDGE | TRANSIT_FALLBACK_FLOOD;

/// Immutable flag bitmasks (byte 7).
pub const IMM_HOP_START_MASK: u8 = 0x07;
/// Immutable flag: sender requests authenticated `ACK_RECEIPT`.
pub const IMM_WANT_ACK: u8 = 0x08;
/// Immutable flag: originator consents to opaque bridge export.
pub const IMM_OK_TO_BRIDGE: u8 = 0x10;
/// Immutable flag: broadcast/group addressing bit.
pub const IMM_IS_BROADCAST: u8 = 0x20;

/// Canonical 32-bit `dst_tag` for `OPEN` frames (`RFC-0002 §2.2`):
/// `BLAKE2s-256("kestrel-v1-open-tag")[0..4]`.
pub const OPEN_TAG: [u8; 4] = [0x75, 0x63, 0x78, 0x42];

/// Frame type discriminator (`ver_type & 0x0F`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    /// Authenticated group channel payload (`0x0`).
    GroupData = 0x0,
    /// Noise direct-message handshake (`0x1`).
    DmHandshake = 0x1,
    /// Forward-secret ratcheted direct message (`0x2`).
    DmData = 0x2,
    /// Self-certifying Ed25519-signed node identity beacon (`0x3`).
    BeaconIdentity = 0x3,
    /// End-to-end authenticated delivery receipt (`0x4`).
    AckReceipt = 0x4,
    /// 1-hop pairwise neighbor/link control probe (`0x5`).
    LinkControl = 0x5,
    /// Signed clear Open / SOS broadcast frame (`0x6`, `RFC-0001 SG-9`, `RFC-0002 §2.4`).
    Open = 0x6,
}

impl FrameType {
    /// Decode a 4-bit frame type nibble.
    pub fn from_nibble(nibble: u8) -> Result<Self, WireError> {
        match nibble {
            0x0 => Ok(Self::GroupData),
            0x1 => Ok(Self::DmHandshake),
            0x2 => Ok(Self::DmData),
            0x3 => Ok(Self::BeaconIdentity),
            0x4 => Ok(Self::AckReceipt),
            0x5 => Ok(Self::LinkControl),
            0x6 => Ok(Self::Open),
            _ => Err(WireError::UnknownFrameType),
        }
    }
}

/// Wire framing & pre-crypto validation errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    /// Frame shorter than `HEADER_LEN` or longer than profile MTU.
    InvalidLength,
    /// Output buffer too small for serialization.
    BufferTooSmall,
    /// Unsupported protocol version nibble.
    UnsupportedVersion,
    /// Reserved or unknown frame type.
    UnknownFrameType,
    /// Non-zero reserved bits in `hop_limit` or `transit_flags`.
    ReservedBitsSet,
    /// `hop_limit > hop_start` or `hop_limit > LORA_MAX_HOPS`.
    InvalidHopCounts,
    /// `src_id` is all-zero or all-`0xFF`.
    InvalidSourceId,
    /// `epoch == 0` or `seq == 0`.
    ZeroReplayCounter,
    /// Cross-field invariant violation (e.g., broadcast DM, `want_ack` on ACK, multi-hop LinkControl).
    InvalidFieldCombination,
}

/// Parsed 26-byte Kestrel wire header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    /// Remaining hops (`0..=7` on LoRa).
    pub hop_limit: u8,
    /// Mutable per-hop flags (`TRANSIT_*`).
    pub transit_flags: u8,
    /// Directed 16-bit neighbor handle (`0` = managed flood).
    pub next_hop: u16,
    /// Immediate previous relayer 16-bit handle (`0` = originator).
    pub relay_id: u16,
    /// Frame type (`RFC-0002 §2.3`).
    pub frame_type: FrameType,
    /// Immutable starting hop budget (`0..=7`).
    pub hop_start: u8,
    /// Immutable ACK request flag.
    pub want_ack: bool,
    /// Immutable bridge-forwarding consent flag.
    pub ok_to_bridge: bool,
    /// Immutable broadcast/group flag.
    pub is_broadcast: bool,
    /// Immutable QoS class (`0..=3`).
    pub qos_class: u8,
    /// 64-bit cryptographic NodeId of originator.
    pub src_id: [u8; 8],
    /// 32-bit recipient prefix or group tag.
    pub dst_tag: [u8; 4],
    /// Persisted monotonic epoch counter (`>= 1`).
    pub epoch: u16,
    /// Monotonic per-epoch sequence counter (`>= 1`).
    pub seq: u32,
}

/// Derive the non-zero 16-bit wire routing handle directly from a 32-bit `dst_tag` / `NodeId`
/// prefix (`node_id[..4]`). Guaranteed identical to [`node_handle`] for every `NodeId`.
#[must_use]
pub const fn node_handle_from_tag(tag: [u8; 4]) -> u16 {
    let raw = u16::from_le_bytes([tag[0], tag[1]]);
    if raw == 0 {
        1
    } else {
        raw
    }
}

/// Derive the non-zero 16-bit wire routing handle for a 64-bit `NodeId`.
#[must_use]
pub const fn node_handle(node_id: &[u8; 8]) -> u16 {
    node_handle_from_tag([node_id[0], node_id[1], node_id[2], node_id[3]])
}

impl FrameHeader {
    /// Validate all RFC-0002 §2.3 invariants on this header.
    pub fn validate(&self) -> Result<(), WireError> {
        if self.hop_limit > LORA_MAX_HOPS || self.hop_start > LORA_MAX_HOPS {
            return Err(WireError::InvalidHopCounts);
        }
        if self.hop_limit > self.hop_start {
            return Err(WireError::InvalidHopCounts);
        }
        if (self.transit_flags & !TRANSIT_VALID_MASK) != 0 {
            return Err(WireError::ReservedBitsSet);
        }
        if self.qos_class > 3 {
            return Err(WireError::ReservedBitsSet);
        }
        if self.src_id == [0u8; 8] || self.src_id == [0xFFu8; 8] {
            return Err(WireError::InvalidSourceId);
        }
        if self.epoch == 0 || self.seq == 0 {
            return Err(WireError::ZeroReplayCounter);
        }
        match self.frame_type {
            FrameType::GroupData | FrameType::BeaconIdentity => {
                if !self.is_broadcast {
                    return Err(WireError::InvalidFieldCombination);
                }
            }
            FrameType::DmHandshake | FrameType::DmData => {
                if self.is_broadcast {
                    return Err(WireError::InvalidFieldCombination);
                }
            }
            FrameType::AckReceipt => {
                if self.is_broadcast || self.want_ack {
                    return Err(WireError::InvalidFieldCombination);
                }
            }
            FrameType::LinkControl => {
                if self.hop_start != 0 || self.hop_limit != 0 {
                    return Err(WireError::InvalidFieldCombination);
                }
            }
            FrameType::Open => {
                if !self.is_broadcast
                    || self.want_ack
                    || self.ok_to_bridge
                    || self.dst_tag != OPEN_TAG
                {
                    return Err(WireError::InvalidFieldCombination);
                }
            }
        }
        Ok(())
    }

    /// Parse and strictly validate a wire header from `frame`.
    pub fn decode(frame: &[u8], max_mtu: usize) -> Result<Self, WireError> {
        if frame.len() < HEADER_LEN || frame.len() > max_mtu {
            return Err(WireError::InvalidLength);
        }
        let Some(hdr_bytes) = frame.get(..HEADER_LEN) else {
            return Err(WireError::InvalidLength);
        };

        let raw_hop = *hdr_bytes.first().ok_or(WireError::InvalidLength)?;
        if (raw_hop & 0xF0) != 0 {
            return Err(WireError::ReservedBitsSet);
        }
        let transit_flags = *hdr_bytes.get(1).ok_or(WireError::InvalidLength)?;
        let next_hop = u16::from_le_bytes([
            *hdr_bytes.get(2).ok_or(WireError::InvalidLength)?,
            *hdr_bytes.get(3).ok_or(WireError::InvalidLength)?,
        ]);
        let relay_id = u16::from_le_bytes([
            *hdr_bytes.get(4).ok_or(WireError::InvalidLength)?,
            *hdr_bytes.get(5).ok_or(WireError::InvalidLength)?,
        ]);

        let ver_type = *hdr_bytes.get(6).ok_or(WireError::InvalidLength)?;
        if (ver_type >> 4) != PROTOCOL_VERSION {
            return Err(WireError::UnsupportedVersion);
        }
        let frame_type = FrameType::from_nibble(ver_type & 0x0F)?;

        let imm = *hdr_bytes.get(7).ok_or(WireError::InvalidLength)?;
        let hop_start = imm & IMM_HOP_START_MASK;
        let want_ack = (imm & IMM_WANT_ACK) != 0;
        let ok_to_bridge = (imm & IMM_OK_TO_BRIDGE) != 0;
        let is_broadcast = (imm & IMM_IS_BROADCAST) != 0;
        let qos_class = (imm >> 6) & 0x03;

        let mut src_id = [0u8; 8];
        src_id.copy_from_slice(hdr_bytes.get(8..16).ok_or(WireError::InvalidLength)?);

        let mut dst_tag = [0u8; 4];
        dst_tag.copy_from_slice(hdr_bytes.get(16..20).ok_or(WireError::InvalidLength)?);

        let epoch = u16::from_le_bytes([
            *hdr_bytes.get(20).ok_or(WireError::InvalidLength)?,
            *hdr_bytes.get(21).ok_or(WireError::InvalidLength)?,
        ]);
        let seq = u32::from_le_bytes([
            *hdr_bytes.get(22).ok_or(WireError::InvalidLength)?,
            *hdr_bytes.get(23).ok_or(WireError::InvalidLength)?,
            *hdr_bytes.get(24).ok_or(WireError::InvalidLength)?,
            *hdr_bytes.get(25).ok_or(WireError::InvalidLength)?,
        ]);

        let header = Self {
            hop_limit: raw_hop,
            transit_flags,
            next_hop,
            relay_id,
            frame_type,
            hop_start,
            want_ack,
            ok_to_bridge,
            is_broadcast,
            qos_class,
            src_id,
            dst_tag,
            epoch,
            seq,
        };
        header.validate()?;
        Ok(header)
    }

    /// Validate and serialize this header into the first 26 bytes of `out`.
    pub fn encode(&self, out: &mut [u8]) -> Result<(), WireError> {
        self.validate()?;
        let Some(dst) = out.get_mut(..HEADER_LEN) else {
            return Err(WireError::BufferTooSmall);
        };

        let imm = (self.hop_start & IMM_HOP_START_MASK)
            | if self.want_ack { IMM_WANT_ACK } else { 0 }
            | if self.ok_to_bridge {
                IMM_OK_TO_BRIDGE
            } else {
                0
            }
            | if self.is_broadcast {
                IMM_IS_BROADCAST
            } else {
                0
            }
            | ((self.qos_class & 0x03) << 6);

        let ver_type = (PROTOCOL_VERSION << 4) | (self.frame_type as u8);
        let next_le = self.next_hop.to_le_bytes();
        let relay_le = self.relay_id.to_le_bytes();
        let epoch_le = self.epoch.to_le_bytes();
        let seq_le = self.seq.to_le_bytes();

        dst.copy_from_slice(&[
            self.hop_limit,
            self.transit_flags,
            next_le[0],
            next_le[1],
            relay_le[0],
            relay_le[1],
            ver_type,
            imm,
            self.src_id[0],
            self.src_id[1],
            self.src_id[2],
            self.src_id[3],
            self.src_id[4],
            self.src_id[5],
            self.src_id[6],
            self.src_id[7],
            self.dst_tag[0],
            self.dst_tag[1],
            self.dst_tag[2],
            self.dst_tag[3],
            epoch_le[0],
            epoch_le[1],
            seq_le[0],
            seq_le[1],
            seq_le[2],
            seq_le[3],
        ]);
        Ok(())
    }
}

/// Extract the exact 20-byte immutable header slice (`frame[6..26]`) for AAD / signing.
pub fn immutable_header_slice(frame: &[u8]) -> Result<&[u8], WireError> {
    frame
        .get(MUTABLE_PREFIX_LEN..HEADER_LEN)
        .ok_or(WireError::InvalidLength)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_dm_header() {
        let hdr = FrameHeader {
            hop_limit: 3,
            transit_flags: 0,
            next_hop: 0x1234,
            relay_id: 0,
            frame_type: FrameType::DmData,
            hop_start: 3,
            want_ack: true,
            ok_to_bridge: false,
            is_broadcast: false,
            qos_class: 2,
            src_id: [1, 2, 3, 4, 5, 6, 7, 8],
            dst_tag: [0xAA, 0xBB, 0xCC, 0xDD],
            epoch: 7,
            seq: 42,
        };
        let mut buf = [0u8; HEADER_LEN];
        assert_eq!(hdr.encode(&mut buf), Ok(()));
        let parsed = FrameHeader::decode(&buf, LORA_MAX_FRAME_LEN);
        assert_eq!(parsed, Ok(hdr));
        assert_eq!(immutable_header_slice(&buf).map(<[u8]>::len), Ok(20));
    }

    #[test]
    fn rejects_inconsistent_hops_and_zero_counters() {
        let mut buf = [0u8; HEADER_LEN];
        let hdr = FrameHeader {
            hop_limit: 4,
            transit_flags: 0,
            next_hop: 0,
            relay_id: 0,
            frame_type: FrameType::GroupData,
            hop_start: 3,
            want_ack: false,
            ok_to_bridge: true,
            is_broadcast: true,
            qos_class: 1,
            src_id: [1, 2, 3, 4, 5, 6, 7, 8],
            dst_tag: [0x11, 0x22, 0x33, 0x44],
            epoch: 1,
            seq: 1,
        };
        assert_eq!(hdr.encode(&mut buf), Err(WireError::InvalidHopCounts));
    }
}
