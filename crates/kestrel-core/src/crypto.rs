// SPDX-License-Identifier: Apache-2.0 OR MIT

//! RFC-0003 cryptographic primitives, RFC 7748 §6.1 X25519 low-order checks,
//! self-certifying `BEACON_IDENTITY`, and partitioned `KeyStore`.

use blake2::{Blake2s256, Digest};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, Tag};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hmac::{Mac, SimpleHmac};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::cbor::validate_deterministic_cbor;
use crate::wire::{immutable_header_slice, FrameHeader, FrameType, HEADER_LEN, LORA_MAX_FRAME_LEN};

type HmacBlake2s = SimpleHmac<Blake2s256>;

/// Core application port: UTF-8 text message (`RFC-0002 §4`).
pub const APP_PORT_TEXT: u64 = 0;
/// Core application port: position (`RFC-0002 §4`).
pub const APP_PORT_POSITION: u64 = 1;
/// Core application port: telemetry (`RFC-0002 §4`).
pub const APP_PORT_TELEMETRY: u64 = 2;
/// Core application port: DM-only Sender-Key distribution (`RFC-0002 §4`).
pub const APP_PORT_SENDER_KEY_DIST: u64 = 3;
/// Core application port: DM-only remote administration (`RFC-0002 §4`).
pub const APP_PORT_ADMIN: u64 = 4;
/// Core application port: chunked file transfer (`RFC-0002 §4`).
pub const APP_PORT_FILE_CHUNK: u64 = 5;
/// Core application port: external-network `GatewayEnvelope` (`RFC-0006 §4.3`).
pub const APP_PORT_GATEWAY_ENVELOPE: u64 = 6;
/// Core application port: DM-only `GatewayControl` (`RFC-0006 §4.4`).
pub const APP_PORT_GATEWAY_CONTROL: u64 = 7;
/// Core application port: Mode A SOS group notice / heartbeat / stand-down (`R-07 v2.1–v2.3`).
pub const APP_PORT_SOS_GROUP_NOTICE: u64 = 8;

/// Cryptographic and authentication error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    /// Invalid key or seed length.
    InvalidKeyLength,
    /// Reusing the same seed for Ed25519 and X25519 is forbidden.
    KeyReuseForbidden,
    /// Low-order Curve25519 public key rejected (RFC 7748 §6.1).
    WeakX25519Key,
    /// X25519 Diffie-Hellman output was all-zero (RFC 7748 §6.1).
    AllZeroSharedSecret,
    /// Derived NodeId was degenerate (`0x00*8` or `0xFF*8`).
    DegenerateNodeId,
    /// AEAD Poly1305 authentication tag mismatch.
    AuthFailed,
    /// Ed25519 signature verification failed.
    InvalidSignature,
    /// Claimed `src_id` does not match `BLAKE2s-256("kestrel-v1-nodeid" || ed_pub)[0..8]`.
    NodeIdMismatch,
    /// Unexpected frame type for operation.
    WrongFrameType,
    /// Sender/recipient address mismatch.
    AddressMismatch,
    /// Malformed or truncated cryptographic body.
    TruncatedFrame,
    /// Encoded frame exceeds profile MTU or caller buffer.
    FrameTooLarge,
    /// Invalid handshake message or state transition.
    InvalidHandshakeState,
    /// Commit-reveal verification failed (`RFC-0005 §2.2`).
    InvalidCommitment,
    /// Static key recovered in Noise handshake does not match expected peer key.
    StaticKeyMismatch,
    /// Invalid or reserved ratchet header flag.
    InvalidRatchetHeader,
    /// Unknown DH ratchet generation.
    UnknownDhGeneration,
    /// Replayed or already-consumed message step.
    ReplayOrMissingSkippedKey,
    /// Message step jump exceeds `MAX_SKIP_ADVANCE`.
    SkipLimitExceeded,
    /// Invalid ACK receipt plaintext layout.
    InvalidAckPayload,
    /// Invalid CBOR payload or metadata.
    InvalidMetadata,
    /// Group tag or group ID mismatch.
    GroupMismatch,
    /// Sender identity not present in `KeyStore`.
    UnknownSenderIdentity,
    /// Sender chain key not configured for sender.
    MissingSenderChain,
    /// DM-only `app_port` (Admin / SenderKeyDist) forbidden on group channels.
    DmOnlyPortForbiddenInGroup,
    /// Group member table is full.
    MemberTableFull,
    /// Sender is not in the group's authorized member allowlist (`KA-33`).
    UnauthorizedMember,
    /// Invalid HKDF output length.
    InvalidKdfLength,
}

/// Key store error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyStoreError {
    /// `NodeId` does not match `ed_pub`.
    NodeIdMismatch,
    /// Low-order X25519 public key rejected.
    WeakX25519Key,
    /// Public key already belongs to a different `NodeId`.
    DuplicatePublicKey,
    /// Incoming key conflicts with an existing record for this `NodeId`.
    KeyConflict,
    /// Beacon `(epoch, seq)` is not strictly fresher than stored beacon.
    StaleBeacon,
    /// Pinned partition is at capacity.
    PinnedStoreFull,
    /// Observed partition is full of protected peers (active DM or group chains, `KA-25`).
    ObservedStoreFull,
}

/// Canonical RFC 7748 Curve25519 low-order u-coordinates (reduced modulo `2^255 - 19`).
const LOW_ORDER_X25519: [[u8; 32]; 7] = [
    [0u8; 32],
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

/// Compute `BLAKE2s-256(data)`.
#[must_use]
pub fn blake2s_256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Blake2s256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Compute `BLAKE2s-256` over a list of slices without allocation.
#[must_use]
pub fn blake2s_256_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Blake2s256::new();
    for p in parts {
        hasher.update(p);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Compute `HMAC-BLAKE2s-256(key, parts)`.
#[must_use]
pub fn hmac_blake2s_parts(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    // HMAC accepts any key length; `new_from_slice` is infallible for standard HMAC.
    let Ok(mut mac) = <HmacBlake2s as Mac>::new_from_slice(key) else {
        return [0u8; 32];
    };
    for p in parts {
        mac.update(p);
    }
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

/// RFC 5869 `HKDF-Extract` using BLAKE2s-256.
#[must_use]
pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    hmac_blake2s_parts(salt, &[ikm])
}

/// RFC 5869 `HKDF-Expand` (32-byte output) using BLAKE2s-256 over slice parts.
#[must_use]
pub fn hkdf_expand_32(prk: &[u8; 32], info_parts: &[&[u8]]) -> [u8; 32] {
    let Ok(mut mac) = <HmacBlake2s as Mac>::new_from_slice(prk) else {
        return [0u8; 32];
    };
    for p in info_parts {
        mac.update(p);
    }
    mac.update(&[0x01]);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

/// RFC 5869 `HKDF-Expand` (4-byte output, e.g., SAS derivation).
#[must_use]
pub fn hkdf_expand_4(prk: &[u8; 32], info_parts: &[&[u8]]) -> [u8; 4] {
    let full = hkdf_expand_32(prk, info_parts);
    [full[0], full[1], full[2], full[3]]
}

/// Noise Rev. 34 `HKDF` producing 2 outputs `(o1, o2)`.
#[must_use]
pub fn noise_hkdf_2(ck: &[u8; 32], ikm: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut temp_key = hmac_blake2s_parts(ck, &[ikm]);
    let o1 = hmac_blake2s_parts(&temp_key, &[&[0x01]]);
    let o2 = hmac_blake2s_parts(&temp_key, &[&o1, &[0x02]]);
    temp_key.zeroize();
    (o1, o2)
}

/// Noise Rev. 34 `HKDF` producing 3 outputs `(o1, o2, o3)`.
#[must_use]
pub fn noise_hkdf_3(ck: &[u8; 32], ikm: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let mut temp_key = hmac_blake2s_parts(ck, &[ikm]);
    let o1 = hmac_blake2s_parts(&temp_key, &[&[0x01]]);
    let o2 = hmac_blake2s_parts(&temp_key, &[&o1, &[0x02]]);
    let o3 = hmac_blake2s_parts(&temp_key, &[&o2, &[0x03]]);
    temp_key.zeroize();
    (o1, o2, o3)
}

/// Constant-time check whether `pub_bytes` is a known RFC 7748 Curve25519 low-order point.
#[must_use]
pub fn is_low_order_x25519(pub_bytes: &[u8; 32]) -> bool {
    let mut masked = *pub_bytes;
    masked[31] &= 0x7F;
    let mut is_weak = 0u8;
    for bad in &LOW_ORDER_X25519 {
        is_weak |= masked.ct_eq(bad).unwrap_u8();
    }
    // Also check non-canonical u >= p = 2^255 - 19 for order-1/2 values p and p+1
    // (0xed..7f and 0xee..7f are already in LOW_ORDER_X25519 above).
    is_weak != 0
}

/// Perform RFC 7748 X25519 DH with mandatory §6.1 all-zero and low-order rejection.
pub fn x25519_dh(priv_bytes: &[u8; 32], peer_pub: &[u8; 32]) -> Result<[u8; 32], CryptoError> {
    if is_low_order_x25519(peer_pub) {
        return Err(CryptoError::WeakX25519Key);
    }
    let secret = X25519StaticSecret::from(*priv_bytes);
    let peer = X25519PublicKey::from(*peer_pub);
    let shared = secret.diffie_hellman(&peer);
    let bytes = *shared.as_bytes();
    if bytes.ct_eq(&[0u8; 32]).unwrap_u8() != 0 {
        return Err(CryptoError::AllZeroSharedSecret);
    }
    Ok(bytes)
}

/// Compute X25519 public key from 32-byte private scalar.
pub fn x25519_public(priv_bytes: &[u8; 32]) -> Result<[u8; 32], CryptoError> {
    let secret = X25519StaticSecret::from(*priv_bytes);
    let pub_bytes = *X25519PublicKey::from(&secret).as_bytes();
    if is_low_order_x25519(&pub_bytes) {
        return Err(CryptoError::WeakX25519Key);
    }
    Ok(pub_bytes)
}

/// RFC-0003 §2.1: Derive 64-bit `NodeId` from Ed25519 public key.
pub fn derive_node_id(ed_pub: &[u8; 32]) -> Result<[u8; 8], CryptoError> {
    let digest = blake2s_256_parts(&[b"kestrel-v1-nodeid", ed_pub]);
    let nid = [
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ];
    if nid == [0u8; 8] || nid == [0xFFu8; 8] {
        return Err(CryptoError::DegenerateNodeId);
    }
    Ok(nid)
}

/// RFC-0002 §2.2: Derive 32-bit `group_tag` from 32-byte `group_id`.
#[must_use]
pub fn derive_group_tag(group_id: &[u8; 32]) -> [u8; 4] {
    let digest = blake2s_256_parts(&[b"kestrel-v1-group-tag", group_id]);
    [digest[0], digest[1], digest[2], digest[3]]
}

/// Encrypt `buf[..pt_len]` in place using RFC 8439 ChaCha20-Poly1305, appending 16-byte tag.
pub fn aead_encrypt_in_place(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
    pt_len: usize,
) -> Result<usize, CryptoError> {
    let total = pt_len.checked_add(16).ok_or(CryptoError::FrameTooLarge)?;
    if total > buf.len() {
        return Err(CryptoError::FrameTooLarge);
    }
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let (pt_slice, tag_rest) = buf.split_at_mut(pt_len);
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(nonce), aad, pt_slice)
        .map_err(|_| CryptoError::AuthFailed)?;
    let Some(tag_slot) = tag_rest.get_mut(..16) else {
        return Err(CryptoError::FrameTooLarge);
    };
    tag_slot.copy_from_slice(tag.as_slice());
    Ok(total)
}

/// Decrypt `ct_and_tag` into `out[..pt_len]` using RFC 8439 ChaCha20-Poly1305,
/// zeroing `out` unconditionally on tag failure.
pub fn aead_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ct_and_tag: &[u8],
    out: &mut [u8],
) -> Result<usize, CryptoError> {
    if ct_and_tag.len() < 16 {
        return Err(CryptoError::TruncatedFrame);
    }
    let pt_len = ct_and_tag.len() - 16;
    let Some(out_slice) = out.get_mut(..pt_len) else {
        return Err(CryptoError::FrameTooLarge);
    };
    let (ct, tag_bytes) = ct_and_tag.split_at(pt_len);
    out_slice.copy_from_slice(ct);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    if cipher
        .decrypt_in_place_detached(
            Nonce::from_slice(nonce),
            aad,
            out_slice,
            Tag::from_slice(tag_bytes),
        )
        .is_err()
    {
        out_slice.zeroize();
        return Err(CryptoError::AuthFailed);
    }
    Ok(pt_len)
}

/// Node cryptographic identity with separate Ed25519 (signing) and X25519 (DH) keys.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct NodeIdentity {
    ed_priv: [u8; 32],
    #[zeroize(skip)]
    ed_pub: [u8; 32],
    x_priv: [u8; 32],
    #[zeroize(skip)]
    x_pub: [u8; 32],
    #[zeroize(skip)]
    node_id: [u8; 8],
}

impl NodeIdentity {
    /// Construct from two independent 32-byte hardware-TRNG seeds.
    pub fn from_seeds(ed_seed: [u8; 32], x_seed: [u8; 32]) -> Result<Self, CryptoError> {
        if ed_seed.ct_eq(&x_seed).unwrap_u8() != 0 {
            return Err(CryptoError::KeyReuseForbidden);
        }
        let signing = SigningKey::from_bytes(&ed_seed);
        let ed_pub = signing.verifying_key().to_bytes();
        let x_pub = x25519_public(&x_seed)?;
        let node_id = derive_node_id(&ed_pub)?;
        Ok(Self {
            ed_priv: ed_seed,
            ed_pub,
            x_priv: x_seed,
            x_pub,
            node_id,
        })
    }

    /// 64-bit cryptographic `NodeId`.
    #[must_use]
    pub const fn node_id(&self) -> &[u8; 8] {
        &self.node_id
    }

    /// 32-byte Ed25519 verifying key.
    #[must_use]
    pub const fn ed_pub(&self) -> &[u8; 32] {
        &self.ed_pub
    }

    /// 32-byte X25519 static public key.
    #[must_use]
    pub const fn x_pub(&self) -> &[u8; 32] {
        &self.x_pub
    }

    /// Internal access to 32-byte X25519 static private scalar.
    #[must_use]
    pub(crate) const fn x_priv(&self) -> &[u8; 32] {
        &self.x_priv
    }

    /// Sign `msg` with this node's Ed25519 identity key.
    #[must_use]
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        let sk = SigningKey::from_bytes(&self.ed_priv);
        sk.sign(msg).to_bytes()
    }

    /// Derive a domain-separated 32-byte boot-ephemeral key from this identity's Ed25519 secret
    /// and boot `epoch` via HKDF-BLAKE2s (never exported or logged; used e.g. for `NeighborTable`
    /// reservoir sampling per Draft 3.1 E2).
    #[must_use]
    pub fn derive_boot_domain_key(&self, domain: &[u8], epoch: u16) -> [u8; 32] {
        let mut prk = hkdf_extract(&epoch.to_le_bytes(), &self.ed_priv);
        let key = hkdf_expand_32(&prk, &[domain, &self.node_id]);
        prk.zeroize();
        key
    }

    /// Build a self-certifying `BEACON_IDENTITY` frame (`RFC-0003 §2.2`) into `out`.
    pub fn build_beacon(
        &self,
        epoch: u16,
        seq: u32,
        meta_cbor: &[u8],
        hop_start: u8,
        ok_to_bridge: bool,
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        if !meta_cbor.is_empty() {
            validate_deterministic_cbor(meta_cbor).map_err(|_| CryptoError::InvalidMetadata)?;
        }
        let total = HEADER_LEN + 32 + 32 + meta_cbor.len() + 64;
        if total > LORA_MAX_FRAME_LEN || total > out.len() {
            return Err(CryptoError::FrameTooLarge);
        }
        let hdr = FrameHeader {
            hop_limit: hop_start,
            transit_flags: 0,
            next_hop: 0,
            relay_id: 0,
            frame_type: FrameType::BeaconIdentity,
            hop_start,
            want_ack: false,
            ok_to_bridge,
            is_broadcast: true,
            qos_class: 0,
            src_id: self.node_id,
            dst_tag: [0xFF; 4],
            epoch,
            seq,
        };
        hdr.encode(out).map_err(|_| CryptoError::FrameTooLarge)?;

        let mut sig_buf = [0u8; 17 + 20 + 32 + 32 + 101];
        let sig_len = 17 + 20 + 32 + 32 + meta_cbor.len();
        let imm = immutable_header_slice(out).map_err(|_| CryptoError::TruncatedFrame)?;
        if let Some(s) = sig_buf.get_mut(0..17) {
            s.copy_from_slice(b"kestrel-v1-beacon");
        }
        if let Some(s) = sig_buf.get_mut(17..37) {
            s.copy_from_slice(imm);
        }
        if let Some(s) = sig_buf.get_mut(37..69) {
            s.copy_from_slice(&self.ed_pub);
        }
        if let Some(s) = sig_buf.get_mut(69..101) {
            s.copy_from_slice(&self.x_pub);
        }
        if let Some(s) = sig_buf.get_mut(101..sig_len) {
            s.copy_from_slice(meta_cbor);
        }
        let sig = self.sign(sig_buf.get(..sig_len).ok_or(CryptoError::FrameTooLarge)?);

        if let Some(s) = out.get_mut(HEADER_LEN..HEADER_LEN + 32) {
            s.copy_from_slice(&self.ed_pub);
        }
        if let Some(s) = out.get_mut(HEADER_LEN + 32..HEADER_LEN + 64) {
            s.copy_from_slice(&self.x_pub);
        }
        let meta_end = HEADER_LEN + 64 + meta_cbor.len();
        if let Some(s) = out.get_mut(HEADER_LEN + 64..meta_end) {
            s.copy_from_slice(meta_cbor);
        }
        if let Some(s) = out.get_mut(meta_end..meta_end + 64) {
            s.copy_from_slice(&sig);
        }
        Ok(total)
    }

    /// Build a 1-hop Ed25519-authenticated `LINK_CONTROL` neighbor probe (`RFC-0004 §2.3 #2`).
    ///
    /// Strictly non-routable (`hop_start = 0, hop_limit = 0`), total wire length = `91` bytes.
    pub fn build_link_probe(
        &self,
        epoch: u16,
        seq: u32,
        role_byte: u8,
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        let total = HEADER_LEN + 1 + 64;
        if total > LORA_MAX_FRAME_LEN || total > out.len() {
            return Err(CryptoError::FrameTooLarge);
        }
        let hdr = FrameHeader {
            hop_limit: 0,
            transit_flags: 0,
            next_hop: 0,
            relay_id: 0,
            frame_type: FrameType::LinkControl,
            hop_start: 0,
            want_ack: false,
            ok_to_bridge: false,
            is_broadcast: true,
            qos_class: 0,
            src_id: self.node_id,
            dst_tag: [0xFF; 4],
            epoch,
            seq,
        };
        hdr.encode(out).map_err(|_| CryptoError::FrameTooLarge)?;

        let imm = immutable_header_slice(out).map_err(|_| CryptoError::TruncatedFrame)?;
        let mut sig_buf = [0u8; 15 + 20 + 1];
        if let Some(s) = sig_buf.get_mut(0..15) {
            s.copy_from_slice(b"kestrel-v1-link");
        }
        if let Some(s) = sig_buf.get_mut(15..35) {
            s.copy_from_slice(imm);
        }
        if let Some(b) = sig_buf.get_mut(35) {
            *b = role_byte;
        }
        let sig = self.sign(&sig_buf);

        if let Some(b) = out.get_mut(HEADER_LEN) {
            *b = role_byte;
        }
        if let Some(dst) = out.get_mut(HEADER_LEN + 1..total) {
            dst.copy_from_slice(&sig);
        }
        Ok(total)
    }
}

/// Verified `BEACON_IDENTITY` contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedBeacon<'a> {
    /// Decoded wire header.
    pub header: FrameHeader,
    /// Verified 32-byte Ed25519 identity public key.
    pub ed_pub: [u8; 32],
    /// Verified 32-byte X25519 static public key.
    pub x_pub: [u8; 32],
    /// Validated Deterministic CBOR metadata bytes.
    pub meta_cbor: &'a [u8],
}

/// Strictly verify a self-certifying `BEACON_IDENTITY` frame (`RFC-0003 §2.2`).
pub fn verify_beacon(frame: &[u8]) -> Result<VerifiedBeacon<'_>, CryptoError> {
    let hdr =
        FrameHeader::decode(frame, LORA_MAX_FRAME_LEN).map_err(|_| CryptoError::TruncatedFrame)?;
    if hdr.frame_type != FrameType::BeaconIdentity {
        return Err(CryptoError::WrongFrameType);
    }
    let body = frame.get(HEADER_LEN..).ok_or(CryptoError::TruncatedFrame)?;
    if body.len() < 32 + 32 + 64 {
        return Err(CryptoError::TruncatedFrame);
    }
    let mut ed_pub = [0u8; 32];
    let mut x_pub = [0u8; 32];
    let mut sig_bytes = [0u8; 64];
    ed_pub.copy_from_slice(body.get(..32).ok_or(CryptoError::TruncatedFrame)?);
    x_pub.copy_from_slice(body.get(32..64).ok_or(CryptoError::TruncatedFrame)?);
    let sig_start = body.len() - 64;
    let meta_cbor = body.get(64..sig_start).ok_or(CryptoError::TruncatedFrame)?;
    sig_bytes.copy_from_slice(body.get(sig_start..).ok_or(CryptoError::TruncatedFrame)?);

    // 1. Self-certifying cryptographic NodeId check
    if derive_node_id(&ed_pub)? != hdr.src_id {
        return Err(CryptoError::NodeIdMismatch);
    }
    // 2. RFC 7748 low-order X25519 check
    if is_low_order_x25519(&x_pub) {
        return Err(CryptoError::WeakX25519Key);
    }
    // 3. Strict Ed25519 verification
    let vk = VerifyingKey::from_bytes(&ed_pub).map_err(|_| CryptoError::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_bytes);
    let imm = immutable_header_slice(frame).map_err(|_| CryptoError::TruncatedFrame)?;

    let mut sig_buf = [0u8; 17 + 20 + 32 + 32 + 101];
    let sig_len = 17 + 20 + 32 + 32 + meta_cbor.len();
    if sig_len > sig_buf.len() {
        return Err(CryptoError::FrameTooLarge);
    }
    if let Some(s) = sig_buf.get_mut(0..17) {
        s.copy_from_slice(b"kestrel-v1-beacon");
    }
    if let Some(s) = sig_buf.get_mut(17..37) {
        s.copy_from_slice(imm);
    }
    if let Some(s) = sig_buf.get_mut(37..69) {
        s.copy_from_slice(&ed_pub);
    }
    if let Some(s) = sig_buf.get_mut(69..101) {
        s.copy_from_slice(&x_pub);
    }
    if let Some(s) = sig_buf.get_mut(101..sig_len) {
        s.copy_from_slice(meta_cbor);
    }
    vk.verify_strict(
        sig_buf.get(..sig_len).ok_or(CryptoError::FrameTooLarge)?,
        &sig,
    )
    .map_err(|_| CryptoError::InvalidSignature)?;

    // 4. Deterministic CBOR metadata validation
    if !meta_cbor.is_empty() {
        validate_deterministic_cbor(meta_cbor).map_err(|_| CryptoError::InvalidMetadata)?;
    }

    Ok(VerifiedBeacon {
        header: hdr,
        ed_pub,
        x_pub,
        meta_cbor,
    })
}

/// Strictly verify a 1-hop Ed25519-authenticated `LINK_CONTROL` neighbor probe (`RFC-0004 §2.3 #2`).
///
/// Rejects any multi-hop header (`hop_start != 0 || hop_limit != 0`), unknown sender, or invalid signature.
pub fn verify_link_probe<const P: usize, const O: usize>(
    frame: &[u8],
    keystore: &KeyStore<P, O>,
) -> Result<(FrameHeader, u8), CryptoError> {
    let hdr =
        FrameHeader::decode(frame, LORA_MAX_FRAME_LEN).map_err(|_| CryptoError::TruncatedFrame)?;
    if hdr.frame_type != FrameType::LinkControl || hdr.hop_start != 0 || hdr.hop_limit != 0 {
        return Err(CryptoError::WrongFrameType);
    }
    let body = frame.get(HEADER_LEN..).ok_or(CryptoError::TruncatedFrame)?;
    if body.len() != 65 {
        return Err(CryptoError::TruncatedFrame);
    }
    let role_byte = *body.first().ok_or(CryptoError::TruncatedFrame)?;
    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(body.get(1..65).ok_or(CryptoError::TruncatedFrame)?);

    let peer = keystore
        .get(&hdr.src_id)
        .ok_or(CryptoError::UnknownSenderIdentity)?;
    let vk = VerifyingKey::from_bytes(&peer.ed_pub).map_err(|_| CryptoError::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_bytes);
    let imm = immutable_header_slice(frame).map_err(|_| CryptoError::TruncatedFrame)?;

    let mut sig_buf = [0u8; 15 + 20 + 1];
    if let Some(s) = sig_buf.get_mut(0..15) {
        s.copy_from_slice(b"kestrel-v1-link");
    }
    if let Some(s) = sig_buf.get_mut(15..35) {
        s.copy_from_slice(imm);
    }
    if let Some(b) = sig_buf.get_mut(35) {
        *b = role_byte;
    }
    vk.verify_strict(&sig_buf, &sig)
        .map_err(|_| CryptoError::InvalidSignature)?;
    Ok((hdr, role_byte))
}

/// Maximum age (seconds) of a BLE-first LoRa relay pending mark (`RFC-0006 §2.3`, `M3-AGE`).
pub const BLE_FIRST_RELAY_MARK_TTL_SECS: u32 = 60;

#[inline]
fn ble_mark_now_s(now_ms: u64) -> u32 {
    u32::try_from(now_ms / 1000)
        .unwrap_or(u32::MAX - 1)
        .saturating_add(1)
}

/// Stored peer identity record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerRecord {
    /// 64-bit cryptographic NodeId.
    pub node_id: [u8; 8],
    /// 32-byte Ed25519 verifying key.
    pub ed_pub: [u8; 32],
    /// 32-byte X25519 static public key.
    pub x_pub: [u8; 32],
    /// True iff explicitly pinned by the user/application (non-evictable).
    pub pinned: bool,
    /// Last accepted beacon epoch.
    pub last_beacon_epoch: u16,
    /// Last accepted beacon seq.
    pub last_beacon_seq: u32,
    /// Non-zero `(now_ms / 1000) + 1` when the latest `(last_beacon_epoch, last_beacon_seq)`
    /// was accepted over BLE before LoRa and still owes a single LoRa relay pass (`RFC-0006`).
    pub ble_beacon_relay_marked_s: u32,
}

/// Fixed-size, zero-heap partitioned key store (`RFC-0003 §2.3`).
#[derive(Debug, Clone)]
pub struct KeyStore<const MAX_PINNED: usize, const MAX_OBSERVED: usize> {
    pinned: [Option<PeerRecord>; MAX_PINNED],
    observed: [Option<PeerRecord>; MAX_OBSERVED],
    observed_len: usize,
}

impl<const MAX_PINNED: usize, const MAX_OBSERVED: usize> Default
    for KeyStore<MAX_PINNED, MAX_OBSERVED>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_PINNED: usize, const MAX_OBSERVED: usize> KeyStore<MAX_PINNED, MAX_OBSERVED> {
    /// Create an empty partitioned key store.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pinned: [None; MAX_PINNED],
            observed: [None; MAX_OBSERVED],
            observed_len: 0,
        }
    }

    fn check_duplicate_keys_for_observe(
        &self,
        node_id: [u8; 8],
        ed_pub: &[u8; 32],
        x_pub: &[u8; 32],
    ) -> Result<(), KeyStoreError> {
        // Security (KST-07):
        // - Always enforce both `ed_pub` and `x_pub` uniqueness against Pinned peers.
        // - Against Observed peers, enforce `ed_pub` uniqueness (which is self-certifying via NodeId)
        //   but do NOT let an unauthenticated `x_pub` claim in Observed permanently DoS a victim peer.
        for slot in self.pinned.iter().flatten() {
            if slot.node_id != node_id && (slot.ed_pub == *ed_pub || slot.x_pub == *x_pub) {
                return Err(KeyStoreError::DuplicatePublicKey);
            }
        }
        for slot in self.observed.iter().flatten() {
            if slot.node_id != node_id && slot.ed_pub == *ed_pub {
                return Err(KeyStoreError::DuplicatePublicKey);
            }
        }
        Ok(())
    }

    fn check_duplicate_pinned_keys(
        &self,
        node_id: [u8; 8],
        ed_pub: &[u8; 32],
        x_pub: &[u8; 32],
    ) -> Result<(), KeyStoreError> {
        for slot in self.pinned.iter().flatten() {
            if slot.node_id != node_id && (slot.ed_pub == *ed_pub || slot.x_pub == *x_pub) {
                return Err(KeyStoreError::DuplicatePublicKey);
            }
        }
        Ok(())
    }

    fn evict_observed_conflicting_keys(
        &mut self,
        node_id: [u8; 8],
        ed_pub: &[u8; 32],
        x_pub: &[u8; 32],
    ) {
        let mut i = 0usize;
        while i < self.observed_len {
            let conflict = matches!(
                self.observed.get(i),
                Some(Some(rec))
                    if rec.node_id != node_id && (rec.ed_pub == *ed_pub || rec.x_pub == *x_pub)
            );
            if conflict {
                if let Some(slice) = self.observed.get_mut(..self.observed_len) {
                    slice.copy_within(i + 1.., i);
                }
                self.observed_len = self.observed_len.saturating_sub(1);
                if let Some(tail) = self.observed.get_mut(self.observed_len) {
                    *tail = None;
                }
            } else {
                i += 1;
            }
        }
    }

    /// Explicitly pin a peer (out-of-band / QR / SAS verified). Non-evictable.
    /// Pin a peer explicitly (from out-of-band SAS/QR verification) with initial epoch/seq 0.
    pub fn pin_peer(
        &mut self,
        node_id: [u8; 8],
        ed_pub: [u8; 32],
        x_pub: [u8; 32],
    ) -> Result<(), KeyStoreError> {
        self.restore_pinned(node_id, ed_pub, x_pub, 0, 0)
    }

    /// Restore or pin a verified peer into the non-evictable `Pinned` partition while preserving
    /// its last verified `(last_beacon_epoch, last_beacon_seq)` freshness markers (`RFC-0003 §2.3`).
    pub fn restore_pinned(
        &mut self,
        node_id: [u8; 8],
        ed_pub: [u8; 32],
        x_pub: [u8; 32],
        last_beacon_epoch: u16,
        last_beacon_seq: u32,
    ) -> Result<(), KeyStoreError> {
        if derive_node_id(&ed_pub).map_err(|_| KeyStoreError::NodeIdMismatch)? != node_id {
            return Err(KeyStoreError::NodeIdMismatch);
        }
        if is_low_order_x25519(&x_pub) {
            return Err(KeyStoreError::WeakX25519Key);
        }
        self.check_duplicate_pinned_keys(node_id, &ed_pub, &x_pub)?;

        for slot in self.pinned.iter_mut().flatten() {
            if slot.node_id == node_id {
                if slot.ed_pub != ed_pub || slot.x_pub != x_pub {
                    return Err(KeyStoreError::KeyConflict);
                }
                if (last_beacon_epoch, last_beacon_seq)
                    > (slot.last_beacon_epoch, slot.last_beacon_seq)
                {
                    slot.last_beacon_epoch = last_beacon_epoch;
                    slot.last_beacon_seq = last_beacon_seq;
                    slot.ble_beacon_relay_marked_s = 0;
                }
                return Ok(());
            }
        }

        // Security (KST-07): verify free pinned capacity BEFORE mutating `observed` so a full
        // pinned partition never drops an existing observed peer.
        let Some(free_idx) = self.pinned.iter().position(Option::is_none) else {
            return Err(KeyStoreError::PinnedStoreFull);
        };

        // Preserve observed epoch/seq if upgrading an already-observed peer.
        let (ep, seq) = self
            .get(&node_id)
            .map_or((last_beacon_epoch, last_beacon_seq), |r| {
                if (r.last_beacon_epoch, r.last_beacon_seq) > (last_beacon_epoch, last_beacon_seq) {
                    (r.last_beacon_epoch, r.last_beacon_seq)
                } else {
                    (last_beacon_epoch, last_beacon_seq)
                }
            });

        // Evict any unpinned observed entries holding a spoofed conflicting key, then move out of observed.
        self.evict_observed_conflicting_keys(node_id, &ed_pub, &x_pub);
        self.remove_observed(node_id);

        if let Some(slot) = self.pinned.get_mut(free_idx) {
            *slot = Some(PeerRecord {
                node_id,
                ed_pub,
                x_pub,
                pinned: true,
                last_beacon_epoch: ep,
                last_beacon_seq: seq,
                ble_beacon_relay_marked_s: 0,
            });
            return Ok(());
        }
        Err(KeyStoreError::PinnedStoreFull)
    }

    /// Upgrade an existing verified `Observed` peer into the non-evictable `Pinned` partition
    /// (e.g., after out-of-band 6-digit SAS confirmation). Returns `Ok(true)` if promoted/pinned,
    /// `Ok(false)` if `node_id` is not in the keystore yet.
    pub fn promote_to_pinned(&mut self, node_id: [u8; 8]) -> Result<bool, KeyStoreError> {
        let Some(rec) = self.get(&node_id).copied() else {
            return Ok(false);
        };
        if rec.pinned {
            return Ok(true);
        }
        self.restore_pinned(
            rec.node_id,
            rec.ed_pub,
            rec.x_pub,
            rec.last_beacon_epoch,
            rec.last_beacon_seq,
        )?;
        Ok(true)
    }

    fn remove_observed(&mut self, node_id: [u8; 8]) {
        let mut found = None;
        for i in 0..self.observed_len {
            if let Some(Some(rec)) = self.observed.get(i) {
                if rec.node_id == node_id {
                    found = Some(i);
                    break;
                }
            }
        }
        if let Some(idx) = found {
            if let Some(slice) = self.observed.get_mut(..self.observed_len) {
                slice.copy_within(idx + 1.., idx);
            }
            self.observed_len = self.observed_len.saturating_sub(1);
            if let Some(tail) = self.observed.get_mut(self.observed_len) {
                *tail = None;
            }
        }
    }

    /// Record a verified beacon in `Observed` (LRU eviction within `Observed` only).
    pub fn observe_beacon(&mut self, beacon: &VerifiedBeacon<'_>) -> Result<(), KeyStoreError> {
        let nid = beacon.header.src_id;
        self.check_duplicate_keys_for_observe(nid, &beacon.ed_pub, &beacon.x_pub)?;

        // Update pinned entry freshness if already pinned
        for slot in self.pinned.iter_mut().flatten() {
            if slot.node_id == nid {
                if slot.ed_pub != beacon.ed_pub || slot.x_pub != beacon.x_pub {
                    return Err(KeyStoreError::KeyConflict);
                }
                if (beacon.header.epoch, beacon.header.seq)
                    <= (slot.last_beacon_epoch, slot.last_beacon_seq)
                {
                    return Err(KeyStoreError::StaleBeacon);
                }
                slot.last_beacon_epoch = beacon.header.epoch;
                slot.last_beacon_seq = beacon.header.seq;
                slot.ble_beacon_relay_marked_s = 0;
                return Ok(());
            }
        }

        // Update existing observed entry & promote to MRU tail
        let mut found = None;
        for i in 0..self.observed_len {
            if let Some(Some(rec)) = self.observed.get(i) {
                if rec.node_id == nid {
                    found = Some(i);
                    break;
                }
            }
        }
        if let Some(idx) = found {
            if let Some(Some(mut rec)) = self.observed.get(idx).copied() {
                if rec.ed_pub != beacon.ed_pub || rec.x_pub != beacon.x_pub {
                    return Err(KeyStoreError::KeyConflict);
                }
                if (beacon.header.epoch, beacon.header.seq)
                    <= (rec.last_beacon_epoch, rec.last_beacon_seq)
                {
                    return Err(KeyStoreError::StaleBeacon);
                }
                rec.last_beacon_epoch = beacon.header.epoch;
                rec.last_beacon_seq = beacon.header.seq;
                rec.ble_beacon_relay_marked_s = 0;
                if let Some(slice) = self.observed.get_mut(..self.observed_len) {
                    slice.copy_within(idx + 1.., idx);
                }
                if let Some(tail) = self.observed.get_mut(self.observed_len.saturating_sub(1)) {
                    *tail = Some(rec);
                }
            }
            return Ok(());
        }

        // Evict LRU head (index 0) if full
        if MAX_OBSERVED == 0 {
            return Ok(());
        }
        if self.observed_len >= MAX_OBSERVED {
            self.observed.copy_within(1.., 0);
            self.observed_len = MAX_OBSERVED - 1;
        }
        if let Some(slot) = self.observed.get_mut(self.observed_len) {
            *slot = Some(PeerRecord {
                node_id: nid,
                ed_pub: beacon.ed_pub,
                x_pub: beacon.x_pub,
                pinned: false,
                last_beacon_epoch: beacon.header.epoch,
                last_beacon_seq: beacon.header.seq,
                ble_beacon_relay_marked_s: 0,
            });
            self.observed_len += 1;
        }
        Ok(())
    }

    /// Read-only identity conflict & freshness check for a verified beacon (`A4`).
    ///
    /// Enforces `NodeIdMismatch`, `WeakX25519Key`, `DuplicatePublicKey`, `KeyConflict`, and
    /// `StaleBeacon` without mutating the store or failing on Observed-partition capacity.
    pub fn check_beacon_identity(&self, beacon: &VerifiedBeacon<'_>) -> Result<(), KeyStoreError> {
        let nid = beacon.header.src_id;
        if derive_node_id(&beacon.ed_pub) != Ok(nid) {
            return Err(KeyStoreError::NodeIdMismatch);
        }
        if is_low_order_x25519(&beacon.x_pub) {
            return Err(KeyStoreError::WeakX25519Key);
        }
        self.check_duplicate_keys_for_observe(nid, &beacon.ed_pub, &beacon.x_pub)?;
        if let Some(rec) = self.get(&nid) {
            if rec.ed_pub != beacon.ed_pub || rec.x_pub != beacon.x_pub {
                return Err(KeyStoreError::KeyConflict);
            }
            if (beacon.header.epoch, beacon.header.seq)
                <= (rec.last_beacon_epoch, rec.last_beacon_seq)
            {
                return Err(KeyStoreError::StaleBeacon);
            }
        }
        Ok(())
    }

    /// Observe a verified beacon while refusing to evict protected Observed peers
    /// (peers with an active DM session or installed Mode A sender chain, `KA-25`).
    pub fn observe_beacon_with_protected<F>(
        &mut self,
        beacon: &VerifiedBeacon<'_>,
        is_protected: F,
    ) -> Result<(), KeyStoreError>
    where
        F: Fn(&[u8; 8]) -> bool,
    {
        let nid = beacon.header.src_id;
        if derive_node_id(&beacon.ed_pub) != Ok(nid) {
            return Err(KeyStoreError::NodeIdMismatch);
        }
        if is_low_order_x25519(&beacon.x_pub) {
            return Err(KeyStoreError::WeakX25519Key);
        }
        self.check_duplicate_keys_for_observe(nid, &beacon.ed_pub, &beacon.x_pub)?;
        // If already in Pinned or Observed, delegate to standard freshness + conflict update.
        if self.get(&nid).is_some() {
            return self.observe_beacon(beacon);
        }
        if MAX_OBSERVED == 0 {
            return Ok(());
        }
        if self.observed_len >= MAX_OBSERVED {
            // Find the oldest UNPROTECTED Observed peer to evict.
            let mut evict_idx = None;
            for i in 0..self.observed_len {
                if let Some(Some(rec)) = self.observed.get(i) {
                    if !is_protected(&rec.node_id) {
                        evict_idx = Some(i);
                        break;
                    }
                }
            }
            let Some(ei) = evict_idx else {
                return Err(KeyStoreError::ObservedStoreFull);
            };
            if let Some(slice) = self.observed.get_mut(..self.observed_len) {
                slice.copy_within(ei + 1.., ei);
            }
            self.observed_len = self.observed_len.saturating_sub(1);
        }
        if let Some(slot) = self.observed.get_mut(self.observed_len) {
            *slot = Some(PeerRecord {
                node_id: nid,
                ed_pub: beacon.ed_pub,
                x_pub: beacon.x_pub,
                pinned: false,
                last_beacon_epoch: beacon.header.epoch,
                last_beacon_seq: beacon.header.seq,
                ble_beacon_relay_marked_s: 0,
            });
            self.observed_len += 1;
        }
        Ok(())
    }

    /// Observe an authenticated RFC-0003 §6.4 (`R-01`) post-SOS rescue responder's self-certified
    /// `(node_id, ed_pub, x_pub)` into the `Observed` partition without auto-pinning (`pinned: false`),
    /// shielding protected entries from LRU eviction. If `node_id` is already known, verifies exact
    /// key equality without mutating pin status.
    pub fn observe_open_rescue_peer_with_protected<F>(
        &mut self,
        node_id: [u8; 8],
        ed_pub: [u8; 32],
        x_pub: [u8; 32],
        is_protected: F,
    ) -> Result<(), KeyStoreError>
    where
        F: Fn(&[u8; 8]) -> bool,
    {
        if derive_node_id(&ed_pub) != Ok(node_id) {
            return Err(KeyStoreError::NodeIdMismatch);
        }
        if is_low_order_x25519(&x_pub) {
            return Err(KeyStoreError::WeakX25519Key);
        }
        if let Some(existing) = self.get(&node_id) {
            if existing.ed_pub != ed_pub || existing.x_pub != x_pub {
                return Err(KeyStoreError::KeyConflict);
            }
            return Ok(());
        }
        self.check_duplicate_keys_for_observe(node_id, &ed_pub, &x_pub)?;
        if MAX_OBSERVED == 0 {
            return Ok(());
        }
        if self.observed_len >= MAX_OBSERVED {
            let mut evict_idx = None;
            for i in 0..self.observed_len {
                if let Some(Some(rec)) = self.observed.get(i) {
                    if !is_protected(&rec.node_id) {
                        evict_idx = Some(i);
                        break;
                    }
                }
            }
            let Some(ei) = evict_idx else {
                return Err(KeyStoreError::ObservedStoreFull);
            };
            if let Some(slice) = self.observed.get_mut(..self.observed_len) {
                slice.copy_within(ei + 1.., ei);
            }
            self.observed_len = self.observed_len.saturating_sub(1);
        }
        if let Some(slot) = self.observed.get_mut(self.observed_len) {
            *slot = Some(PeerRecord {
                node_id,
                ed_pub,
                x_pub,
                pinned: false,
                last_beacon_epoch: 0,
                last_beacon_seq: 0,
                ble_beacon_relay_marked_s: 0,
            });
            self.observed_len += 1;
        }
        Ok(())
    }

    /// Mark that `node_id`'s latest beacon `(epoch, seq)` arrived over BLE first and still
    /// owes a single LoRa relay evaluation within [`BLE_FIRST_RELAY_MARK_TTL_SECS`] (60 s).
    pub fn mark_ble_beacon_relay_pending(
        &mut self,
        node_id: &[u8; 8],
        epoch: u16,
        seq: u32,
        now_ms: u64,
    ) {
        let cur_sec = ble_mark_now_s(now_ms);
        for slot in self.pinned.iter_mut().flatten() {
            if slot.node_id == *node_id
                && slot.last_beacon_epoch == epoch
                && slot.last_beacon_seq == seq
            {
                slot.ble_beacon_relay_marked_s = cur_sec;
                return;
            }
        }
        for i in 0..self.observed_len {
            if let Some(Some(rec)) = self.observed.get_mut(i) {
                if rec.node_id == *node_id
                    && rec.last_beacon_epoch == epoch
                    && rec.last_beacon_seq == seq
                {
                    rec.ble_beacon_relay_marked_s = cur_sec;
                    return;
                }
            }
        }
    }

    /// Peek whether `node_id`'s beacon `(epoch, seq)` has an unexpired BLE-first LoRa relay mark
    /// WITHOUT consuming it (so callers authenticate the LoRa frame BEFORE taking the mark).
    #[must_use]
    pub fn has_ble_beacon_relay_pending(
        &self,
        node_id: &[u8; 8],
        epoch: u16,
        seq: u32,
        now_ms: u64,
    ) -> bool {
        let cur_sec = ble_mark_now_s(now_ms);
        self.get(node_id).is_some_and(|rec| {
            rec.ble_beacon_relay_marked_s != 0
                && rec.last_beacon_epoch == epoch
                && rec.last_beacon_seq == seq
                && cur_sec.saturating_sub(rec.ble_beacon_relay_marked_s)
                    < BLE_FIRST_RELAY_MARK_TTL_SECS
        })
    }

    /// Consume the unexpired BLE-first LoRa relay mark for `node_id`'s beacon `(epoch, seq)`.
    pub fn take_ble_beacon_relay_pending(
        &mut self,
        node_id: &[u8; 8],
        epoch: u16,
        seq: u32,
        now_ms: u64,
    ) -> bool {
        let cur_sec = ble_mark_now_s(now_ms);
        for slot in self.pinned.iter_mut().flatten() {
            if slot.node_id == *node_id
                && slot.ble_beacon_relay_marked_s != 0
                && slot.last_beacon_epoch == epoch
                && slot.last_beacon_seq == seq
            {
                let fresh = cur_sec.saturating_sub(slot.ble_beacon_relay_marked_s)
                    < BLE_FIRST_RELAY_MARK_TTL_SECS;
                slot.ble_beacon_relay_marked_s = 0;
                return fresh;
            }
        }
        for i in 0..self.observed_len {
            if let Some(Some(rec)) = self.observed.get_mut(i) {
                if rec.node_id == *node_id
                    && rec.ble_beacon_relay_marked_s != 0
                    && rec.last_beacon_epoch == epoch
                    && rec.last_beacon_seq == seq
                {
                    let fresh = cur_sec.saturating_sub(rec.ble_beacon_relay_marked_s)
                        < BLE_FIRST_RELAY_MARK_TTL_SECS;
                    rec.ble_beacon_relay_marked_s = 0;
                    return fresh;
                }
            }
        }
        false
    }

    /// Look up a peer in either `Pinned` or `Observed`.
    #[must_use]
    pub fn get(&self, node_id: &[u8; 8]) -> Option<&PeerRecord> {
        self.get_with_pinned_slot(node_id).map(|(rec, _)| rec)
    }

    /// Look up a peer and return `(record, Some(pinned_slot_idx))` when explicitly pinned, or
    /// `(record, None)` when present only in the LRU `Observed` table.
    #[must_use]
    pub fn get_with_pinned_slot(&self, node_id: &[u8; 8]) -> Option<(&PeerRecord, Option<usize>)> {
        for (idx, slot) in self.pinned.iter().enumerate() {
            if let Some(rec) = slot {
                if rec.node_id == *node_id {
                    return Some((rec, Some(idx)));
                }
            }
        }
        for i in 0..self.observed_len {
            if let Some(Some(rec)) = self.observed.get(i) {
                if rec.node_id == *node_id {
                    return Some((rec, None));
                }
            }
        }
        None
    }

    /// Iterate over all non-evictable `Pinned` peer records.
    pub fn pinned_iter(&self) -> impl Iterator<Item = &PeerRecord> {
        self.pinned.iter().flatten()
    }

    /// Iterate over all LRU `Observed` peer records (oldest to newest).
    pub fn observed_iter(&self) -> impl Iterator<Item = &PeerRecord> {
        self.observed
            .get(..self.observed_len)
            .unwrap_or(&[])
            .iter()
            .flatten()
    }

    /// Iterate over all LRU `Observed` peer records in MRU-first order (newest to oldest).
    pub fn observed_iter_mru(&self) -> impl Iterator<Item = &PeerRecord> {
        self.observed
            .get(..self.observed_len)
            .unwrap_or(&[])
            .iter()
            .rev()
            .flatten()
    }

    /// Restore a verified `Observed` peer record from authenticated `KENC` v1 storage (`RFC-0003 §2.3`).
    ///
    /// Re-verifies self-certifying `NodeId` binding, rejects low-order X25519 keys, and enforces
    /// duplicate-key / conflict invariants so even corrupted storage can never weaken trust.
    pub fn restore_observed(
        &mut self,
        node_id: [u8; 8],
        ed_pub: [u8; 32],
        x_pub: [u8; 32],
        last_beacon_epoch: u16,
        last_beacon_seq: u32,
    ) -> Result<(), KeyStoreError> {
        if derive_node_id(&ed_pub).map_err(|_| KeyStoreError::NodeIdMismatch)? != node_id {
            return Err(KeyStoreError::NodeIdMismatch);
        }
        if is_low_order_x25519(&x_pub) {
            return Err(KeyStoreError::WeakX25519Key);
        }
        self.check_duplicate_keys_for_observe(node_id, &ed_pub, &x_pub)?;
        if let Some(existing) = self.get(&node_id) {
            if existing.ed_pub != ed_pub || existing.x_pub != x_pub {
                return Err(KeyStoreError::KeyConflict);
            }
            return Ok(());
        }
        if MAX_OBSERVED == 0 {
            return Ok(());
        }
        if self.observed_len >= MAX_OBSERVED {
            self.observed.copy_within(1.., 0);
            self.observed_len = MAX_OBSERVED - 1;
        }
        if let Some(slot) = self.observed.get_mut(self.observed_len) {
            *slot = Some(PeerRecord {
                node_id,
                ed_pub,
                x_pub,
                pinned: false,
                last_beacon_epoch,
                last_beacon_seq,
                ble_beacon_relay_marked_s: 0,
            });
            self.observed_len += 1;
        }
        Ok(())
    }
}
