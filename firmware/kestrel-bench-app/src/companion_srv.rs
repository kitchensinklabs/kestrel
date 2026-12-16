// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Zero-heap `#![no_std]` `#![forbid(unsafe_code)]` RFC-0005 §2 `Noise_XX` companion
//! server over ASCII hex-framed lines (`@KS <op> <hex>`).
//!
//! Coexists cleanly with human serial bench logs while enforcing full
//! `Noise_XX_25519_ChaChaPoly_BLAKE2s` mutual authentication, 6-digit SAS pairing,
//! and zero-trust rejection of any `@KS MSG` before authentication + authorization.

use kestrel_core::companion::{CompanionHandshake, CompanionSession};
use kestrel_hal::CryptoRng;
use zeroize::Zeroize;

/// Maximum plaintext/ciphertext payload size for a single companion frame
/// (sized to carry full signed RFC-0005 §6 OTA manifests + 32-byte release pubkey and worst-case
/// `status` replies + 16-byte Poly1305 tag over `@KS MSG`).
pub const MAX_COMPANION_BYTES: usize = 528;
/// Maximum hex-encoded frame payload length.
pub const MAX_COMPANION_HEX: usize = MAX_COMPANION_BYTES * 2;

/// Outcome of processing a single `@KS ...` companion line.
#[allow(clippy::large_enum_variant)]
pub enum CompanionReply {
    /// Reply with `@KS XX2 <hex>` (handshake step 2).
    SendXx2 {
        /// Raw Noise_XX msg2 bytes.
        buf: [u8; 128],
        /// Valid byte count in `buf`.
        len: usize,
    },
    /// Handshake completed (`XX3` verified); emit `@KS SAS ...` and display SAS on screen.
    HandshakeComplete {
        /// 6-digit out-of-band pairing code (`000000..=999999`).
        sas: u32,
        /// Remote companion static X25519 public key.
        peer_static: [u8; 32],
        /// Whether this peer matched the bonded static key automatically.
        authorized: bool,
    },
    /// Physical on-device confirmation succeeded; bond is tentative until host replies `@KS PINNED`.
    TentativeApproved {
        /// Remote companion static X25519 public key awaiting `@KS PINNED` commit.
        peer_static: [u8; 32],
    },
    /// Companion pairing approved and pinned (bonded static key ready to persist).
    Authorized {
        /// Newly bonded client static X25519 public key.
        peer_static: [u8; 32],
    },
    /// Authenticated & decrypted companion API command ready for execution.
    DecryptedCommand {
        /// Plaintext UTF-8 command bytes.
        buf: [u8; MAX_COMPANION_BYTES],
        /// Valid byte count in `buf`.
        len: usize,
    },
    /// Protocol or authorization error (`@KS ERR <reason>`).
    Error(&'static str),
}

/// Stateful responder for one active `Noise_XX` companion link.
pub struct CompanionServer {
    static_priv: [u8; 32],
    bonded_client: Option<[u8; 32]>,
    tentative_bond: Option<[u8; 32]>,
    local_confirm_supported: bool,
    pending: Option<CompanionHandshake>,
    session: Option<CompanionSession>,
}

impl Drop for CompanionServer {
    fn drop(&mut self) {
        self.static_priv.zeroize();
    }
}

impl CompanionServer {
    /// Create a companion responder with domain-separated static X25519 key and optional bonded client.
    #[must_use]
    pub const fn new(static_priv: [u8; 32], bonded_client: Option<[u8; 32]>) -> Self {
        Self {
            static_priv,
            bonded_client,
            tentative_bond: None,
            local_confirm_supported: true,
            pending: None,
            session: None,
        }
    }

    /// Derive this radio's 32-byte X25519 Noise_XX static public key for on-screen verification.
    #[must_use]
    pub fn local_static_pub(&self) -> [u8; 32] {
        kestrel_core::crypto::x25519_public(&self.static_priv).unwrap_or([0u8; 32])
    }

    /// Configure whether this board has a host-isolated physical confirmation button/touch input.
    ///
    /// Boards whose only user button shares a USB-UART bridge auto-program line (e.g. Heltec
    /// Wireless Paper `GPIO0` driven by CP2102 DTR) MUST disable local confirmation so a host
    /// cannot self-approve companion pairing by pulsing DTR.
    pub fn set_local_confirm_supported(&mut self, supported: bool) {
        self.local_confirm_supported = supported;
    }

    /// Active 6-digit SAS code if a companion session is up.
    #[must_use]
    pub fn active_sas(&self) -> Option<u32> {
        self.session.as_ref().map(CompanionSession::sas_code)
    }

    /// True when an active `Noise_XX` companion session is authenticated AND authorized.
    #[must_use]
    pub fn is_authorized(&self) -> bool {
        self.session
            .as_ref()
            .is_some_and(CompanionSession::is_authorized)
    }

    /// True when a `Noise_XX` handshake has completed and awaits physical on-device approval.
    #[must_use]
    pub fn has_pending_unauth(&self) -> bool {
        self.tentative_bond.is_none() && self.session.as_ref().is_some_and(|s| !s.is_authorized())
    }

    /// True when physical approval occurred and the server is awaiting host `@KS PINNED` commit.
    #[must_use]
    pub const fn has_tentative_bond(&self) -> bool {
        self.tentative_bond.is_some()
    }

    /// Explicitly reject and drop an unapproved pending `Noise_XX` companion pairing (`KA-30`).
    pub fn reject_pending_pairing(&mut self) {
        if self.has_pending_unauth() {
            self.session = None;
            self.pending = None;
        }
    }

    /// Roll back a tentative two-phase bond if the host never sent `@KS PINNED` within 10 s.
    pub fn rollback_tentative_bond(&mut self) -> bool {
        if self.tentative_bond.take().is_some() {
            self.session = None;
            self.pending = None;
            true
        } else {
            false
        }
    }

    /// Explicitly clear the bonded companion client static key and drop any live session
    /// so the board returns to an idle unpaired state ready for a fresh `Noise_XX` pairing.
    pub fn unpair_bonded_client(&mut self) {
        self.bonded_client = None;
        self.tentative_bond = None;
        self.session = None;
        self.pending = None;
    }

    /// Phase 1 of two-phase pairing: record physical on-device approval of `sas` as tentative
    /// (`KST-02`). Neither `bonded_client` nor session authorization commits until the host pins
    /// our static key and replies `@KS PINNED`, preventing half-bonds on CLI crash/timeout.
    pub fn begin_tentative_approval(&mut self, sas: u32, force_replace: bool) -> CompanionReply {
        if !self.local_confirm_supported {
            return CompanionReply::Error("no_safe_confirm_hw");
        }
        let Some(sess) = self.session.as_ref() else {
            return CompanionReply::Error("no_session");
        };
        if sas != sess.sas_code() {
            return CompanionReply::Error("sas_mismatch");
        }
        let peer_static = *sess.remote_static_pub();
        if let Some(existing) = self.bonded_client {
            if !force_replace && !constant_time_eq_32(&existing, &peer_static) {
                // KC-66: Clear rejected session so single-button boards are never hijacked.
                self.session = None;
                self.pending = None;
                return CompanionReply::Error("already_bonded");
            }
        }
        self.tentative_bond = Some(peer_static);
        CompanionReply::TentativeApproved { peer_static }
    }

    /// Phase 2 of two-phase pairing: commit the tentative bond after the host sends `@KS PINNED`.
    pub fn commit_tentative_bond(&mut self, persist_bond: bool) -> Option<[u8; 32]> {
        let peer_static = self.tentative_bond.take()?;
        let sess = self.session.as_mut()?;
        if !constant_time_eq_32(sess.remote_static_pub(), &peer_static) {
            self.session = None;
            self.pending = None;
            return None;
        }
        sess.set_authorized(true);
        if persist_bond {
            self.bonded_client = Some(peer_static);
        }
        Some(peer_static)
    }

    /// Approve the active `Noise_XX` session immediately (used by direct single-phase unit tests).
    pub fn approve_pending_sas(&mut self, sas: u32, force_replace: bool) -> CompanionReply {
        match self.begin_tentative_approval(sas, force_replace) {
            CompanionReply::TentativeApproved { peer_static } => {
                let _ = self.commit_tentative_bond(true);
                CompanionReply::Authorized { peer_static }
            }
            other => other,
        }
    }

    /// Encrypt a response string over the active authorized `Noise_XX` session.
    pub fn encrypt_reply(
        &mut self,
        plaintext: &[u8],
        out: &mut [u8; MAX_COMPANION_BYTES],
    ) -> Result<usize, &'static str> {
        let Some(sess) = self.session.as_mut() else {
            return Err("no_session");
        };
        if !sess.is_authorized() {
            return Err("unauthorized");
        }
        sess.encrypt_message(plaintext, out)
            .map_err(|_| "encrypt_failed")
    }

    /// Process a single `@KS <op> [arg]` companion protocol line.
    pub fn handle_line<G: CryptoRng>(&mut self, rest: &str, rng: &mut G) -> CompanionReply {
        let (op, arg) = split_first(rest);
        match op {
            "XX1" => {
                // Refuse to replace an awaiting unapproved or tentative pairing session so a rogue
                // host cannot swap the SAS code underneath the user's button press or spam e-paper
                // refreshes (`KA-30`, PR #8 `pd2`/`pd3`).
                if self.has_pending_unauth() || self.has_tentative_bond() {
                    return CompanionReply::Error("pairing_pending");
                }
                // Start a fresh Noise_XX responder handshake.
                self.session = None;
                self.pending = None;
                let mut raw = [0u8; 128];
                let Some(m1_len) = decode_hex(arg, &mut raw) else {
                    return CompanionReply::Error("bad_hex");
                };
                let mut e_priv = [0u8; 32];
                if rng.fill_bytes(&mut e_priv).is_err() {
                    return CompanionReply::Error("rng_fault");
                }
                let Ok(mut hs) = CompanionHandshake::new(self.static_priv, e_priv, false) else {
                    return CompanionReply::Error("hs_init_failed");
                };
                let mut pt = [0u8; 64];
                let Some(m1) = raw.get(..m1_len) else {
                    return CompanionReply::Error("bad_len");
                };
                if hs.read_msg1(m1, &mut pt).is_err() {
                    return CompanionReply::Error("xx1_failed");
                }
                let mut m2_buf = [0u8; 128];
                let Ok(m2_len) = hs.write_msg2(&[], &mut m2_buf) else {
                    return CompanionReply::Error("xx2_failed");
                };
                self.pending = Some(hs);
                CompanionReply::SendXx2 {
                    buf: m2_buf,
                    len: m2_len,
                }
            }
            "XX3" => {
                let Some(hs) = self.pending.take() else {
                    return CompanionReply::Error("no_handshake");
                };
                let mut raw = [0u8; 160];
                let Some(m3_len) = decode_hex(arg, &mut raw) else {
                    return CompanionReply::Error("bad_hex");
                };
                let Some(m3) = raw.get(..m3_len) else {
                    return CompanionReply::Error("bad_len");
                };
                let mut pt = [0u8; 64];
                let Ok((_, mut sess)) = hs.read_msg3(m3, &mut pt) else {
                    return CompanionReply::Error("xx3_failed");
                };
                let peer_static = *sess.remote_static_pub();
                let sas = sess.sas_code();
                if let Some(existing) = self.bonded_client {
                    if !constant_time_eq_32(&existing, &peer_static) {
                        // KC-66: On an already-bonded device, immediately reject unknown clients
                        // instead of leaving an unapproved pending session that hijacks the
                        // board's single user button.
                        self.session = None;
                        self.pending = None;
                        return CompanionReply::Error("already_bonded");
                    }
                    sess.set_authorized(true);
                    self.session = Some(sess);
                    return CompanionReply::HandshakeComplete {
                        sas,
                        peer_static,
                        authorized: true,
                    };
                }
                if !self.local_confirm_supported {
                    self.session = None;
                    self.pending = None;
                    return CompanionReply::Error("no_safe_confirm_hw");
                }
                sess.set_authorized(false);
                self.session = Some(sess);
                CompanionReply::HandshakeComplete {
                    sas,
                    peer_static,
                    authorized: false,
                }
            }
            "AUTH" => {
                // Security (KST-02): never allow an untrusted remote client to self-authorize
                // by echoing back the Noise_XX SAS it derived locally. Pairing MUST be approved
                // via physical on-device confirmation followed by `@KS PINNED`.
                CompanionReply::Error("physical_confirm_required")
            }
            "PINNED" => {
                // Phase 2 of two-phase pairing: host confirms it durably pinned our static key
                // after receiving `@KS AUTH_OK`. Without prior physical approval, reject!
                if let Some(peer_static) = self.tentative_bond {
                    CompanionReply::Authorized { peer_static }
                } else {
                    CompanionReply::Error("no_tentative_bond")
                }
            }
            "MSG" => {
                let Some(sess) = self.session.as_mut() else {
                    return CompanionReply::Error("unauthorized");
                };
                if !sess.is_authorized() {
                    return CompanionReply::Error("unauthorized");
                }
                let mut ct = [0u8; MAX_COMPANION_BYTES];
                let Some(ct_len) = decode_hex(arg, &mut ct) else {
                    return CompanionReply::Error("bad_hex");
                };
                let Some(ct_slice) = ct.get(..ct_len) else {
                    return CompanionReply::Error("bad_len");
                };
                let mut pt = [0u8; MAX_COMPANION_BYTES];
                let Ok(pt_len) = sess.decrypt_message(ct_slice, &mut pt) else {
                    return CompanionReply::Error("decrypt_failed");
                };
                CompanionReply::DecryptedCommand {
                    buf: pt,
                    len: pt_len,
                }
            }
            _ => CompanionReply::Error("unknown_op"),
        }
    }
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        if let (Some(&x), Some(&y)) = (a.get(i), b.get(i)) {
            diff |= x ^ y;
        }
    }
    diff == 0
}

fn split_first(s: &str) -> (&str, &str) {
    let trimmed = s.trim();
    match trimmed.find(' ') {
        Some(idx) => (
            trimmed.get(..idx).unwrap_or(""),
            trimmed.get(idx + 1..).unwrap_or("").trim(),
        ),
        None => (trimmed, ""),
    }
}

/// Encode `bytes` as lowercase hex into `out`, returning byte length written.
pub fn encode_hex(bytes: &[u8], out: &mut [u8]) -> Option<usize> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let needed = bytes.len().checked_mul(2)?;
    if needed > out.len() {
        return None;
    }
    for (i, &b) in bytes.iter().enumerate() {
        *out.get_mut(i * 2)? = *HEX.get(usize::from(b >> 4))?;
        *out.get_mut(i * 2 + 1)? = *HEX.get(usize::from(b & 0x0F))?;
    }
    Some(needed)
}

/// Decode lowercase/uppercase hex string into `out`, returning bytes written.
pub fn decode_hex(hex: &str, out: &mut [u8]) -> Option<usize> {
    let b = hex.as_bytes();
    if (b.len() & 1) != 0 {
        return None;
    }
    let count = b.len() / 2;
    if count > out.len() {
        return None;
    }
    for i in 0..count {
        let hi = hex_nibble(*b.get(i * 2)?)?;
        let lo = hex_nibble(*b.get(i * 2 + 1)?)?;
        *out.get_mut(i)? = (hi << 4) | lo;
    }
    Some(count)
}

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;
    use kestrel_hal::RngError;

    struct FixedRng(u8);
    impl CryptoRng for FixedRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
            self.0 = self.0.wrapping_add(1);
            dest.fill(self.0);
            Ok(())
        }
    }

    #[test]
    fn remote_auth_self_approval_is_rejected_and_local_confirm_protects_existing_bond() {
        let mut srv = CompanionServer::new([0x22u8; 32], None);
        let mut rng = FixedRng(0x30);

        let mut chs = CompanionHandshake::new([0x11u8; 32], [0x44u8; 32], true).ok();
        assert!(chs.is_some());
        if let Some(mut chs) = chs.take() {
            let mut m1 = [0u8; 64];
            let m1_len = chs.write_msg1(&[], &mut m1).unwrap_or(0);
            let mut m1_hex = [0u8; 128];
            let m1_hlen = encode_hex(&m1[..m1_len], &mut m1_hex).unwrap_or(0);
            let mut line1 = [0u8; 140];
            line1[..4].copy_from_slice(b"XX1 ");
            line1[4..4 + m1_hlen].copy_from_slice(&m1_hex[..m1_hlen]);
            let r1 = srv.handle_line(
                core::str::from_utf8(&line1[..4 + m1_hlen]).unwrap_or(""),
                &mut rng,
            );
            let m2_bytes = match r1 {
                CompanionReply::SendXx2 { buf, len } => (buf, len),
                _ => panic!("expected SendXx2"),
            };

            let mut pt = [0u8; 64];
            assert!(chs.read_msg2(&m2_bytes.0[..m2_bytes.1], &mut pt).is_ok());
            let mut m3 = [0u8; 128];
            let (m3_len, csess) = chs.write_msg3(&[], &mut m3).unwrap_or_else(|_| panic!());
            let mut m3_hex = [0u8; 256];
            let m3_hlen = encode_hex(&m3[..m3_len], &mut m3_hex).unwrap_or(0);
            let mut line3 = [0u8; 264];
            line3[..4].copy_from_slice(b"XX3 ");
            line3[4..4 + m3_hlen].copy_from_slice(&m3_hex[..m3_hlen]);
            let r3 = srv.handle_line(
                core::str::from_utf8(&line3[..4 + m3_hlen]).unwrap_or(""),
                &mut rng,
            );
            let sas = match r3 {
                CompanionReply::HandshakeComplete {
                    sas, authorized, ..
                } => {
                    assert!(!authorized);
                    sas
                }
                _ => panic!("expected HandshakeComplete"),
            };
            assert_eq!(sas, csess.sas_code());

            // Security (KST-02): remote `@KS AUTH <sas>` MUST fail with physical_confirm_required!
            let r_auth = srv.handle_line("AUTH 000000", &mut rng);
            assert!(matches!(
                r_auth,
                CompanionReply::Error("physical_confirm_required")
            ));
            assert!(srv.has_pending_unauth());

            // Local physical confirmation succeeds!
            assert!(matches!(
                srv.approve_pending_sas(sas, false),
                CompanionReply::Authorized { .. }
            ));
            assert!(!srv.has_pending_unauth());
        }
    }

    #[test]
    fn tentative_bond_rejects_xx1_and_commit_verifies_session_static_key() {
        let mut srv = CompanionServer::new([0x22u8; 32], None);
        let mut rng = FixedRng(0x50);

        let Ok(mut chs) = CompanionHandshake::new([0x11u8; 32], [0x44u8; 32], true) else {
            panic!("handshake init");
        };
        let mut m1 = [0u8; 64];
        let m1_len = chs.write_msg1(&[], &mut m1).unwrap_or(0);
        let mut m1_hex = [0u8; 128];
        let m1_hlen = encode_hex(&m1[..m1_len], &mut m1_hex).unwrap_or(0);
        let mut line1 = [0u8; 140];
        line1[..4].copy_from_slice(b"XX1 ");
        line1[4..4 + m1_hlen].copy_from_slice(&m1_hex[..m1_hlen]);
        let r1 = srv.handle_line(
            core::str::from_utf8(&line1[..4 + m1_hlen]).unwrap_or(""),
            &mut rng,
        );
        let CompanionReply::SendXx2 {
            buf: m2_buf,
            len: m2_len,
        } = r1
        else {
            panic!("expected SendXx2");
        };
        let mut pt = [0u8; 64];
        assert!(chs.read_msg2(&m2_buf[..m2_len], &mut pt).is_ok());
        let mut m3 = [0u8; 128];
        let Ok((m3_len, _)) = chs.write_msg3(&[], &mut m3) else {
            panic!("write_msg3");
        };
        let mut m3_hex = [0u8; 256];
        let m3_hlen = encode_hex(&m3[..m3_len], &mut m3_hex).unwrap_or(0);
        let mut line3 = [0u8; 264];
        line3[..4].copy_from_slice(b"XX3 ");
        line3[4..4 + m3_hlen].copy_from_slice(&m3_hex[..m3_hlen]);
        let CompanionReply::HandshakeComplete { sas, .. } = srv.handle_line(
            core::str::from_utf8(&line3[..4 + m3_hlen]).unwrap_or(""),
            &mut rng,
        ) else {
            panic!("expected HandshakeComplete");
        };

        // Phase 1: enter tentative window.
        assert!(matches!(
            srv.begin_tentative_approval(sas, false),
            CompanionReply::TentativeApproved { .. }
        ));
        assert!(srv.has_tentative_bond());
        assert!(!srv.has_pending_unauth());

        // Mutant 1 guard: a fresh XX1 during the tentative window MUST be rejected.
        let r_hijack = srv.handle_line(
            core::str::from_utf8(&line1[..4 + m1_hlen]).unwrap_or(""),
            &mut rng,
        );
        assert!(matches!(r_hijack, CompanionReply::Error("pairing_pending")));
        assert!(srv.has_tentative_bond());

        // Mutant 2 guard: commit_tentative_bond MUST verify tentative_bond matches the active
        // session's remote static key in constant time, failing closed on any mismatch.
        srv.tentative_bond = Some([0x99u8; 32]);
        assert!(srv.commit_tentative_bond(true).is_none());
        assert!(!srv.is_authorized());
        assert!(srv.bonded_client.is_none());
        assert!(srv.session.is_none());
    }

    #[test]
    fn begin_tentative_approval_refuses_when_local_confirm_disabled() {
        let mut srv = CompanionServer::new([0x22u8; 32], None);
        let mut rng = FixedRng(0x70);

        let Ok(mut chs) = CompanionHandshake::new([0x11u8; 32], [0x44u8; 32], true) else {
            panic!("handshake init");
        };
        let mut m1 = [0u8; 64];
        let m1_len = chs.write_msg1(&[], &mut m1).unwrap_or(0);
        let mut m1_hex = [0u8; 128];
        let m1_hlen = encode_hex(&m1[..m1_len], &mut m1_hex).unwrap_or(0);
        let mut line1 = [0u8; 140];
        line1[..4].copy_from_slice(b"XX1 ");
        line1[4..4 + m1_hlen].copy_from_slice(&m1_hex[..m1_hlen]);
        let CompanionReply::SendXx2 {
            buf: m2_buf,
            len: m2_len,
        } = srv.handle_line(
            core::str::from_utf8(&line1[..4 + m1_hlen]).unwrap_or(""),
            &mut rng,
        )
        else {
            panic!("expected SendXx2");
        };
        let mut pt = [0u8; 64];
        assert!(chs.read_msg2(&m2_buf[..m2_len], &mut pt).is_ok());
        let mut m3 = [0u8; 128];
        let Ok((m3_len, _)) = chs.write_msg3(&[], &mut m3) else {
            panic!("write_msg3");
        };
        let mut m3_hex = [0u8; 256];
        let m3_hlen = encode_hex(&m3[..m3_len], &mut m3_hex).unwrap_or(0);
        let mut line3 = [0u8; 264];
        line3[..4].copy_from_slice(b"XX3 ");
        line3[4..4 + m3_hlen].copy_from_slice(&m3_hex[..m3_hlen]);
        let CompanionReply::HandshakeComplete { sas, .. } = srv.handle_line(
            core::str::from_utf8(&line3[..4 + m3_hlen]).unwrap_or(""),
            &mut rng,
        ) else {
            panic!("expected HandshakeComplete");
        };

        // Mutant R4 guard: directly disable local confirm AFTER XX3 has created a pending session
        // and verify `begin_tentative_approval` refuses independently of the XX3 gate.
        srv.set_local_confirm_supported(false);
        assert!(matches!(
            srv.begin_tentative_approval(sas, false),
            CompanionReply::Error("no_safe_confirm_hw")
        ));
        assert!(!srv.has_tentative_bond());
        assert!(!srv.is_authorized());
    }

    #[test]
    fn disabled_local_confirm_refuses_unbonded_xx3_but_allows_bonded_client() {
        let mut srv = CompanionServer::new([0x22u8; 32], None);
        srv.set_local_confirm_supported(false);
        let mut rng = FixedRng(0x60);

        let Ok(mut chs) = CompanionHandshake::new([0x11u8; 32], [0x44u8; 32], true) else {
            panic!("handshake init");
        };
        let mut m1 = [0u8; 64];
        let m1_len = chs.write_msg1(&[], &mut m1).unwrap_or(0);
        let mut m1_hex = [0u8; 128];
        let m1_hlen = encode_hex(&m1[..m1_len], &mut m1_hex).unwrap_or(0);
        let mut line1 = [0u8; 140];
        line1[..4].copy_from_slice(b"XX1 ");
        line1[4..4 + m1_hlen].copy_from_slice(&m1_hex[..m1_hlen]);
        let CompanionReply::SendXx2 {
            buf: m2_buf,
            len: m2_len,
        } = srv.handle_line(
            core::str::from_utf8(&line1[..4 + m1_hlen]).unwrap_or(""),
            &mut rng,
        )
        else {
            panic!("expected SendXx2");
        };
        let mut pt = [0u8; 64];
        assert!(chs.read_msg2(&m2_buf[..m2_len], &mut pt).is_ok());
        let mut m3 = [0u8; 128];
        let Ok((m3_len, csess)) = chs.write_msg3(&[], &mut m3) else {
            panic!("write_msg3");
        };
        let mut m3_hex = [0u8; 256];
        let m3_hlen = encode_hex(&m3[..m3_len], &mut m3_hex).unwrap_or(0);
        let mut line3 = [0u8; 264];
        line3[..4].copy_from_slice(b"XX3 ");
        line3[4..4 + m3_hlen].copy_from_slice(&m3_hex[..m3_hlen]);

        // Unbonded board with disabled local confirmation MUST refuse XX3 with no pending session.
        assert!(matches!(
            srv.handle_line(
                core::str::from_utf8(&line3[..4 + m3_hlen]).unwrap_or(""),
                &mut rng,
            ),
            CompanionReply::Error("no_safe_confirm_hw")
        ));
        assert!(!srv.has_pending_unauth());
        assert!(!srv.is_authorized());
        assert_eq!(srv.local_static_pub(), *csess.remote_static_pub());

        // Pre-bonded client still connects cleanly even when local confirmation is disabled.
        let client_pub = kestrel_core::crypto::x25519_public(&[0x11u8; 32]).unwrap_or([0u8; 32]);
        let mut bonded_srv = CompanionServer::new([0x22u8; 32], Some(client_pub));
        bonded_srv.set_local_confirm_supported(false);
        let Ok(mut chs2) = CompanionHandshake::new([0x11u8; 32], [0x55u8; 32], true) else {
            panic!("handshake2 init");
        };
        let m1_len2 = chs2.write_msg1(&[], &mut m1).unwrap_or(0);
        let m1_hlen2 = encode_hex(&m1[..m1_len2], &mut m1_hex).unwrap_or(0);
        line1[4..4 + m1_hlen2].copy_from_slice(&m1_hex[..m1_hlen2]);
        let CompanionReply::SendXx2 { buf: m2b, len: m2l } = bonded_srv.handle_line(
            core::str::from_utf8(&line1[..4 + m1_hlen2]).unwrap_or(""),
            &mut rng,
        ) else {
            panic!("expected SendXx2");
        };
        assert!(chs2.read_msg2(&m2b[..m2l], &mut pt).is_ok());
        let Ok((m3_len2, _)) = chs2.write_msg3(&[], &mut m3) else {
            panic!("write_msg3");
        };
        let m3_hlen2 = encode_hex(&m3[..m3_len2], &mut m3_hex).unwrap_or(0);
        line3[4..4 + m3_hlen2].copy_from_slice(&m3_hex[..m3_hlen2]);
        assert!(matches!(
            bonded_srv.handle_line(
                core::str::from_utf8(&line3[..4 + m3_hlen2]).unwrap_or(""),
                &mut rng,
            ),
            CompanionReply::HandshakeComplete {
                authorized: true,
                ..
            }
        ));
        assert!(bonded_srv.is_authorized());
    }
}
