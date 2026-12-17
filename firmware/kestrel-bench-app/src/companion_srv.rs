// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Zero-heap `#![no_std]` `#![forbid(unsafe_code)]` RFC-0005 §2.2–§2.4 `Noise_XX` v2
//! commit-reveal companion server over ASCII hex-framed lines (`@KS <op> [arg]`).
//!
//! Enforces:
//! - `Noise_XX_25519_ChaChaPoly_BLAKE2s` v2 commit-reveal mutual authentication (`G1–G9`)
//! - Guarded `ENROLL_WINDOW` bootstrap & `companion_locked` (`E1`, `E2`)
//! - RAM-only `ENROLLING` 4-command sandbox (`E3`, `R3`, `R4`)
//! - Multi-slot `KCS1` companion bonds (`D4`, `N = 4`, `E5`)
//! - Two-factor `KRA1` recovery challenge-response & Condition 1–4 gates (`E6`, `E7`)
//! - Strict use-only allow-list on ephemeral `D2` sessions (`E8`, `R1`)

use kestrel_core::companion::{
    CompanionHandshakeV2, CompanionSession, COMPANION_MAX_FRAME_LEN, COMPANION_V2_MSG1_LEN,
    COMPANION_V2_MSG2_LEN, COMPANION_V2_MSG3_LEN, COMPANION_V2_NONCE_LEN,
};
use kestrel_core::crypto::is_low_order_x25519;
use kestrel_core::recovery::{
    verify_recovery_challenge, CompanionSlot, CompanionSlots, RecoveryAnchor, MAX_SLOT_LABEL_LEN,
};
use kestrel_hal::CryptoRng;
use zeroize::Zeroize;

/// Maximum plaintext/ciphertext payload size for a single companion frame
/// (sized to carry full signed RFC-0005 §6 OTA manifests + 32-byte release pubkey and worst-case
/// `status` replies + 16-byte Poly1305 tag over `@KS MSG`).
pub const MAX_COMPANION_BYTES: usize = COMPANION_MAX_FRAME_LEN;
/// Maximum hex-encoded frame payload length.
pub const MAX_COMPANION_HEX: usize = MAX_COMPANION_BYTES * 2;

/// Strict `E3` allow-list while in RAM-only `ENROLLING` state (`enroll_lock_standalone` allows
/// 0-slot standalone lock on button-only boards without persisting a companion slot).
#[must_use]
pub fn is_enrolling_cmd_allowed(cmd: &str) -> bool {
    matches!(
        cmd,
        "enroll_status" | "ble_id" | "enroll_wipe" | "enroll_commit" | "enroll_lock_standalone"
    )
}

/// Strict `R1` use-only command allow-list while in ephemeral `D2` (`EphemeralSession`) mode.
///
/// Applies uniformly to both unbonded `D2` and bonded-delegated `D2` sessions: administration
/// and configuration ALWAYS require a bonded companion slot.
#[must_use]
pub fn is_ephemeral_cmd_allowed(cmd: &str, arg: &str) -> bool {
    matches!(
        cmd,
        "status"
            | "info"
            | "sec_counters"
            | "peers"
            | "tail"
            | "dm_init"
            | "dm"
            | "beacon"
            | "ble_id"
            | "help"
            | "unpair"
    ) || (cmd == "group" && !arg.is_empty())
}

/// Classification of an unbonded or pre-authorized pending pairing session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TentativeKind {
    /// Unbonded radio with no recovery anchor.
    UnbondedFresh,
    /// Unbonded radio with a factory-provisioned Type-1 anchor (`epoch == 0`, `factory == true`)
    /// unlocked by a live matching `recovery_target`.
    UnbondedFactoryRecovery,
    /// Unbonded radio with an owner-registered Type-1 anchor (`epoch >= 1`, `factory == false`)
    /// unlocked by a live matching `recovery_target`.
    UnbondedOwnerRecovery,
    /// Bonded radio with a live matching `bond_add_target` pre-authorized by an existing slot.
    BondAdd {
        /// Validated UTF-8 printable ASCII label bytes.
        label: [u8; MAX_SLOT_LABEL_LEN],
        /// Valid length in `label` (`0..=16`).
        label_len: u8,
    },
    /// Bonded radio with a live matching `temp_session_target` pre-authorized by an existing slot.
    DelegatedTempSession,
}

/// Requested Phase-2 `@KS PINNED [enroll|session]` commit mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinRequestKind {
    /// `@KS PINNED` (valid ONLY for `BondAdd` or `UnbondedOwnerRecovery`, `R4`).
    Plain,
    /// `@KS PINNED enroll` (enters RAM-only `ENROLLING` sandbox, `E3`).
    Enroll,
    /// `@KS PINNED session` (enters RAM-only use-only `D2` `EphemeralSession`, `E8`/`R1`).
    Session,
}

/// Active companion session authorization & privilege state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionMode {
    /// No active or pending companion session.
    None,
    /// `XX3V2` succeeded for a non-bonded peer; awaiting physical on-device SAS confirmation.
    AwaitSasConfirm {
        /// Pairing authorization context verified at `XX3V2`.
        kind: TentativeKind,
    },
    /// Physical SAS confirmation succeeded (`@KS AUTH_OK`); awaiting host `@KS PINNED [enroll|session]`.
    TentativePin {
        /// Remote companion static X25519 public key.
        peer_static: [u8; 32],
        /// Pairing authorization context verified at `XX3V2`.
        kind: TentativeKind,
    },
    /// RAM-only `ENROLLING` sandbox (zero flash write to `companion_slots.bin`, 4-command allow-list).
    Enrolling {
        /// Remote companion static X25519 public key.
        peer_static: [u8; 32],
        /// `Noise_XX` v2 handshake hash `h` (binds `enroll_commit` proof-of-possession signature).
        handshake_hash: [u8; 32],
        /// Whether this enrollment originated from a factory or owner recovery flow.
        kind: TentativeKind,
    },
    /// Authenticated & authorized bonded companion slot (`KCS1`).
    Bonded {
        /// Matched `KCS1` slot index (`0..=3`).
        slot_id: u8,
        /// Remote companion static X25519 public key.
        peer_static: [u8; 32],
        /// `Noise_XX` v2 handshake hash `h` (binds `recovery_set` proof-of-possession signature).
        handshake_hash: [u8; 32],
    },
    /// RAM-only ephemeral `D2` session (zero flash write; strict `R1` use-only allow-list).
    EphemeralSession {
        /// Remote companion static X25519 public key.
        peer_static: [u8; 32],
        /// `Noise_XX` v2 handshake hash `h`.
        handshake_hash: [u8; 32],
    },
}

/// Live gate snapshot passed by `BenchApp` into [`CompanionServer::handle_line_gated`].
#[derive(Clone, Copy, Debug, Default)]
pub struct CompanionGateContext {
    /// True while the physical `120 s` `ENROLL_WINDOW` is open (`E1`).
    pub enroll_window_open: bool,
    /// True when `companion_locked` (`KCL1`) is active (`E2`).
    pub companion_locked: bool,
    /// True when any physical confirmation prompt (other than SAS) is currently armed on-device.
    pub has_pending_confirm: bool,
    /// Local radio 8-byte `NodeId` (binds `RECOVER_PROOF` signature).
    pub node_id: [u8; 8],
}

/// Pending 1-use recovery challenge (`RECOVER_INIT -> RECOVER_PROOF`).
#[derive(Clone, Copy, Debug)]
pub struct PendingRecoverChallenge {
    /// 16-byte TRNG challenge bound to `new_s_pub`.
    pub challenge: [u8; 16],
    /// Target client static X25519 public key authorized on successful recovery confirm.
    pub new_s_pub: [u8; 32],
}

/// Outcome of processing a single `@KS ...` companion line.
#[allow(clippy::large_enum_variant)]
pub enum CompanionReply {
    /// Reply with `@KS XX2V2 <hex>` (handshake step 2 carrying session-bound commitment).
    SendXx2 {
        /// Raw Noise_XX v2 msg2 bytes (`128 B`).
        buf: [u8; COMPANION_V2_MSG2_LEN],
        /// Valid byte count in `buf`.
        len: usize,
    },
    /// Handshake completed (`XX3V2` verified); emit `@KS SASV2 ... <nonce_r>` and display SAS + KEY.
    HandshakeComplete {
        /// 6-digit out-of-band pairing code (`000000..=999999`).
        sas: u32,
        /// Remote companion static X25519 public key.
        peer_static: [u8; 32],
        /// Whether this peer matched an existing bonded `KCS1` slot automatically.
        authorized: bool,
        /// Matched slot ID when `authorized == true`.
        slot_id: Option<u8>,
        /// 16-byte responder commit-reveal nonce revealed ONLY after `XX3V2` succeeds.
        reveal_nonce: [u8; COMPANION_V2_NONCE_LEN],
    },
    /// Physical on-device confirmation succeeded; bond is tentative until host replies `@KS PINNED [...]`.
    TentativeApproved {
        /// Remote companion static X25519 public key awaiting `@KS PINNED` commit.
        peer_static: [u8; 32],
    },
    /// Host sent valid `@KS PINNED [enroll|session]` matching tentative state and `R4` rules.
    PinRequested {
        /// Remote companion static X25519 public key.
        peer_static: [u8; 32],
        /// Requested commit mode (`Plain`, `Enroll`, `Session`).
        kind: PinRequestKind,
        /// Pairing context verified at `XX3V2`.
        tentative_kind: TentativeKind,
    },
    /// `@KS RECOVER_INIT` accepted; emit `@KS RECOVER_CHAL ...`.
    RecoverChallenge {
        /// 16-byte 1-use TRNG challenge.
        challenge: [u8; 16],
        /// Target new client static key.
        new_s_pub: [u8; 32],
    },
    /// `@KS RECOVER_PROOF` verified against `KRA1` anchor; arm physical `"RECOVER UNPAIR?"` confirm!
    RecoverProofVerified {
        /// Target new client static key to arm after physical confirmation.
        new_s_pub: [u8; 32],
    },
    /// Authenticated & decrypted companion API command ready for mode-gated execution.
    DecryptedCommand {
        /// Plaintext UTF-8 command bytes.
        buf: [u8; MAX_COMPANION_BYTES],
        /// Valid byte count in `buf`.
        len: usize,
        /// Active session privilege mode (`Enrolling`, `Bonded`, or `EphemeralSession`).
        mode: SessionMode,
    },
    /// Protocol or authorization error (`@KS ERR <reason>`).
    Error(&'static str),
}

/// Stateful responder for one active `Noise_XX` v2 commit-reveal companion link (`RFC-0005 §2.2–§2.4`).
pub struct CompanionServer {
    static_priv: [u8; 32],
    slots: CompanionSlots,
    anchor: Option<RecoveryAnchor>,
    local_confirm_supported: bool,
    pending: Option<CompanionHandshakeV2>,
    session: Option<CompanionSession>,
    mode: SessionMode,
    pending_recover_chal: Option<PendingRecoverChallenge>,
    recovery_target: Option<[u8; 32]>,
    bond_add_target: Option<([u8; 32], [u8; MAX_SLOT_LABEL_LEN], u8)>,
    temp_session_target: Option<[u8; 32]>,
}

impl Drop for CompanionServer {
    fn drop(&mut self) {
        self.static_priv.zeroize();
    }
}

impl CompanionServer {
    /// Create a companion responder with domain-separated static X25519 key, bonded slots, and
    /// optional registered `KRA1` recovery anchor.
    #[must_use]
    pub const fn new_with_slots(
        static_priv: [u8; 32],
        slots: CompanionSlots,
        anchor: Option<RecoveryAnchor>,
    ) -> Self {
        Self {
            static_priv,
            slots,
            anchor,
            local_confirm_supported: true,
            pending: None,
            session: None,
            mode: SessionMode::None,
            pending_recover_chal: None,
            recovery_target: None,
            bond_add_target: None,
            temp_session_target: None,
        }
    }

    /// Backwards-compatible constructor for unit tests / fuzzer with optional single slot.
    #[must_use]
    pub fn new(static_priv: [u8; 32], bonded_client: Option<[u8; 32]>) -> Self {
        let mut slots = CompanionSlots::new();
        if let Some(pk) = bonded_client {
            if let Ok(slot) = CompanionSlot::new(0, 1, pk, "primary") {
                let _ = slots.insert(slot);
            }
        }
        Self::new_with_slots(static_priv, slots, None)
    }

    /// Derive this radio's 32-byte X25519 Noise_XX static public key for on-screen verification.
    #[must_use]
    pub fn local_static_pub(&self) -> [u8; 32] {
        kestrel_core::crypto::x25519_public(&self.static_priv).unwrap_or([0u8; 32])
    }

    /// Configure whether this board has a host-isolated physical confirmation button/touch input.
    pub fn set_local_confirm_supported(&mut self, supported: bool) {
        self.local_confirm_supported = supported;
    }

    /// True when this board supports host-isolated physical confirmation.
    #[must_use]
    pub const fn local_confirm_supported(&self) -> bool {
        self.local_confirm_supported
    }

    /// Access bonded `KCS1` companion slots.
    #[must_use]
    pub const fn slots(&self) -> &CompanionSlots {
        &self.slots
    }

    /// True when at least one companion slot is bonded.
    #[must_use]
    pub const fn is_bonded(&self) -> bool {
        !self.slots.is_empty()
    }

    /// Access registered `KRA1` recovery anchor.
    #[must_use]
    pub const fn anchor(&self) -> Option<RecoveryAnchor> {
        self.anchor
    }

    /// Update registered `KRA1` recovery anchor in RAM (called after verified KENC persistence).
    pub fn set_anchor(&mut self, anchor: Option<RecoveryAnchor>) {
        self.anchor = anchor;
    }

    /// Current session privilege mode.
    #[must_use]
    pub const fn session_mode(&self) -> SessionMode {
        self.mode
    }

    /// Active 6-digit SAS code if a companion session is up.
    #[must_use]
    pub fn active_sas(&self) -> Option<u32> {
        self.session.as_ref().map(CompanionSession::sas_code)
    }

    /// Active handshake hash `h` if a companion session is up.
    #[must_use]
    pub fn active_handshake_hash(&self) -> Option<[u8; 32]> {
        self.session.as_ref().map(|s| *s.handshake_hash())
    }

    /// True when an active `Noise_XX` companion session is authenticated AND authorized
    /// (in `Enrolling`, `Bonded`, or `EphemeralSession` mode).
    #[must_use]
    pub fn is_authorized(&self) -> bool {
        self.session
            .as_ref()
            .is_some_and(CompanionSession::is_authorized)
    }

    /// True when the active session is in RAM-only `ENROLLING` sandbox mode (`E3`).
    #[must_use]
    pub const fn is_enrolling(&self) -> bool {
        matches!(self.mode, SessionMode::Enrolling { .. })
    }

    /// True when the active session is an ephemeral `D2` session (`E8`).
    #[must_use]
    pub const fn is_ephemeral_session(&self) -> bool {
        matches!(self.mode, SessionMode::EphemeralSession { .. })
    }

    /// True when a `Noise_XX` handshake has completed and awaits physical on-device SAS approval.
    #[must_use]
    pub fn has_pending_unauth(&self) -> bool {
        matches!(self.mode, SessionMode::AwaitSasConfirm { .. })
            && self.session.as_ref().is_some_and(|s| !s.is_authorized())
    }

    /// True when physical approval occurred and the server is awaiting host `@KS PINNED [...]`.
    #[must_use]
    pub const fn has_tentative_bond(&self) -> bool {
        matches!(self.mode, SessionMode::TentativePin { .. })
    }

    /// True when an in-flight `XX1V2 -> XX2V2` handshake is awaiting `@KS XX3V2`.
    #[must_use]
    pub const fn has_pending_handshake(&self) -> bool {
        self.pending.is_some()
    }

    /// True when a 1-use `RECOVER_CHAL` is awaiting `@KS RECOVER_PROOF`.
    #[must_use]
    pub const fn has_pending_recover_chal(&self) -> bool {
        self.pending_recover_chal.is_some()
    }

    /// Expire and zeroize an in-flight `XX2V2 -> XX3V2` handshake after `T_XX2_XX3` (`10 s`).
    pub fn expire_pending_handshake(&mut self) -> bool {
        self.pending.take().is_some()
    }

    /// Expire an unanswered 1-use `RECOVER_CHAL` after `T_RECOVER_CHAL` (`15 s`).
    pub fn expire_pending_recover_chal(&mut self) -> bool {
        self.pending_recover_chal.take().is_some()
    }

    /// Arm a post-recovery `recovery_target` client key (`Condition 3`).
    pub fn set_recovery_target(&mut self, target: Option<[u8; 32]>) {
        self.recovery_target = target;
    }

    /// Active post-recovery target client key.
    #[must_use]
    pub const fn recovery_target(&self) -> Option<[u8; 32]> {
        self.recovery_target
    }

    /// Arm a pre-authorized `bond_add` target client key (`E5`).
    pub fn set_bond_add_target(
        &mut self,
        target: Option<([u8; 32], [u8; MAX_SLOT_LABEL_LEN], u8)>,
    ) {
        self.bond_add_target = target;
    }

    /// Arm a pre-authorized delegated `D2` temp session target key (`E8`).
    pub fn set_temp_session_target(&mut self, target: Option<[u8; 32]>) {
        self.temp_session_target = target;
    }

    /// Explicitly reject and drop an unapproved pending `Noise_XX` companion pairing (`KA-30`).
    pub fn reject_pending_pairing(&mut self) {
        if self.has_pending_unauth() {
            self.session = None;
            self.pending = None;
            self.mode = SessionMode::None;
        }
    }

    /// Roll back a tentative two-phase bond if the host never sent `@KS PINNED [...]` within 10 s.
    pub fn rollback_tentative_bond(&mut self) -> bool {
        if self.has_tentative_bond() {
            self.session = None;
            self.pending = None;
            self.mode = SessionMode::None;
            true
        } else {
            false
        }
    }

    /// End the live RAM companion session (and any pending handshake) WITHOUT modifying `slots`
    /// or `anchor` (used for `ENROLLING` cancel/timeout and `D2` ephemeral session `unpair`).
    pub fn end_active_session(&mut self) {
        self.session = None;
        self.pending = None;
        self.mode = SessionMode::None;
    }

    /// Cancel all in-flight handshakes, recovery challenges, and pre-authorized add/session targets
    /// when `companion_locked` (`KCL1`) is enabled (`E2`, `B05`).
    ///
    /// Preserves an already-authenticated `Bonded` session so the "Bonded-then-Locked" workflow
    /// (`companion_lock` from a bonded console) stays connected while freezing the companion set;
    /// drops any unbonded, `ENROLLING`, tentative, or ephemeral session cleanly.
    pub fn cancel_pending_for_lock(&mut self) {
        self.pending = None;
        self.pending_recover_chal = None;
        self.recovery_target = None;
        self.bond_add_target = None;
        self.temp_session_target = None;
        if !matches!(self.mode, SessionMode::Bonded { .. }) {
            self.session = None;
            self.mode = SessionMode::None;
        }
    }

    /// Remove a specific bonded slot ID from RAM; if it matches the live session, drop the session.
    pub fn remove_bonded_slot(&mut self, slot_id: u8) -> Option<CompanionSlot> {
        let removed = self.slots.remove_by_id(slot_id)?;
        if matches!(self.mode, SessionMode::Bonded { slot_id: active, .. } if active == slot_id) {
            self.end_active_session();
        }
        Some(removed)
    }

    /// Clear ALL bonded companion slots in RAM and drop any live session (used by `RECOVER` and full wipe).
    pub fn clear_all_bonded_slots(&mut self) {
        self.slots.clear();
        self.session = None;
        self.pending = None;
        self.mode = SessionMode::None;
        self.bond_add_target = None;
        self.temp_session_target = None;
    }

    /// Backwards-compatible alias for clearing all bonded slots.
    pub fn unpair_bonded_client(&mut self) {
        self.clear_all_bonded_slots();
    }

    /// Full factory wipe of companion server RAM state (slots, anchor, targets, challenges, session).
    pub fn wipe_all_state(&mut self) {
        self.slots.clear();
        self.anchor = None;
        self.session = None;
        self.pending = None;
        self.mode = SessionMode::None;
        self.pending_recover_chal = None;
        self.recovery_target = None;
        self.bond_add_target = None;
        self.temp_session_target = None;
    }

    /// Phase 1 of two-phase pairing: record physical on-device approval of `sas` as tentative
    /// (`KST-02`). Neither `slots` nor session authorization commits until the host pins our
    /// static key and replies `@KS PINNED [enroll|session]`.
    pub fn begin_tentative_approval(&mut self, sas: u32, force_replace: bool) -> CompanionReply {
        if !self.local_confirm_supported {
            return CompanionReply::Error("no_safe_confirm_hw");
        }
        let SessionMode::AwaitSasConfirm { kind } = self.mode else {
            return CompanionReply::Error("no_session");
        };
        let Some(sess) = self.session.as_ref() else {
            return CompanionReply::Error("no_session");
        };
        if sas != sess.sas_code() {
            return CompanionReply::Error("sas_mismatch");
        }
        let peer_static = *sess.remote_static_pub();
        if !self.slots.is_empty()
            && !force_replace
            && !matches!(
                kind,
                TentativeKind::BondAdd { .. } | TentativeKind::DelegatedTempSession
            )
            && self.slots.find_by_pub(&peer_static).is_none()
        {
            self.end_active_session();
            return CompanionReply::Error("already_bonded");
        }
        self.mode = SessionMode::TentativePin { peer_static, kind };
        CompanionReply::TentativeApproved { peer_static }
    }

    /// Phase 2a: transition `TentativePin -> Enrolling` (RAM-only 4-command sandbox, zero flash).
    pub fn commit_enter_enrolling(&mut self) -> Option<[u8; 32]> {
        let SessionMode::TentativePin { peer_static, kind } = self.mode else {
            return None;
        };
        let sess = self.session.as_mut()?;
        if !constant_time_eq_32(sess.remote_static_pub(), &peer_static) {
            self.end_active_session();
            return None;
        }
        let handshake_hash = *sess.handshake_hash();
        sess.set_authorized(true);
        self.mode = SessionMode::Enrolling {
            peer_static,
            handshake_hash,
            kind,
        };
        Some(peer_static)
    }

    /// Phase 2b: transition `TentativePin -> EphemeralSession` (`D2`, zero flash, use-only allow-list).
    pub fn commit_ephemeral_session(&mut self) -> Option<[u8; 32]> {
        let SessionMode::TentativePin { peer_static, kind } = self.mode else {
            return None;
        };
        let sess = self.session.as_mut()?;
        if !constant_time_eq_32(sess.remote_static_pub(), &peer_static) {
            self.end_active_session();
            return None;
        }
        let handshake_hash = *sess.handshake_hash();
        sess.set_authorized(true);
        self.mode = SessionMode::EphemeralSession {
            peer_static,
            handshake_hash,
        };
        if matches!(kind, TentativeKind::DelegatedTempSession) {
            self.temp_session_target = None;
        }
        if matches!(
            kind,
            TentativeKind::UnbondedFactoryRecovery | TentativeKind::UnbondedOwnerRecovery
        ) {
            self.recovery_target = None;
        }
        Some(peer_static)
    }

    /// Phase 2c / `enroll_commit`: commit a persisted `KCS1` slot into RAM and promote the active
    /// `TentativePin` or `Enrolling` session to `Bonded { slot_id }`.
    pub fn commit_bonded_slot(&mut self, slot: CompanionSlot) -> bool {
        let expected_pk = match self.mode {
            SessionMode::TentativePin { peer_static, .. }
            | SessionMode::Enrolling { peer_static, .. } => peer_static,
            _ => return false,
        };
        let Some(sess) = self.session.as_mut() else {
            return false;
        };
        if !constant_time_eq_32(sess.remote_static_pub(), &expected_pk)
            || !constant_time_eq_32(&slot.s_pub, &expected_pk)
        {
            self.end_active_session();
            return false;
        }
        if self.slots.insert(slot).is_err() {
            return false;
        }
        let handshake_hash = *sess.handshake_hash();
        sess.set_authorized(true);
        self.mode = SessionMode::Bonded {
            slot_id: slot.slot_id,
            peer_static: slot.s_pub,
            handshake_hash,
        };
        self.bond_add_target = None;
        self.recovery_target = None;
        true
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

    /// Convenience wrapper for unit tests / fuzzer with explicit open window (`enroll_window_open = true`).
    pub fn handle_line<G: CryptoRng>(&mut self, rest: &str, rng: &mut G) -> CompanionReply {
        self.handle_line_gated(
            rest,
            rng,
            CompanionGateContext {
                enroll_window_open: true,
                companion_locked: false,
                has_pending_confirm: false,
                node_id: [0x11u8; 8],
            },
        )
    }

    /// Process a single `@KS <op> [arg]` companion protocol line under explicit `gate` invariants.
    pub fn handle_line_gated<G: CryptoRng>(
        &mut self,
        rest: &str,
        rng: &mut G,
        gate: CompanionGateContext,
    ) -> CompanionReply {
        let (op, arg) = split_first(rest);
        match op {
            "XX1" | "XX3" => CompanionReply::Error("companion_v2_required"),
            "XX1V2" => self.handle_xx1v2(arg, rng, gate),
            "XX3V2" => self.handle_xx3v2(arg, gate),
            "AUTH" => CompanionReply::Error("physical_confirm_required"),
            "PINNED" => self.handle_pinned(arg),
            "RECOVER_INIT" => self.handle_recover_init(arg, rng, gate),
            "RECOVER_PROOF" => self.handle_recover_proof(arg, gate),
            "MSG" => self.handle_msg(arg),
            _ => CompanionReply::Error("unknown_op"),
        }
    }

    fn handle_xx1v2<G: CryptoRng>(
        &mut self,
        arg: &str,
        rng: &mut G,
        gate: CompanionGateContext,
    ) -> CompanionReply {
        if gate.has_pending_confirm || self.has_pending_unauth() || self.has_tentative_bond() {
            return CompanionReply::Error("pairing_pending");
        }
        // R3: While `ENROLLING`, a stray `XX1V2` is refused (`enroll_window_closed`) and MUST NOT
        // kill the active enrollment! Only a fresh physical 3 s button hold cancels `ENROLLING`
        // and reopens `ENROLL_WINDOW`.
        if self.is_enrolling() && !gate.enroll_window_open {
            return CompanionReply::Error("enroll_window_closed");
        }
        // E1 & E2: On an unbonded radio, first-contact `XX1V2` requires unlocked + open `ENROLL_WINDOW`.
        if self.slots.is_empty() {
            if gate.companion_locked {
                return CompanionReply::Error("companion_locked");
            }
            if !gate.enroll_window_open {
                return CompanionReply::Error("enroll_window_closed");
            }
        }
        // Parse and validate msg1 + build msg2 BEFORE tearing down any live bonded session so a
        // malformed `XX1V2` line on the transport can never drop an active session.
        let mut raw = [0u8; 128];
        let Some(m1_len) = decode_hex(arg, &mut raw) else {
            return CompanionReply::Error("bad_hex");
        };
        if m1_len != COMPANION_V2_MSG1_LEN {
            return CompanionReply::Error("xx1_failed");
        }
        let mut e_priv = [0u8; 32];
        let mut nonce_r = [0u8; COMPANION_V2_NONCE_LEN];
        if rng.fill_bytes(&mut e_priv).is_err() || rng.fill_bytes(&mut nonce_r).is_err() {
            e_priv.zeroize();
            nonce_r.zeroize();
            return CompanionReply::Error("rng_fault");
        }
        if e_priv.iter().all(|&b| b == 0) || nonce_r.iter().all(|&b| b == 0) {
            e_priv.zeroize();
            nonce_r.zeroize();
            return CompanionReply::Error("rng_fault");
        }
        let hs_res = CompanionHandshakeV2::new_responder(self.static_priv, e_priv, nonce_r);
        e_priv.zeroize();
        nonce_r.zeroize();
        let Ok(mut hs) = hs_res else {
            return CompanionReply::Error("hs_init_failed");
        };
        let Some(m1) = raw.get(..m1_len) else {
            return CompanionReply::Error("bad_len");
        };
        if hs.read_msg1(m1).is_err() {
            return CompanionReply::Error("xx1_failed");
        }
        let mut m2_buf = [0u8; COMPANION_V2_MSG2_LEN];
        let Ok(m2_len) = hs.write_msg2(&mut m2_buf) else {
            return CompanionReply::Error("xx2_failed");
        };
        // Start a fresh Noise_XX v2 commit-reveal responder handshake.
        self.session = None;
        self.mode = SessionMode::None;
        self.pending = Some(hs);
        CompanionReply::SendXx2 {
            buf: m2_buf,
            len: m2_len,
        }
    }

    fn handle_xx3v2(&mut self, arg: &str, gate: CompanionGateContext) -> CompanionReply {
        let Some(hs) = self.pending.take() else {
            return CompanionReply::Error("no_handshake");
        };
        let mut raw = [0u8; 160];
        let Some(m3_len) = decode_hex(arg, &mut raw) else {
            return CompanionReply::Error("bad_hex");
        };
        if m3_len != COMPANION_V2_MSG3_LEN {
            return CompanionReply::Error("xx3_failed");
        }
        let Some(m3) = raw.get(..m3_len) else {
            return CompanionReply::Error("bad_len");
        };
        let Ok((mut sess, reveal_nonce)) = hs.read_msg3(m3) else {
            return CompanionReply::Error("xx3_failed");
        };
        let peer_static = *sess.remote_static_pub();
        let sas = sess.sas_code();
        let handshake_hash = *sess.handshake_hash();

        // 1. Existing bonded slot in `KCS1`: auto-authorized reconnect (no `ENROLL_WINDOW` needed!).
        if let Some(slot) = self.slots.find_by_pub(&peer_static) {
            let slot_id = slot.slot_id;
            sess.set_authorized(true);
            self.mode = SessionMode::Bonded {
                slot_id,
                peer_static,
                handshake_hash,
            };
            self.session = Some(sess);
            return CompanionReply::HandshakeComplete {
                sas,
                peer_static,
                authorized: true,
                slot_id: Some(slot_id),
                reveal_nonce,
            };
        }

        // 2. Non-bonded peer: classify allowed `TentativeKind` under `E1`, `E2`, `E5`, `E6`, `E8`.
        let kind = if !self.slots.is_empty() {
            if gate.companion_locked {
                self.end_active_session();
                return CompanionReply::Error("companion_locked");
            }
            if let Some((target_pk, label, label_len)) = self.bond_add_target {
                if constant_time_eq_32(&target_pk, &peer_static) {
                    TentativeKind::BondAdd { label, label_len }
                } else if self
                    .temp_session_target
                    .is_some_and(|t| constant_time_eq_32(&t, &peer_static))
                {
                    TentativeKind::DelegatedTempSession
                } else {
                    self.end_active_session();
                    return CompanionReply::Error("already_bonded");
                }
            } else if self
                .temp_session_target
                .is_some_and(|t| constant_time_eq_32(&t, &peer_static))
            {
                TentativeKind::DelegatedTempSession
            } else {
                self.end_active_session();
                return CompanionReply::Error("already_bonded");
            }
        } else {
            // Unbonded radio: re-check lock & window (window could have expired mid-handshake)
            // plus Condition 3 anchor gate!
            if gate.companion_locked {
                self.end_active_session();
                return CompanionReply::Error("companion_locked");
            }
            if !gate.enroll_window_open {
                self.end_active_session();
                return CompanionReply::Error("enroll_window_closed");
            }
            if let Some(anchor) = self.anchor {
                let Some(target) = self.recovery_target else {
                    self.end_active_session();
                    return CompanionReply::Error("recovery_required");
                };
                if !constant_time_eq_32(&target, &peer_static) {
                    self.end_active_session();
                    return CompanionReply::Error("recovery_target_mismatch");
                }
                if anchor.is_factory() {
                    TentativeKind::UnbondedFactoryRecovery
                } else {
                    TentativeKind::UnbondedOwnerRecovery
                }
            } else {
                TentativeKind::UnbondedFresh
            }
        };

        if !self.local_confirm_supported {
            self.end_active_session();
            return CompanionReply::Error("no_safe_confirm_hw");
        }
        sess.set_authorized(false);
        self.mode = SessionMode::AwaitSasConfirm { kind };
        self.session = Some(sess);
        CompanionReply::HandshakeComplete {
            sas,
            peer_static,
            authorized: false,
            slot_id: None,
            reveal_nonce,
        }
    }

    fn handle_pinned(&self, arg: &str) -> CompanionReply {
        let kind = match arg.trim() {
            "" => PinRequestKind::Plain,
            "enroll" => PinRequestKind::Enroll,
            "session" => PinRequestKind::Session,
            _ => return CompanionReply::Error("bad_pinned_mode"),
        };
        let SessionMode::TentativePin {
            peer_static,
            kind: tentative_kind,
        } = self.mode
        else {
            return CompanionReply::Error("no_tentative_bond");
        };
        match (kind, tentative_kind) {
            // R4: Plain `@KS PINNED` MUST be refused on unbonded fresh (`enroll_required`) and
            // factory-anchored (`factory_anchor_must_rotate`) radios, and on delegated temp sessions.
            (PinRequestKind::Plain, TentativeKind::UnbondedFresh) => {
                CompanionReply::Error("enroll_required")
            }
            (PinRequestKind::Plain, TentativeKind::UnbondedFactoryRecovery) => {
                CompanionReply::Error("factory_anchor_must_rotate")
            }
            (PinRequestKind::Plain, TentativeKind::DelegatedTempSession) => {
                CompanionReply::Error("session_mode_required")
            }
            (
                PinRequestKind::Enroll,
                TentativeKind::BondAdd { .. } | TentativeKind::DelegatedTempSession,
            ) => CompanionReply::Error("enroll_not_applicable"),
            (PinRequestKind::Session, TentativeKind::BondAdd { .. }) => {
                CompanionReply::Error("pinned_mode_mismatch")
            }
            _ => CompanionReply::PinRequested {
                peer_static,
                kind,
                tentative_kind,
            },
        }
    }

    fn handle_recover_init<G: CryptoRng>(
        &mut self,
        arg: &str,
        rng: &mut G,
        gate: CompanionGateContext,
    ) -> CompanionReply {
        if gate.companion_locked {
            return CompanionReply::Error("companion_locked");
        }
        if !gate.enroll_window_open {
            return CompanionReply::Error("enroll_window_closed");
        }
        if self.anchor.is_none() {
            return CompanionReply::Error("no_recovery_anchor");
        }
        if !self.local_confirm_supported {
            return CompanionReply::Error("no_safe_confirm_hw");
        }
        if gate.has_pending_confirm || self.has_pending_unauth() || self.has_tentative_bond() {
            return CompanionReply::Error("pairing_pending");
        }
        let mut raw = [0u8; 32];
        if decode_hex(arg, &mut raw) != Some(32) || is_low_order_x25519(&raw) {
            return CompanionReply::Error("bad_recover_pubkey");
        }
        let mut challenge = [0u8; 16];
        if rng.fill_bytes(&mut challenge).is_err() || challenge.iter().all(|&b| b == 0) {
            challenge.zeroize();
            return CompanionReply::Error("rng_fault");
        }
        self.pending_recover_chal = Some(PendingRecoverChallenge {
            challenge,
            new_s_pub: raw,
        });
        CompanionReply::RecoverChallenge {
            challenge,
            new_s_pub: raw,
        }
    }

    fn handle_recover_proof(&mut self, arg: &str, gate: CompanionGateContext) -> CompanionReply {
        let Some(chal) = self.pending_recover_chal.take() else {
            return CompanionReply::Error("no_recover_challenge");
        };
        // S-1 (table v2 §2.1): Strictly one physical confirmation at a time. Even after consuming
        // the 1-use challenge, refuse if another confirm, SAS, or tentative pin was armed since
        // `RECOVER_INIT`.
        if gate.has_pending_confirm || self.has_pending_unauth() || self.has_tentative_bond() {
            return CompanionReply::Error("pairing_pending");
        }
        let Some(anchor) = self.anchor else {
            return CompanionReply::Error("no_recovery_anchor");
        };
        let mut sig = [0u8; 64];
        if decode_hex(arg, &mut sig) != Some(64) {
            return CompanionReply::Error("recovery_sig_invalid");
        }
        let radio_s_pub = self.local_static_pub();
        if verify_recovery_challenge(
            &anchor.r_pub,
            gate.node_id,
            &radio_s_pub,
            &chal.challenge,
            &chal.new_s_pub,
            &sig,
        )
        .is_err()
        {
            return CompanionReply::Error("recovery_sig_invalid");
        }
        CompanionReply::RecoverProofVerified {
            new_s_pub: chal.new_s_pub,
        }
    }

    fn handle_msg(&mut self, arg: &str) -> CompanionReply {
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
            mode: self.mode,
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
    use kestrel_core::crypto::x25519_public;
    use kestrel_core::recovery::{derive_recovery_keypair, sign_recovery_challenge};
    use kestrel_hal::RngError;

    struct FixedRng(u8);
    impl CryptoRng for FixedRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
            self.0 = self.0.wrapping_add(1);
            dest.fill(self.0);
            Ok(())
        }
    }

    fn open_gate() -> CompanionGateContext {
        CompanionGateContext {
            enroll_window_open: true,
            companion_locked: false,
            has_pending_confirm: false,
            node_id: [0x11u8; 8],
        }
    }

    fn closed_gate() -> CompanionGateContext {
        CompanionGateContext {
            enroll_window_open: false,
            companion_locked: false,
            has_pending_confirm: false,
            node_id: [0x11u8; 8],
        }
    }

    fn build_v2_lines_gated(
        s_priv: [u8; 32],
        e_priv: [u8; 32],
        nonce_c: [u8; 16],
        srv: &mut CompanionServer,
        rng: &mut FixedRng,
        gate: CompanionGateContext,
    ) -> (
        CompanionReply,
        kestrel_core::companion::CompanionPendingReveal,
    ) {
        let mut chs = CompanionHandshakeV2::new_initiator(s_priv, e_priv, nonce_c)
            .expect("v2 handshake init");
        let mut m1 = [0u8; COMPANION_V2_MSG1_LEN];
        let m1_len = chs.write_msg1(&mut m1).expect("write_msg1");
        let mut m1_hex = [0u8; 64];
        let m1_hlen = encode_hex(&m1[..m1_len], &mut m1_hex).unwrap();
        let mut line1 = [0u8; 80];
        line1[..6].copy_from_slice(b"XX1V2 ");
        line1[6..6 + m1_hlen].copy_from_slice(&m1_hex[..m1_hlen]);
        let CompanionReply::SendXx2 {
            buf: m2_buf,
            len: m2_len,
        } = srv.handle_line_gated(
            core::str::from_utf8(&line1[..6 + m1_hlen]).unwrap(),
            rng,
            gate,
        )
        else {
            panic!("expected SendXx2");
        };
        assert_eq!(m2_len, COMPANION_V2_MSG2_LEN);
        chs.read_msg2(&m2_buf[..m2_len]).expect("read_msg2");
        let mut m3 = [0u8; COMPANION_V2_MSG3_LEN];
        let (m3_len, pending) = chs.write_msg3(&mut m3).expect("write_msg3");
        let mut m3_hex = [0u8; 160];
        let m3_hlen = encode_hex(&m3[..m3_len], &mut m3_hex).unwrap();
        let mut line3 = [0u8; 176];
        line3[..6].copy_from_slice(b"XX3V2 ");
        line3[6..6 + m3_hlen].copy_from_slice(&m3_hex[..m3_hlen]);
        let r3 = srv.handle_line_gated(
            core::str::from_utf8(&line3[..6 + m3_hlen]).unwrap(),
            rng,
            gate,
        );
        (r3, pending)
    }

    #[test]
    fn legacy_v1_xx1_and_xx3_are_refused_with_companion_v2_required() {
        let mut srv = CompanionServer::new([0x22u8; 32], None);
        let mut rng = FixedRng(0x10);
        assert!(matches!(
            srv.handle_line(
                "XX1 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
                &mut rng
            ),
            CompanionReply::Error("companion_v2_required")
        ));
        assert!(matches!(
            srv.handle_line("XX3 00", &mut rng),
            CompanionReply::Error("companion_v2_required")
        ));
        assert!(!srv.has_pending_handshake());
        assert!(!srv.has_pending_unauth());
    }

    #[test]
    fn remote_auth_self_approval_is_rejected_and_local_confirm_protects_existing_bond() {
        let mut srv = CompanionServer::new([0x22u8; 32], None);
        let mut rng = FixedRng(0x30);

        let (r3, pending) = build_v2_lines_gated(
            [0x11u8; 32],
            [0x44u8; 32],
            [0xA1u8; 16],
            &mut srv,
            &mut rng,
            open_gate(),
        );
        let (sas, peer_static, reveal_nonce) = match r3 {
            CompanionReply::HandshakeComplete {
                sas,
                peer_static,
                authorized,
                reveal_nonce,
                ..
            } => {
                assert!(!authorized);
                (sas, peer_static, reveal_nonce)
            }
            _ => panic!("expected HandshakeComplete"),
        };
        let csess = pending.verify_reveal(reveal_nonce).expect("valid reveal");
        assert_eq!(sas, csess.sas_code());

        // Remote `@KS AUTH` MUST fail with physical_confirm_required!
        let r_auth = srv.handle_line("AUTH 000000", &mut rng);
        assert!(matches!(
            r_auth,
            CompanionReply::Error("physical_confirm_required")
        ));
        assert!(srv.has_pending_unauth());

        // Phase 1 physical confirm -> TentativePin.
        assert!(matches!(
            srv.begin_tentative_approval(sas, false),
            CompanionReply::TentativeApproved { .. }
        ));
        // R4: plain `@KS PINNED` on unbonded fresh radio MUST fail with `enroll_required`!
        assert!(matches!(
            srv.handle_line("PINNED", &mut rng),
            CompanionReply::Error("enroll_required")
        ));
        // `@KS PINNED enroll` succeeds -> enters RAM-only `ENROLLING`!
        assert!(matches!(
            srv.handle_line("PINNED enroll", &mut rng),
            CompanionReply::PinRequested {
                kind: PinRequestKind::Enroll,
                ..
            }
        ));
        assert_eq!(srv.commit_enter_enrolling(), Some(peer_static));
        assert!(srv.is_enrolling());
        assert!(!srv.is_bonded());
        // R3: stray `XX1V2` while `ENROLLING` with closed window MUST be refused and preserve `ENROLLING`!
        assert!(matches!(
            srv.handle_line_gated(
                "XX1V2 1111111111111111111111111111111111111111111111111111111111111111",
                &mut rng,
                closed_gate()
            ),
            CompanionReply::Error("enroll_window_closed")
        ));
        assert!(srv.is_enrolling());
    }

    #[test]
    fn tentative_bond_rejects_xx1_and_commit_verifies_session_static_key() {
        let mut srv = CompanionServer::new([0x22u8; 32], None);
        let mut rng = FixedRng(0x50);

        let (r3, _) = build_v2_lines_gated(
            [0x11u8; 32],
            [0x44u8; 32],
            [0xB1u8; 16],
            &mut srv,
            &mut rng,
            open_gate(),
        );
        let CompanionReply::HandshakeComplete { sas, .. } = r3 else {
            panic!("expected HandshakeComplete");
        };

        assert!(matches!(
            srv.begin_tentative_approval(sas, false),
            CompanionReply::TentativeApproved { .. }
        ));
        assert!(srv.has_tentative_bond());
        assert!(!srv.has_pending_unauth());

        let r_hijack = srv.handle_line(
            "XX1V2 1111111111111111111111111111111111111111111111111111111111111111",
            &mut rng,
        );
        assert!(matches!(r_hijack, CompanionReply::Error("pairing_pending")));
        assert!(srv.has_tentative_bond());

        // Mutant guard: mismatched static key in TentativePin fails closed and drops session.
        srv.mode = SessionMode::TentativePin {
            peer_static: [0x99u8; 32],
            kind: TentativeKind::UnbondedFresh,
        };
        assert!(srv.commit_enter_enrolling().is_none());
        assert!(!srv.is_authorized());
        assert!(!srv.is_bonded());
        assert!(srv.session.is_none());
    }

    #[test]
    fn begin_tentative_approval_refuses_when_local_confirm_disabled() {
        let mut srv = CompanionServer::new([0x22u8; 32], None);
        let mut rng = FixedRng(0x70);

        let (r3, _) = build_v2_lines_gated(
            [0x11u8; 32],
            [0x44u8; 32],
            [0xC1u8; 16],
            &mut srv,
            &mut rng,
            open_gate(),
        );
        let CompanionReply::HandshakeComplete { sas, .. } = r3 else {
            panic!("expected HandshakeComplete");
        };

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

        let (r3, pending) = build_v2_lines_gated(
            [0x11u8; 32],
            [0x44u8; 32],
            [0xD1u8; 16],
            &mut srv,
            &mut rng,
            open_gate(),
        );
        assert!(matches!(r3, CompanionReply::Error("no_safe_confirm_hw")));
        assert!(!srv.has_pending_unauth());
        assert!(!srv.is_authorized());
        assert_eq!(srv.local_static_pub(), *pending.remote_static_pub());

        // Pre-bonded client still connects cleanly even when window is closed and local confirm disabled.
        let client_pub = x25519_public(&[0x11u8; 32]).unwrap();
        let mut bonded_srv = CompanionServer::new([0x22u8; 32], Some(client_pub));
        bonded_srv.set_local_confirm_supported(false);
        let (r3_b, pending_b) = build_v2_lines_gated(
            [0x11u8; 32],
            [0x55u8; 32],
            [0xD2u8; 16],
            &mut bonded_srv,
            &mut rng,
            closed_gate(),
        );
        let CompanionReply::HandshakeComplete {
            authorized: true,
            reveal_nonce,
            slot_id: Some(0),
            ..
        } = r3_b
        else {
            panic!("expected bonded auto-authorized HandshakeComplete");
        };
        assert!(pending_b.verify_reveal(reveal_nonce).is_ok());
        assert!(bonded_srv.is_authorized());
    }

    #[test]
    fn unbonded_enroll_window_lock_and_condition3_recovery_gates() {
        let (r_seed, r_pub) = derive_recovery_keypair(&[0x5Au8; 16]);
        let factory_anchor = RecoveryAnchor::new(r_pub, 0, true).unwrap();
        let mut srv = CompanionServer::new_with_slots(
            [0x22u8; 32],
            CompanionSlots::new(),
            Some(factory_anchor),
        );
        let mut rng = FixedRng(0x80);

        // Closed window refuses unbonded XX1V2 & RECOVER_INIT.
        assert!(matches!(
            srv.handle_line_gated(
                "XX1V2 1111111111111111111111111111111111111111111111111111111111111111",
                &mut rng,
                closed_gate()
            ),
            CompanionReply::Error("enroll_window_closed")
        ));
        let new_pk = x25519_public(&[0x33u8; 32]).unwrap();
        let mut new_pk_hex = [0u8; 64];
        encode_hex(&new_pk, &mut new_pk_hex).unwrap();
        let mut rec_init = [0u8; 80];
        rec_init[..13].copy_from_slice(b"RECOVER_INIT ");
        rec_init[13..77].copy_from_slice(&new_pk_hex);
        let rec_init_str = core::str::from_utf8(&rec_init[..77]).unwrap();
        assert!(matches!(
            srv.handle_line_gated(rec_init_str, &mut rng, closed_gate()),
            CompanionReply::Error("enroll_window_closed")
        ));

        // Open window, but unbonded + anchored WITHOUT recovery_target -> Condition 3 `recovery_required`!
        let (r3_no_rec, _) = build_v2_lines_gated(
            [0x33u8; 32],
            [0x44u8; 32],
            [0xE1u8; 16],
            &mut srv,
            &mut rng,
            open_gate(),
        );
        assert!(matches!(
            r3_no_rec,
            CompanionReply::Error("recovery_required")
        ));

        // Complete RECOVER_INIT -> RECOVER_PROOF -> set recovery_target!
        let CompanionReply::RecoverChallenge { challenge, .. } =
            srv.handle_line_gated(rec_init_str, &mut rng, open_gate())
        else {
            panic!("expected RecoverChallenge");
        };
        let sig = sign_recovery_challenge(
            &r_seed,
            open_gate().node_id,
            &srv.local_static_pub(),
            &challenge,
            &new_pk,
        );
        let mut sig_hex = [0u8; 128];
        encode_hex(&sig, &mut sig_hex).unwrap();
        let mut proof_line = [0u8; 150];
        proof_line[..14].copy_from_slice(b"RECOVER_PROOF ");
        proof_line[14..142].copy_from_slice(&sig_hex);
        assert!(matches!(
            srv.handle_line_gated(
                core::str::from_utf8(&proof_line[..142]).unwrap(),
                &mut rng,
                open_gate()
            ),
            CompanionReply::RecoverProofVerified { new_s_pub } if new_s_pub == new_pk
        ));
        // Challenge is 1-use: replaying the exact proof fails!
        assert!(matches!(
            srv.handle_line_gated(
                core::str::from_utf8(&proof_line[..142]).unwrap(),
                &mut rng,
                open_gate()
            ),
            CompanionReply::Error("no_recover_challenge")
        ));

        // Set recovery_target -> wrong client gets `recovery_target_mismatch`, right client passes!
        srv.set_recovery_target(Some(new_pk));
        let (r3_wrong, _) = build_v2_lines_gated(
            [0x77u8; 32],
            [0x44u8; 32],
            [0xE2u8; 16],
            &mut srv,
            &mut rng,
            open_gate(),
        );
        assert!(matches!(
            r3_wrong,
            CompanionReply::Error("recovery_target_mismatch")
        ));

        let (r3_right, _) = build_v2_lines_gated(
            [0x33u8; 32],
            [0x44u8; 32],
            [0xE3u8; 16],
            &mut srv,
            &mut rng,
            open_gate(),
        );
        let CompanionReply::HandshakeComplete { sas, .. } = r3_right else {
            panic!("expected HandshakeComplete for matching recovery target");
        };
        assert!(matches!(
            srv.begin_tentative_approval(sas, false),
            CompanionReply::TentativeApproved { .. }
        ));
        // R4: factory-anchored radio MUST refuse plain `@KS PINNED` (`factory_anchor_must_rotate`)!
        assert!(matches!(
            srv.handle_line_gated("PINNED", &mut rng, open_gate()),
            CompanionReply::Error("factory_anchor_must_rotate")
        ));
        // `@KS PINNED enroll` succeeds!
        assert!(matches!(
            srv.handle_line_gated("PINNED enroll", &mut rng, open_gate()),
            CompanionReply::PinRequested {
                kind: PinRequestKind::Enroll,
                tentative_kind: TentativeKind::UnbondedFactoryRecovery,
                ..
            }
        ));
    }

    #[test]
    fn r1_ephemeral_allowlist_permits_use_only_and_blocks_all_config() {
        for ok in [
            ("status", ""),
            ("info", ""),
            ("sec_counters", ""),
            ("peers", ""),
            ("tail", ""),
            ("dm_init", "0102030405060708"),
            ("dm", "0102030405060708 hi"),
            ("group", "hello mesh"),
            ("beacon", ""),
            ("ble_id", ""),
            ("help", ""),
            ("unpair", ""),
        ] {
            assert!(
                is_ephemeral_cmd_allowed(ok.0, ok.1),
                "expected allowed: {} {}",
                ok.0,
                ok.1
            );
        }
        for blocked in [
            ("group", ""),
            ("pin", "0102030405060708"),
            ("gw_peer", "0102030405060708"),
            ("gw_peer_del", "0102030405060708"),
            ("ble_bridge", "on"),
            ("ble_bridge_allow", "add 0102030405060708"),
            ("ble_uplink", "on 0102030405060708"),
            ("mesh", "1234"),
            ("bridge", "on"),
            ("group_create", "test"),
            ("group_join", "00"),
            ("group_add", "0102030405060708"),
            ("group_revoke", "0102030405060708"),
            ("skd", "0102030405060708"),
            ("rekey", ""),
            ("re_pair", "0102030405060708"),
            ("region", "us915"),
            ("txpwr", "14"),
            ("ota_check", "00"),
            ("bond_add", "00"),
            ("bond_revoke", "0"),
            ("bond_list", ""),
            ("session_add", "00"),
            ("recovery_set", "01"),
            ("recovery_clear", ""),
            ("wipe", ""),
            ("enroll_commit", "00"),
            ("enroll_wipe", ""),
        ] {
            assert!(
                !is_ephemeral_cmd_allowed(blocked.0, blocked.1),
                "expected blocked in D2: {} {}",
                blocked.0,
                blocked.1
            );
        }
    }

    #[test]
    fn probe_pr2a_reveal_nonce_is_fresh_per_handshake() {
        let mut rng = FixedRng(0x40);
        let mut seen: [[u8; COMPANION_V2_NONCE_LEN]; 3] = [[0u8; COMPANION_V2_NONCE_LEN]; 3];
        for (i, slot) in seen.iter_mut().enumerate() {
            let mut srv = CompanionServer::new([0x22u8; 32], None);
            let seed = 0x50u8.wrapping_add(i as u8);
            let (r3, _pending) = build_v2_lines_gated(
                [seed; 32],
                [seed ^ 0x0F; 32],
                [seed; 16],
                &mut srv,
                &mut rng,
                CompanionGateContext {
                    enroll_window_open: true,
                    ..Default::default()
                },
            );
            let CompanionReply::HandshakeComplete { reveal_nonce, .. } = r3 else {
                panic!("expected HandshakeComplete");
            };
            assert_ne!(
                reveal_nonce, [0u8; COMPANION_V2_NONCE_LEN],
                "nonce_r must not be all-zero"
            );
            *slot = reveal_nonce;
        }
        assert_ne!(seen[0], seen[1], "nonce_r must differ between handshakes");
        assert_ne!(seen[1], seen[2], "nonce_r must differ between handshakes");
    }

    #[test]
    fn probe_pr2a_legacy_xx1_does_not_disturb_pending_v2_handshake() {
        let mut srv = CompanionServer::new([0x22u8; 32], None);
        let mut rng = FixedRng(0x60);
        let mut chs = CompanionHandshakeV2::new_initiator([0x11u8; 32], [0x44u8; 32], [0x77u8; 16])
            .expect("init");
        let mut m1 = [0u8; COMPANION_V2_MSG1_LEN];
        let n1 = chs.write_msg1(&mut m1).expect("m1");
        let mut h = [0u8; 64];
        let hl = encode_hex(&m1[..n1], &mut h).unwrap();
        let mut line = [0u8; 80];
        line[..6].copy_from_slice(b"XX1V2 ");
        line[6..6 + hl].copy_from_slice(&h[..hl]);
        assert!(matches!(
            srv.handle_line(core::str::from_utf8(&line[..6 + hl]).unwrap(), &mut rng),
            CompanionReply::SendXx2 { .. }
        ));
        assert!(srv.has_pending_handshake());
        assert!(matches!(
            srv.handle_line(
                "XX1 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
                &mut rng
            ),
            CompanionReply::Error("companion_v2_required")
        ));
        assert!(
            srv.has_pending_handshake(),
            "legacy XX1 must not drop the pending v2 handshake"
        );
    }

    #[test]
    fn zero_rng_nonce_r_and_recover_chal_fail_closed() {
        struct ZeroNonceRng(bool);
        impl CryptoRng for ZeroNonceRng {
            fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
                if !self.0 {
                    self.0 = true;
                    dest.fill(0x5A);
                } else {
                    dest.fill(0x00);
                }
                Ok(())
            }
        }
        let mut srv = CompanionServer::new([0x22u8; 32], None);
        let mut chs = CompanionHandshakeV2::new_initiator([0x11u8; 32], [0x44u8; 32], [0x77u8; 16])
            .expect("init");
        let mut m1 = [0u8; COMPANION_V2_MSG1_LEN];
        let n1 = chs.write_msg1(&mut m1).expect("m1");
        let mut h = [0u8; 64];
        let hl = encode_hex(&m1[..n1], &mut h).unwrap();
        let mut line = [0u8; 80];
        line[..6].copy_from_slice(b"XX1V2 ");
        line[6..6 + hl].copy_from_slice(&h[..hl]);
        let mut bad_rng = ZeroNonceRng(false);
        assert!(matches!(
            srv.handle_line(core::str::from_utf8(&line[..6 + hl]).unwrap(), &mut bad_rng),
            CompanionReply::Error("rng_fault")
        ));
        assert!(!srv.has_pending_handshake());

        // Zero challenge in RECOVER_INIT also fails closed with `rng_fault`!
        let (_, r_pub) = kestrel_core::recovery::derive_recovery_keypair(&[0x55; 16]);
        let anc = RecoveryAnchor::new(r_pub, 1, false).unwrap();
        srv.set_anchor(Some(anc));
        let pk = kestrel_core::crypto::x25519_public(&[0x11; 32]).unwrap();
        let mut ph = [0u8; 64];
        let _ = encode_hex(&pk, &mut ph).unwrap();
        let mut rline = [0u8; 96];
        rline[..13].copy_from_slice(b"RECOVER_INIT ");
        rline[13..77].copy_from_slice(&ph);
        let gate = CompanionGateContext {
            enroll_window_open: true,
            ..Default::default()
        };
        assert!(matches!(
            srv.handle_line_gated(
                core::str::from_utf8(&rline[..77]).unwrap(),
                &mut bad_rng,
                gate
            ),
            CompanionReply::Error("rng_fault")
        ));
        assert!(!srv.has_pending_recover_chal());
    }

    /// Kills mutant `B05` (`E2`): locking `companion_locked` mid-handshake (between `XX2V2` and
    /// `XX3V2`) MUST fail closed with `companion_locked` on unbonded radios AND on pre-authorized
    /// `bond_add`/`session_add` targets, while existing `KCS1` bonded slots still auto-reconnect.
    #[test]
    fn pr2biii_b05_handle_xx3v2_rejects_mid_handshake_companion_lock() {
        let mut rng = FixedRng(0x71);
        let radio_priv = [0x22u8; 32];
        let mut srv = CompanionServer::new(radio_priv, None);

        // 1. Unbonded radio: `XX1V2` arrives while unlocked + open window; lock flips BEFORE `XX3V2`.
        let mut chs = CompanionHandshakeV2::new_initiator([0x11u8; 32], [0x44u8; 32], [0x77u8; 16])
            .expect("init");
        let mut m1 = [0u8; COMPANION_V2_MSG1_LEN];
        let n1 = chs.write_msg1(&mut m1).expect("m1");
        let mut h1 = [0u8; 64];
        let hl1 = encode_hex(&m1[..n1], &mut h1).unwrap();
        let mut l1 = [0u8; 80];
        l1[..6].copy_from_slice(b"XX1V2 ");
        l1[6..6 + hl1].copy_from_slice(&h1[..hl1]);

        let gate_open = CompanionGateContext {
            enroll_window_open: true,
            companion_locked: false,
            ..Default::default()
        };
        let m2_bytes = match srv.handle_line_gated(
            core::str::from_utf8(&l1[..6 + hl1]).unwrap(),
            &mut rng,
            gate_open,
        ) {
            CompanionReply::SendXx2 { buf, len } => (buf, len),
            _ => panic!("expected SendXx2"),
        };
        chs.read_msg2(&m2_bytes.0[..m2_bytes.1]).expect("read_msg2");
        let mut m3 = [0u8; COMPANION_V2_MSG3_LEN];
        let (n3, _pending) = chs.write_msg3(&mut m3).expect("m3");
        let mut h3 = [0u8; 320];
        let hl3 = encode_hex(&m3[..n3], &mut h3).unwrap();
        let mut l3 = [0u8; 336];
        l3[..6].copy_from_slice(b"XX3V2 ");
        l3[6..6 + hl3].copy_from_slice(&h3[..hl3]);

        // Mid-handshake lock: `companion_locked = true` (even if `enroll_window_open` still true!).
        let gate_locked = CompanionGateContext {
            enroll_window_open: true,
            companion_locked: true,
            ..Default::default()
        };
        assert!(
            matches!(
                srv.handle_line_gated(
                    core::str::from_utf8(&l3[..6 + hl3]).unwrap(),
                    &mut rng,
                    gate_locked
                ),
                CompanionReply::Error("companion_locked")
            ),
            "B05: mid-handshake lock MUST reject unbonded XX3V2 with companion_locked"
        );
        assert!(!srv.has_pending_unauth() && !srv.is_authorized());

        // 2. Existing bonded `KCS1` slot MUST still auto-reconnect while `companion_locked == true`!
        let owner_priv = [0x33u8; 32];
        let owner_pub = kestrel_core::crypto::x25519_public(&owner_priv).unwrap();
        let mut slots = CompanionSlots::new();
        slots
            .insert(CompanionSlot::new(0, 1, owner_pub, "owner").unwrap())
            .unwrap();
        let mut bonded_srv = CompanionServer::new_with_slots(radio_priv, slots, None);
        let mut chs_b = CompanionHandshakeV2::new_initiator(owner_priv, [0x45u8; 32], [0x78u8; 16])
            .expect("init bonded");
        let n1b = chs_b.write_msg1(&mut m1).expect("m1b");
        let hl1b = encode_hex(&m1[..n1b], &mut h1).unwrap();
        l1[6..6 + hl1b].copy_from_slice(&h1[..hl1b]);
        let gate_locked_closed = CompanionGateContext {
            enroll_window_open: false,
            companion_locked: true,
            ..Default::default()
        };
        let m2b = match bonded_srv.handle_line_gated(
            core::str::from_utf8(&l1[..6 + hl1b]).unwrap(),
            &mut rng,
            gate_locked_closed,
        ) {
            CompanionReply::SendXx2 { buf, len } => (buf, len),
            _ => panic!("bonded XX1V2 while locked failed"),
        };
        chs_b.read_msg2(&m2b.0[..m2b.1]).expect("read_msg2 bonded");
        let (n3b, _) = chs_b.write_msg3(&mut m3).expect("m3b");
        let hl3b = encode_hex(&m3[..n3b], &mut h3).unwrap();
        l3[6..6 + hl3b].copy_from_slice(&h3[..hl3b]);
        assert!(
            matches!(
                bonded_srv.handle_line_gated(
                    core::str::from_utf8(&l3[..6 + hl3b]).unwrap(),
                    &mut rng,
                    gate_locked_closed
                ),
                CompanionReply::HandshakeComplete {
                    authorized: true,
                    slot_id: Some(0),
                    ..
                }
            ),
            "existing KCS1 bonded slot must still reconnect while companion_locked"
        );

        // 3. Even if a `bond_add` target was armed before lock, `XX3V2` while locked fails closed.
        let guest_priv = [0x55u8; 32];
        let guest_pub = kestrel_core::crypto::x25519_public(&guest_priv).unwrap();
        bonded_srv.set_bond_add_target(Some((guest_pub, [0u8; MAX_SLOT_LABEL_LEN], 0)));
        let mut chs_g = CompanionHandshakeV2::new_initiator(guest_priv, [0x46u8; 32], [0x79u8; 16])
            .expect("init guest");
        let n1g = chs_g.write_msg1(&mut m1).expect("m1g");
        let hl1g = encode_hex(&m1[..n1g], &mut h1).unwrap();
        l1[6..6 + hl1g].copy_from_slice(&h1[..hl1g]);
        let m2g = match bonded_srv.handle_line_gated(
            core::str::from_utf8(&l1[..6 + hl1g]).unwrap(),
            &mut rng,
            gate_locked_closed,
        ) {
            CompanionReply::SendXx2 { buf, len } => (buf, len),
            _ => panic!("guest XX1V2 failed"),
        };
        chs_g.read_msg2(&m2g.0[..m2g.1]).expect("read_msg2 guest");
        let (n3g, _) = chs_g.write_msg3(&mut m3).expect("m3g");
        let hl3g = encode_hex(&m3[..n3g], &mut h3).unwrap();
        l3[6..6 + hl3g].copy_from_slice(&h3[..hl3g]);
        assert!(matches!(
            bonded_srv.handle_line_gated(
                core::str::from_utf8(&l3[..6 + hl3g]).unwrap(),
                &mut rng,
                gate_locked_closed
            ),
            CompanionReply::Error("companion_locked")
        ));
    }
}
