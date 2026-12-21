// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Shared `#![no_std]` `#![forbid(unsafe_code)]` UI Focus-Modal contract for Kestrel displays
//! and headless RGB status LEDs (`D-1`, `B1-F1`, `A1`–`A8`, `M3`–`M9`).
//!
//! # Security Properties
//! - **Pure state classification (`A1` / `D-1`):** [`classify_ui_modal`] and
//!   [`ModalRenderPlan::for_family`] take ONLY typed modal state (`fault_reason`,
//!   `pending_confirm`, `pair_sas`, `companion_fp_hex`, firmware deadlines, and [`DisplayFamily`]).
//!   They never read `DisplayState::headline` or `DisplayState::last_msg`, so background mesh
//!   beacons, DMs, group text, BLE, or gateway events cannot spoof or overwrite any modal.
//! - **Strict total priority (`A3`, `M3`):**
//!   `FaultWipe > ActionConfirm > PairingSasKey > EnrollOpen > Dashboard`.
//! - **Single shared title & KEY/SAS table (`A4`, `A5`, `A6`, `M4`, `M6`, `M8`, `M11`):**
//!   [`ConfirmModalKind`], [`ConfirmTitle`], [`confirm_title`],
//!   [`format_key_4x4x4x4`], [`format_key_bytes_4x4x4x4`], and [`format_sas_3x3`] all live in
//!   `kestrel_core::companion` and are re-exported here so firmware modals and `kestrel-cli`
//!   prompts cannot drift. Every key-bearing confirm renders the full 64-bit (`16-hex`)
//!   `XXXX-XXXX-XXXX-XXXX` key (`19` chars `<= 21` OLED columns).
//! - **Fail-closed drawn-sequence confirmation gate (`A7`, `M5`, `M9`):**
//!   [`DEFAULT_VISIBLE_CONFIRM_SEQ`] defaults `DisplaySink::visible_confirm_seq` to `Some(None)`
//!   (fail closed); only genuinely headless boards (`NoopDisplay`) explicitly override to `None`.
//! - **Upper-bound e-paper milestone buckets (`A8`, `M7`):** Driven directly from firmware
//!   deadlines (`<2m` -> `<1m` -> `<30s` -> `CLOSED`; `<90s` -> `<30s` -> `EXPIRED`) with strict
//!   boundaries at `60_000`, `30_000`, and `0` ms remaining.

pub use kestrel_core::companion::{
    confirm_title, format_key_4x4x4x4, format_key_bytes_4x4x4x4, format_sas_3x3, ConfirmModalKind,
    ConfirmTitle, CONFIRM_TITLE_MAX_LEN,
};

/// Maximum ASCII byte length of a [`ConfirmModalState`] title or identifying detail line.
/// Matches the `128×64` mono OLED single-line budget (`21 * 6 = 126 px <= 128 px`) while fitting
/// the full 64-bit grouped `XXXX-XXXX-XXXX-XXXX` (`19` bytes) with zero truncation (`A5`, `M8`).
pub const CONFIRM_TEXT_MAX_LEN: usize = CONFIRM_TITLE_MAX_LEN;

/// Maximum ASCII byte length of a rendered [`ModalLine`].
pub const MODAL_LINE_MAX_LEN: usize = 32;

/// E-paper enroll-window halfway milestone threshold (`60 s` remaining).
pub const ENROLL_BUCKET_1M_MS: u64 = 60_000;

/// E-paper final-warning milestone threshold (`30 s` remaining, shared by enroll & confirm modals).
pub const MODAL_BUCKET_30S_MS: u64 = 30_000;

/// Fail-closed default for `DisplaySink::visible_confirm_seq` (`A7`, `M9`).
///
/// Any display driver that omits drawn-sequence reporting inherits `Some(None)` and cannot arm a
/// physical confirmation press. Only genuinely headless boards (`NoopDisplay`) explicitly
/// override `visible_confirm_seq` to return `None`.
pub const DEFAULT_VISIBLE_CONFIRM_SEQ: Option<Option<u32>> = Some(None);

/// Visual severity band separating informational, progress, and high-impact/irreversible modals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModalSeverity {
    /// Enrollment window open (informational/active — calm highlight, blue/magenta breathe LED).
    Info,
    /// Progress or reversible confirmation (`SAS+KEY`, `ENROLL COMMIT`, `BOND ADD`, `TEMP SESS`,
    /// `RECOVERY SET`, local-UI lock on `T-Deck`/`T-Display-P4`) — amber banner.
    Caution,
    /// Irreversible / high-impact confirmation (`WIPE-ONLY UNLOCK!`, `FULL WIPE`, `CLEAR RECOVERY`,
    /// `REVOKE SLOT`, `RECOVER UNPAIR`, `STORAGE FAULT`) — red / double-border banner.
    Danger,
}

/// Visual severity for a [`ConfirmModalKind`] on a board with `local_ui_unlock`.
///
/// Locking a display-only or headless board (`local_ui_unlock == false`) is irreversible
/// without a full factory wipe, so it escalates to [`ModalSeverity::Danger`].
#[must_use]
pub const fn confirm_kind_severity(kind: ConfirmModalKind, local_ui_unlock: bool) -> ModalSeverity {
    match kind {
        ConfirmModalKind::EnrollCommit
        | ConfirmModalKind::RecoverySet
        | ConfirmModalKind::BondAdd
        | ConfirmModalKind::SessionAdd => ModalSeverity::Caution,
        ConfirmModalKind::CompanionLock | ConfirmModalKind::EnrollLockStandalone => {
            if local_ui_unlock {
                ModalSeverity::Caution
            } else {
                ModalSeverity::Danger
            }
        }
        ConfirmModalKind::EnrollWipe
        | ConfirmModalKind::BondedWipe
        | ConfirmModalKind::RecoveryClear
        | ConfirmModalKind::RecoverUnpair
        | ConfirmModalKind::BondRevoke => ModalSeverity::Danger,
    }
}

/// Fixed-size, attacker-unmodifiable state payload for an armed non-SAS confirmation
/// (`A1`, `A4`, `A5`, `A6`, `M6`, `M8`).
///
/// Constructed exclusively from `PendingPhysicalConfirm` state and board capability flags;
/// never populated from `headline` or `last_msg`. Every key-bearing confirm carries the full
/// **64-bit (`16-hex`) grouped `XXXX-XXXX-XXXX-XXXX`** key (`19` chars `<= 21` OLED columns).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfirmModalState {
    /// Non-zero monotonic sequence token identifying this armed confirmation (`A7`).
    pub seq: u32,
    /// Typed confirmation action kind (`A4`, `A6`, `M6`).
    pub kind: ConfirmModalKind,
    /// Whether this board supports local on-device unlock (`T-Deck`, `T-Display-P4`).
    pub local_ui_unlock: bool,
    /// Bounded ASCII modal title (`<= CONFIRM_TEXT_MAX_LEN` bytes).
    title: [u8; CONFIRM_TEXT_MAX_LEN],
    /// Valid byte length in `title`.
    title_len: u8,
    /// Bounded ASCII identifying detail (`<= CONFIRM_TEXT_MAX_LEN` bytes; full 19-char
    /// `XXXX-XXXX-XXXX-XXXX` for every key-bearing confirm).
    detail: [u8; CONFIRM_TEXT_MAX_LEN],
    /// Valid byte length in `detail`.
    detail_len: u8,
}

impl ConfirmModalState {
    fn build(
        seq: u32,
        kind: ConfirmModalKind,
        local_ui_unlock: bool,
        title: [u8; CONFIRM_TEXT_MAX_LEN],
        title_len: usize,
        detail: [u8; CONFIRM_TEXT_MAX_LEN],
        detail_len: usize,
    ) -> Self {
        let t_clamped = if title_len > CONFIRM_TEXT_MAX_LEN {
            CONFIRM_TEXT_MAX_LEN
        } else {
            title_len
        };
        let d_clamped = if detail_len > CONFIRM_TEXT_MAX_LEN {
            CONFIRM_TEXT_MAX_LEN
        } else {
            detail_len
        };
        Self {
            seq,
            kind,
            local_ui_unlock,
            title,
            title_len: t_clamped as u8,
            detail,
            detail_len: d_clamped as u8,
        }
    }

    fn static_title(kind: ConfirmModalKind) -> ([u8; CONFIRM_TEXT_MAX_LEN], usize) {
        confirm_title(kind, 0).raw()
    }

    fn key8_detail(key8: &[u8; 8]) -> ([u8; CONFIRM_TEXT_MAX_LEN], usize) {
        let grouped = format_key_bytes_4x4x4x4(key8);
        let mut buf = [b' '; CONFIRM_TEXT_MAX_LEN];
        let mut len = 0usize;
        push_bytes(&mut buf, &mut len, &grouped);
        (buf, len)
    }

    /// Build `EnrollCommit` modal state: full 64-bit `XXXX-XXXX-XXXX-XXXX` anchor fingerprint
    /// when anchored, or `"NO ANCHOR"` otherwise (`A4`, `M8`).
    #[must_use]
    pub fn enroll_commit(seq: u32, anchor_key8: Option<[u8; 8]>) -> Self {
        let (t_buf, t_len) = Self::static_title(ConfirmModalKind::EnrollCommit);
        let (d_buf, d_len) = if let Some(k8) = anchor_key8 {
            Self::key8_detail(&k8)
        } else {
            let mut buf = [b' '; CONFIRM_TEXT_MAX_LEN];
            let mut len = 0usize;
            push_str(&mut buf, &mut len, "NO ANCHOR");
            (buf, len)
        };
        Self::build(
            seq,
            ConfirmModalKind::EnrollCommit,
            false,
            t_buf,
            t_len,
            d_buf,
            d_len,
        )
    }

    /// Build `EnrollWipe` modal state.
    #[must_use]
    pub fn enroll_wipe(seq: u32) -> Self {
        let (t_buf, t_len) = Self::static_title(ConfirmModalKind::EnrollWipe);
        let mut d_buf = [b' '; CONFIRM_TEXT_MAX_LEN];
        let mut d_len = 0usize;
        push_str(&mut d_buf, &mut d_len, "ERASES ALL KEYS");
        Self::build(
            seq,
            ConfirmModalKind::EnrollWipe,
            false,
            t_buf,
            t_len,
            d_buf,
            d_len,
        )
    }

    /// Build `BondedWipe` modal state.
    #[must_use]
    pub fn bonded_wipe(seq: u32) -> Self {
        let (t_buf, t_len) = Self::static_title(ConfirmModalKind::BondedWipe);
        let mut d_buf = [b' '; CONFIRM_TEXT_MAX_LEN];
        let mut d_len = 0usize;
        push_str(&mut d_buf, &mut d_len, "ERASES ALL KEYS");
        Self::build(
            seq,
            ConfirmModalKind::BondedWipe,
            false,
            t_buf,
            t_len,
            d_buf,
            d_len,
        )
    }

    /// Build `RecoverySet` modal state: shared title `"SET RECOVERY #<epoch>"` and full 64-bit
    /// `XXXX-XXXX-XXXX-XXXX` anchor fingerprint (`A4`, `A6`, `M8`).
    #[must_use]
    pub fn recovery_set(seq: u32, epoch: u16, anchor_key8: [u8; 8]) -> Self {
        let (t_buf, t_len) = confirm_title(ConfirmModalKind::RecoverySet, epoch).raw();
        let (d_buf, d_len) = Self::key8_detail(&anchor_key8);
        Self::build(
            seq,
            ConfirmModalKind::RecoverySet,
            false,
            t_buf,
            t_len,
            d_buf,
            d_len,
        )
    }

    /// Build `RecoveryClear` modal state.
    #[must_use]
    pub fn recovery_clear(seq: u32) -> Self {
        let (t_buf, t_len) = Self::static_title(ConfirmModalKind::RecoveryClear);
        let mut d_buf = [b' '; CONFIRM_TEXT_MAX_LEN];
        let mut d_len = 0usize;
        push_str(&mut d_buf, &mut d_len, "REMOVES BACKUP KEY");
        Self::build(
            seq,
            ConfirmModalKind::RecoveryClear,
            false,
            t_buf,
            t_len,
            d_buf,
            d_len,
        )
    }

    /// Build `RecoverUnpair` modal state: title `"RECOVER UNPAIR?"` and full 64-bit
    /// `XXXX-XXXX-XXXX-XXXX` new companion key (`A4`, `M8`).
    #[must_use]
    pub fn recover_unpair(seq: u32, new_key8: [u8; 8]) -> Self {
        let (t_buf, t_len) = Self::static_title(ConfirmModalKind::RecoverUnpair);
        let (d_buf, d_len) = Self::key8_detail(&new_key8);
        Self::build(
            seq,
            ConfirmModalKind::RecoverUnpair,
            false,
            t_buf,
            t_len,
            d_buf,
            d_len,
        )
    }

    /// Build `BondAdd` modal state: title `"ADD BONDED SLOT?"` and full 64-bit
    /// `XXXX-XXXX-XXXX-XXXX` new slot key (`A4`, `M8`).
    #[must_use]
    pub fn bond_add(seq: u32, new_key8: [u8; 8]) -> Self {
        let (t_buf, t_len) = Self::static_title(ConfirmModalKind::BondAdd);
        let (d_buf, d_len) = Self::key8_detail(&new_key8);
        Self::build(
            seq,
            ConfirmModalKind::BondAdd,
            false,
            t_buf,
            t_len,
            d_buf,
            d_len,
        )
    }

    /// Build `BondRevoke` modal state: shared title `"REVOKE SLOT <id>?"` and full 64-bit
    /// `XXXX-XXXX-XXXX-XXXX` slot key (`A4`, `A6`, `M8`).
    #[must_use]
    pub fn bond_revoke(seq: u32, slot_id: u8, slot_key8: [u8; 8]) -> Self {
        let (t_buf, t_len) = confirm_title(ConfirmModalKind::BondRevoke, u16::from(slot_id)).raw();
        let (d_buf, d_len) = Self::key8_detail(&slot_key8);
        Self::build(
            seq,
            ConfirmModalKind::BondRevoke,
            false,
            t_buf,
            t_len,
            d_buf,
            d_len,
        )
    }

    /// Build `SessionAdd` modal state: title `"ALLOW TEMP SESS?"` and full 64-bit
    /// `XXXX-XXXX-XXXX-XXXX` ephemeral session key (`A4`, `M8`).
    #[must_use]
    pub fn session_add(seq: u32, temp_key8: [u8; 8]) -> Self {
        let (t_buf, t_len) = Self::static_title(ConfirmModalKind::SessionAdd);
        let (d_buf, d_len) = Self::key8_detail(&temp_key8);
        Self::build(
            seq,
            ConfirmModalKind::SessionAdd,
            false,
            t_buf,
            t_len,
            d_buf,
            d_len,
        )
    }

    /// Build `CompanionLock` modal state (`"LOCAL UI UNLOCK"` on T-Deck/P4, `"WIPE-ONLY UNLOCK!"`
    /// on display-only and headless boards).
    #[must_use]
    pub fn companion_lock(seq: u32, local_ui_unlock: bool) -> Self {
        let (t_buf, t_len) = Self::static_title(ConfirmModalKind::CompanionLock);
        let mut d_buf = [b' '; CONFIRM_TEXT_MAX_LEN];
        let mut d_len = 0usize;
        if local_ui_unlock {
            push_str(&mut d_buf, &mut d_len, "LOCAL UI UNLOCK");
        } else {
            push_str(&mut d_buf, &mut d_len, "WIPE-ONLY UNLOCK!");
        }
        Self::build(
            seq,
            ConfirmModalKind::CompanionLock,
            local_ui_unlock,
            t_buf,
            t_len,
            d_buf,
            d_len,
        )
    }

    /// Build `EnrollLockStandalone` modal state (`"LOCAL UI UNLOCK"` on T-Deck/P4,
    /// `"WIPE-ONLY UNLOCK!"` on display-only and headless boards).
    #[must_use]
    pub fn enroll_lock_standalone(seq: u32, local_ui_unlock: bool) -> Self {
        let (t_buf, t_len) = Self::static_title(ConfirmModalKind::EnrollLockStandalone);
        let mut d_buf = [b' '; CONFIRM_TEXT_MAX_LEN];
        let mut d_len = 0usize;
        if local_ui_unlock {
            push_str(&mut d_buf, &mut d_len, "LOCAL UI UNLOCK");
        } else {
            push_str(&mut d_buf, &mut d_len, "WIPE-ONLY UNLOCK!");
        }
        Self::build(
            seq,
            ConfirmModalKind::EnrollLockStandalone,
            local_ui_unlock,
            t_buf,
            t_len,
            d_buf,
            d_len,
        )
    }

    /// Action title (`<= 21` ASCII bytes, `A4`, `A6`).
    #[must_use]
    pub fn title(&self) -> &str {
        let slice = self.title.get(..usize::from(self.title_len)).unwrap_or(&[]);
        core::str::from_utf8(slice).unwrap_or("")
    }

    /// Visual severity for this armed confirmation.
    #[must_use]
    pub const fn severity(&self) -> ModalSeverity {
        confirm_kind_severity(self.kind, self.local_ui_unlock)
    }

    /// Identifying detail (`<= 21` ASCII bytes; full 19-char `XXXX-XXXX-XXXX-XXXX` for every
    /// key-bearing action, `A4`, `M8`).
    #[must_use]
    pub fn detail_str(&self) -> &str {
        let slice = self
            .detail
            .get(..usize::from(self.detail_len))
            .unwrap_or(&[]);
        core::str::from_utf8(slice).unwrap_or("")
    }
}

/// Upper-bound e-paper milestone buckets for the `120 s` `ENROLL_WINDOW` (`A8`, `M7`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrollTimeBucket {
    /// More than `60_000 ms` remaining (`60_001..=120_000`).
    Under2m = 3,
    /// Between `30_001 ms` and `60_000 ms` remaining (transitions at `60_000 ms`).
    Under1m = 2,
    /// Between `1 ms` and `30_000 ms` remaining (transitions at `30_000 ms`).
    Under30s = 1,
    /// Window closed / expired (`0 ms` remaining).
    Closed = 0,
}

impl EnrollTimeBucket {
    /// Upper-bound ASCII label that remains truthful for the entire milestone interval.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Under2m => "<2m",
            Self::Under1m => "<1m",
            Self::Under30s => "<30s",
            Self::Closed => "CLOSED",
        }
    }
}

/// Compute remaining enroll-window milliseconds directly from `enroll_window_until_ms` (`A8`).
#[must_use]
pub const fn enroll_remaining_ms(now_ms: u64, enroll_window_until_ms: u64) -> u64 {
    if enroll_window_until_ms == 0 {
        0
    } else {
        enroll_window_until_ms.saturating_sub(now_ms)
    }
}

/// Map remaining enroll-window milliseconds to an upper-bound e-paper milestone bucket (`A8`, `M7`).
///
/// Exact boundary rules:
/// - `0` -> [`EnrollTimeBucket::Closed`]
/// - `1..=30_000` -> [`EnrollTimeBucket::Under30s`] (`"<30s"`)
/// - `30_001..=60_000` -> [`EnrollTimeBucket::Under1m`] (`"<1m"`)
/// - `> 60_000` -> [`EnrollTimeBucket::Under2m`] (`"<2m"`)
#[must_use]
pub const fn enroll_epaper_bucket(rem_ms: u64) -> EnrollTimeBucket {
    if rem_ms == 0 {
        EnrollTimeBucket::Closed
    } else if rem_ms <= MODAL_BUCKET_30S_MS {
        EnrollTimeBucket::Under30s
    } else if rem_ms <= ENROLL_BUCKET_1M_MS {
        EnrollTimeBucket::Under1m
    } else {
        EnrollTimeBucket::Under2m
    }
}

/// Upper-bound e-paper milestone buckets for `90 s` SAS pairing and action confirmations (`A8`, `M7`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmTimeBucket {
    /// More than `30_000 ms` remaining (`30_001..=90_000`).
    Under90s = 2,
    /// Between `1 ms` and `30_000 ms` remaining (transitions at `30_000 ms`).
    Under30s = 1,
    /// Confirmation window cleared / expired (`0 ms` remaining).
    Cleared = 0,
}

impl ConfirmTimeBucket {
    /// Upper-bound ASCII label that remains truthful for the entire milestone interval.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Under90s => "<90s",
            Self::Under30s => "<30s",
            Self::Cleared => "EXPIRED",
        }
    }
}

/// Compute remaining confirmation milliseconds directly from `started_ms` and `timeout_ms` (`A8`).
#[must_use]
pub const fn confirm_remaining_ms(now_ms: u64, started_ms: u64, timeout_ms: u64) -> u64 {
    if started_ms == 0 {
        0
    } else {
        let elapsed = now_ms.saturating_sub(started_ms);
        timeout_ms.saturating_sub(elapsed)
    }
}

/// Map remaining confirmation milliseconds to an upper-bound e-paper milestone bucket (`A8`, `M7`).
///
/// Exact boundary rules:
/// - `0` -> [`ConfirmTimeBucket::Cleared`]
/// - `1..=30_000` -> [`ConfirmTimeBucket::Under30s`] (`"<30s"`)
/// - `> 30_000` -> [`ConfirmTimeBucket::Under90s`] (`"<90s"`)
#[must_use]
pub const fn confirm_epaper_bucket(rem_ms: u64) -> ConfirmTimeBucket {
    if rem_ms == 0 {
        ConfirmTimeBucket::Cleared
    } else if rem_ms <= MODAL_BUCKET_30S_MS {
        ConfirmTimeBucket::Under30s
    } else {
        ConfirmTimeBucket::Under90s
    }
}

/// Pure state inputs to [`classify_ui_modal`].
///
/// Intentionally omits `headline`, `last_msg`, `ui_page`, `chat_log`, and RF counters (`A1`/`D-1`):
/// modal classification and content cannot depend on background mesh/BLE receive text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UiModalInput {
    pub fault_reason: Option<&'static str>,
    pub pending_confirm: Option<ConfirmModalState>,
    pub pending_confirm_rem_ms: u64,
    pub pending_pairing: bool,
    pub pair_sas: Option<u32>,
    pub companion_fp_hex: [u8; 16],
    pub pending_pairing_rem_ms: u64,
    pub enroll_window_rem_ms: u64,
}

impl UiModalInput {
    /// Construct an idle input (no fault, no confirm, no pairing, enroll window closed).
    #[must_use]
    pub const fn idle(companion_fp_hex: [u8; 16]) -> Self {
        Self {
            fault_reason: None,
            pending_confirm: None,
            pending_confirm_rem_ms: 0,
            pending_pairing: false,
            pair_sas: None,
            companion_fp_hex,
            pending_pairing_rem_ms: 0,
            enroll_window_rem_ms: 0,
        }
    }
}

/// Strictly prioritized, mutually exclusive full-screen UI modal (`A1`, `A3`).
///
/// Precedence (highest first):
/// `FaultWipe > ActionConfirm > PairingSasKey > EnrollOpen > Dashboard`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiModal {
    /// Active boot/storage/entropy fault (`fault_reason.is_some()`).
    FaultWipe { reason: &'static str },
    /// Armed non-SAS physical confirmation (`pending_confirm.is_some()`).
    ActionConfirm {
        confirm: ConfirmModalState,
        rem_ms: u64,
        bucket: ConfirmTimeBucket,
    },
    /// Active Noise_XX v2 SAS + KEY pairing confirmation (`pending_pairing && pair_sas.is_some()`).
    PairingSasKey {
        sas: u32,
        companion_fp_hex: [u8; 16],
        rem_ms: u64,
        bucket: ConfirmTimeBucket,
    },
    /// Open `120 s` physical `ENROLL_WINDOW` (`enroll_window_rem_ms > 0`).
    EnrollOpen {
        rem_ms: u64,
        bucket: EnrollTimeBucket,
    },
    /// No modal active — render normal multi-page dashboard.
    Dashboard,
}

/// Total, pure modal classifier enforcing exact priority order (`A1`, `A3`, `M3`):
/// `FaultWipe > ActionConfirm > PairingSasKey > EnrollOpen > Dashboard`.
#[must_use]
pub const fn classify_ui_modal(input: &UiModalInput) -> UiModal {
    if let Some(reason) = input.fault_reason {
        UiModal::FaultWipe { reason }
    } else if let Some(confirm) = input.pending_confirm {
        UiModal::ActionConfirm {
            confirm,
            rem_ms: input.pending_confirm_rem_ms,
            bucket: confirm_epaper_bucket(input.pending_confirm_rem_ms),
        }
    } else if input.pending_pairing {
        if let Some(sas) = input.pair_sas {
            UiModal::PairingSasKey {
                sas,
                companion_fp_hex: input.companion_fp_hex,
                rem_ms: input.pending_pairing_rem_ms,
                bucket: confirm_epaper_bucket(input.pending_pairing_rem_ms),
            }
        } else if input.enroll_window_rem_ms > 0 {
            UiModal::EnrollOpen {
                rem_ms: input.enroll_window_rem_ms,
                bucket: enroll_epaper_bucket(input.enroll_window_rem_ms),
            }
        } else {
            UiModal::Dashboard
        }
    } else if input.enroll_window_rem_ms > 0 {
        UiModal::EnrollOpen {
            rem_ms: input.enroll_window_rem_ms,
            bucket: enroll_epaper_bucket(input.enroll_window_rem_ms),
        }
    } else {
        UiModal::Dashboard
    }
}

impl UiModal {
    /// Returns `true` for any active focus modal (`false` only for [`Self::Dashboard`]).
    #[must_use]
    pub const fn is_modal(&self) -> bool {
        !matches!(self, Self::Dashboard)
    }

    /// Visual severity of the active modal (`None` on [`Self::Dashboard`]).
    #[must_use]
    pub const fn severity(&self) -> Option<ModalSeverity> {
        match self {
            Self::FaultWipe { reason } => {
                if bytes_eq(reason.as_bytes(), b"FACTORY RESET") {
                    Some(ModalSeverity::Info)
                } else if bytes_eq(reason.as_bytes(), b"WIPING FLASH") {
                    Some(ModalSeverity::Caution)
                } else {
                    Some(ModalSeverity::Danger)
                }
            }
            Self::ActionConfirm { confirm, .. } => Some(confirm.severity()),
            Self::PairingSasKey { .. } => Some(ModalSeverity::Caution),
            Self::EnrollOpen { .. } => Some(ModalSeverity::Info),
            Self::Dashboard => None,
        }
    }

    /// Monotonic confirm sequence number if [`Self::ActionConfirm`] is active (`A7`).
    #[must_use]
    pub const fn confirm_seq(&self) -> Option<u32> {
        match self {
            Self::ActionConfirm { confirm, .. } => Some(confirm.seq),
            _ => None,
        }
    }

    /// Uniform RGB LED pattern for headless dongles and RGB display boards (`H3`, `S-1`).
    #[must_use]
    pub const fn led_pattern(&self) -> ModalLedPattern {
        match self {
            Self::FaultWipe { reason } => {
                if bytes_eq(reason.as_bytes(), b"FACTORY RESET") {
                    ModalLedPattern::Normal
                } else if bytes_eq(reason.as_bytes(), b"WIPING FLASH") {
                    ModalLedPattern::PairingAmberBreathe
                } else if bytes_eq(reason.as_bytes(), b"FLASH HW FAULT") {
                    ModalLedPattern::FaultRedSolid
                } else {
                    ModalLedPattern::FaultRedFastBlink
                }
            }
            Self::ActionConfirm { confirm, .. } => match confirm.severity() {
                ModalSeverity::Danger => ModalLedPattern::ConfirmDangerRedDoubleBlink,
                ModalSeverity::Caution | ModalSeverity::Info => {
                    ModalLedPattern::ConfirmAmberDoubleBlink
                }
            },
            Self::PairingSasKey { .. } => ModalLedPattern::PairingAmberBreathe,
            Self::EnrollOpen { .. } => ModalLedPattern::EnrollOpenBlueBreathe,
            Self::Dashboard => ModalLedPattern::Normal,
        }
    }

    /// E-paper-safe FNV-1a fingerprint of the active modal state (`A8`).
    ///
    /// Hashes the modal variant, typed fields, and **milestone bucket** (intentionally ignoring
    /// raw sub-bucket `rem_ms`) so e-paper refreshes ONLY on modal entry, milestone bucket
    /// transitions (`<2m` -> `<1m` -> `<30s`; `<90s` -> `<30s`), and modal exit/close (`Dashboard`).
    #[must_use]
    pub fn epaper_hash_fingerprint(&self) -> u32 {
        let mut h = 0x811C_9DC5u32;
        match self {
            Self::Dashboard => {
                h = fnv1a_step(h, &[0]);
            }
            Self::EnrollOpen { bucket, .. } => {
                h = fnv1a_step(h, &[1, *bucket as u8]);
            }
            Self::PairingSasKey {
                sas,
                companion_fp_hex,
                bucket,
                ..
            } => {
                h = fnv1a_step(h, &[2, *bucket as u8]);
                h = fnv1a_step(h, &sas.to_le_bytes());
                h = fnv1a_step(h, companion_fp_hex);
            }
            Self::ActionConfirm {
                confirm, bucket, ..
            } => {
                h = fnv1a_step(
                    h,
                    &[
                        3,
                        confirm.kind as u8,
                        u8::from(confirm.local_ui_unlock),
                        *bucket as u8,
                    ],
                );
                h = fnv1a_step(h, &confirm.seq.to_le_bytes());
                h = fnv1a_step(h, confirm.title().as_bytes());
                h = fnv1a_step(h, confirm.detail_str().as_bytes());
            }
            Self::FaultWipe { reason } => {
                h = fnv1a_step(h, &[4]);
                h = fnv1a_step(h, reason.as_bytes());
            }
        }
        h
    }
}

/// Drawn-sequence confirmation gate (`A7`, `M5`, `M9`), mirroring `DisplaySink::visible_pair_sas`.
///
/// - `armed_seq == 0`: never armed (`false`).
/// - `visible == None`: explicitly headless board (`NoopDisplay`) without a physical display (`true`).
/// - `visible == Some(None)`: physical display has not finished painting any confirm modal (also
///   the fail-closed default for unoverridden `DisplaySink` implementations, `false`).
/// - `visible == Some(Some(drawn))`: returns `drawn == armed_seq`.
#[must_use]
pub const fn confirm_visible_matches(armed_seq: u32, visible: Option<Option<u32>>) -> bool {
    if armed_seq == 0 {
        return false;
    }
    match visible {
        None => true,
        Some(Some(drawn)) => drawn == armed_seq,
        Some(None) => false,
    }
}

/// Uniform RGB LED modal cadence across screenless dongles (`nRF52840 Dongle`) and RGB display
/// boards (`T-Dongle S3`, `T-Echo`, `T-Echo Lite`) (`H3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModalLedPattern {
    /// Normal dashboard — board uses default idle/radio LED behaviour.
    Normal,
    /// `ENROLL OPEN` — slow blue/magenta breathe (`2000 ms` period).
    EnrollOpenBlueBreathe,
    /// `SAS + KEY PAIRING` — slow amber breathe (`1500 ms` period).
    PairingAmberBreathe,
    /// `ACTION CONFIRM` (Caution, e.g. `ENROLL COMMIT 3/3`, `BOND ADD`) — amber double-blink
    /// (`150 ms` on, `150 ms` off, `150 ms` on, `850 ms` off = `1300 ms` period).
    ConfirmAmberDoubleBlink,
    /// `ACTION CONFIRM` (Danger, e.g. `WIPE-ONLY UNLOCK!`, `FULL WIPE`) — red double-blink
    /// (`150 ms` on, `150 ms` off, `150 ms` on, `850 ms` off = `1300 ms` period).
    ConfirmDangerRedDoubleBlink,
    /// `FAULT / WIPE` (`STORAGE FAULT`, `WIPE INCOMPLETE`, etc. — recoverable via 5 s hold)
    /// — fast red blink (`250 ms` on, `250 ms` off = `500 ms` period).
    FaultRedFastBlink,
    /// `FLASH HW FAULT` (recovery erase failed again — reflash or support, `S-1`)
    /// — steady solid red `(255, 0, 0)`, distinct from every other LED state.
    FaultRedSolid,
}

const fn bytes_eq(mut a: &[u8], mut b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    while let ([ha, ta @ ..], [hb, tb @ ..]) = (a, b) {
        if *ha != *hb {
            return false;
        }
        a = ta;
        b = tb;
    }
    true
}

impl ModalLedPattern {
    /// Sample an 8-bit `(r, g, b)` intensity at monotonic timestamp `now_ms`.
    /// Returns `None` for [`Self::Normal`] so callers fall back to idle/radio LED logic.
    #[must_use]
    pub const fn sample_rgb(self, now_ms: u64) -> Option<(u8, u8, u8)> {
        match self {
            Self::Normal => None,
            Self::EnrollOpenBlueBreathe => {
                let phase = (now_ms % 2_000) as u32;
                let ramp = if phase < 1_000 { phase } else { 2_000 - phase };
                let level = (24 + (ramp * 200) / 1_000) as u8;
                Some((level / 3, 0, level))
            }
            Self::PairingAmberBreathe => {
                let phase = (now_ms % 1_500) as u32;
                let ramp = if phase < 750 { phase } else { 1_500 - phase };
                let r = (32 + (ramp * 200) / 750) as u8;
                let g = (14 + (ramp * 90) / 750) as u8;
                Some((r, g, 0))
            }
            Self::ConfirmAmberDoubleBlink => {
                let phase = now_ms % 1_300;
                if phase < 150 || (phase >= 300 && phase < 450) {
                    Some((240, 120, 0))
                } else {
                    Some((0, 0, 0))
                }
            }
            Self::ConfirmDangerRedDoubleBlink => {
                let phase = now_ms % 1_300;
                if phase < 150 || (phase >= 300 && phase < 450) {
                    Some((255, 0, 0))
                } else {
                    Some((0, 0, 0))
                }
            }
            Self::FaultRedFastBlink => {
                if (now_ms % 500) < 250 {
                    Some((255, 0, 0))
                } else {
                    Some((0, 0, 0))
                }
            }
            Self::FaultRedSolid => Some((255, 0, 0)),
        }
    }
}

/// Positional edge/control indicator for boards where the confirm control sits near look-alike
/// buttons (e.g. `T-Echo`, where the top side button is Reset and the lower side button is the
/// user confirm button; and `T-Echo Lite`, where the User/Boot button sits on the bottom-left
/// edge beneath the display).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlPointer {
    /// No positional edge arrow required (distinctly labelled or single user button).
    None,
    /// Draw a leftward edge arrow/chevron pointing to the lower side button (`T-Echo`).
    LowerSideEdge,
    /// Draw a downward arrow/chevron anchored near the bottom-left corner pointing toward the
    /// underside User/Boot button (`T-Echo Lite`).
    BottomLeftEdge,
    /// Draw a downward indicator toward the trackball center click (`T-Deck`).
    BottomTrackball,
    /// Active touch buttons along the bottom bar (`T-Display-P4`).
    BottomTouchBar,
}

/// All 10 concrete display-equipped boards across the 6 Kestrel display families (`A4`, `A5`).
///
/// Split per board (not just panel resolution) so every board names its exact physical confirm
/// button (`T3-S3` `BOOT` vs look-alike `RST`, `XIAO S3` expansion `D1`, `Station G2` `USER`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplayFamily {
    /// LilyGO `T-Dongle S3` (`ST7735S` `160×80` IPS, `GPIO0` user button).
    St7735TDongle160x80,
    /// LilyGO `TLora T3-S3` (`SSD1306` `128×64` Mono OLED, `BOOT` button on `GPIO0` beside `RST`).
    OledT3S3_128x64,
    /// Seeed `XIAO ESP32-S3` + Expansion Board (`SSD1306` `128×64` OLED, `D1` user button).
    OledXiaoS3_128x64,
    /// B&Q `Station G2` (`SH1107` `128×64` Mono OLED, `USER` button).
    OledStationG2_128x64,
    /// `T-Echo` (`200×200`) `SSD1681` E-Paper (bottom side user button; top side is Reset).
    EpaperTEcho200x200,
    /// `T-Echo Lite` (`192×176`) `SSD1681` E-Paper (bottom side user button; top side is Reset).
    EpaperTEchoLite192x176,
    /// `Heltec Wireless Paper` (`250×122`) E-Paper (`PRG` `5–10 s` fault wipe; local pairing
    /// confirm disabled on `GPIO0` per `MUST 2` CP2102 DTR protection).
    EpaperHeltec250x122,
    /// `T5-S3 Pro` (`960×540`, `480×270` logical) `ED047TC1` E-Paper (`BOOT` button).
    EpaperT5S3Pro480x270,
    /// LilyGO `T-Deck` (`ST7789V` `320×240` Color TFT, trackball center click `BALL`).
    TftTDeck320x240,
    /// LilyGO `T-Display-P4` (`RM69A10` `568×1232` AMOLED, touchscreen `>=400 ms` hold on
    /// `PAIR+`/`OK+`, tap `REJ`; continuous `5 s` touch anywhere on screen wipes in fault mode).
    AmoledP4_568x1232,
}

/// Native panel geometry, `glyph_5x7` scale plan, and refresh class for a [`DisplayFamily`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PanelGeometry {
    pub width_px: u16,
    pub height_px: u16,
    /// Horizontal advance per `1×` character in pixels (`5 px` glyph + `1 px` gap = `6 px`).
    pub glyph_advance_px: u16,
    /// Vertical height per `1×` character in pixels (`7 px`).
    pub glyph_height_px: u16,
    /// Integer scale used for the 6-digit SAS (`"002 594"`).
    pub sas_scale: u8,
    /// Integer scale used for the 16-hex grouped KEY (`XXXX-XXXX-XXXX-XXXX`).
    pub key_scale: u8,
    /// Whether the panel has horizontal width for the `"KEY:"` prefix before `XXXX-XXXX-XXXX-XXXX`.
    pub key_includes_prefix: bool,
    /// Integer scale used for modal header/title/detail lines.
    pub text_scale: u8,
    /// Integer scale used for modal control-hint footers.
    pub footer_scale: u8,
    /// True for e-paper panels (use coarse upper-bound milestone buckets, never 1 s countdown ticks).
    pub is_epaper: bool,
}

impl DisplayFamily {
    /// Complete list of all 10 concrete display-equipped boards.
    pub const ALL: [Self; 10] = [
        Self::St7735TDongle160x80,
        Self::OledT3S3_128x64,
        Self::OledXiaoS3_128x64,
        Self::OledStationG2_128x64,
        Self::EpaperTEcho200x200,
        Self::EpaperTEchoLite192x176,
        Self::EpaperHeltec250x122,
        Self::EpaperT5S3Pro480x270,
        Self::TftTDeck320x240,
        Self::AmoledP4_568x1232,
    ];

    /// Resolve a board's `DisplayState::board` label (case-insensitive substring match) to its
    /// exact [`DisplayFamily`] so shared drivers (such as `128×64` OLED) render the board's own
    /// physical button name automatically.
    #[must_use]
    pub fn from_board_name(board: &str) -> Option<Self> {
        let b = board.as_bytes();
        if contains_ci(b, b"t-dongle") || contains_ci(b, b"tdongle") {
            Some(Self::St7735TDongle160x80)
        } else if contains_ci(b, b"t3-s3") || contains_ci(b, b"t3s3") {
            Some(Self::OledT3S3_128x64)
        } else if contains_ci(b, b"xiao") {
            Some(Self::OledXiaoS3_128x64)
        } else if contains_ci(b, b"station") {
            Some(Self::OledStationG2_128x64)
        } else if contains_ci(b, b"t-echo-l")
            || contains_ci(b, b"techo-lite")
            || contains_ci(b, b"echo lite")
        {
            Some(Self::EpaperTEchoLite192x176)
        } else if contains_ci(b, b"t-echo") || contains_ci(b, b"techo") {
            Some(Self::EpaperTEcho200x200)
        } else if contains_ci(b, b"paper") || contains_ci(b, b"heltec") {
            Some(Self::EpaperHeltec250x122)
        } else if contains_ci(b, b"t5-s3") || contains_ci(b, b"t5s3") {
            Some(Self::EpaperT5S3Pro480x270)
        } else if contains_ci(b, b"t-deck") || contains_ci(b, b"tdeck") {
            Some(Self::TftTDeck320x240)
        } else if contains_ci(b, b"p4") {
            Some(Self::AmoledP4_568x1232)
        } else {
            None
        }
    }

    /// Native geometry and scale contract for this board (`A5`).
    #[must_use]
    pub const fn geometry(self) -> PanelGeometry {
        match self {
            Self::St7735TDongle160x80 => PanelGeometry {
                width_px: 160,
                height_px: 80,
                glyph_advance_px: 6,
                glyph_height_px: 7,
                sas_scale: 3,
                key_scale: 1,
                key_includes_prefix: true,
                text_scale: 1,
                footer_scale: 1,
                is_epaper: false,
            },
            Self::OledT3S3_128x64 | Self::OledXiaoS3_128x64 | Self::OledStationG2_128x64 => {
                PanelGeometry {
                    width_px: 128,
                    height_px: 64,
                    glyph_advance_px: 6,
                    glyph_height_px: 7,
                    sas_scale: 2,
                    key_scale: 1,
                    key_includes_prefix: false,
                    text_scale: 1,
                    footer_scale: 1,
                    is_epaper: false,
                }
            }
            Self::EpaperTEcho200x200 => PanelGeometry {
                width_px: 200,
                height_px: 200,
                glyph_advance_px: 6,
                glyph_height_px: 7,
                sas_scale: 3,
                key_scale: 1,
                key_includes_prefix: true,
                text_scale: 1,
                footer_scale: 1,
                is_epaper: true,
            },
            Self::EpaperTEchoLite192x176 => PanelGeometry {
                width_px: 192,
                height_px: 176,
                glyph_advance_px: 6,
                glyph_height_px: 7,
                sas_scale: 3,
                key_scale: 1,
                key_includes_prefix: true,
                text_scale: 1,
                footer_scale: 1,
                is_epaper: true,
            },
            Self::EpaperHeltec250x122 => PanelGeometry {
                width_px: 250,
                height_px: 122,
                glyph_advance_px: 6,
                glyph_height_px: 7,
                sas_scale: 3,
                key_scale: 1,
                key_includes_prefix: true,
                text_scale: 1,
                footer_scale: 1,
                is_epaper: true,
            },
            Self::EpaperT5S3Pro480x270 => PanelGeometry {
                width_px: 480,
                height_px: 270,
                glyph_advance_px: 6,
                glyph_height_px: 7,
                sas_scale: 4,
                key_scale: 2,
                key_includes_prefix: true,
                text_scale: 2,
                footer_scale: 2,
                is_epaper: true,
            },
            Self::TftTDeck320x240 => PanelGeometry {
                width_px: 320,
                height_px: 240,
                glyph_advance_px: 6,
                glyph_height_px: 7,
                sas_scale: 4,
                key_scale: 2,
                key_includes_prefix: false,
                text_scale: 2,
                footer_scale: 2,
                is_epaper: false,
            },
            Self::AmoledP4_568x1232 => PanelGeometry {
                width_px: 568,
                height_px: 1232,
                glyph_advance_px: 6,
                glyph_height_px: 7,
                sas_scale: 6,
                key_scale: 3,
                key_includes_prefix: true,
                text_scale: 3,
                footer_scale: 2,
                is_epaper: false,
            },
        }
    }

    /// Exact board-specific physical control hint during SAS pairing, verified against each
    /// board's `main.rs` handler (`>= 400 ms` hold approves, short tap rejects, `A4`, `M6`).
    #[must_use]
    pub const fn pairing_hint(self) -> &'static str {
        match self {
            Self::St7735TDongle160x80 => "HOLD BTN 1S=OK | TAP=NO",
            Self::OledT3S3_128x64 => "HOLD BOOT 1S  TAP=NO",
            Self::OledXiaoS3_128x64 => "HOLD D1 1S=OK  TAP=NO",
            Self::OledStationG2_128x64 => "HOLD USER 1S  TAP=NO",
            Self::EpaperTEcho200x200 | Self::EpaperTEchoLite192x176 => {
                "HOLD BOTTOM BTN 1S=OK | TAP=NO"
            }
            Self::EpaperHeltec250x122 => "LOCAL CONFIRM DISABLED",
            Self::EpaperT5S3Pro480x270 => "HOLD BOOT 1S=OK | TAP=NO",
            Self::TftTDeck320x240 => "HOLD BALL 1S=OK | TAP=NO",
            Self::AmoledP4_568x1232 => "HOLD PAIR+ 1S | TAP REJ",
        }
    }

    /// Exact board-specific physical control hint during non-SAS action confirmation, verified
    /// against each board's `main.rs` handler (`>= 400 ms` hold confirms, short tap rejects,
    /// `A4`, `M6`).
    #[must_use]
    pub const fn confirm_hint(self) -> &'static str {
        match self {
            Self::St7735TDongle160x80 => "HOLD BTN 1S=OK | TAP=NO",
            Self::OledT3S3_128x64 => "HOLD BOOT 1S  TAP=NO",
            Self::OledXiaoS3_128x64 => "HOLD D1 1S=OK  TAP=NO",
            Self::OledStationG2_128x64 => "HOLD USER 1S  TAP=NO",
            Self::EpaperTEcho200x200 | Self::EpaperTEchoLite192x176 => {
                "HOLD BOTTOM BTN 1S=OK | TAP=NO"
            }
            Self::EpaperHeltec250x122 => "LOCAL CONFIRM DISABLED",
            Self::EpaperT5S3Pro480x270 => "HOLD BOOT 1S=OK | TAP=NO",
            Self::TftTDeck320x240 => "HOLD BALL 1S=OK | TAP=NO",
            Self::AmoledP4_568x1232 => "HOLD OK+ 1S | TAP REJ",
        }
    }

    /// Exact instruction hint during `ENROLL OPEN` modal (`A4`).
    #[must_use]
    pub const fn enroll_hint(self) -> &'static str {
        match self {
            Self::St7735TDongle160x80 => "TAP BTN TO CANCEL",
            Self::OledT3S3_128x64 => "TAP BOOT TO CANCEL",
            Self::OledXiaoS3_128x64 => "TAP D1 TO CANCEL",
            Self::OledStationG2_128x64 => "TAP USER TO CANCEL",
            Self::EpaperTEcho200x200 | Self::EpaperTEchoLite192x176 => "TAP BOTTOM BTN=CANCEL",
            Self::EpaperT5S3Pro480x270 => "TAP BOOT TO CANCEL",
            Self::TftTDeck320x240 => "TAP BALL TO CANCEL",
            Self::AmoledP4_568x1232 => "TAP REJ TO CANCEL",
            Self::EpaperHeltec250x122 => "WAITING FOR COMPANION...",
        }
    }

    /// Exact board-specific physical fault-wipe gesture, verified against each board's `main.rs`
    /// (`esp32p4/src/main.rs:820` continuous 5 s screen touch, `esp32s3/src/main.rs:2585` Heltec
    /// Paper `5–10 s` `PRG` hold, `5 s` board-specific button/trackball hold on all others, `A4`).
    #[must_use]
    pub const fn fault_hint(self) -> &'static str {
        match self {
            Self::St7735TDongle160x80 => "HOLD BTN 5S TO WIPE",
            Self::OledT3S3_128x64 => "HOLD BOOT 5S TO WIPE",
            Self::OledXiaoS3_128x64 => "HOLD D1 5S TO WIPE",
            Self::OledStationG2_128x64 => "HOLD USER 5S TO WIPE",
            Self::EpaperTEcho200x200 | Self::EpaperTEchoLite192x176 => "HOLD BOTTOM BTN 5S TO WIPE",
            Self::EpaperHeltec250x122 => "HOLD PRG 5-10S TO WIPE",
            Self::EpaperT5S3Pro480x270 => "HOLD BOOT 5S TO WIPE",
            Self::TftTDeck320x240 => "HOLD BALL 5S TO WIPE",
            Self::AmoledP4_568x1232 => "HOLD SCREEN 5S TO WIPE",
        }
    }

    /// Positional indicator pointing toward the board's confirm control (Helm ruling: show WHICH
    /// button in the board's own geometry on look-alike-button hardware such as `T-Echo` and
    /// `T-Echo Lite`).
    #[must_use]
    pub const fn control_pointer(self) -> ControlPointer {
        match self {
            Self::EpaperTEcho200x200 => ControlPointer::LowerSideEdge,
            Self::EpaperTEchoLite192x176 => ControlPointer::BottomLeftEdge,
            Self::TftTDeck320x240 => ControlPointer::BottomTrackball,
            Self::AmoledP4_568x1232 => ControlPointer::BottomTouchBar,
            Self::St7735TDongle160x80
            | Self::OledT3S3_128x64
            | Self::OledXiaoS3_128x64
            | Self::OledStationG2_128x64
            | Self::EpaperHeltec250x122
            | Self::EpaperT5S3Pro480x270 => ControlPointer::None,
        }
    }
}

/// One single rendered text line inside a [`ModalRenderPlan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModalLine {
    buf: [u8; MODAL_LINE_MAX_LEN],
    len: u8,
    pub scale: u8,
}

impl ModalLine {
    /// Empty line (renders nothing).
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            buf: [b' '; MODAL_LINE_MAX_LEN],
            len: 0,
            scale: 1,
        }
    }

    /// Construct a line from ASCII text and scale (truncating safely only at `MODAL_LINE_MAX_LEN`).
    #[must_use]
    pub fn from_str(text: &str, scale: u8) -> Self {
        let mut buf = [b' '; MODAL_LINE_MAX_LEN];
        let mut len = 0usize;
        push_str_32(&mut buf, &mut len, text);
        Self {
            buf,
            len: len as u8,
            scale,
        }
    }

    /// Valid ASCII text of this line.
    #[must_use]
    pub fn as_str(&self) -> &str {
        let slice = self.buf.get(..usize::from(self.len)).unwrap_or(&[]);
        core::str::from_utf8(slice).unwrap_or("")
    }

    /// Character count (`0..=MODAL_LINE_MAX_LEN`).
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// True if the line has zero characters.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Rendered pixel width for the given [`PanelGeometry`].
    #[must_use]
    pub const fn pixel_width(&self, geom: PanelGeometry) -> u16 {
        (self.len as u16)
            .saturating_mul(geom.glyph_advance_px)
            .saturating_mul(self.scale as u16)
    }

    /// Rendered glyph pixel height for the given [`PanelGeometry`].
    #[must_use]
    pub const fn pixel_height(&self, geom: PanelGeometry) -> u16 {
        if self.len == 0 {
            0
        } else {
            geom.glyph_height_px.saturating_mul(self.scale as u16)
        }
    }
}

/// Complete, pure, state-derived text & scale layout for rendering a [`UiModal`] on a
/// specific [`DisplayFamily`] (`A1`, `A4`, `A5`, `A8`).
///
/// Drivers render directly from this plan — never from `headline`, `last_msg`, or `ui_page` —
/// guaranteeing that all 6 display families share exact titles, full 64-bit grouped keys, time
/// buckets, board-accurate control hints, and zero-overflow width budgets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModalRenderPlan {
    pub severity: ModalSeverity,
    pub control_pointer: ControlPointer,
    pub header: ModalLine,
    pub primary: ModalLine,
    pub secondary: ModalLine,
    pub footer: ModalLine,
}

impl ModalRenderPlan {
    /// Compute the deterministic full-screen modal render plan for `(modal, family)`.
    /// Returns `None` for [`UiModal::Dashboard`].
    #[must_use]
    pub fn for_family(modal: &UiModal, family: DisplayFamily) -> Option<Self> {
        let geom = family.geometry();
        let control_pointer = family.control_pointer();
        match modal {
            UiModal::Dashboard => None,
            UiModal::EnrollOpen { bucket, .. } => {
                let mut hdr_buf = [b' '; MODAL_LINE_MAX_LEN];
                let mut hdr_len = 0usize;
                push_str_32(&mut hdr_buf, &mut hdr_len, "ENROLL OPEN ");
                push_str_32(&mut hdr_buf, &mut hdr_len, bucket.label());
                let header = ModalLine {
                    buf: hdr_buf,
                    len: hdr_len as u8,
                    scale: geom.text_scale,
                };
                let primary = ModalLine::from_str("CONNECT CLI NOW", geom.text_scale);
                let secondary = ModalLine::from_str(bucket.label(), geom.text_scale);
                let footer = ModalLine::from_str(family.enroll_hint(), geom.footer_scale);
                Some(Self {
                    severity: ModalSeverity::Info,
                    control_pointer: ControlPointer::None,
                    header,
                    primary,
                    secondary,
                    footer,
                })
            }
            UiModal::PairingSasKey {
                sas,
                companion_fp_hex,
                bucket,
                ..
            } => {
                let mut hdr_buf = [b' '; MODAL_LINE_MAX_LEN];
                let mut hdr_len = 0usize;
                push_str_32(&mut hdr_buf, &mut hdr_len, "PAIR? KEY ");
                push_str_32(&mut hdr_buf, &mut hdr_len, bucket.label());
                let header = ModalLine {
                    buf: hdr_buf,
                    len: hdr_len as u8,
                    scale: geom.text_scale,
                };

                let sas_bytes = format_sas_3x3(*sas);
                let sas_str = core::str::from_utf8(&sas_bytes).unwrap_or("000 000");
                let primary = ModalLine::from_str(sas_str, geom.sas_scale);

                let grouped = format_key_4x4x4x4(companion_fp_hex);
                let grouped_str = core::str::from_utf8(&grouped).unwrap_or("");
                let mut key_buf = [b' '; MODAL_LINE_MAX_LEN];
                let mut key_len = 0usize;
                if geom.key_includes_prefix {
                    push_str_32(&mut key_buf, &mut key_len, "KEY:");
                }
                push_str_32(&mut key_buf, &mut key_len, grouped_str);
                let secondary = ModalLine {
                    buf: key_buf,
                    len: key_len as u8,
                    scale: geom.key_scale,
                };

                let footer = ModalLine::from_str(family.pairing_hint(), geom.footer_scale);
                Some(Self {
                    severity: ModalSeverity::Caution,
                    control_pointer,
                    header,
                    primary,
                    secondary,
                    footer,
                })
            }
            UiModal::ActionConfirm {
                confirm, bucket, ..
            } => {
                let header = ModalLine::from_str(confirm.title(), geom.text_scale);
                let primary = ModalLine::from_str(confirm.detail_str(), geom.text_scale);
                let mut win_buf = [b' '; MODAL_LINE_MAX_LEN];
                let mut win_len = 0usize;
                push_str_32(&mut win_buf, &mut win_len, "WINDOW ");
                push_str_32(&mut win_buf, &mut win_len, bucket.label());
                let secondary = ModalLine {
                    buf: win_buf,
                    len: win_len as u8,
                    scale: geom.text_scale,
                };
                let footer = ModalLine::from_str(family.confirm_hint(), geom.footer_scale);
                Some(Self {
                    severity: confirm.severity(),
                    control_pointer,
                    header,
                    primary,
                    secondary,
                    footer,
                })
            }
            UiModal::FaultWipe { reason } => {
                if *reason == "WIPE INCOMPLETE" {
                    return Some(Self {
                        severity: ModalSeverity::Danger,
                        control_pointer,
                        header: ModalLine::from_str("!WIPE INCOMPLETE", geom.text_scale),
                        primary: ModalLine::from_str("Erase didnt finish", geom.text_scale),
                        secondary: ModalLine::from_str("Safe: finishes wipe", geom.text_scale),
                        footer: ModalLine::from_str(family.fault_hint(), geom.footer_scale),
                    });
                }
                if *reason == "FLASH HW FAULT" {
                    return Some(Self {
                        severity: ModalSeverity::Danger,
                        control_pointer: ControlPointer::None,
                        header: ModalLine::from_str("!FLASH HW FAULT", geom.text_scale),
                        primary: ModalLine::from_str("Erase failed again", geom.text_scale),
                        secondary: ModalLine::from_str("If persists: support", geom.text_scale),
                        footer: ModalLine::from_str("REFLASH OR SUPPORT", geom.footer_scale),
                    });
                }
                if *reason == "WIPING FLASH" {
                    return Some(Self {
                        severity: ModalSeverity::Caution,
                        control_pointer: ControlPointer::None,
                        header: ModalLine::from_str("FACTORY RESET", geom.text_scale),
                        primary: ModalLine::from_str("WIPING FLASH...", geom.text_scale),
                        secondary: ModalLine::from_str("DO NOT UNPLUG", geom.text_scale),
                        footer: ModalLine::from_str("PLEASE WAIT...", geom.footer_scale),
                    });
                }
                if *reason == "FACTORY RESET" {
                    return Some(Self {
                        severity: ModalSeverity::Info,
                        control_pointer: ControlPointer::None,
                        header: ModalLine::from_str("FACTORY RESET", geom.text_scale),
                        primary: ModalLine::from_str("DONE", geom.text_scale),
                        secondary: ModalLine::from_str("REBOOTING...", geom.text_scale),
                        footer: ModalLine::from_str("STARTING FRESH", geom.footer_scale),
                    });
                }
                let header = ModalLine::from_str("!STORAGE FAULT", geom.text_scale);
                let max_chars = usize::from(
                    geom.width_px
                        / geom
                            .glyph_advance_px
                            .saturating_mul(u16::from(geom.text_scale))
                            .max(1),
                );
                let mut r_buf = [b' '; MODAL_LINE_MAX_LEN];
                let mut r_len = 0usize;
                for &b in reason.as_bytes() {
                    if r_len >= MODAL_LINE_MAX_LEN || r_len >= max_chars {
                        break;
                    }
                    if let Some(slot) = r_buf.get_mut(r_len) {
                        *slot = b;
                    }
                    r_len += 1;
                }
                let primary = ModalLine {
                    buf: r_buf,
                    len: r_len as u8,
                    scale: geom.text_scale,
                };
                let footer = ModalLine::from_str(family.fault_hint(), geom.footer_scale);
                Some(Self {
                    severity: ModalSeverity::Danger,
                    control_pointer,
                    header,
                    primary,
                    secondary: ModalLine::empty(),
                    footer,
                })
            }
        }
    }

    /// Total stacked glyph height in pixels across all non-empty lines.
    #[must_use]
    pub const fn total_glyph_height_px(&self, geom: PanelGeometry) -> u16 {
        self.header
            .pixel_height(geom)
            .saturating_add(self.primary.pixel_height(geom))
            .saturating_add(self.secondary.pixel_height(geom))
            .saturating_add(self.footer.pixel_height(geom))
    }
}

fn contains_ci(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > hay.len() {
        return false;
    }
    hay.windows(needle.len()).any(|w| {
        w.iter()
            .zip(needle.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    })
}

fn fnv1a_step(mut h: u32, bytes: &[u8]) -> u32 {
    for &b in bytes {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

fn push_bytes(buf: &mut [u8; CONFIRM_TEXT_MAX_LEN], len: &mut usize, bytes: &[u8]) {
    for &b in bytes {
        if *len >= CONFIRM_TEXT_MAX_LEN {
            break;
        }
        if let Some(slot) = buf.get_mut(*len) {
            *slot = b;
        }
        *len += 1;
    }
}

fn push_str(buf: &mut [u8; CONFIRM_TEXT_MAX_LEN], len: &mut usize, s: &str) {
    push_bytes(buf, len, s.as_bytes());
}

fn push_str_32(buf: &mut [u8; MODAL_LINE_MAX_LEN], len: &mut usize, s: &str) {
    for &b in s.as_bytes() {
        if *len >= MODAL_LINE_MAX_LEN {
            break;
        }
        if let Some(slot) = buf.get_mut(*len) {
            *slot = b;
        }
        *len += 1;
    }
}

/// Exclusive touch zones live on the `568×1232` `T-Display-P4` AMOLED while ANY focus modal is
/// active (`R-2` / `A4` / `H1`). Every hidden dashboard control (top BLE pill, 5-tab bar,
/// virtual keyboard, page cards, theme/brightness pills, enroll/lock tiles) is strictly inert.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum P4ModalTouchZone {
    /// Bottom-left `REJ` button (`x = 20..=152, y = 1084..=1216`).
    Reject,
    /// Bottom-second `PAIR+` / `OK+` confirm button (`x = 154..=284, y = 1084..=1216`),
    /// always active regardless of underlying `ui_page` or keyboard state.
    Confirm,
}

/// Map a `(x, y)` touch coordinate on the `568×1232` `T-Display-P4` screen while a focus modal
/// is covering the display (`R-2`). Returns `None` for every hidden dashboard zone on every page.
#[must_use]
pub const fn p4_modal_touch_zone(x: usize, y: usize) -> Option<P4ModalTouchZone> {
    if y < 1084 || y > 1216 {
        return None;
    }
    if x >= 20 && x <= 152 {
        Some(P4ModalTouchZone::Reject)
    } else if x >= 154 && x <= 284 {
        Some(P4ModalTouchZone::Confirm)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DisplaySink, DisplayState, NoopDisplay};

    // Purely synthetic test fixtures — zero real bench or hardware device identifiers.
    const SYNTH_FP_HEX: [u8; 16] = *b"0123456789abcdef";
    const SYNTH_FP_BYTES: [u8; 8] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
    const SYNTH_KEY8: [u8; 8] = [0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10];
    const SYNTH_KEY8_GROUPED: &str = "FEDC-BA98-7654-3210";

    /// A3 + M3: exhaustive 16-row truth table over every combination of
    /// `(has_fault, has_confirm, has_pairing, has_enroll)` verifying strict precedence:
    /// `FaultWipe > ActionConfirm > PairingSasKey > EnrollOpen > Dashboard`.
    #[test]
    fn ui_modal_a3_exhaustive_priority_truth_table_kills_m3() {
        let confirm = ConfirmModalState::companion_lock(7, false);
        for mask in 0u8..16 {
            let has_fault = (mask & 0b1000) != 0;
            let has_confirm = (mask & 0b0100) != 0;
            let has_pairing = (mask & 0b0010) != 0;
            let has_enroll = (mask & 0b0001) != 0;

            let input = UiModalInput {
                fault_reason: if has_fault {
                    Some("KENC CORRUPT")
                } else {
                    None
                },
                pending_confirm: if has_confirm { Some(confirm) } else { None },
                pending_confirm_rem_ms: if has_confirm { 45_000 } else { 0 },
                pending_pairing: has_pairing,
                pair_sas: if has_pairing { Some(2_594) } else { None },
                companion_fp_hex: SYNTH_FP_HEX,
                pending_pairing_rem_ms: if has_pairing { 60_000 } else { 0 },
                enroll_window_rem_ms: if has_enroll { 90_000 } else { 0 },
            };

            let modal = classify_ui_modal(&input);
            if has_fault {
                assert!(matches!(modal, UiModal::FaultWipe { .. }));
            } else if has_confirm {
                assert!(matches!(modal, UiModal::ActionConfirm { .. }));
            } else if has_pairing {
                assert!(matches!(modal, UiModal::PairingSasKey { .. }));
            } else if has_enroll {
                assert!(matches!(modal, UiModal::EnrollOpen { .. }));
            } else {
                assert_eq!(modal, UiModal::Dashboard);
            }
        }

        // Total-function check: pending_pairing=true with pair_sas=None falls through cleanly.
        let degenerate = UiModalInput {
            pending_pairing: true,
            pair_sas: None,
            enroll_window_rem_ms: 45_000,
            ..UiModalInput::idle(SYNTH_FP_HEX)
        };
        assert!(matches!(
            classify_ui_modal(&degenerate),
            UiModal::EnrollOpen {
                bucket: EnrollTimeBucket::Under1m,
                ..
            }
        ));
    }

    /// A4 + A5 + A6 + M6 + M8: exhaustive single-table check across all 11 confirmation kinds
    /// verifying shared `kestrel_core::companion` titles, full 64-bit (`XXXX-XXXX-XXXX-XXXX`,
    /// 19-char) key details on EVERY key-bearing confirm (killing M8), severity, and zero
    /// width/height overflow across all 10 display-equipped boards.
    #[test]
    fn ui_modal_a4_confirm_table_all_11_kinds_64bit_keys_kills_m6_m8() {
        let rows: [(ConfirmModalState, &str, &str, ModalSeverity, bool); 14] = [
            (
                ConfirmModalState::enroll_commit(1, Some(SYNTH_KEY8)),
                "ENROLL COMMIT 3/3",
                SYNTH_KEY8_GROUPED,
                ModalSeverity::Caution,
                true,
            ),
            (
                ConfirmModalState::enroll_commit(2, None),
                "ENROLL COMMIT 3/3",
                "NO ANCHOR",
                ModalSeverity::Caution,
                false,
            ),
            (
                ConfirmModalState::enroll_wipe(3),
                "CONFIRM FULL WIPE?",
                "ERASES ALL KEYS",
                ModalSeverity::Danger,
                false,
            ),
            (
                ConfirmModalState::bonded_wipe(4),
                "CONFIRM FULL WIPE?",
                "ERASES ALL KEYS",
                ModalSeverity::Danger,
                false,
            ),
            (
                ConfirmModalState::recovery_set(5, 2, SYNTH_KEY8),
                "SET RECOVERY #2",
                SYNTH_KEY8_GROUPED,
                ModalSeverity::Caution,
                true,
            ),
            (
                ConfirmModalState::recovery_clear(6),
                "CLEAR RECOVERY?",
                "REMOVES BACKUP KEY",
                ModalSeverity::Danger,
                false,
            ),
            (
                ConfirmModalState::recover_unpair(7, SYNTH_KEY8),
                "RECOVER UNPAIR?",
                SYNTH_KEY8_GROUPED,
                ModalSeverity::Danger,
                true,
            ),
            (
                ConfirmModalState::bond_add(8, SYNTH_KEY8),
                "ADD BONDED SLOT?",
                SYNTH_KEY8_GROUPED,
                ModalSeverity::Caution,
                true,
            ),
            (
                ConfirmModalState::bond_revoke(9, 2, SYNTH_KEY8),
                "REVOKE SLOT 2?",
                SYNTH_KEY8_GROUPED,
                ModalSeverity::Danger,
                true,
            ),
            (
                ConfirmModalState::session_add(10, SYNTH_KEY8),
                "ALLOW TEMP SESS?",
                SYNTH_KEY8_GROUPED,
                ModalSeverity::Caution,
                true,
            ),
            (
                ConfirmModalState::companion_lock(11, false),
                "LOCK COMPANION?",
                "WIPE-ONLY UNLOCK!",
                ModalSeverity::Danger,
                false,
            ),
            (
                ConfirmModalState::companion_lock(12, true),
                "LOCK COMPANION?",
                "LOCAL UI UNLOCK",
                ModalSeverity::Caution,
                false,
            ),
            (
                ConfirmModalState::enroll_lock_standalone(13, false),
                "LOCK STANDALONE?",
                "WIPE-ONLY UNLOCK!",
                ModalSeverity::Danger,
                false,
            ),
            (
                ConfirmModalState::enroll_lock_standalone(14, true),
                "LOCK STANDALONE?",
                "LOCAL UI UNLOCK",
                ModalSeverity::Caution,
                false,
            ),
        ];

        for kind in ConfirmModalKind::ALL {
            assert!(rows.iter().any(|(c, _, _, _, _)| c.kind == kind));
        }

        for (confirm, exp_title, exp_detail, exp_sev, is_64bit_key) in rows {
            assert_eq!(confirm.title(), exp_title);
            assert_eq!(confirm.detail_str(), exp_detail);
            assert_eq!(confirm.severity(), exp_sev);
            assert!(confirm.title().len() <= CONFIRM_TEXT_MAX_LEN);
            assert!(confirm.detail_str().len() <= CONFIRM_TEXT_MAX_LEN);
            if is_64bit_key {
                assert_eq!(confirm.detail_str().len(), 19);
                assert!(confirm.detail_str().ends_with("3210"));
            }

            let modal = UiModal::ActionConfirm {
                confirm,
                rem_ms: 45_000,
                bucket: ConfirmTimeBucket::Under90s,
            };
            for family in DisplayFamily::ALL {
                let geom = family.geometry();
                let plan = ModalRenderPlan::for_family(&modal, family);
                assert!(plan.is_some());
                if let Some(p) = plan {
                    assert_eq!(p.severity, exp_sev);
                    assert_eq!(p.header.as_str(), exp_title);
                    assert_eq!(p.primary.as_str(), exp_detail);
                    assert_eq!(p.secondary.as_str(), "WINDOW <90s");
                    assert_eq!(p.footer.as_str(), family.confirm_hint());
                    assert!(p.header.pixel_width(geom) <= geom.width_px);
                    assert!(p.primary.pixel_width(geom) <= geom.width_px);
                    assert!(p.secondary.pixel_width(geom) <= geom.width_px);
                    assert!(p.footer.pixel_width(geom) <= geom.width_px);
                    assert!(p.total_glyph_height_px(geom) <= geom.height_px);
                }
            }
        }
    }

    /// A5 + A6 + M4: verify full 16-hex grouped KEY (`XXXX-XXXX-XXXX-XXXX`) and 6-digit SAS
    /// appear together on EVERY display-equipped board without truncation or width/height overflow.
    #[test]
    fn ui_modal_a5_a6_pairing_sas_and_full_key_fit_all_families_kills_m4() {
        let grouped = format_key_4x4x4x4(&SYNTH_FP_HEX);
        assert_eq!(&grouped, b"0123-4567-89AB-CDEF");
        assert_eq!(format_key_bytes_4x4x4x4(&SYNTH_FP_BYTES), grouped);
        assert_eq!(&format_sas_3x3(2_594), b"002 594");
        assert_eq!(&format_sas_3x3(999_999), b"999 999");

        let grouped_str = core::str::from_utf8(&grouped).unwrap_or("");
        assert_eq!(grouped_str.len(), 19);
        assert!(grouped_str.ends_with("CDEF"));

        let modal = UiModal::PairingSasKey {
            sas: 2_594,
            companion_fp_hex: SYNTH_FP_HEX,
            rem_ms: 45_000,
            bucket: ConfirmTimeBucket::Under90s,
        };

        for family in DisplayFamily::ALL {
            let geom = family.geometry();
            let plan = ModalRenderPlan::for_family(&modal, family);
            assert!(plan.is_some());
            if let Some(p) = plan {
                assert_eq!(p.severity, ModalSeverity::Caution);
                assert_eq!(p.primary.as_str(), "002 594");
                assert!(p.secondary.as_str().contains("0123-4567-89AB-CDEF"));
                assert_eq!(p.footer.as_str(), family.pairing_hint());
                assert!(p.header.pixel_width(geom) <= geom.width_px);
                assert!(p.primary.pixel_width(geom) <= geom.width_px);
                assert!(p.secondary.pixel_width(geom) <= geom.width_px);
                assert!(p.footer.pixel_width(geom) <= geom.width_px);
                assert!(p.total_glyph_height_px(geom) <= geom.height_px);
            }
        }
    }

    /// A5: EnrollOpen and FaultWipe modals fit within every board's pixel width & height.
    #[test]
    fn ui_modal_a5_enroll_and_fault_fit_all_families() {
        let enroll = UiModal::EnrollOpen {
            rem_ms: 95_000,
            bucket: EnrollTimeBucket::Under2m,
        };
        let fault = UiModal::FaultWipe {
            reason: "KENC STORAGE CORRUPT",
        };
        let wipe_incomplete = UiModal::FaultWipe {
            reason: "WIPE INCOMPLETE",
        };
        let flash_hw_fault = UiModal::FaultWipe {
            reason: "FLASH HW FAULT",
        };
        for modal in [enroll, fault, wipe_incomplete, flash_hw_fault] {
            for family in DisplayFamily::ALL {
                let geom = family.geometry();
                let plan = ModalRenderPlan::for_family(&modal, family);
                assert!(plan.is_some());
                if let Some(p) = plan {
                    assert!(p.header.pixel_width(geom) <= geom.width_px);
                    assert!(p.primary.pixel_width(geom) <= geom.width_px);
                    assert!(p.secondary.pixel_width(geom) <= geom.width_px);
                    assert!(p.footer.pixel_width(geom) <= geom.width_px);
                    assert!(p.total_glyph_height_px(geom) <= geom.height_px);
                }
            }
        }
    }

    /// A7 + M5 + M9: drawn-sequence visibility gate rejects stale/undrawn sequences, and an
    /// unoverridden `DisplaySink` fails closed (`Some(None)`) while `NoopDisplay` opts into `None`.
    #[test]
    fn ui_modal_a7_drawn_sequence_gate_and_fail_closed_default_kills_m5_m9() {
        assert!(!confirm_visible_matches(0, None));
        assert!(!confirm_visible_matches(0, Some(Some(0))));
        assert!(confirm_visible_matches(5, None));
        assert!(!confirm_visible_matches(5, Some(None)));
        assert!(!confirm_visible_matches(5, Some(Some(4))));
        assert!(!confirm_visible_matches(5, Some(Some(6))));
        assert!(confirm_visible_matches(5, Some(Some(5))));

        struct UnoverriddenDisplay;
        impl DisplaySink for UnoverriddenDisplay {
            fn render(&mut self, _state: &DisplayState) -> bool {
                true
            }
        }
        let mut unoverridden = UnoverriddenDisplay;
        assert_eq!(unoverridden.visible_confirm_seq(), Some(None));
        assert!(!confirm_visible_matches(
            5,
            unoverridden.visible_confirm_seq()
        ));

        let mut headless = NoopDisplay;
        assert_eq!(headless.visible_confirm_seq(), None);
        assert!(confirm_visible_matches(5, headless.visible_confirm_seq()));
    }

    /// A8 + M7: exact bucket boundaries at 60_000, 30_000, and 0 ms remaining, plus e-paper
    /// hash invariance within a bucket and forced refresh on every transition and close.
    #[test]
    fn ui_modal_a8_epaper_timer_buckets_and_hash_transitions_kill_m7() {
        assert_eq!(enroll_epaper_bucket(120_000), EnrollTimeBucket::Under2m);
        assert_eq!(enroll_epaper_bucket(60_001), EnrollTimeBucket::Under2m);
        assert_eq!(enroll_epaper_bucket(60_000), EnrollTimeBucket::Under1m);
        assert_eq!(enroll_epaper_bucket(30_001), EnrollTimeBucket::Under1m);
        assert_eq!(enroll_epaper_bucket(30_000), EnrollTimeBucket::Under30s);
        assert_eq!(enroll_epaper_bucket(1), EnrollTimeBucket::Under30s);
        assert_eq!(enroll_epaper_bucket(0), EnrollTimeBucket::Closed);

        assert_eq!(EnrollTimeBucket::Under2m.label(), "<2m");
        assert_eq!(EnrollTimeBucket::Under1m.label(), "<1m");
        assert_eq!(EnrollTimeBucket::Under30s.label(), "<30s");
        assert_eq!(EnrollTimeBucket::Closed.label(), "CLOSED");

        assert_eq!(confirm_epaper_bucket(90_000), ConfirmTimeBucket::Under90s);
        assert_eq!(confirm_epaper_bucket(30_001), ConfirmTimeBucket::Under90s);
        assert_eq!(confirm_epaper_bucket(30_000), ConfirmTimeBucket::Under30s);
        assert_eq!(confirm_epaper_bucket(1), ConfirmTimeBucket::Under30s);
        assert_eq!(confirm_epaper_bucket(0), ConfirmTimeBucket::Cleared);

        assert_eq!(ConfirmTimeBucket::Under90s.label(), "<90s");
        assert_eq!(ConfirmTimeBucket::Under30s.label(), "<30s");
        assert_eq!(ConfirmTimeBucket::Cleared.label(), "EXPIRED");

        assert_eq!(enroll_remaining_ms(10_000, 130_000), 120_000);
        assert_eq!(enroll_remaining_ms(130_000, 130_000), 0);
        assert_eq!(enroll_remaining_ms(10_000, 0), 0);
        assert_eq!(confirm_remaining_ms(40_000, 10_000, 90_000), 60_000);
        assert_eq!(confirm_remaining_ms(100_000, 10_000, 90_000), 0);
        assert_eq!(confirm_remaining_ms(40_000, 0, 90_000), 0);

        let m_2m_a = classify_ui_modal(&UiModalInput {
            enroll_window_rem_ms: 119_000,
            ..UiModalInput::idle(SYNTH_FP_HEX)
        });
        let m_2m_b = classify_ui_modal(&UiModalInput {
            enroll_window_rem_ms: 60_001,
            ..UiModalInput::idle(SYNTH_FP_HEX)
        });
        let m_1m = classify_ui_modal(&UiModalInput {
            enroll_window_rem_ms: 60_000,
            ..UiModalInput::idle(SYNTH_FP_HEX)
        });
        let m_30s = classify_ui_modal(&UiModalInput {
            enroll_window_rem_ms: 30_000,
            ..UiModalInput::idle(SYNTH_FP_HEX)
        });
        let m_closed = classify_ui_modal(&UiModalInput::idle(SYNTH_FP_HEX));

        assert_eq!(
            m_2m_a.epaper_hash_fingerprint(),
            m_2m_b.epaper_hash_fingerprint()
        );
        assert_ne!(
            m_2m_b.epaper_hash_fingerprint(),
            m_1m.epaper_hash_fingerprint()
        );
        assert_ne!(
            m_1m.epaper_hash_fingerprint(),
            m_30s.epaper_hash_fingerprint()
        );
        assert_ne!(
            m_30s.epaper_hash_fingerprint(),
            m_closed.epaper_hash_fingerprint()
        );
    }

    /// H3: headless RGB LED vocabulary maps every modal distinctly and produces expected cadence.
    #[test]
    fn ui_modal_h3_headless_led_table() {
        assert_eq!(UiModal::Dashboard.led_pattern(), ModalLedPattern::Normal);
        assert_eq!(ModalLedPattern::Normal.sample_rgb(0), None);

        let enroll = UiModal::EnrollOpen {
            rem_ms: 90_000,
            bucket: EnrollTimeBucket::Under2m,
        };
        assert_eq!(enroll.led_pattern(), ModalLedPattern::EnrollOpenBlueBreathe);
        assert!(enroll.led_pattern().sample_rgb(500).is_some());

        let pair = UiModal::PairingSasKey {
            sas: 2_594,
            companion_fp_hex: SYNTH_FP_HEX,
            rem_ms: 60_000,
            bucket: ConfirmTimeBucket::Under90s,
        };
        assert_eq!(pair.led_pattern(), ModalLedPattern::PairingAmberBreathe);

        let confirm_caution = UiModal::ActionConfirm {
            confirm: ConfirmModalState::enroll_commit(1, Some(SYNTH_KEY8)),
            rem_ms: 60_000,
            bucket: ConfirmTimeBucket::Under90s,
        };
        assert_eq!(
            confirm_caution.led_pattern(),
            ModalLedPattern::ConfirmAmberDoubleBlink
        );
        assert_eq!(
            ModalLedPattern::ConfirmAmberDoubleBlink.sample_rgb(50),
            Some((240, 120, 0))
        );
        assert_eq!(
            ModalLedPattern::ConfirmAmberDoubleBlink.sample_rgb(200),
            Some((0, 0, 0))
        );
        assert_eq!(
            ModalLedPattern::ConfirmAmberDoubleBlink.sample_rgb(350),
            Some((240, 120, 0))
        );
        assert_eq!(
            ModalLedPattern::ConfirmAmberDoubleBlink.sample_rgb(600),
            Some((0, 0, 0))
        );

        let confirm_danger = UiModal::ActionConfirm {
            confirm: ConfirmModalState::companion_lock(2, false),
            rem_ms: 60_000,
            bucket: ConfirmTimeBucket::Under90s,
        };
        assert_eq!(
            confirm_danger.led_pattern(),
            ModalLedPattern::ConfirmDangerRedDoubleBlink
        );

        let fault = UiModal::FaultWipe { reason: "FAULT" };
        assert_eq!(fault.led_pattern(), ModalLedPattern::FaultRedFastBlink);
        assert_eq!(
            ModalLedPattern::FaultRedFastBlink.sample_rgb(100),
            Some((255, 0, 0))
        );
        assert_eq!(
            ModalLedPattern::FaultRedFastBlink.sample_rgb(300),
            Some((0, 0, 0))
        );
    }

    /// A4 + M6 + Helm rig-note ruling: exhaustive 10-board row-by-row table verifying EVERY
    /// display-equipped board's exact `main.rs`-aligned pairing, confirm, enroll, fault,
    /// positional pointer, and `from_board_name` resolution.
    #[test]
    fn ui_modal_per_board_gesture_and_pointer_table() {
        let rows: [(DisplayFamily, &str, &str, &str, &str, &str, ControlPointer); 10] = [
            (
                DisplayFamily::St7735TDongle160x80,
                "t-dongle-s3",
                "HOLD BTN 1S=OK | TAP=NO",
                "HOLD BTN 1S=OK | TAP=NO",
                "TAP BTN TO CANCEL",
                "HOLD BTN 5S TO WIPE",
                ControlPointer::None,
            ),
            (
                DisplayFamily::OledT3S3_128x64,
                "t3-s3",
                "HOLD BOOT 1S  TAP=NO",
                "HOLD BOOT 1S  TAP=NO",
                "TAP BOOT TO CANCEL",
                "HOLD BOOT 5S TO WIPE",
                ControlPointer::None,
            ),
            (
                DisplayFamily::OledXiaoS3_128x64,
                "xiao-s3",
                "HOLD D1 1S=OK  TAP=NO",
                "HOLD D1 1S=OK  TAP=NO",
                "TAP D1 TO CANCEL",
                "HOLD D1 5S TO WIPE",
                ControlPointer::None,
            ),
            (
                DisplayFamily::OledStationG2_128x64,
                "station-g2",
                "HOLD USER 1S  TAP=NO",
                "HOLD USER 1S  TAP=NO",
                "TAP USER TO CANCEL",
                "HOLD USER 5S TO WIPE",
                ControlPointer::None,
            ),
            (
                DisplayFamily::EpaperTEcho200x200,
                "t-echo",
                "HOLD BOTTOM BTN 1S=OK | TAP=NO",
                "HOLD BOTTOM BTN 1S=OK | TAP=NO",
                "TAP BOTTOM BTN=CANCEL",
                "HOLD BOTTOM BTN 5S TO WIPE",
                ControlPointer::LowerSideEdge,
            ),
            (
                DisplayFamily::EpaperTEchoLite192x176,
                "t-echo-lite",
                "HOLD BOTTOM BTN 1S=OK | TAP=NO",
                "HOLD BOTTOM BTN 1S=OK | TAP=NO",
                "TAP BOTTOM BTN=CANCEL",
                "HOLD BOTTOM BTN 5S TO WIPE",
                ControlPointer::BottomLeftEdge,
            ),
            (
                DisplayFamily::EpaperHeltec250x122,
                "heltec-paper",
                "LOCAL CONFIRM DISABLED",
                "LOCAL CONFIRM DISABLED",
                "WAITING FOR COMPANION...",
                "HOLD PRG 5-10S TO WIPE",
                ControlPointer::None,
            ),
            (
                DisplayFamily::EpaperT5S3Pro480x270,
                "t5s3-pro",
                "HOLD BOOT 1S=OK | TAP=NO",
                "HOLD BOOT 1S=OK | TAP=NO",
                "TAP BOOT TO CANCEL",
                "HOLD BOOT 5S TO WIPE",
                ControlPointer::None,
            ),
            (
                DisplayFamily::TftTDeck320x240,
                "t-deck",
                "HOLD BALL 1S=OK | TAP=NO",
                "HOLD BALL 1S=OK | TAP=NO",
                "TAP BALL TO CANCEL",
                "HOLD BALL 5S TO WIPE",
                ControlPointer::BottomTrackball,
            ),
            (
                DisplayFamily::AmoledP4_568x1232,
                "t-display-p4",
                "HOLD PAIR+ 1S | TAP REJ",
                "HOLD OK+ 1S | TAP REJ",
                "TAP REJ TO CANCEL",
                "HOLD SCREEN 5S TO WIPE",
                ControlPointer::BottomTouchBar,
            ),
        ];

        assert_eq!(rows.len(), DisplayFamily::ALL.len());
        for (fam, board, pair, conf, enroll, fault, ptr) in rows {
            assert_eq!(DisplayFamily::from_board_name(board), Some(fam));
            assert_eq!(fam.pairing_hint(), pair);
            assert_eq!(fam.confirm_hint(), conf);
            assert_eq!(fam.enroll_hint(), enroll);
            assert_eq!(fam.fault_hint(), fault);
            assert_eq!(fam.control_pointer(), ptr);
            assert!(!pair.contains("BTN=OK"));
            assert!(!pair.contains("BUTTON=OK"));
            assert!(!pair.contains("TAP PAIR+"));
            assert!(!conf.contains("TAP OK+"));
            assert!(!pair.contains("CLK"));
        }
        // Headless and unknown board names must return None.
        assert_eq!(DisplayFamily::from_board_name("nrf52840-dongle"), None);
        assert_eq!(DisplayFamily::from_board_name("dongle"), None);
        assert_eq!(DisplayFamily::from_board_name("unknown-board"), None);
    }

    /// R-2: Under any active focus modal on T-Display-P4, ONLY `REJ` and `PAIR+`/`OK+` are live;
    /// every hidden dashboard control (BLE pill, 5-tab bar, page 0..4 cards, keyboard, theme,
    /// brightness) is strictly inert regardless of page.
    #[test]
    fn ui_modal_r2_p4_modal_touch_zones_block_hidden_dashboard() {
        // Modal buttons MUST hit cleanly (regardless of underlying ui_page).
        assert_eq!(
            p4_modal_touch_zone(86, 1150),
            Some(P4ModalTouchZone::Reject)
        );
        assert_eq!(
            p4_modal_touch_zone(20, 1084),
            Some(P4ModalTouchZone::Reject)
        );
        assert_eq!(
            p4_modal_touch_zone(152, 1216),
            Some(P4ModalTouchZone::Reject)
        );
        assert_eq!(
            p4_modal_touch_zone(219, 1150),
            Some(P4ModalTouchZone::Confirm)
        );
        assert_eq!(
            p4_modal_touch_zone(154, 1084),
            Some(P4ModalTouchZone::Confirm)
        );
        assert_eq!(
            p4_modal_touch_zone(284, 1216),
            Some(P4ModalTouchZone::Confirm)
        );

        // Hidden dashboard targets MUST ALL return None under a modal:
        let hidden_points = [
            (480, 60),   // Top BLE status pill
            (70, 140),   // Tab 0 (DASH)
            (175, 140),  // Tab 1 (CHAT) — the R-2 stray-tap killer!
            (280, 140),  // Tab 2 (PEERS)
            (385, 140),  // Tab 3 (GW)
            (490, 140),  // Tab 4 (RF)
            (280, 880),  // Page 0 latest-msg card (OpenKeyboard)
            (280, 1020), // Page 1 compose bar (OpenKeyboard)
            (280, 340),  // Page 2 peer card
            (280, 230),  // Page 3 bridge toggle
            (400, 880),  // Page 4 EnrollWindow tile
            (400, 1000), // Page 4 ToggleCompanionLock tile
            (350, 1150), // Bottom bar ToggleTheme
            (480, 1150), // Bottom bar CycleBrightness
            (153, 1150), // Gutter between REJ and OK+
        ];
        for (x, y) in hidden_points {
            assert_eq!(
                p4_modal_touch_zone(x, y),
                None,
                "R-2: hidden P4 dashboard point ({x}, {y}) must be inert under a modal"
            );
        }
    }

    /// S-1 + FM6 + FM7 (`Y17` / `Y18`): Pin exact LED pattern, sampled RGB distinctness,
    /// `ControlPointer`, and plain-English copy for every fault reason across all 10 display
    /// families (`WIPE INCOMPLETE`, `FLASH HW FAULT`, `STORAGE FAULT`, `ENTROPY FAULT`).
    #[test]
    #[allow(clippy::expect_used)]
    fn ui_modal_s1_fault_reasons_pin_led_pointer_and_copy() {
        let storage_fault = UiModal::FaultWipe {
            reason: "STORAGE FAULT",
        };
        let wipe_incomplete = UiModal::FaultWipe {
            reason: "WIPE INCOMPLETE",
        };
        let entropy_fault = UiModal::FaultWipe {
            reason: "ENTROPY FAULT",
        };
        let hw_fault = UiModal::FaultWipe {
            reason: "FLASH HW FAULT",
        };

        // 1. Distinct LED patterns: recoverable faults fast-blink red; unrecoverable FLASH HW FAULT is solid red.
        assert_eq!(
            storage_fault.led_pattern(),
            ModalLedPattern::FaultRedFastBlink
        );
        assert_eq!(
            wipe_incomplete.led_pattern(),
            ModalLedPattern::FaultRedFastBlink
        );
        assert_eq!(
            entropy_fault.led_pattern(),
            ModalLedPattern::FaultRedFastBlink
        );
        assert_eq!(hw_fault.led_pattern(), ModalLedPattern::FaultRedSolid);
        assert_ne!(hw_fault.led_pattern(), wipe_incomplete.led_pattern());

        // Solid red stays lit across the entire 500 ms blink cycle (where fast-blink goes dark at 250..499 ms).
        for t in [0u64, 100, 249, 250, 300, 499, 1_300] {
            assert_eq!(
                ModalLedPattern::FaultRedSolid.sample_rgb(t),
                Some((255, 0, 0)),
                "FLASH HW FAULT LED must stay steady solid red at t={t}"
            );
        }
        assert_eq!(
            ModalLedPattern::FaultRedFastBlink.sample_rgb(300),
            Some((0, 0, 0)),
            "WIPE INCOMPLETE / STORAGE FAULT LED must blink off in the second half of its 500 ms period"
        );

        // 2. Pin exact plain-English copy, footer, and ControlPointer across ALL 10 display families.
        let check_fit = |plan: &ModalRenderPlan, geom: PanelGeometry, label: &str| {
            assert!(
                plan.header.pixel_width(geom) <= geom.width_px
                    && plan.primary.pixel_width(geom) <= geom.width_px
                    && plan.secondary.pixel_width(geom) <= geom.width_px
                    && plan.footer.pixel_width(geom) <= geom.width_px
                    && plan.total_glyph_height_px(geom) <= geom.height_px,
                "{label} overflow on {geom:?}"
            );
        };
        for fam in DisplayFamily::ALL {
            let geom = fam.geometry();

            // WIPE INCOMPLETE: points at the board's 5 s recovery button & carries safe-wipe copy.
            let wi = ModalRenderPlan::for_family(&wipe_incomplete, fam).expect("wi content");
            assert_eq!(wi.severity, ModalSeverity::Danger);
            assert_eq!(wi.control_pointer, fam.control_pointer());
            assert_eq!(wi.header.as_str(), "!WIPE INCOMPLETE");
            assert_eq!(wi.primary.as_str(), "Erase didnt finish");
            assert_eq!(wi.secondary.as_str(), "Safe: finishes wipe");
            assert_eq!(wi.footer.as_str(), fam.fault_hint());
            check_fit(&wi, geom, "WIPE INCOMPLETE");

            // FLASH HW FAULT: suppresses recovery-button pointer (`ControlPointer::None`) and
            // directs the user to reflash or contact support (kills FM6/FM7 = Y17/Y18).
            let hw = ModalRenderPlan::for_family(&hw_fault, fam).expect("hw content");
            assert_eq!(hw.severity, ModalSeverity::Danger);
            assert_eq!(
                hw.control_pointer,
                ControlPointer::None,
                "FLASH HW FAULT must suppress ControlPointer on {fam:?}"
            );
            assert_eq!(hw.header.as_str(), "!FLASH HW FAULT");
            assert_eq!(hw.primary.as_str(), "Erase failed again");
            assert_eq!(hw.secondary.as_str(), "If persists: support");
            assert_eq!(hw.footer.as_str(), "REFLASH OR SUPPORT");
            check_fit(&hw, geom, "FLASH HW FAULT");

            // STORAGE FAULT: generic recoverable fault header + reason + board fault hint.
            let sf = ModalRenderPlan::for_family(&storage_fault, fam).expect("sf content");
            assert_eq!(sf.severity, ModalSeverity::Danger);
            assert_eq!(sf.control_pointer, fam.control_pointer());
            assert_eq!(sf.header.as_str(), "!STORAGE FAULT");
            assert_eq!(sf.primary.as_str(), "STORAGE FAULT");
            assert_eq!(sf.footer.as_str(), fam.fault_hint());
            check_fit(&sf, geom, "STORAGE FAULT");

            // WIPING FLASH (async MPSL erase in progress): calm Caution banner, no wipe chrome,
            // never claims DONE before erase verifies.
            let wiping = UiModal::FaultWipe {
                reason: "WIPING FLASH",
            };
            assert_eq!(wiping.severity(), Some(ModalSeverity::Caution));
            assert_eq!(wiping.led_pattern(), ModalLedPattern::PairingAmberBreathe);
            let wp = ModalRenderPlan::for_family(&wiping, fam).expect("wiping content");
            assert_eq!(wp.severity, ModalSeverity::Caution);
            assert_eq!(wp.control_pointer, ControlPointer::None);
            assert_eq!(wp.header.as_str(), "FACTORY RESET");
            assert_eq!(wp.primary.as_str(), "WIPING FLASH...");
            assert_eq!(wp.secondary.as_str(), "DO NOT UNPLUG");
            assert_eq!(wp.footer.as_str(), "PLEASE WAIT...");
            assert!(!wp.header.as_str().contains("STORAGE FAULT"));
            assert!(!wp.footer.as_str().contains("WIPE"));
            check_fit(&wp, geom, "WIPING FLASH");

            // FACTORY RESET (erase verified, rebooting clean): dedicated Info modal with NO
            // `!STORAGE FAULT` header, NO `HOLD 5S TO WIPE` footer, and NO button pointer.
            let done = UiModal::FaultWipe {
                reason: "FACTORY RESET",
            };
            assert_eq!(done.severity(), Some(ModalSeverity::Info));
            assert_eq!(done.led_pattern(), ModalLedPattern::Normal);
            let fr = ModalRenderPlan::for_family(&done, fam).expect("factory reset content");
            assert_eq!(fr.severity, ModalSeverity::Info);
            assert_eq!(fr.control_pointer, ControlPointer::None);
            assert_eq!(fr.header.as_str(), "FACTORY RESET");
            assert_eq!(fr.primary.as_str(), "DONE");
            assert_eq!(fr.secondary.as_str(), "REBOOTING...");
            assert_eq!(fr.footer.as_str(), "STARTING FRESH");
            assert!(!fr.header.as_str().contains("STORAGE FAULT"));
            assert!(!fr.footer.as_str().contains("HOLD"));
            assert!(!fr.footer.as_str().contains("WIPE"));
            check_fit(&fr, geom, "FACTORY RESET");

            // ENROLL OPEN footer must fit every display family cleanly with short-tap cancel copy.
            let enroll = UiModal::EnrollOpen {
                rem_ms: 90_000,
                bucket: EnrollTimeBucket::Under2m,
            };
            let ep = ModalRenderPlan::for_family(&enroll, fam).expect("enroll content");
            check_fit(&ep, geom, "ENROLL OPEN");
        }
    }
}
