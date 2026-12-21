// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Pure `#![no_std]` `#![forbid(unsafe_code)]` LilyGO T-Deck input state machine & modal lockout
//! (`B5-F1`, pre-adoption `e72bdd7b` gate).
//!
//! # Guarantees
//! - **Modal owns ALL T-Deck input:** While any focus modal (`FaultWipe`, `ActionConfirm`,
//!   `PairingSasKey`, `EnrollOpen`) is active (`modal_active == true`):
//!   - [`hit_test_touch`] returns `None` for every `(x, y)` on every page (`0..=4`).
//!   - [`TDeckTouchMachine`] immediately cancels any in-flight touch/hold and suppresses all
//!     subsequent points until a full finger lift (`SuppressedUntilLift`).
//!   - [`filter_tdeck_key`] discards every I2C keyboard byte (callers must still drain the
//!     `0x55` FIFO so keystrokes buffered during a modal cannot fire `SEND` upon modal exit).
//!   - [`classify_tdeck_roll`] returns [`TDeckRollAction::None`] so a fumbled trackball press
//!     cannot drift onto Page 3 (`GW`) and flip the gateway bridge invisibly behind a prompt.
//!   - [`classify_tdeck_click_release`] permits ONLY the modal's own `FaultWipe` (`>= 5 s`),
//!     `PairingSasKey`, or `ActionConfirm` gestures and suppresses every dashboard click action.
//! - **Exact `B5-F1` GT911 touch timing & hit-box separation:**
//!   - Page 4 (`RF`) separates the `THEME` and `PORT` bordered tiles ([`TDECK_RF_THEME_BOX`] and
//!     [`TDECK_RF_PORT_BOX`]) with a `12 px` dead gutter and makes the upper GeoTZ/POS info header
//!     strictly non-interactive.
//!   - Hold timing for `PORT` ([`TDECK_LOCK_HOLD_MS`] = `2_000 ms`) advances on **every poll tick**
//!     via [`TDeckTouchMachine::on_poll_tick`], not only when GT911 asserts a new coordinate packet.
//!   - Silent GT911 inter-report gaps up to [`TDECK_TOUCH_RELEASE_DEBOUNCE_MS`] (`250 ms`) do NOT
//!     reset an active touch, do NOT restart the `2 s` hold timer, and do NOT re-run tap
//!     hit-testing within one held touch.
//!   - Direct taps never fire on touch-down; they fire ONLY on release, inside the same tile that
//!     received touch-down, after at least [`TDECK_TAP_MIN_MS`] (`80 ms`) of deliberate contact.

/// T-Deck landscape display width (`ST7789V`, `MADCTL = 0x60`).
pub const TDECK_WIDTH: u16 = 320;
/// T-Deck landscape display height (`ST7789V`, `MADCTL = 0x60`).
pub const TDECK_HEIGHT: u16 = 240;

/// Exact stationary hold threshold (`2_000 ms`) for the `PORT` lock/unlock tile (`HOLD 2S`).
pub const TDECK_LOCK_HOLD_MS: u64 = 2_000;
/// Silent inter-report gap (`250 ms`) before an un-lifted GT911 touch is treated as released
/// (`B5-F1`: tolerates >120 ms SPI/I2C pauses without resetting holds or re-triggering taps).
pub const TDECK_TOUCH_RELEASE_DEBOUNCE_MS: u64 = 250;
/// Minimum contact duration (`80 ms`) for a release-inside-tile tap to fire (`B5-F1`).
pub const TDECK_TAP_MIN_MS: u64 = 80;
/// Post-tap cooldown (`220 ms`) preventing accidental double-taps.
pub const TDECK_TOUCH_COOLDOWN_MS: u64 = 220;

/// Minimum trackball roll navigation interval (`280 ms`).
pub const TDECK_ROLL_DEBOUNCE_MS: u64 = 280;
/// Minimum trackball click duration (`25 ms`) to filter switch bounce.
pub const TDECK_CLICK_MIN_MS: u64 = 25;
/// Deliberate trackball center-click hold (`400 ms`) required to confirm pairing or actions.
pub const TDECK_CLICK_CONFIRM_HOLD_MS: u64 = 400;
/// Deliberate trackball center-click hold (`3_000 ms`) required to open the enroll window.
pub const TDECK_CLICK_ENROLL_HOLD_MS: u64 = 3_000;
/// Continuous trackball center-click hold (`5_000 ms`) required for fault-mode factory wipe.
pub const TDECK_CLICK_FAULT_WIPE_MS: u64 = 5_000;
/// Cooldown (`250 ms`) between dashboard short clicks.
pub const TDECK_CLICK_COOLDOWN_MS: u64 = 250;

/// Readable `PORT` tile label when companion port is locked (`B5` readability spacing).
pub const TDECK_PORT_LABEL_LOCKED: &str = "PORT:LOCKED [HOLD 2S]";
/// Readable `PORT` tile label when companion port is open (`B5` readability spacing).
pub const TDECK_PORT_LABEL_OPEN: &str = "PORT:OPEN   [HOLD 2S]";

/// Inclusive pixel rectangle (`x0..=x1`, `y0..=y1`) shared between `esp32s3` TFT rendering and
/// [`hit_test_touch`] so drawn borders and touch hit-boxes cannot drift apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TouchRect {
    pub x0: u16,
    pub y0: u16,
    pub x1: u16,
    pub y1: u16,
}

impl TouchRect {
    /// Returns `true` if `(x, y)` lies inside this inclusive rectangle.
    #[must_use]
    pub const fn contains(self, x: u16, y: u16) -> bool {
        x >= self.x0 && x <= self.x1 && y >= self.y0 && y <= self.y1
    }

    /// Inclusive pixel width (`x1 - x0 + 1`).
    #[must_use]
    pub const fn width(self) -> u16 {
        self.x1.saturating_sub(self.x0).saturating_add(1)
    }

    /// Inclusive pixel height (`y1 - y0 + 1`).
    #[must_use]
    pub const fn height(self) -> u16 {
        self.y1.saturating_sub(self.y0).saturating_add(1)
    }
}

/// Page 4 (`RF`) bordered `THEME` tap tile (`x = 10..=151, y = 168..=205`, `142×38 px`).
pub const TDECK_RF_THEME_BOX: TouchRect = TouchRect {
    x0: 10,
    y0: 168,
    x1: 151,
    y1: 205,
};

/// Page 4 (`RF`) bordered `PORT` 2 s hold tile (`x = 164..=310, y = 168..=205`, `147×38 px`),
/// separated from [`TDECK_RF_THEME_BOX`] by a `12 px` dead gutter (`x = 152..=163`).
pub const TDECK_RF_PORT_BOX: TouchRect = TouchRect {
    x0: 164,
    y0: 168,
    x1: 310,
    y1: 205,
};

/// Map raw portrait GT911 coordinates onto T-Deck's `320×240` landscape panel (`MADCTL = 0x60`):
/// `swapXY(true)` + `mirrorXY(false, true)`.
#[must_use]
pub const fn map_gt911_landscape(raw_x: u16, raw_y: u16) -> (u16, u16) {
    let clamped_y = if raw_y > 319 { 319 } else { raw_y };
    let clamped_x = if raw_x > 239 { 239 } else { raw_x };
    (clamped_y, 239u16.saturating_sub(clamped_x))
}

/// Direct-touch actions for LilyGO T-Deck's `320×240` GT911 capacitive screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TDeckTouchAction {
    /// Jump directly to a specific UI tab (`0=DASH, 1=CHAT, 2=PEERS, 3=GW, 4=RF`).
    SelectPage(u8),
    /// Tap top-right BLE pill to inspect piconet/bridge pages.
    BlePill,
    /// Tap top status card on DASH to broadcast an immediate signed beacon.
    TriggerBeacon,
    /// Tap filter strip on CHAT to cycle (`ALL -> KS -> EXT -> BLE -> ALL`).
    CycleChatFilter,
    /// Tap a peer row (`0..4`) on PEERS to select/deselect it as DM target.
    SelectPeer(usize),
    /// Tap summary header on PEERS (pair if unpaired DM target, else return to GRP).
    PeerSummaryTap,
    /// Tap bridge card on GW to toggle the RFC-0006 selective bridge master switch.
    ToggleBridgeMaster,
    /// Tap the bordered `THEME` tile on RF (`TDECK_RF_THEME_BOX`) to switch Dark/Light theme.
    ToggleTheme,
    /// Deliberate `2 s` stationary touch hold on the bordered `PORT` tile on RF (`TDECK_RF_PORT_BOX`).
    ToggleCompanionLock,
    /// Tap left side of bottom compose bar to cycle target (`GRP <-> peers`).
    CycleTarget,
    /// Tap right `SEND` zone of bottom compose bar to transmit / pair / beacon.
    SendOrAction,
}

/// Map a landscape panel coordinate `(x, y)` in `0..320 × 0..240` to a T-Deck UI action.
///
/// While `modal_active` is `true`, EVERY coordinate on EVERY page returns `None` so hidden
/// dashboard controls (tabs, `SEND`, `GW BRIDGE`, `THEME`, `PORT`) are strictly inert under
/// any active focus modal.
#[must_use]
pub const fn hit_test_touch(
    x: u16,
    y: u16,
    ui_page: u8,
    modal_active: bool,
) -> Option<TDeckTouchAction> {
    if modal_active || x >= TDECK_WIDTH || y >= TDECK_HEIGHT {
        return None;
    }

    // Top Header BLE pill (`x = 256..319, y = 0..24`)
    if y <= 24 {
        if x >= 256 {
            return Some(TDeckTouchAction::BlePill);
        }
        return None;
    }

    // 5-Tab Navigation Strip (`y = 25..42`)
    if y >= 25 && y <= 42 {
        let tab = if x <= 66 {
            0
        } else if x <= 128 {
            1
        } else if x <= 190 {
            2
        } else if x <= 252 {
            3
        } else {
            4
        };
        return Some(TDeckTouchAction::SelectPage(tab));
    }

    // Bottom Compose Bar (`y = 208..239`)
    if y >= 208 {
        return if x >= 248 {
            Some(TDeckTouchAction::SendOrAction)
        } else {
            Some(TDeckTouchAction::CycleTarget)
        };
    }

    // Page-specific zones (`y = 43..207`)
    match ui_page {
        0 => {
            if y >= 43 && y <= 102 {
                Some(TDeckTouchAction::TriggerBeacon)
            } else if y >= 155 && y <= 207 {
                Some(TDeckTouchAction::SelectPage(1))
            } else {
                None
            }
        }
        1 => {
            if y >= 43 && y <= 62 {
                Some(TDeckTouchAction::CycleChatFilter)
            } else {
                None
            }
        }
        2 => {
            if y >= 43 && y <= 70 {
                Some(TDeckTouchAction::PeerSummaryTap)
            } else if y >= 71 && y <= 202 {
                let idx = ((y - 71) / 32) as usize;
                if idx < 4 {
                    Some(TDeckTouchAction::SelectPeer(idx))
                } else {
                    None
                }
            } else {
                None
            }
        }
        3 => {
            if y >= 43 && y <= 84 {
                Some(TDeckTouchAction::ToggleBridgeMaster)
            } else {
                None
            }
        }
        4 => {
            // B5 hit-box separation: ONLY the two explicit bordered tiles below the GeoTZ/POS
            // telemetry lines are interactive, with a 12 px dead gutter between them.
            if TDECK_RF_PORT_BOX.contains(x, y) {
                Some(TDeckTouchAction::ToggleCompanionLock)
            } else if TDECK_RF_THEME_BOX.contains(x, y) {
                Some(TDeckTouchAction::ToggleTheme)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Output emitted by [`TDeckTouchMachine`] on a point, lift, or poll tick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TDeckTouchOutput {
    /// No action triggered on this step.
    None,
    /// Deliberate release-inside-tile tap (`>= TDECK_TAP_MIN_MS`, never `ToggleCompanionLock`).
    Tap(TDeckTouchAction),
    /// Deliberate stationary `2 s` hold completed on `TDECK_RF_PORT_BOX` (latched once per touch).
    TriggerCompanionLockToggle,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TouchPhase {
    Idle,
    /// Finger touched down while `!modal_active`.
    Active {
        down_ms: u64,
        last_seen_ms: u64,
        down_page: u8,
        last_x: u16,
        last_y: u16,
        initial_action: Option<TDeckTouchAction>,
        lock_hold_active: bool,
        lock_hold_fired: bool,
    },
    /// Touch began under a modal or was interrupted by a modal entering mid-touch; suppress all
    /// events until a full finger lift (or silent debounce timeout) returns to [`TouchPhase::Idle`].
    SuppressedUntilLift {
        last_seen_ms: u64,
    },
}

/// Pure `#![no_std]` GT911 touch state machine solving `B5-F1` and enforcing modal touch lockout.
///
/// # Wiring contract for `esp32s3/main.rs`
/// On every `20 ms` GT911 poll tick:
/// 1. Read `0x814E`.
/// 2. If `(status & 0x80) != 0`, clear `0x814E = 0` and call:
///    - [`Self::on_gt911_point`] if `1..=5` points were read; OR
///    - [`Self::on_gt911_lift`] if `count == 0` (explicit finger-up report).
/// 3. Else (`(status & 0x80) == 0`, no new packet from chip), call [`Self::on_poll_tick`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TDeckTouchMachine {
    phase: TouchPhase,
    last_tap_ms: Option<u64>,
}

impl Default for TDeckTouchMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl TDeckTouchMachine {
    /// Construct a fresh idle touch state machine.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            phase: TouchPhase::Idle,
            last_tap_ms: None,
        }
    }

    /// Returns `true` if a `2 s` `PORT` lock hold is currently armed and counting.
    #[must_use]
    pub const fn is_lock_hold_active(&self) -> bool {
        matches!(
            self.phase,
            TouchPhase::Active {
                lock_hold_active: true,
                ..
            }
        )
    }

    /// Process a GT911 coordinate report (`(status & 0x80) != 0` with `1..=5` points).
    ///
    /// - `x`, `y`: landscape panel coordinates (from [`map_gt911_landscape`]).
    /// - `now_ms`: monotonic millisecond timestamp.
    /// - `ui_page`: current `app.ui_page()`.
    /// - `modal_active`: `app.active_ui_modal().is_modal()`.
    /// - `lock_allowed`: `!modal_active && !app.is_fault_mode() && !app.has_pending_companion_pairing() && !app.has_pending_confirm()`.
    #[must_use]
    pub fn on_gt911_point(
        &mut self,
        x: u16,
        y: u16,
        now_ms: u64,
        ui_page: u8,
        modal_active: bool,
        lock_allowed: bool,
    ) -> TDeckTouchOutput {
        if modal_active {
            self.phase = TouchPhase::SuppressedUntilLift {
                last_seen_ms: now_ms,
            };
            return TDeckTouchOutput::None;
        }

        match self.phase {
            TouchPhase::Idle => {
                let initial_action = hit_test_touch(x, y, ui_page, false);
                let lock_hold_active =
                    lock_allowed && initial_action == Some(TDeckTouchAction::ToggleCompanionLock);
                self.phase = TouchPhase::Active {
                    down_ms: now_ms,
                    last_seen_ms: now_ms,
                    down_page: ui_page,
                    last_x: x,
                    last_y: y,
                    initial_action,
                    lock_hold_active,
                    lock_hold_fired: false,
                };
                // B5-F1: NEVER fire tap actions on touch-down.
                TDeckTouchOutput::None
            }
            TouchPhase::SuppressedUntilLift { .. } => {
                self.phase = TouchPhase::SuppressedUntilLift {
                    last_seen_ms: now_ms,
                };
                TDeckTouchOutput::None
            }
            TouchPhase::Active {
                down_ms,
                down_page,
                initial_action,
                mut lock_hold_active,
                mut lock_hold_fired,
                ..
            } => {
                let mut out = TDeckTouchOutput::None;
                if lock_hold_active {
                    let still_on_lock = lock_allowed
                        && ui_page == down_page
                        && hit_test_touch(x, y, ui_page, false)
                            == Some(TDeckTouchAction::ToggleCompanionLock);
                    if !still_on_lock {
                        // S-1 slide-off or K06 confirm armed: permanently cancel for this touch.
                        lock_hold_active = false;
                    } else if !lock_hold_fired
                        && now_ms.saturating_sub(down_ms) >= TDECK_LOCK_HOLD_MS
                    {
                        lock_hold_fired = true;
                        lock_hold_active = false;
                        out = TDeckTouchOutput::TriggerCompanionLockToggle;
                    }
                }
                self.phase = TouchPhase::Active {
                    down_ms,
                    last_seen_ms: now_ms,
                    down_page,
                    last_x: x,
                    last_y: y,
                    initial_action,
                    lock_hold_active,
                    lock_hold_fired,
                };
                out
            }
        }
    }

    /// Process an explicit GT911 finger-up report (`(status & 0x80) != 0` with `count == 0`).
    #[must_use]
    pub fn on_gt911_lift(
        &mut self,
        now_ms: u64,
        ui_page: u8,
        modal_active: bool,
    ) -> TDeckTouchOutput {
        self.finish_touch(now_ms, now_ms, ui_page, modal_active)
    }

    /// Advance timers on a GT911 poll tick where the chip had no new packet (`(status & 0x80) == 0`).
    ///
    /// - Immediately suppresses any active touch if a focus modal appeared.
    /// - Advances the `2_000 ms` `PORT` hold threshold on **every tick** (`B5-F1`), even while a
    ///   completely stationary finger causes GT911 to pause packet reports.
    /// - Treats the finger as released only once the silent gap reaches
    ///   [`TDECK_TOUCH_RELEASE_DEBOUNCE_MS`] (`250 ms`), computing tap duration from
    ///   `last_seen_ms - down_ms` so a glancing brush whose lift packet dropped cannot inflate
    ///   into a valid tap.
    #[must_use]
    pub fn on_poll_tick(
        &mut self,
        now_ms: u64,
        ui_page: u8,
        modal_active: bool,
        lock_allowed: bool,
    ) -> TDeckTouchOutput {
        match self.phase {
            TouchPhase::Idle => TDeckTouchOutput::None,
            TouchPhase::SuppressedUntilLift { last_seen_ms } => {
                if now_ms.saturating_sub(last_seen_ms) >= TDECK_TOUCH_RELEASE_DEBOUNCE_MS {
                    self.phase = TouchPhase::Idle;
                }
                TDeckTouchOutput::None
            }
            TouchPhase::Active {
                down_ms,
                last_seen_ms,
                down_page,
                last_x,
                last_y,
                initial_action,
                mut lock_hold_active,
                mut lock_hold_fired,
            } => {
                if modal_active {
                    self.phase = TouchPhase::SuppressedUntilLift { last_seen_ms };
                    return TDeckTouchOutput::None;
                }
                if now_ms.saturating_sub(last_seen_ms) >= TDECK_TOUCH_RELEASE_DEBOUNCE_MS {
                    return self.finish_touch(last_seen_ms, now_ms, ui_page, false);
                }
                if lock_hold_active {
                    if !lock_allowed || ui_page != down_page {
                        lock_hold_active = false;
                    } else if !lock_hold_fired
                        && now_ms.saturating_sub(down_ms) >= TDECK_LOCK_HOLD_MS
                    {
                        lock_hold_fired = true;
                        lock_hold_active = false;
                        self.phase = TouchPhase::Active {
                            down_ms,
                            last_seen_ms,
                            down_page,
                            last_x,
                            last_y,
                            initial_action,
                            lock_hold_active,
                            lock_hold_fired,
                        };
                        return TDeckTouchOutput::TriggerCompanionLockToggle;
                    }
                }
                self.phase = TouchPhase::Active {
                    down_ms,
                    last_seen_ms,
                    down_page,
                    last_x,
                    last_y,
                    initial_action,
                    lock_hold_active,
                    lock_hold_fired,
                };
                TDeckTouchOutput::None
            }
        }
    }

    fn finish_touch(
        &mut self,
        contact_end_ms: u64,
        now_ms: u64,
        ui_page: u8,
        modal_active: bool,
    ) -> TDeckTouchOutput {
        let prev = self.phase;
        self.phase = TouchPhase::Idle;

        if modal_active {
            return TDeckTouchOutput::None;
        }

        let TouchPhase::Active {
            down_ms,
            down_page,
            last_x,
            last_y,
            initial_action: Some(action),
            lock_hold_fired,
            ..
        } = prev
        else {
            return TDeckTouchOutput::None;
        };

        // Companion port lock is strictly hold-only and never fires on tap release.
        if lock_hold_fired || action == TDeckTouchAction::ToggleCompanionLock {
            return TDeckTouchOutput::None;
        }

        // Page must not have shifted externally mid-tap.
        if ui_page != down_page {
            return TDeckTouchOutput::None;
        }

        // B5-F1: Reject glancing brushes shorter than `TDECK_TAP_MIN_MS` (`80 ms`).
        let held_ms = contact_end_ms.saturating_sub(down_ms);
        if held_ms < TDECK_TAP_MIN_MS {
            return TDeckTouchOutput::None;
        }

        // B5-F1: Release must remain inside the exact same tile that received touch-down.
        if hit_test_touch(last_x, last_y, down_page, false) != Some(action) {
            return TDeckTouchOutput::None;
        }

        // Enforce anti-double-tap cooldown.
        if let Some(prev_tap) = self.last_tap_ms {
            if now_ms.saturating_sub(prev_tap) < TDECK_TOUCH_COOLDOWN_MS {
                return TDeckTouchOutput::None;
            }
        }
        self.last_tap_ms = Some(now_ms);
        TDeckTouchOutput::Tap(action)
    }
}

/// Filtered T-Deck I2C keyboard (`0x55`) event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TDeckKeyEvent {
    /// Backspace (`0x08` or `0x7F`).
    Backspace,
    /// Enter / Return (`0x0D` or `0x0A`).
    Enter,
    /// Printable ASCII byte (`0x20..=0x7E`).
    Printable(u8),
}

/// Filter one raw byte drained from the T-Deck I2C keyboard FIFO (`0x55`).
///
/// While `modal_active` is `true`, EVERY byte is discarded (`None`) so pressing `Enter` or typing
/// under a focus modal cannot mutate compose state or fire `SEND`. Callers must still drain the
/// hardware FIFO while `modal_active` so queued keystrokes do not flush out upon modal exit.
#[must_use]
pub const fn filter_tdeck_key(ch: u8, modal_active: bool) -> Option<TDeckKeyEvent> {
    if modal_active {
        return None;
    }
    match ch {
        0x08 | 0x7F => Some(TDeckKeyEvent::Backspace),
        0x0D | 0x0A => Some(TDeckKeyEvent::Enter),
        0x20..=0x7E => Some(TDeckKeyEvent::Printable(ch)),
        _ => None,
    }
}

/// Snapshot of T-Deck's 4 directional trackball Hall-effect GPIO inputs (`true` = active-LOW).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TDeckRollPins {
    pub left: bool,
    pub right: bool,
    pub up: bool,
    pub down: bool,
}

/// Dashboard action produced by a T-Deck trackball roll edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TDeckRollAction {
    /// No navigation/action (including whenever ANY focus modal is active).
    None,
    /// Advance to the next UI page (`(page + 1) % 5`).
    NextPage,
    /// Return to the previous UI page (`(page + 4) % 5`).
    PrevPage,
    /// Page 1 (`CHAT`): cycle chat filter.
    CycleChatFilter,
    /// Page 3 (`GW`): toggle gateway bridge master switch.
    ToggleBridgeMaster,
    /// Page 4 (`RF`): toggle Dark/Light theme.
    ToggleTheme,
    /// Pages 0 / 2: cycle target peer.
    CycleTargetPeer,
}

/// Classify one T-Deck trackball roll edge.
///
/// **Modal lockout (HELM escalation):** While `modal_active` is `true`, ALWAYS returns
/// [`TDeckRollAction::None`] so a fumbled trackball confirm press can never drift onto Page 3
/// (`GW`) and invisibly toggle `GW BRIDGE`, switch pages, or alter DM target behind a prompt.
#[must_use]
pub const fn classify_tdeck_roll(
    prev: TDeckRollPins,
    now: TDeckRollPins,
    ui_page: u8,
    modal_active: bool,
    since_last_nav_ms: u64,
) -> TDeckRollAction {
    if modal_active || since_last_nav_ms < TDECK_ROLL_DEBOUNCE_MS {
        return TDeckRollAction::None;
    }
    if now.right != prev.right {
        TDeckRollAction::NextPage
    } else if now.left != prev.left {
        TDeckRollAction::PrevPage
    } else if now.up != prev.up || now.down != prev.down {
        match ui_page {
            1 => TDeckRollAction::CycleChatFilter,
            3 => TDeckRollAction::ToggleBridgeMaster,
            4 => TDeckRollAction::ToggleTheme,
            _ => TDeckRollAction::CycleTargetPeer,
        }
    } else {
        TDeckRollAction::None
    }
}

/// State snapshot evaluated when T-Deck's trackball center click (`GPIO0`) is released.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TDeckClickContext {
    pub ui_page: u8,
    pub modal_active: bool,
    /// Latched at trackball press-down (`true` if any focus modal was active when `GPIO0` went
    /// low). Prevents a press begun under a modal (e.g. `EnrollOpen`) from falling through to a
    /// dashboard action (`GW BRIDGE`) if the modal expires before the thumb lifts (`T-1`).
    pub pressed_under_modal: bool,
    pub fault_mode: bool,
    pub pending_pairing: bool,
    pub pending_confirm: bool,
    /// `true` when `ENROLL OPEN` is currently active (permits short-tap cancel without leaking to
    /// dashboard actions).
    pub enroll_open: bool,
    pub since_last_press_ms: u64,
}

/// Action dispatched when T-Deck's trackball center click (`GPIO0`) is released.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TDeckClickAction {
    /// No action (short bounce, cooldown, or non-confirm modal like short `FaultWipe`).
    None,
    /// `FaultWipe` `>= 5 s` continuous hold -> trigger factory reset recovery.
    FactoryResetWipe,
    /// `PairingSasKey` `>= 400 ms` hold -> approve companion pairing (if armed after draw).
    ConfirmPairing,
    /// `PairingSasKey` `25..400 ms` tap -> reject companion pairing (if armed after draw).
    RejectPairing,
    /// `ActionConfirm` `>= 400 ms` hold -> approve pending physical confirm (if armed after draw).
    ConfirmPendingAction,
    /// `ActionConfirm` `25..400 ms` tap -> reject pending physical confirm (if armed after draw).
    RejectPendingAction,
    /// `EnrollOpen` short tap (`25..3000 ms`) -> cancel enrollment window and return to dashboard.
    CancelEnrollWindow,
    /// Dashboard (`!modal_active`) `>= 3 s` hold -> open enrollment window.
    OpenEnrollWindow,
    /// Dashboard (`!modal_active`) short click (`>= 25 ms`, cooldown satisfied) on `ui_page`.
    DashboardClick(u8),
}

/// Classify a T-Deck trackball center-click release (`GPIO0`).
///
/// While ANY focus modal is active (`ctx.modal_active == true`), dashboard actions
/// (`OpenEnrollWindow`, `DashboardClick` including Page 3 `GW BRIDGE`) are strictly unreachable:
/// only `FaultWipe` (`>= 5 s`), `PairingSasKey`, `ActionConfirm`, and `EnrollOpen` short-tap
/// cancel modal gestures can fire.
#[must_use]
pub const fn classify_tdeck_click_release(
    held_ms: u64,
    ctx: TDeckClickContext,
) -> TDeckClickAction {
    if ctx.fault_mode && held_ms >= TDECK_CLICK_FAULT_WIPE_MS {
        TDeckClickAction::FactoryResetWipe
    } else if ctx.pending_pairing {
        if held_ms >= TDECK_CLICK_CONFIRM_HOLD_MS {
            TDeckClickAction::ConfirmPairing
        } else if held_ms >= TDECK_CLICK_MIN_MS {
            TDeckClickAction::RejectPairing
        } else {
            TDeckClickAction::None
        }
    } else if ctx.pending_confirm {
        if held_ms >= TDECK_CLICK_CONFIRM_HOLD_MS {
            TDeckClickAction::ConfirmPendingAction
        } else if held_ms >= TDECK_CLICK_MIN_MS {
            TDeckClickAction::RejectPendingAction
        } else {
            TDeckClickAction::None
        }
    } else if ctx.enroll_open && !ctx.fault_mode {
        if held_ms >= TDECK_CLICK_MIN_MS && held_ms < TDECK_CLICK_ENROLL_HOLD_MS {
            TDeckClickAction::CancelEnrollWindow
        } else {
            TDeckClickAction::None
        }
    } else if ctx.modal_active || ctx.pressed_under_modal {
        // Under FaultWipe (< 5 s) or a press that started under a modal which expired before
        // release (`T-1`), ball clicks NEVER leak to dashboard controls.
        TDeckClickAction::None
    } else if held_ms >= TDECK_CLICK_ENROLL_HOLD_MS {
        TDeckClickAction::OpenEnrollWindow
    } else if held_ms >= TDECK_CLICK_MIN_MS && ctx.since_last_press_ms >= TDECK_CLICK_COOLDOWN_MS {
        TDeckClickAction::DashboardClick(ctx.ui_page)
    } else {
        TDeckClickAction::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tdeck_rf_hitbox_separation_and_labels() {
        // Dead gutter between THEME and PORT must be strictly non-interactive.
        const {
            assert!(TDECK_RF_THEME_BOX.x1 < TDECK_RF_PORT_BOX.x0);
            assert!(TDECK_RF_PORT_BOX.x0 - TDECK_RF_THEME_BOX.x1 - 1 == 12);
            assert!(TDECK_PORT_LABEL_LOCKED.len() * 6 <= TDECK_RF_PORT_BOX.width() as usize);
            assert!(TDECK_PORT_LABEL_OPEN.len() * 6 <= TDECK_RF_PORT_BOX.width() as usize);
        }
        for x in (TDECK_RF_THEME_BOX.x1 + 1)..TDECK_RF_PORT_BOX.x0 {
            assert_eq!(hit_test_touch(x, 185, 4, false), None);
        }

        // Upper GeoTZ/POS telemetry lines (`y = 125..=167`) must NEVER trigger ToggleTheme!
        for y in [125u16, 132, 145, 158, 165, 167] {
            for x in [20u16, 100, 164, 240, 300] {
                assert_eq!(
                    hit_test_touch(x, y, 4, false),
                    None,
                    "GeoTZ/POS header ({x}, {y}) must be inert"
                );
            }
        }

        // Bordered THEME tile hits ToggleTheme; bordered PORT tile hits ToggleCompanionLock.
        assert_eq!(
            hit_test_touch(80, 185, 4, false),
            Some(TDeckTouchAction::ToggleTheme)
        );
        assert_eq!(
            hit_test_touch(240, 185, 4, false),
            Some(TDeckTouchAction::ToggleCompanionLock)
        );
        // Right at top-edge of PORT (where B5 previously leaked into ToggleTheme):
        assert_eq!(
            hit_test_touch(170, 168, 4, false),
            Some(TDeckTouchAction::ToggleCompanionLock)
        );
        assert_eq!(hit_test_touch(170, 167, 4, false), None);

        // Labels have readable space in `HOLD 2S` and fit inside `TDECK_RF_PORT_BOX` at 1x (6 px/ch).
        assert!(TDECK_PORT_LABEL_LOCKED.contains("HOLD 2S"));
        assert!(TDECK_PORT_LABEL_OPEN.contains("HOLD 2S"));
    }

    #[test]
    fn tdeck_modal_touch_lockout_blocks_every_zone_on_every_page() {
        let probes = [
            (280, 12),  // BLE pill
            (30, 34),   // Tab 0
            (100, 34),  // Tab 1
            (160, 34),  // Tab 2
            (220, 34),  // Tab 3 (GW)
            (290, 34),  // Tab 4 (RF)
            (160, 60),  // Page 0 Beacon / Page 1 Filter / Page 2 PeerSummary / Page 3 GW BRIDGE
            (160, 120), // Page 2 Peer row
            (80, 185),  // Page 4 THEME
            (240, 185), // Page 4 PORT
            (100, 224), // Bottom CycleTarget
            (280, 224), // Bottom SEND pill
        ];
        for page in 0..=4u8 {
            for (x, y) in probes {
                assert_eq!(
                    hit_test_touch(x, y, page, true),
                    None,
                    "modal_active must block touch ({x}, {y}) on page {page}"
                );
            }
        }
        // Sanity: SEND and GW BRIDGE DO hit when modal_active == false.
        assert_eq!(
            hit_test_touch(280, 224, 1, false),
            Some(TDeckTouchAction::SendOrAction)
        );
        assert_eq!(
            hit_test_touch(160, 60, 3, false),
            Some(TDeckTouchAction::ToggleBridgeMaster)
        );
    }

    #[test]
    fn tdeck_b5f1_hold_survives_gt911_silent_gaps_and_fires_at_exact_2s_on_poll_tick() {
        let mut sm = TDeckTouchMachine::new();
        // Finger lands cleanly on PORT at t=1_000 ms -> nothing fires on touch-down.
        assert_eq!(
            sm.on_gt911_point(230, 185, 1_000, 4, false, true),
            TDeckTouchOutput::None
        );
        assert!(sm.is_lock_hold_active());

        // Simulate 180 ms silent GT911 gap (> old 120 ms bug, < 250 ms debounce): must NOT reset!
        for t in (1_020..=1_180).step_by(20) {
            assert_eq!(sm.on_poll_tick(t, 4, false, true), TDeckTouchOutput::None);
            assert!(sm.is_lock_hold_active());
        }
        // New GT911 point arrives at t=1_200 ms -> continues existing hold (never restarts timer).
        assert_eq!(
            sm.on_gt911_point(231, 186, 1_200, 4, false, true),
            TDeckTouchOutput::None
        );

        // Steady reports up to t=2_860 ms, then finger is totally still (no new GT911 packets!).
        for t in (1_400..=2_860).step_by(200) {
            assert_eq!(
                sm.on_gt911_point(230, 185, t, 4, false, true),
                TDeckTouchOutput::None
            );
        }
        // Poll ticks with NO new GT911 packets: at t=2_980 ms (1_980 ms elapsed) still not fired.
        assert_eq!(
            sm.on_poll_tick(2_980, 4, false, true),
            TDeckTouchOutput::None
        );
        // At EXACTLY t=3_000 ms (2_000 ms elapsed, 140 ms silent gap < 250 ms), poll tick FIRES!
        assert_eq!(
            sm.on_poll_tick(3_000, 4, false, true),
            TDeckTouchOutput::TriggerCompanionLockToggle
        );
        assert!(!sm.is_lock_hold_active());

        // Resting finger past 2 s must NEVER flap or emit a second toggle or tap on release.
        assert_eq!(
            sm.on_gt911_point(230, 185, 3_040, 4, false, true),
            TDeckTouchOutput::None
        );
        assert_eq!(
            sm.on_poll_tick(4_500, 4, false, true),
            TDeckTouchOutput::None
        );
        assert_eq!(sm.on_gt911_lift(4_600, 4, false), TDeckTouchOutput::None);
    }

    #[test]
    fn tdeck_b5f1_tap_fires_only_on_release_inside_tile_and_rejects_glancing_brushes() {
        let mut sm = TDeckTouchMachine::new();

        // 1. Glancing brush (60 ms < 80 ms) on THEME -> rejected!
        assert_eq!(
            sm.on_gt911_point(80, 185, 100, 4, false, true),
            TDeckTouchOutput::None
        );
        assert_eq!(sm.on_gt911_lift(160, 4, false), TDeckTouchOutput::None);

        // 2. Single-point brush whose lift packet dropped (silent debounce at +250 ms) ->
        //    held duration uses `last_seen_ms - down_ms` (0 ms < 80 ms) -> STILL rejected!
        assert_eq!(
            sm.on_gt911_point(80, 185, 500, 4, false, true),
            TDeckTouchOutput::None
        );
        assert_eq!(sm.on_poll_tick(740, 4, false, true), TDeckTouchOutput::None);
        assert_eq!(sm.on_poll_tick(750, 4, false, true), TDeckTouchOutput::None);

        // 3. Touch down on THEME, drag out into dead gutter before lift (120 ms) -> rejected!
        assert_eq!(
            sm.on_gt911_point(80, 185, 1_000, 4, false, true),
            TDeckTouchOutput::None
        );
        assert_eq!(
            sm.on_gt911_point(158, 185, 1_060, 4, false, true),
            TDeckTouchOutput::None
        );
        assert_eq!(sm.on_gt911_lift(1_120, 4, false), TDeckTouchOutput::None);

        // 4. Deliberate 80 ms tap staying inside THEME -> fires ONLY on release!
        assert_eq!(
            sm.on_gt911_point(80, 185, 2_000, 4, false, true),
            TDeckTouchOutput::None
        );
        assert_eq!(
            sm.on_gt911_point(82, 186, 2_060, 4, false, true),
            TDeckTouchOutput::None
        );
        assert_eq!(
            sm.on_gt911_lift(2_080, 4, false),
            TDeckTouchOutput::Tap(TDeckTouchAction::ToggleTheme)
        );

        // 5. Immediate double-tap inside 220 ms cooldown -> suppressed; after 220 ms -> fires.
        assert_eq!(
            sm.on_gt911_point(80, 185, 2_120, 4, false, true),
            TDeckTouchOutput::None
        );
        assert_eq!(sm.on_gt911_lift(2_210, 4, false), TDeckTouchOutput::None);
        assert_eq!(
            sm.on_gt911_point(80, 185, 2_300, 4, false, true),
            TDeckTouchOutput::None
        );
        assert_eq!(
            sm.on_gt911_lift(2_380, 4, false),
            TDeckTouchOutput::Tap(TDeckTouchAction::ToggleTheme)
        );
    }

    #[test]
    fn tdeck_s1_slide_off_and_modal_interruption_never_leak() {
        let mut sm = TDeckTouchMachine::new();

        // S-1: Start hold on PORT, slide off to THEME at 1.2 s, slide back onto PORT -> cancelled!
        assert_eq!(
            sm.on_gt911_point(230, 185, 1_000, 4, false, true),
            TDeckTouchOutput::None
        );
        assert_eq!(
            sm.on_gt911_point(80, 185, 2_200, 4, false, true),
            TDeckTouchOutput::None
        );
        assert!(!sm.is_lock_hold_active());
        assert_eq!(
            sm.on_gt911_point(230, 185, 2_300, 4, false, true),
            TDeckTouchOutput::None
        );
        assert_eq!(
            sm.on_poll_tick(4_500, 4, false, true),
            TDeckTouchOutput::None
        );
        assert_eq!(sm.on_gt911_lift(4_600, 4, false), TDeckTouchOutput::None);

        // Modal appears mid-tap on SEND -> cancels immediately; lifting AFTER modal exits stays inert!
        assert_eq!(
            sm.on_gt911_point(280, 224, 5_000, 1, false, true),
            TDeckTouchOutput::None
        );
        assert_eq!(
            sm.on_poll_tick(5_040, 1, true, false),
            TDeckTouchOutput::None
        );
        // Modal clears at t=5_120 while finger is still down -> SuppressedUntilLift blocks release!
        assert_eq!(sm.on_gt911_lift(5_150, 1, false), TDeckTouchOutput::None);

        // Touch starting under a modal stays suppressed even if modal closes before lift.
        assert_eq!(
            sm.on_gt911_point(160, 60, 6_000, 3, true, false),
            TDeckTouchOutput::None
        );
        assert_eq!(sm.on_gt911_lift(6_150, 3, false), TDeckTouchOutput::None);
    }

    #[test]
    fn tdeck_modal_locks_out_keyboard_trackball_roll_and_dashboard_clicks() {
        // Keyboard: Enter, Backspace, and Printable are ALL discarded under a modal.
        for ch in [b'\r', b'\n', 0x08, 0x7F, b'A', b'z', b' '] {
            assert_eq!(filter_tdeck_key(ch, true), None);
        }
        assert_eq!(filter_tdeck_key(b'\r', false), Some(TDeckKeyEvent::Enter));
        assert_eq!(
            filter_tdeck_key(0x08, false),
            Some(TDeckKeyEvent::Backspace)
        );
        assert_eq!(
            filter_tdeck_key(b'K', false),
            Some(TDeckKeyEvent::Printable(b'K'))
        );

        // Trackball roll: EVERY direction on EVERY page (esp. GW page 3 bridge!) is inert under a modal.
        let idle = TDeckRollPins::default();
        let dirs = [
            TDeckRollPins { left: true, ..idle },
            TDeckRollPins {
                right: true,
                ..idle
            },
            TDeckRollPins { up: true, ..idle },
            TDeckRollPins { down: true, ..idle },
        ];
        for page in 0..=4u8 {
            for d in dirs {
                assert_eq!(
                    classify_tdeck_roll(idle, d, page, true, 500),
                    TDeckRollAction::None,
                    "modal must block trackball roll on page {page}"
                );
            }
        }
        // Outside a modal, page 3 up/down toggles bridge and right advances page.
        assert_eq!(
            classify_tdeck_roll(idle, dirs[2], 3, false, 280),
            TDeckRollAction::ToggleBridgeMaster
        );
        assert_eq!(
            classify_tdeck_roll(idle, dirs[1], 0, false, 280),
            TDeckRollAction::NextPage
        );
        assert_eq!(
            classify_tdeck_roll(idle, dirs[1], 0, false, 279),
            TDeckRollAction::None
        );

        // Trackball click: modal gestures work; non-confirm modals (EnrollOpen, short FaultWipe)
        // NEVER fall through to Page 3 GW BRIDGE or OpenEnrollWindow!
        let confirm_ctx = TDeckClickContext {
            ui_page: 3,
            modal_active: true,
            pressed_under_modal: true,
            fault_mode: false,
            pending_pairing: false,
            pending_confirm: true,
            enroll_open: false,
            since_last_press_ms: 1_000,
        };
        assert_eq!(
            classify_tdeck_click_release(400, confirm_ctx),
            TDeckClickAction::ConfirmPendingAction
        );
        assert_eq!(
            classify_tdeck_click_release(100, confirm_ctx),
            TDeckClickAction::RejectPendingAction
        );
        assert_eq!(
            classify_tdeck_click_release(10, confirm_ctx),
            TDeckClickAction::None
        );

        // Under EnrollOpen, short tap cancels the enroll window cleanly (never leaking to Page 3
        // GW BRIDGE!), while bounce (< 25 ms) and >= 3 s hold stay None.
        let enroll_modal_ctx = TDeckClickContext {
            ui_page: 3,
            modal_active: true,
            pressed_under_modal: true,
            fault_mode: false,
            pending_pairing: false,
            pending_confirm: false,
            enroll_open: true,
            since_last_press_ms: 1_000,
        };
        assert_eq!(
            classify_tdeck_click_release(24, enroll_modal_ctx),
            TDeckClickAction::None
        );
        assert_eq!(
            classify_tdeck_click_release(25, enroll_modal_ctx),
            TDeckClickAction::CancelEnrollWindow
        );
        assert_eq!(
            classify_tdeck_click_release(100, enroll_modal_ctx),
            TDeckClickAction::CancelEnrollWindow
        );
        assert_eq!(
            classify_tdeck_click_release(2_999, enroll_modal_ctx),
            TDeckClickAction::CancelEnrollWindow
        );
        assert_eq!(
            classify_tdeck_click_release(3_000, enroll_modal_ctx),
            TDeckClickAction::None
        );
        assert_eq!(
            classify_tdeck_click_release(3_500, enroll_modal_ctx),
            TDeckClickAction::None
        );

        let fault_ctx = TDeckClickContext {
            ui_page: 3,
            modal_active: true,
            pressed_under_modal: true,
            fault_mode: true,
            pending_pairing: false,
            pending_confirm: false,
            enroll_open: false,
            since_last_press_ms: 1_000,
        };
        assert_eq!(
            classify_tdeck_click_release(4_999, fault_ctx),
            TDeckClickAction::None
        );
        assert_eq!(
            classify_tdeck_click_release(5_000, fault_ctx),
            TDeckClickAction::FactoryResetWipe
        );
        // Fault mode takes strict precedence even if enroll_open were ever passed true.
        let fault_with_enroll = TDeckClickContext {
            enroll_open: true,
            ..fault_ctx
        };
        assert_eq!(
            classify_tdeck_click_release(100, fault_with_enroll),
            TDeckClickAction::None
        );

        let dash_ctx = TDeckClickContext {
            ui_page: 3,
            modal_active: false,
            pressed_under_modal: false,
            fault_mode: false,
            pending_pairing: false,
            pending_confirm: false,
            enroll_open: false,
            since_last_press_ms: 250,
        };
        assert_eq!(
            classify_tdeck_click_release(100, dash_ctx),
            TDeckClickAction::DashboardClick(3)
        );
        assert_eq!(
            classify_tdeck_click_release(3_000, dash_ctx),
            TDeckClickAction::OpenEnrollWindow
        );
    }

    #[test]
    fn tdeck_t1_press_started_under_modal_never_leaks_after_modal_expires() {
        // Audit T-1: thumb pressed on BALL while EnrollOpen (or any modal) is active on Page 3
        // (GW), modal expires before thumb releases -> must NEVER fall through to GW BRIDGE or
        // OpenEnrollWindow!
        let expired_modal_ctx = TDeckClickContext {
            ui_page: 3,
            modal_active: false,
            pressed_under_modal: true,
            fault_mode: false,
            pending_pairing: false,
            pending_confirm: false,
            enroll_open: false,
            since_last_press_ms: 1_000,
        };
        assert_eq!(
            classify_tdeck_click_release(100, expired_modal_ctx),
            TDeckClickAction::None
        );
        assert_eq!(
            classify_tdeck_click_release(3_500, expired_modal_ctx),
            TDeckClickAction::None
        );
        // Audit T14 nit: modal appeared after press-down (modal_active=true, pressed_under_modal=false)
        // must STILL suppress dashboard fall-through at release.
        let appeared_modal_ctx = TDeckClickContext {
            ui_page: 3,
            modal_active: true,
            pressed_under_modal: false,
            fault_mode: false,
            pending_pairing: false,
            pending_confirm: false,
            enroll_open: false,
            since_last_press_ms: 1_000,
        };
        assert_eq!(
            classify_tdeck_click_release(100, appeared_modal_ctx),
            TDeckClickAction::None
        );
        assert_eq!(
            classify_tdeck_click_release(3_500, appeared_modal_ctx),
            TDeckClickAction::None
        );
        // Active confirm/pairing/fault-wipe gestures remain unaffected when pressed_under_modal=true.
        let pairing_ctx = TDeckClickContext {
            ui_page: 3,
            modal_active: true,
            pressed_under_modal: true,
            fault_mode: false,
            pending_pairing: true,
            pending_confirm: false,
            enroll_open: true,
            since_last_press_ms: 1_000,
        };
        assert_eq!(
            classify_tdeck_click_release(450, pairing_ctx),
            TDeckClickAction::ConfirmPairing
        );
        assert_eq!(
            classify_tdeck_click_release(80, pairing_ctx),
            TDeckClickAction::RejectPairing
        );
    }

    #[test]
    fn tdeck_gt911_landscape_mapping_clamps_bounds() {
        assert_eq!(map_gt911_landscape(0, 0), (0, 239));
        assert_eq!(map_gt911_landscape(239, 319), (319, 0));
        assert_eq!(map_gt911_landscape(999, 999), (319, 0));
    }
}
