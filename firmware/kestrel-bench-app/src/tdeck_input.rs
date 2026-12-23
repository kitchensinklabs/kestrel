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
//!   - [`TDeckRollFilter`] returns [`TDeckRollAction::None`] while any modal is active, while
//!     `GPIO0` center click is held down, and for [`TDECK_ROLL_POST_CLICK_GUARD_MS`] after click
//!     release, requires [`TDECK_ROLL_EDGE_THRESHOLD`] same-direction Hall edges (2 full magnet
//!     pulses) inside [`TDECK_ROLL_GESTURE_WINDOW_MS`] with a [`TDECK_ROLL_PRE_CLICK_SETTLE_MS`]
//!     pre-click cancel window, and never maps vertical roll to `GW BRIDGE` or `THEME`.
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
/// Minimum consecutive same-direction Hall-sensor **edges** (`4` edges = `2` full magnet
/// pulses, since each pulse produces both a falling and rising edge on `now != prev`) required
/// before a deliberate trackball roll is recognized. Filters sub-millimeter thumb micro-rolls.
pub const TDECK_ROLL_EDGE_THRESHOLD: u8 = 4;
/// Fixed-start gesture window (`300 ms`, anchored at edge 1) within which
/// [`TDECK_ROLL_EDGE_THRESHOLD`] same-direction Hall edges must arrive before the accumulator
/// expires and resets.
pub const TDECK_ROLL_GESTURE_WINDOW_MS: u64 = 300;
/// Brief settle delay (`60 ms`) after reaching [`TDECK_ROLL_EDGE_THRESHOLD`] before emitting the
/// roll action, so a heavy thumb press that rolls the ball right before `GPIO0` clicks cancels the
/// pending roll before any page change occurs.
pub const TDECK_ROLL_PRE_CLICK_SETTLE_MS: u64 = 60;
/// Post-click roll lockout (`350 ms`) after `GPIO0` center click releases so finger lift-off
/// wobble on the sphere cannot trigger page navigation.
pub const TDECK_ROLL_POST_CLICK_GUARD_MS: u64 = 350;
/// Post-roll click guard (`450 ms`): if a trackball roll just emitted an action (e.g., flipped
/// pages) less than `450 ms` before `GPIO0` press-down, a dashboard short click is suppressed so
/// the user never accidentally clicks a newly entered page (`GW BRIDGE` / `THEME`) they didn't
/// intend to act on.
pub const TDECK_CLICK_POST_ROLL_GUARD_MS: u64 = 450;
/// Minimum trackball click duration (`25 ms`) to filter switch bounce.
pub const TDECK_CLICK_MIN_MS: u64 = 25;
/// Maximum duration (`1_000 ms`, exclusive) for a dashboard short click so letting go early
/// during an aborted `3 s` `ENROLL` hold (e.g. `1.0..2.999 s` on Page 3 `GW` or Page 4 `RF`)
/// safely returns `None` instead of toggling `GW BRIDGE` or `THEME`.
pub const TDECK_CLICK_SHORT_MAX_MS: u64 = 1_000;
/// Continuous stable-HIGH duration (`30 ms`) required on `GPIO0` before a trackball click
/// release commits, so a brief mid-hold tactile-dome bounce cannot split a 3 s `ENROLL` hold into
/// an unintended `DashboardClick`.
pub const TDECK_CLICK_RELEASE_DEBOUNCE_MS: u64 = 30;
/// Deliberate trackball center-click hold (`400 ms`) required to confirm pairing or actions.
pub const TDECK_CLICK_CONFIRM_HOLD_MS: u64 = 400;
/// Deliberate trackball center-click hold (`3_000 ms`) required to open the enroll window.
pub const TDECK_CLICK_ENROLL_HOLD_MS: u64 = 3_000;
/// Deliberate trackball center-click hold (`5_000 ms`, `>= 75%` LOW duty across brief debounced
/// dome bounces) required for fault-mode factory wipe.
pub const TDECK_CLICK_FAULT_WIPE_MS: u64 = 5_000;
/// Minimum active-LOW duty cycle numerator (`3 / 4` = `75%`) required across `held_ms` for
/// long-hold outcomes (`ConfirmPairing`, `ConfirmPendingAction`, `OpenEnrollWindow`,
/// `FactoryResetWipe`), preventing intermittent contact chatter blips from bridging into a hold.
pub const TDECK_CLICK_HOLD_MIN_DUTY_NUM: u64 = 3;
/// Minimum active-LOW duty cycle denominator (`3 / 4` = `75%`) for long-hold outcomes.
pub const TDECK_CLICK_HOLD_MIN_DUTY_DEN: u64 = 4;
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

/// Dashboard action produced by a deliberate T-Deck trackball roll.
///
/// Trust-affecting (`GW BRIDGE`) and global visual (`THEME`) toggles are deliberately excluded
/// from trackball roll so stray sphere motion can never mutate trust state or blind the user.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TDeckRollAction {
    /// No navigation/action (including under any modal, during/around click, or Pages 3/4 vertical).
    None,
    /// Advance to the next UI page (`(page + 1) % 5`).
    NextPage,
    /// Return to the previous UI page (`(page + 4) % 5`).
    PrevPage,
    /// Page 1 (`CHAT`): cycle chat filter.
    CycleChatFilter,
    /// Pages 0 / 2: cycle target peer.
    CycleTargetPeer,
}

/// Cardinal Hall-sensor roll direction tracked by [`TDeckRollFilter`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RollDir {
    Left,
    Right,
    Up,
    Down,
}

impl RollDir {
    const fn to_action(self, ui_page: u8) -> TDeckRollAction {
        match self {
            Self::Right => TDeckRollAction::NextPage,
            Self::Left => TDeckRollAction::PrevPage,
            Self::Up | Self::Down => match ui_page {
                1 => TDeckRollAction::CycleChatFilter,
                0 | 2 => TDeckRollAction::CycleTargetPeer,
                // Pages 3 (GW) and 4 (RF): vertical roll is strictly inert (no bridge/theme flip).
                _ => TDeckRollAction::None,
            },
        }
    }
}

/// Stateful press-filtering accumulator for LilyGO T-Deck's 4-axis Hall-effect trackball.
///
/// Counts Hall-sensor **edges** (`now != prev`; 2 edges = 1 full magnet pulse) and enforces:
/// 1. Full lockout while `modal_active == true`, while `click_held == true` (`GPIO0` low), and for
///    [`TDECK_ROLL_POST_CLICK_GUARD_MS`] (`350 ms`) after `GPIO0` releases — always updating
///    `prev_pins` so locked-out edges never replay later.
/// 2. Sub-threshold accumulation and settling candidates are cleared immediately when `click_held`
///    becomes `true`.
/// 3. Requires [`TDECK_ROLL_EDGE_THRESHOLD`] (`4` edges = `2` full pulses) in one cardinal
///    direction within [`TDECK_ROLL_GESTURE_WINDOW_MS`] (`300 ms`), resetting on direction/axis
///    flip, simultaneous multi-axis squish, or window expiry.
/// 4. Holds a threshold-crossing candidate for [`TDECK_ROLL_PRE_CLICK_SETTLE_MS`] (`60 ms`) so
///    pre-click thumb landing rolls are cancelled if `GPIO0` clicks within the settle window.
/// 5. Enforces [`TDECK_ROLL_DEBOUNCE_MS`] (`280 ms`) cooldown between emitted actions and never
///    emits bridge or theme toggles from vertical rolls on Pages 3 or 4.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TDeckRollFilter {
    prev_pins: TDeckRollPins,
    click_was_held: bool,
    suppress_until_ms: u64,
    last_action_ms: Option<u64>,
    active_dir: Option<RollDir>,
    edge_count: u8,
    window_start_ms: u64,
    pending: Option<(RollDir, u64)>,
}

impl TDeckRollFilter {
    /// Create a new filter seeded with the live idle Hall-sensor pin levels.
    #[must_use]
    pub const fn new(initial_pins: TDeckRollPins) -> Self {
        Self {
            prev_pins: initial_pins,
            click_was_held: false,
            suppress_until_ms: 0,
            last_action_ms: None,
            active_dir: None,
            edge_count: 0,
            window_start_ms: 0,
            pending: None,
        }
    }

    /// Clear any in-progress gesture accumulation and pending pre-click settle candidate.
    const fn reset_gesture(&mut self) {
        self.active_dir = None;
        self.edge_count = 0;
        self.window_start_ms = 0;
        self.pending = None;
    }

    /// Monotonic timestamp (ms) of the most recently emitted non-`None` roll action, if any.
    #[must_use]
    pub const fn last_action_ms(&self) -> Option<u64> {
        self.last_action_ms
    }

    /// Returns `true` if a roll action was emitted less than [`TDECK_CLICK_POST_ROLL_GUARD_MS`]
    /// (`450 ms`) before `now_ms`, suppressing accidental `DashboardClick` activation right after
    /// rolling onto a new page.
    #[must_use]
    pub const fn click_guard_active(&self, now_ms: u64) -> bool {
        match self.last_action_ms {
            Some(last) => now_ms.saturating_sub(last) < TDECK_CLICK_POST_ROLL_GUARD_MS,
            None => false,
        }
    }

    /// Poll one tick of the trackball Hall sensors (`2 ms` cadence on `tdeck`).
    #[must_use]
    pub fn poll(
        &mut self,
        now_pins: TDeckRollPins,
        now_ms: u64,
        ui_page: u8,
        modal_active: bool,
        click_held: bool,
    ) -> TDeckRollAction {
        let e_left = now_pins.left != self.prev_pins.left;
        let e_right = now_pins.right != self.prev_pins.right;
        let e_up = now_pins.up != self.prev_pins.up;
        let e_down = now_pins.down != self.prev_pins.down;
        // Always track live pin state so edges accumulated during lockouts never replay later.
        self.prev_pins = now_pins;

        if click_held {
            self.click_was_held = true;
            self.reset_gesture();
            return TDeckRollAction::None;
        }
        if self.click_was_held {
            self.click_was_held = false;
            self.suppress_until_ms = now_ms.saturating_add(TDECK_ROLL_POST_CLICK_GUARD_MS);
            self.reset_gesture();
            return TDeckRollAction::None;
        }
        if modal_active || now_ms < self.suppress_until_ms {
            self.reset_gesture();
            return TDeckRollAction::None;
        }

        let active_edges = u8::from(e_left) + u8::from(e_right) + u8::from(e_up) + u8::from(e_down);
        let single_dir = if active_edges == 1 {
            Some(if e_right {
                RollDir::Right
            } else if e_left {
                RollDir::Left
            } else if e_up {
                RollDir::Up
            } else {
                RollDir::Down
            })
        } else {
            None
        };

        // If a deliberate roll crossed threshold and is in its pre-click settle window:
        // cancel on simultaneous multi-axis squish or any direction/axis flip, ignore same-dir
        // follow-through, and emit mapped to live `ui_page` once `ready_at_ms` is reached.
        if let Some((dir, ready_at_ms)) = self.pending {
            if active_edges > 1 || matches!(single_dir, Some(d) if d != dir) {
                self.reset_gesture();
                return TDeckRollAction::None;
            }
            if now_ms >= ready_at_ms {
                self.pending = None;
                self.active_dir = None;
                self.edge_count = 0;
                let action = dir.to_action(ui_page);
                if action != TDeckRollAction::None {
                    self.last_action_ms = Some(now_ms);
                }
                return action;
            }
            return TDeckRollAction::None;
        }

        // Post-action cooldown prevents runaway multi-page jumps from one flick.
        if let Some(last) = self.last_action_ms {
            if now_ms.saturating_sub(last) < TDECK_ROLL_DEBOUNCE_MS {
                self.active_dir = None;
                self.edge_count = 0;
                return TDeckRollAction::None;
            }
        }

        // Expire stale partial accumulation (fixed-start window anchored at edge 1).
        if self.active_dir.is_some()
            && now_ms.saturating_sub(self.window_start_ms) > TDECK_ROLL_GESTURE_WINDOW_MS
        {
            self.active_dir = None;
            self.edge_count = 0;
        }

        if active_edges == 0 {
            return TDeckRollAction::None;
        }
        // Simultaneous multi-direction/diagonal edge on the same poll tick is press squish -> reset.
        let Some(dir) = single_dir else {
            self.active_dir = None;
            self.edge_count = 0;
            return TDeckRollAction::None;
        };

        // Any direction or axis flip resets the gesture window and restarts from edge 1.
        if self.active_dir != Some(dir) {
            self.active_dir = Some(dir);
            self.edge_count = 1;
            self.window_start_ms = now_ms;
        } else {
            self.edge_count = self.edge_count.saturating_add(1);
        }

        if self.edge_count >= TDECK_ROLL_EDGE_THRESHOLD {
            self.active_dir = None;
            self.edge_count = 0;
            // Pages 3/4 vertical rolls are no-ops; don't consume cooldown or queue pending state.
            if dir.to_action(ui_page) != TDeckRollAction::None {
                self.pending = Some((dir, now_ms.saturating_add(TDECK_ROLL_PRE_CLICK_SETTLE_MS)));
            }
        }
        TDeckRollAction::None
    }
}

/// Debounced trackball center-click (`GPIO0`) event emitted by [`TDeckClickDebouncer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TDeckClickEvent {
    /// Button is idle (stable HIGH).
    Idle,
    /// First active-LOW sample starting a new press (latch page/modal/arm state here).
    Pressed,
    /// Press is actively held (including brief `< TDECK_CLICK_RELEASE_DEBOUNCE_MS` HIGH bounces).
    Holding,
    /// Release confirmed after [`TDECK_CLICK_RELEASE_DEBOUNCE_MS`] continuous HIGH samples.
    /// - `held_ms` measures the total span from press-down to the last LOW sample (used for
    ///   `400 ms` / `3 s` / `5 s` holds bridged across brief dome bounces).
    /// - `max_low_run_ms` measures the longest single continuous LOW run during the press (used
    ///   to floor short-press outcomes so two 1-sample contact blips 26–32 ms apart cannot merge
    ///   into a valid `>= 25 ms` click).
    /// - `total_low_ms` sums all continuous LOW run durations during the press (used to enforce
    ///   `>= 75%` active-LOW duty cycle on long holds so contact chatter blips cannot build a
    ///   `400 ms` / `3 s` / `5 s` hold).
    Released {
        held_ms: u64,
        max_low_run_ms: u64,
        total_low_ms: u64,
    },
}

/// Stable-HIGH release debouncer for T-Deck's `GPIO0` trackball tactile dome switch.
///
/// Prevents a single brief HIGH contact bounce mid-hold (e.g. at 2 s into a 3 s `ENROLL` hold)
/// from ending the press early into a `DashboardClick` and starting a spurious second press, while
/// tracking both `max_low_run_ms` (flooring short clicks against chatter merging) and
/// `total_low_ms` (enforcing `>= 75%` LOW duty on long holds so chatter blips cannot fabricate
/// pairing approvals, enroll opens, or factory wipes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TDeckClickDebouncer {
    press_start_ms: Option<u64>,
    last_low_ms: u64,
    cur_low_run_start_ms: Option<u64>,
    max_low_run_ms: u64,
    total_low_ms: u64,
    release_start_ms: Option<u64>,
}

impl TDeckClickDebouncer {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            press_start_ms: None,
            last_low_ms: 0,
            cur_low_run_start_ms: None,
            max_low_run_ms: 0,
            total_low_ms: 0,
            release_start_ms: None,
        }
    }

    /// Returns `true` while a press is active (including through `< 30 ms` HIGH bounces so
    /// [`TDeckRollFilter`] remains locked out across mid-hold dome chatter).
    #[must_use]
    pub const fn is_held(&self) -> bool {
        self.press_start_ms.is_some()
    }

    /// Poll one `GPIO0` sample (`pin_low == true` when pressed) at monotonic `now_ms`.
    #[must_use]
    pub fn poll(&mut self, pin_low: bool, now_ms: u64) -> TDeckClickEvent {
        if pin_low {
            self.last_low_ms = now_ms;
            self.release_start_ms = None;
            let run_start = *self.cur_low_run_start_ms.get_or_insert(now_ms);
            let run_ms = now_ms.saturating_sub(run_start);
            if run_ms > self.max_low_run_ms {
                self.max_low_run_ms = run_ms;
            }
            if self.press_start_ms.is_none() {
                self.press_start_ms = Some(now_ms);
                TDeckClickEvent::Pressed
            } else {
                TDeckClickEvent::Holding
            }
        } else if let Some(start_ms) = self.press_start_ms {
            if let Some(run_start) = self.cur_low_run_start_ms.take() {
                self.total_low_ms = self
                    .total_low_ms
                    .saturating_add(self.last_low_ms.saturating_sub(run_start));
            }
            let rel_start = *self.release_start_ms.get_or_insert(now_ms);
            if now_ms.saturating_sub(rel_start) >= TDECK_CLICK_RELEASE_DEBOUNCE_MS {
                self.press_start_ms = None;
                self.release_start_ms = None;
                let max_low_run_ms = self.max_low_run_ms;
                let total_low_ms = self.total_low_ms;
                self.max_low_run_ms = 0;
                self.total_low_ms = 0;
                let held_ms = self.last_low_ms.saturating_sub(start_ms);
                TDeckClickEvent::Released {
                    held_ms,
                    max_low_run_ms,
                    total_low_ms,
                }
            } else {
                TDeckClickEvent::Holding
            }
        } else {
            self.cur_low_run_start_ms = None;
            TDeckClickEvent::Idle
        }
    }
}

/// State snapshot evaluated when T-Deck's trackball center click (`GPIO0`) is released.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TDeckClickContext {
    /// Live UI page at release time.
    pub ui_page: u8,
    /// UI page latched at `GPIO0` press-down (`TDeckClickEvent::Pressed`). Matching `finish_touch`,
    /// if the page changed between press and release (`ui_page != press_page`), `DashboardClick`
    /// is suppressed (`None`) so a click never acts on a page that is no longer shown.
    pub press_page: u8,
    /// Longest continuous LOW run (ms) observed during this press by [`TDeckClickDebouncer`].
    /// Floors short-press outcomes (`DashboardClick`, `RejectPairing`, `RejectPendingAction`,
    /// `CancelEnrollWindow`) at [`TDECK_CLICK_MIN_MS`] so two 1-sample blips 26–32 ms apart
    /// cannot merge into a spurious click.
    pub max_low_run_ms: u64,
    /// Sum of all continuous LOW run durations (ms) observed during this press by
    /// [`TDeckClickDebouncer`]. Long-hold outcomes (`ConfirmPairing`, `ConfirmPendingAction`,
    /// `OpenEnrollWindow`, `FactoryResetWipe`) require `total_low_ms >= 75%` of `held_ms` so
    /// intermittent contact chatter blips cannot fabricate a hold.
    pub total_low_ms: u64,
    pub modal_active: bool,
    /// Latched at trackball press-down (`true` if any focus modal was active when `GPIO0` went
    /// low). Prevents a press begun under a modal (e.g. `EnrollOpen`) from falling through to a
    /// dashboard action (`GW BRIDGE`) if the modal expires before the thumb lifts (`T-1`).
    pub pressed_under_modal: bool,
    /// Latched at trackball press-down (`true` if `TDeckRollFilter` emitted a roll action within
    /// [`TDECK_CLICK_POST_ROLL_GUARD_MS`] before `GPIO0` closed). Suppresses `DashboardClick` so
    /// a roll-to-click sequence can never silently toggle `GW BRIDGE` or `THEME` on a page the
    /// user just drifted onto.
    pub recent_roll: bool,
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
    /// No action (short bounce, low-duty chatter, cooldown, or non-confirm modal).
    None,
    /// `FaultWipe` `>= 5 s` hold (`>= 75%` LOW duty across brief dome bounces) -> factory wipe.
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

const fn has_hold_duty(held_ms: u64, total_low_ms: u64) -> bool {
    total_low_ms.saturating_mul(TDECK_CLICK_HOLD_MIN_DUTY_DEN)
        >= held_ms.saturating_mul(TDECK_CLICK_HOLD_MIN_DUTY_NUM)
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
    if ctx.fault_mode {
        if held_ms >= TDECK_CLICK_FAULT_WIPE_MS && has_hold_duty(held_ms, ctx.total_low_ms) {
            TDeckClickAction::FactoryResetWipe
        } else {
            TDeckClickAction::None
        }
    } else if ctx.pending_pairing {
        if held_ms >= TDECK_CLICK_CONFIRM_HOLD_MS {
            if ctx.total_low_ms >= TDECK_CLICK_CONFIRM_HOLD_MS
                && has_hold_duty(held_ms, ctx.total_low_ms)
            {
                TDeckClickAction::ConfirmPairing
            } else {
                TDeckClickAction::None
            }
        } else if held_ms >= TDECK_CLICK_MIN_MS && ctx.max_low_run_ms >= TDECK_CLICK_MIN_MS {
            TDeckClickAction::RejectPairing
        } else {
            TDeckClickAction::None
        }
    } else if ctx.pending_confirm {
        if held_ms >= TDECK_CLICK_CONFIRM_HOLD_MS {
            if ctx.total_low_ms >= TDECK_CLICK_CONFIRM_HOLD_MS
                && has_hold_duty(held_ms, ctx.total_low_ms)
            {
                TDeckClickAction::ConfirmPendingAction
            } else {
                TDeckClickAction::None
            }
        } else if held_ms >= TDECK_CLICK_MIN_MS && ctx.max_low_run_ms >= TDECK_CLICK_MIN_MS {
            TDeckClickAction::RejectPendingAction
        } else {
            TDeckClickAction::None
        }
    } else if ctx.enroll_open {
        if held_ms >= TDECK_CLICK_MIN_MS
            && ctx.max_low_run_ms >= TDECK_CLICK_MIN_MS
            && held_ms < TDECK_CLICK_ENROLL_HOLD_MS
        {
            TDeckClickAction::CancelEnrollWindow
        } else {
            TDeckClickAction::None
        }
    } else if ctx.modal_active || ctx.pressed_under_modal {
        // Under a press that started under a modal which expired before release (`T-1`), or a
        // modal that opened mid-press, ball clicks NEVER leak to dashboard controls.
        TDeckClickAction::None
    } else if held_ms >= TDECK_CLICK_ENROLL_HOLD_MS {
        if has_hold_duty(held_ms, ctx.total_low_ms) {
            TDeckClickAction::OpenEnrollWindow
        } else {
            TDeckClickAction::None
        }
    } else if held_ms >= TDECK_CLICK_MIN_MS
        && ctx.max_low_run_ms >= TDECK_CLICK_MIN_MS
        && held_ms < TDECK_CLICK_SHORT_MAX_MS
        && !ctx.recent_roll
        && ctx.ui_page == ctx.press_page
        && ctx.since_last_press_ms >= TDECK_CLICK_COOLDOWN_MS
    {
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

        // Trackball roll: EVERY direction on EVERY page is inert under a modal (even with
        // full multi-pulse deliberate rolls past the settle window).
        let idle = TDeckRollPins::default();
        let pulse_pin = |idx: usize, high: bool| match idx {
            0 => TDeckRollPins { left: high, ..idle },
            1 => TDeckRollPins {
                right: high,
                ..idle
            },
            2 => TDeckRollPins { up: high, ..idle },
            _ => TDeckRollPins { down: high, ..idle },
        };
        for page in 0..=4u8 {
            for dir_idx in 0..4usize {
                let mut rf = TDeckRollFilter::new(idle);
                let mut t = 1_000u64;
                for edge in 0..8usize {
                    let pins = pulse_pin(dir_idx, edge % 2 == 0);
                    assert_eq!(
                        rf.poll(pins, t, page, true, false),
                        TDeckRollAction::None,
                        "modal must block trackball roll on page {page}"
                    );
                    t += 10;
                }
                assert_eq!(
                    rf.poll(idle, t + TDECK_ROLL_PRE_CLICK_SETTLE_MS, page, true, false),
                    TDeckRollAction::None
                );
            }
        }
        // Outside a modal: single edge MUST NOT fire; 4 edges (2 full pulses) + settle fires
        // NextPage, and Pages 3 (GW) / 4 (RF) vertical rolls stay strictly None.
        let mut rf = TDeckRollFilter::new(idle);
        assert_eq!(
            rf.poll(pulse_pin(1, true), 1_000, 0, false, false),
            TDeckRollAction::None,
            "single Hall edge must not trigger navigation"
        );
        // Complete 4 edges right (2 full pulses: H, L, H, L) then settle 60 ms -> NextPage!
        assert_eq!(
            rf.poll(pulse_pin(1, false), 1_010, 0, false, false),
            TDeckRollAction::None
        );
        assert_eq!(
            rf.poll(pulse_pin(1, true), 1_020, 0, false, false),
            TDeckRollAction::None
        );
        assert_eq!(
            rf.poll(pulse_pin(1, false), 1_030, 0, false, false),
            TDeckRollAction::None
        );
        assert_eq!(
            rf.poll(
                idle,
                1_030 + TDECK_ROLL_PRE_CLICK_SETTLE_MS - 1,
                0,
                false,
                false
            ),
            TDeckRollAction::None
        );
        assert_eq!(
            rf.poll(
                idle,
                1_030 + TDECK_ROLL_PRE_CLICK_SETTLE_MS,
                0,
                false,
                false
            ),
            TDeckRollAction::NextPage
        );
        // Inside 280 ms debounce after emission -> another 4-edge roll is ignored.
        let mut t_cool = 1_090 + 20;
        for edge in 0..4usize {
            assert_eq!(
                rf.poll(pulse_pin(1, edge % 2 == 0), t_cool, 0, false, false),
                TDeckRollAction::None
            );
            t_cool += 10;
        }
        assert_eq!(
            rf.poll(
                idle,
                t_cool + TDECK_ROLL_PRE_CLICK_SETTLE_MS,
                0,
                false,
                false
            ),
            TDeckRollAction::None
        );

        // Trackball click: modal gestures work; non-confirm modals (EnrollOpen, short FaultWipe)
        // NEVER fall through to Page 3 GW BRIDGE or OpenEnrollWindow!
        let confirm_ctx = TDeckClickContext {
            ui_page: 3,
            press_page: 3,
            max_low_run_ms: 100,
            total_low_ms: 400,
            modal_active: true,
            pressed_under_modal: true,
            recent_roll: false,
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
            press_page: 3,
            max_low_run_ms: 100,
            total_low_ms: 100,
            modal_active: true,
            pressed_under_modal: true,
            recent_roll: false,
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
            press_page: 3,
            max_low_run_ms: 2_180,
            total_low_ms: 4_960,
            modal_active: true,
            pressed_under_modal: true,
            recent_roll: false,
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
        // 5 s bounced hold (max_low_run_ms=2_180 < 5_000, total_low_ms=4_960 >= 75%) fires wipe!
        assert_eq!(
            classify_tdeck_click_release(5_000, fault_ctx),
            TDeckClickAction::FactoryResetWipe
        );
        // Fault mode takes strict precedence even if enroll_open/pending_pairing were ever true.
        let fault_with_enroll = TDeckClickContext {
            enroll_open: true,
            pending_pairing: true,
            ..fault_ctx
        };
        assert_eq!(
            classify_tdeck_click_release(100, fault_with_enroll),
            TDeckClickAction::None
        );
        assert_eq!(
            classify_tdeck_click_release(
                5_000,
                TDeckClickContext {
                    total_low_ms: 500,
                    ..fault_with_enroll
                }
            ),
            TDeckClickAction::None
        );
        // Short low-duty fault-mode presses never fall through to pending_pairing / pending_confirm.
        assert_eq!(
            classify_tdeck_click_release(
                100,
                TDeckClickContext {
                    max_low_run_ms: 30,
                    total_low_ms: 30,
                    pending_pairing: true,
                    pending_confirm: false,
                    ..fault_ctx
                }
            ),
            TDeckClickAction::None
        );
        assert_eq!(
            classify_tdeck_click_release(
                100,
                TDeckClickContext {
                    max_low_run_ms: 30,
                    total_low_ms: 30,
                    pending_pairing: false,
                    pending_confirm: true,
                    ..fault_ctx
                }
            ),
            TDeckClickAction::None
        );

        let dash_ctx = TDeckClickContext {
            ui_page: 3,
            press_page: 3,
            max_low_run_ms: 100,
            total_low_ms: 3_000,
            modal_active: false,
            pressed_under_modal: false,
            recent_roll: false,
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
            classify_tdeck_click_release(999, dash_ctx),
            TDeckClickAction::DashboardClick(3)
        );
        // Aborted 3 s ENROLL hold (1.0..2.999 s) must NEVER toggle Page 3 GW BRIDGE!
        assert_eq!(
            classify_tdeck_click_release(1_000, dash_ctx),
            TDeckClickAction::None
        );
        assert_eq!(
            classify_tdeck_click_release(2_500, dash_ctx),
            TDeckClickAction::None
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
            press_page: 3,
            max_low_run_ms: 100,
            total_low_ms: 3_500,
            modal_active: false,
            pressed_under_modal: true,
            recent_roll: false,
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
            press_page: 3,
            max_low_run_ms: 100,
            total_low_ms: 3_500,
            modal_active: true,
            pressed_under_modal: false,
            recent_roll: false,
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
            press_page: 3,
            max_low_run_ms: 80,
            total_low_ms: 450,
            modal_active: true,
            pressed_under_modal: true,
            recent_roll: false,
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

    fn feed_edges_expect_none(
        rf: &mut TDeckRollFilter,
        make_pin: impl Fn(bool) -> TDeckRollPins,
        count: usize,
        start_ms: u64,
        step_ms: u64,
        ui_page: u8,
        click_held: bool,
    ) -> u64 {
        let mut t = start_ms;
        for i in 0..count {
            let pins = make_pin(i % 2 == 0);
            assert_eq!(
                rf.poll(pins, t, ui_page, false, click_held),
                TDeckRollAction::None,
                "unexpected roll action at edge {i} (t={t}ms)"
            );
            t += step_ms;
        }
        t
    }

    #[test]
    fn tdeck_roll_suppressed_while_gpio0_low_and_during_post_release_guard() {
        let idle = TDeckRollPins::default();
        let right = |h: bool| TDeckRollPins { right: h, ..idle };
        let mut rf = TDeckRollFilter::new(idle);

        // Simulate a 3.5 s ENROLL hold with continuous Hall roll edges while GPIO0 is low.
        let t_rel = feed_edges_expect_none(&mut rf, right, 35, 1_000, 100, 0, true);

        // Release GPIO0 at `t_rel`: enters 350 ms post-click guard; rolls inside guard are ignored.
        assert_eq!(rf.poll(idle, t_rel, 0, false, false), TDeckRollAction::None);
        let t_mid = feed_edges_expect_none(&mut rf, right, 6, t_rel + 20, 20, 0, false);
        assert_eq!(
            rf.poll(
                idle,
                t_mid + TDECK_ROLL_PRE_CLICK_SETTLE_MS,
                0,
                false,
                false
            ),
            TDeckRollAction::None
        );
        // Even 1 ms before guard expiry, an edge does not accumulate.
        assert_eq!(
            rf.poll(
                right(true),
                t_rel + TDECK_ROLL_POST_CLICK_GUARD_MS - 1,
                0,
                false,
                false
            ),
            TDeckRollAction::None
        );

        // After the 350 ms guard expires, a deliberate 4-edge (2-pulse) right roll works cleanly.
        let t_ok = t_rel + TDECK_ROLL_POST_CLICK_GUARD_MS + 10;
        let t_after = feed_edges_expect_none(
            &mut rf,
            |h| TDeckRollPins { right: !h, ..idle },
            usize::from(TDECK_ROLL_EDGE_THRESHOLD),
            t_ok,
            10,
            0,
            false,
        );
        assert_eq!(
            rf.poll(
                idle,
                t_after - 10 + TDECK_ROLL_PRE_CLICK_SETTLE_MS,
                0,
                false,
                false
            ),
            TDeckRollAction::NextPage
        );
    }

    #[test]
    fn tdeck_roll_clears_sub_threshold_and_settling_accumulation_on_click_press() {
        let idle = TDeckRollPins::default();
        let right = |h: bool| TDeckRollPins { right: h, ..idle };
        let mut rf = TDeckRollFilter::new(idle);

        // 1. Sub-threshold pre-click landing wobble (3 edges < 4) then GPIO0 press-down.
        let t1 = feed_edges_expect_none(&mut rf, right, 3, 1_000, 10, 0, false);
        // Press & release GPIO0 -> clears sub-threshold count.
        assert_eq!(
            rf.poll(right(true), t1, 0, false, true),
            TDeckRollAction::None
        );
        assert_eq!(
            rf.poll(right(true), t1 + 50, 0, false, false),
            TDeckRollAction::None
        );
        // After post-click guard, ONE more edge must NOT complete the cleared 3-edge sequence!
        let t_after_guard = t1 + 50 + TDECK_ROLL_POST_CLICK_GUARD_MS + 10;
        assert_eq!(
            rf.poll(right(false), t_after_guard, 0, false, false),
            TDeckRollAction::None
        );
        assert_eq!(
            rf.poll(
                right(false),
                t_after_guard + TDECK_ROLL_PRE_CLICK_SETTLE_MS,
                0,
                false,
                false
            ),
            TDeckRollAction::None
        );

        // 2. Heavy thumb press that crosses 4 edges right before GPIO0 clicks within 60 ms settle!
        let t2 = t_after_guard + 500;
        let t_crossed = feed_edges_expect_none(&mut rf, right, 4, t2, 10, 0, false);
        // 20 ms after crossing threshold (< 60 ms settle), GPIO0 goes low -> cancels pending roll!
        assert_eq!(
            rf.poll(idle, t_crossed + 10, 0, false, true),
            TDeckRollAction::None
        );
        assert_eq!(
            rf.poll(idle, t_crossed + 80, 0, false, false),
            TDeckRollAction::None
        );
        assert_eq!(
            rf.poll(
                idle,
                t_crossed + 80 + TDECK_ROLL_POST_CLICK_GUARD_MS + 100,
                0,
                false,
                false
            ),
            TDeckRollAction::None
        );
    }

    #[test]
    fn tdeck_roll_window_resets_on_direction_flip_axis_flip_and_expiry() {
        let idle = TDeckRollPins::default();
        let mut rf = TDeckRollFilter::new(idle);

        // 1. Direction flip (Right x3 then Left x1) resets accumulation; 3 more Left edges needed.
        assert_eq!(
            rf.poll(
                TDeckRollPins {
                    right: true,
                    ..idle
                },
                1_000,
                0,
                false,
                false
            ),
            TDeckRollAction::None
        );
        assert_eq!(rf.poll(idle, 1_010, 0, false, false), TDeckRollAction::None);
        assert_eq!(
            rf.poll(
                TDeckRollPins {
                    right: true,
                    ..idle
                },
                1_020,
                0,
                false,
                false
            ),
            TDeckRollAction::None
        );
        // Flip direction to Left (edge 1 of Left, clears Right's 3 edges)
        assert_eq!(
            rf.poll(
                TDeckRollPins {
                    right: true,
                    left: true,
                    ..idle
                },
                1_030,
                0,
                false,
                false
            ),
            TDeckRollAction::None
        );
        // Flip axis to Up (clears Left's 1 edge)
        assert_eq!(
            rf.poll(
                TDeckRollPins {
                    right: true,
                    left: true,
                    up: true,
                    ..idle
                },
                1_040,
                0,
                false,
                false
            ),
            TDeckRollAction::None
        );
        // Only 2 more Up edges (total 3 < 4) -> must NOT fire.
        assert_eq!(
            rf.poll(
                TDeckRollPins {
                    right: true,
                    left: true,
                    up: false,
                    ..idle
                },
                1_050,
                0,
                false,
                false
            ),
            TDeckRollAction::None
        );
        assert_eq!(
            rf.poll(
                TDeckRollPins {
                    right: true,
                    left: true,
                    up: true,
                    ..idle
                },
                1_060,
                0,
                false,
                false
            ),
            TDeckRollAction::None
        );
        assert_eq!(
            rf.poll(
                TDeckRollPins {
                    right: true,
                    left: true,
                    up: true,
                    ..idle
                },
                1_060 + TDECK_ROLL_PRE_CLICK_SETTLE_MS,
                0,
                false,
                false
            ),
            TDeckRollAction::None
        );

        // 2. Window expiry (> 300 ms): 3 edges followed by > 300 ms pause + 1 edge must NOT fire.
        let mut rf2 = TDeckRollFilter::new(idle);
        let right = |h: bool| TDeckRollPins { right: h, ..idle };
        let _ = feed_edges_expect_none(&mut rf2, right, 3, 2_000, 20, 0, false);
        let t_expired = 2_000 + TDECK_ROLL_GESTURE_WINDOW_MS + 1;
        assert_eq!(
            rf2.poll(right(false), t_expired, 0, false, false),
            TDeckRollAction::None
        );
        assert_eq!(
            rf2.poll(
                right(false),
                t_expired + TDECK_ROLL_PRE_CLICK_SETTLE_MS,
                0,
                false,
                false
            ),
            TDeckRollAction::None
        );

        // 3. Simultaneous multi-axis squish resets accumulator cleanly.
        let mut rf3 = TDeckRollFilter::new(idle);
        let _ = feed_edges_expect_none(&mut rf3, right, 3, 3_000, 10, 0, false);
        // Both right and up change on the same tick -> squish reset!
        assert_eq!(
            rf3.poll(
                TDeckRollPins {
                    right: false,
                    up: true,
                    ..idle
                },
                3_030,
                0,
                false,
                false
            ),
            TDeckRollAction::None
        );
        assert_eq!(
            rf3.poll(
                TDeckRollPins {
                    right: false,
                    up: true,
                    ..idle
                },
                3_030 + TDECK_ROLL_PRE_CLICK_SETTLE_MS,
                0,
                false,
                false
            ),
            TDeckRollAction::None
        );
    }

    #[test]
    fn tdeck_roll_vertical_is_inert_on_gw_page3_and_rf_page4_but_works_on_pages_0_1_2() {
        let idle = TDeckRollPins::default();
        fn up(h: bool) -> TDeckRollPins {
            TDeckRollPins {
                up: h,
                ..TDeckRollPins::default()
            }
        }
        fn down(h: bool) -> TDeckRollPins {
            TDeckRollPins {
                down: h,
                ..TDeckRollPins::default()
            }
        }

        // Pages 3 (GW) and 4 (RF): deliberate vertical rolls (up and down) MUST return None!
        for page in [3u8, 4u8] {
            for dir_fn in [up as fn(bool) -> TDeckRollPins, down] {
                let mut rf = TDeckRollFilter::new(idle);
                let t_end = feed_edges_expect_none(&mut rf, dir_fn, 6, 1_000, 10, page, false);
                assert_eq!(
                    rf.poll(
                        idle,
                        t_end + TDECK_ROLL_PRE_CLICK_SETTLE_MS,
                        page,
                        false,
                        false
                    ),
                    TDeckRollAction::None,
                    "vertical roll must never mutate bridge/theme on page {page}"
                );
            }
        }

        // Pages 0, 1, 2: deliberate 4-edge (2-pulse) vertical rolls still work cleanly.
        let expected = [
            (0u8, TDeckRollAction::CycleTargetPeer),
            (1u8, TDeckRollAction::CycleChatFilter),
            (2u8, TDeckRollAction::CycleTargetPeer),
        ];
        for (page, want) in expected {
            let mut rf = TDeckRollFilter::new(idle);
            let t_end = feed_edges_expect_none(
                &mut rf,
                up,
                usize::from(TDECK_ROLL_EDGE_THRESHOLD),
                1_000,
                10,
                page,
                false,
            );
            assert_eq!(
                rf.poll(
                    idle,
                    t_end - 10 + TDECK_ROLL_PRE_CLICK_SETTLE_MS,
                    page,
                    false,
                    false
                ),
                want,
                "deliberate vertical roll should still work on page {page}"
            );
        }
    }

    #[test]
    fn tdeck_roll_resting_mid_pulse_return_to_high_never_fires() {
        // Ball rests mid-pulse with a Hall pin low for > 300 ms, then settles back to high:
        // that produces only 1 edge (< 4) and MUST NOT trigger navigation.
        let low_right = TDeckRollPins {
            right: true,
            ..TDeckRollPins::default()
        };
        let idle = TDeckRollPins::default();
        let mut rf = TDeckRollFilter::new(low_right);

        // Rest idle for 500 ms with right pin stuck low.
        assert_eq!(
            rf.poll(low_right, 1_000, 0, false, false),
            TDeckRollAction::None
        );
        assert_eq!(
            rf.poll(low_right, 1_500, 0, false, false),
            TDeckRollAction::None
        );
        // Pin relaxes back to high (single edge) -> must stay None past settle window.
        assert_eq!(rf.poll(idle, 1_502, 0, false, false), TDeckRollAction::None);
        assert_eq!(
            rf.poll(
                idle,
                1_502 + TDECK_ROLL_PRE_CLICK_SETTLE_MS + 100,
                0,
                false,
                false
            ),
            TDeckRollAction::None
        );
    }

    #[test]
    fn tdeck_click_debouncer_bridges_mid_hold_bounce_and_does_not_inflate_glitches() {
        let mut db = TDeckClickDebouncer::new();
        assert!(!db.is_held());

        // 1. 3.2 s ENROLL hold with a 20 ms HIGH dome bounce at t=2_000..2_020 ms.
        assert_eq!(db.poll(true, 1_000), TDeckClickEvent::Pressed);
        assert!(db.is_held());
        assert_eq!(db.poll(true, 1_998), TDeckClickEvent::Holding);
        // 20 ms bounce HIGH (< 30 ms debounce) must stay Holding!
        for t in (2_000..2_020).step_by(2) {
            assert_eq!(db.poll(false, t), TDeckClickEvent::Holding);
            assert!(db.is_held());
        }
        // Returns LOW at 2_020 ms and stays held until 4_200 ms.
        assert_eq!(db.poll(true, 2_020), TDeckClickEvent::Holding);
        assert_eq!(db.poll(true, 4_200), TDeckClickEvent::Holding);
        // True release: stays HIGH for 28 ms -> still Holding; at 30 ms -> Released!
        assert_eq!(db.poll(false, 4_202), TDeckClickEvent::Holding);
        assert_eq!(
            db.poll(false, 4_202 + TDECK_CLICK_RELEASE_DEBOUNCE_MS - 1),
            TDeckClickEvent::Holding
        );
        assert_eq!(
            db.poll(false, 4_202 + TDECK_CLICK_RELEASE_DEBOUNCE_MS),
            TDeckClickEvent::Released {
                held_ms: 3_200,
                max_low_run_ms: 2_180,
                total_low_ms: 3_178,
            }
        );
        assert!(!db.is_held());
        assert_eq!(db.poll(false, 4_300), TDeckClickEvent::Idle);
        // Bounced 3.2 s hold (99.3% LOW duty) cleanly fires OpenEnrollWindow!
        assert_eq!(
            classify_tdeck_click_release(
                3_200,
                TDeckClickContext {
                    ui_page: 0,
                    press_page: 0,
                    max_low_run_ms: 2_180,
                    total_low_ms: 3_178,
                    modal_active: false,
                    pressed_under_modal: false,
                    recent_roll: false,
                    fault_mode: false,
                    pending_pairing: false,
                    pending_confirm: false,
                    enroll_open: false,
                    since_last_press_ms: 1_000,
                }
            ),
            TDeckClickAction::OpenEnrollWindow
        );

        // 2. Short 10 ms glitch must NOT be inflated by the 30 ms release debounce into >= 25 ms!
        assert_eq!(db.poll(true, 5_000), TDeckClickEvent::Pressed);
        assert_eq!(db.poll(true, 5_010), TDeckClickEvent::Holding);
        assert_eq!(db.poll(false, 5_012), TDeckClickEvent::Holding);
        assert_eq!(
            db.poll(false, 5_012 + TDECK_CLICK_RELEASE_DEBOUNCE_MS),
            TDeckClickEvent::Released {
                held_ms: 10,
                max_low_run_ms: 10,
                total_low_ms: 10,
            }
        );

        // 3. Audit v2 Item 1: two 1-sample contact chatter blips 28 ms apart (< 30 ms debounce)
        //    produce held_ms=28 >= 25 ms, but max_low_run_ms=0 < 25 ms -> MUST return None across
        //    ALL FOUR short-press outcomes (DashboardClick, RejectPairing, RejectPendingAction,
        //    CancelEnrollWindow)! Also pin exact 24 vs 25 ms floor on max_low_run_ms.
        assert_eq!(db.poll(true, 6_000), TDeckClickEvent::Pressed);
        for t in (6_002..6_028).step_by(2) {
            assert_eq!(db.poll(false, t), TDeckClickEvent::Holding);
        }
        assert_eq!(db.poll(true, 6_028), TDeckClickEvent::Holding);
        assert_eq!(db.poll(false, 6_030), TDeckClickEvent::Holding);
        let rel = db.poll(false, 6_030 + TDECK_CLICK_RELEASE_DEBOUNCE_MS);
        assert_eq!(
            rel,
            TDeckClickEvent::Released {
                held_ms: 28,
                max_low_run_ms: 0,
                total_low_ms: 0,
            }
        );
        let (held_ms, max_low_run_ms, total_low_ms) = (28u64, 0u64, 0u64);
        let base_chatter = TDeckClickContext {
            ui_page: 3,
            press_page: 3,
            max_low_run_ms,
            total_low_ms,
            modal_active: false,
            pressed_under_modal: false,
            recent_roll: false,
            fault_mode: false,
            pending_pairing: false,
            pending_confirm: false,
            enroll_open: false,
            since_last_press_ms: 1_000,
        };
        // DashboardClick (Page 3 GW BRIDGE) -> None
        assert_eq!(
            classify_tdeck_click_release(held_ms, base_chatter),
            TDeckClickAction::None
        );
        // RejectPairing -> None
        assert_eq!(
            classify_tdeck_click_release(
                held_ms,
                TDeckClickContext {
                    modal_active: true,
                    pending_pairing: true,
                    ..base_chatter
                }
            ),
            TDeckClickAction::None
        );
        // RejectPendingAction -> None
        assert_eq!(
            classify_tdeck_click_release(
                held_ms,
                TDeckClickContext {
                    modal_active: true,
                    pending_confirm: true,
                    ..base_chatter
                }
            ),
            TDeckClickAction::None
        );
        // CancelEnrollWindow -> None
        assert_eq!(
            classify_tdeck_click_release(
                held_ms,
                TDeckClickContext {
                    modal_active: true,
                    enroll_open: true,
                    ..base_chatter
                }
            ),
            TDeckClickAction::None
        );
        // Exact 24 vs 25 ms boundary on max_low_run_ms across all 4 short-press paths:
        let run24 = TDeckClickContext {
            max_low_run_ms: 24,
            total_low_ms: 24,
            ..base_chatter
        };
        let run25 = TDeckClickContext {
            max_low_run_ms: 25,
            total_low_ms: 25,
            ..base_chatter
        };
        assert_eq!(
            classify_tdeck_click_release(100, run24),
            TDeckClickAction::None
        );
        assert_eq!(
            classify_tdeck_click_release(100, run25),
            TDeckClickAction::DashboardClick(3)
        );
        assert_eq!(
            classify_tdeck_click_release(
                100,
                TDeckClickContext {
                    modal_active: true,
                    pending_pairing: true,
                    ..run24
                }
            ),
            TDeckClickAction::None
        );
        assert_eq!(
            classify_tdeck_click_release(
                100,
                TDeckClickContext {
                    modal_active: true,
                    pending_pairing: true,
                    ..run25
                }
            ),
            TDeckClickAction::RejectPairing
        );
        assert_eq!(
            classify_tdeck_click_release(
                100,
                TDeckClickContext {
                    modal_active: true,
                    pending_confirm: true,
                    ..run24
                }
            ),
            TDeckClickAction::None
        );
        assert_eq!(
            classify_tdeck_click_release(
                100,
                TDeckClickContext {
                    modal_active: true,
                    pending_confirm: true,
                    ..run25
                }
            ),
            TDeckClickAction::RejectPendingAction
        );
        assert_eq!(
            classify_tdeck_click_release(
                100,
                TDeckClickContext {
                    modal_active: true,
                    enroll_open: true,
                    ..run24
                }
            ),
            TDeckClickAction::None
        );
        assert_eq!(
            classify_tdeck_click_release(
                100,
                TDeckClickContext {
                    modal_active: true,
                    enroll_open: true,
                    ..run25
                }
            ),
            TDeckClickAction::CancelEnrollWindow
        );

        // 4. Audit v3: chatter blips CANNOT fabricate long holds (>= 75% LOW duty required)!
        //    (a) 14 one-sample blips 32 ms apart -> held_ms=416, total_low_ms=0 -> None under
        //        pending pairing AND under pending confirm!
        let mut t = 10_000u64;
        for i in 0..14u64 {
            let ev = db.poll(true, t);
            assert_eq!(
                ev,
                if i == 0 {
                    TDeckClickEvent::Pressed
                } else {
                    TDeckClickEvent::Holding
                }
            );
            if i < 13 {
                for gap in (2..32u64).step_by(2) {
                    assert_eq!(db.poll(false, t + gap), TDeckClickEvent::Holding);
                }
                t += 32;
            }
        }
        assert_eq!(db.poll(false, t + 2), TDeckClickEvent::Holding);
        assert_eq!(
            db.poll(false, t + 2 + TDECK_CLICK_RELEASE_DEBOUNCE_MS),
            TDeckClickEvent::Released {
                held_ms: 416,
                max_low_run_ms: 0,
                total_low_ms: 0,
            }
        );
        assert_eq!(
            classify_tdeck_click_release(
                416,
                TDeckClickContext {
                    modal_active: true,
                    pending_pairing: true,
                    ..base_chatter
                }
            ),
            TDeckClickAction::None
        );
        assert_eq!(
            classify_tdeck_click_release(
                416,
                TDeckClickContext {
                    modal_active: true,
                    pending_confirm: true,
                    ..base_chatter
                }
            ),
            TDeckClickAction::None
        );

        //    (b) 40 ms reject tap followed by 12 one-sample blips 30 ms apart -> held_ms=400,
        //        max_low_run_ms=40, total_low_ms=40 (10% duty) -> None (NEVER ConfirmPairing)!
        let t0 = 20_000u64;
        assert_eq!(db.poll(true, t0), TDeckClickEvent::Pressed);
        for dt in (2..=40u64).step_by(2) {
            assert_eq!(db.poll(true, t0 + dt), TDeckClickEvent::Holding);
        }
        let mut tb = t0 + 40;
        for _ in 0..12u64 {
            for gap in (2..30u64).step_by(2) {
                assert_eq!(db.poll(false, tb + gap), TDeckClickEvent::Holding);
            }
            tb += 30;
            assert_eq!(db.poll(true, tb), TDeckClickEvent::Holding);
        }
        assert_eq!(db.poll(false, tb + 2), TDeckClickEvent::Holding);
        assert_eq!(
            db.poll(false, tb + 2 + TDECK_CLICK_RELEASE_DEBOUNCE_MS),
            TDeckClickEvent::Released {
                held_ms: 400,
                max_low_run_ms: 40,
                total_low_ms: 40,
            }
        );
        let tap_plus_chatter = TDeckClickContext {
            max_low_run_ms: 40,
            total_low_ms: 40,
            modal_active: true,
            pending_pairing: true,
            ..base_chatter
        };
        assert_eq!(
            classify_tdeck_click_release(400, tap_plus_chatter),
            TDeckClickAction::None
        );

        //    (b2) Audit v4: 300 ms slow reject tap + 4 one-sample blips (+26/+52/+78/+100) gives
        //         held_ms=400, max_low_run_ms=300, total_low_ms=300 (exact 75% duty) -> MUST fail
        //         the absolute total_low_ms >= 400 ms confirm floor and return None under both
        //         pending_pairing and pending_confirm!
        let t_slow = 30_000u64;
        assert_eq!(db.poll(true, t_slow), TDeckClickEvent::Pressed);
        for dt in (2..=300u64).step_by(2) {
            assert_eq!(db.poll(true, t_slow + dt), TDeckClickEvent::Holding);
        }
        let mut t_tail = t_slow + 300;
        for step in [26u64, 26, 26, 22] {
            for gap in (2..step).step_by(2) {
                assert_eq!(db.poll(false, t_tail + gap), TDeckClickEvent::Holding);
            }
            t_tail += step;
            assert_eq!(db.poll(true, t_tail), TDeckClickEvent::Holding);
        }
        assert_eq!(db.poll(false, t_tail + 2), TDeckClickEvent::Holding);
        assert_eq!(
            db.poll(false, t_tail + 2 + TDECK_CLICK_RELEASE_DEBOUNCE_MS),
            TDeckClickEvent::Released {
                held_ms: 400,
                max_low_run_ms: 300,
                total_low_ms: 300,
            }
        );
        assert_eq!(
            classify_tdeck_click_release(
                400,
                TDeckClickContext {
                    max_low_run_ms: 300,
                    total_low_ms: 300,
                    modal_active: true,
                    pending_pairing: true,
                    ..base_chatter
                }
            ),
            TDeckClickAction::None
        );
        assert_eq!(
            classify_tdeck_click_release(
                400,
                TDeckClickContext {
                    max_low_run_ms: 300,
                    total_low_ms: 300,
                    modal_active: true,
                    pending_confirm: true,
                    ..base_chatter
                }
            ),
            TDeckClickAction::None
        );

        //    (c) 95 blips (3_008 ms) -> None (not OpenEnrollWindow); 158 blips (5_024 ms) -> None
        //        (not FactoryResetWipe); exact absolute 400 ms floor + 75% duty boundaries pinned!
        assert_eq!(
            classify_tdeck_click_release(3_008, base_chatter),
            TDeckClickAction::None
        );
        assert_eq!(
            classify_tdeck_click_release(
                5_024,
                TDeckClickContext {
                    modal_active: true,
                    fault_mode: true,
                    ..base_chatter
                }
            ),
            TDeckClickAction::None
        );
        // Confirm absolute floor (held_ms=500 -> 399/500 = 79.8% >= 75% duty, yet < 400 ms LOW!):
        // 399 ms LOW -> None; 400 ms LOW -> Confirm.
        assert_eq!(
            classify_tdeck_click_release(
                500,
                TDeckClickContext {
                    total_low_ms: 399,
                    modal_active: true,
                    pending_pairing: true,
                    ..base_chatter
                }
            ),
            TDeckClickAction::None
        );
        assert_eq!(
            classify_tdeck_click_release(
                500,
                TDeckClickContext {
                    total_low_ms: 400,
                    modal_active: true,
                    pending_pairing: true,
                    ..base_chatter
                }
            ),
            TDeckClickAction::ConfirmPairing
        );
        assert_eq!(
            classify_tdeck_click_release(
                500,
                TDeckClickContext {
                    total_low_ms: 399,
                    modal_active: true,
                    pending_confirm: true,
                    ..base_chatter
                }
            ),
            TDeckClickAction::None
        );
        assert_eq!(
            classify_tdeck_click_release(
                500,
                TDeckClickContext {
                    total_low_ms: 400,
                    modal_active: true,
                    pending_confirm: true,
                    ..base_chatter
                }
            ),
            TDeckClickAction::ConfirmPendingAction
        );
        // Confirm 75% duty boundary (held_ms=600 -> both >= 400 ms absolute floor):
        // 449 ms LOW (< 75%) -> None; 450 ms LOW (75%) -> Confirm.
        assert_eq!(
            classify_tdeck_click_release(
                600,
                TDeckClickContext {
                    total_low_ms: 449,
                    modal_active: true,
                    pending_pairing: true,
                    ..base_chatter
                }
            ),
            TDeckClickAction::None
        );
        assert_eq!(
            classify_tdeck_click_release(
                600,
                TDeckClickContext {
                    total_low_ms: 450,
                    modal_active: true,
                    pending_pairing: true,
                    ..base_chatter
                }
            ),
            TDeckClickAction::ConfirmPairing
        );
        assert_eq!(
            classify_tdeck_click_release(
                600,
                TDeckClickContext {
                    total_low_ms: 449,
                    modal_active: true,
                    pending_confirm: true,
                    ..base_chatter
                }
            ),
            TDeckClickAction::None
        );
        assert_eq!(
            classify_tdeck_click_release(
                600,
                TDeckClickContext {
                    total_low_ms: 450,
                    modal_active: true,
                    pending_confirm: true,
                    ..base_chatter
                }
            ),
            TDeckClickAction::ConfirmPendingAction
        );
        // 3_000 ms enroll: 2_249 ms LOW (< 75%) -> None; 2_250 ms LOW (75%) -> OpenEnrollWindow.
        assert_eq!(
            classify_tdeck_click_release(
                3_000,
                TDeckClickContext {
                    total_low_ms: 2_249,
                    ..base_chatter
                }
            ),
            TDeckClickAction::None
        );
        assert_eq!(
            classify_tdeck_click_release(
                3_000,
                TDeckClickContext {
                    total_low_ms: 2_250,
                    ..base_chatter
                }
            ),
            TDeckClickAction::OpenEnrollWindow
        );
        // 5_000 ms fault wipe: 3_749 ms LOW (< 75%) -> None; 3_750 ms LOW (75%) -> FactoryResetWipe.
        assert_eq!(
            classify_tdeck_click_release(
                5_000,
                TDeckClickContext {
                    total_low_ms: 3_749,
                    modal_active: true,
                    fault_mode: true,
                    ..base_chatter
                }
            ),
            TDeckClickAction::None
        );
        assert_eq!(
            classify_tdeck_click_release(
                5_000,
                TDeckClickContext {
                    total_low_ms: 3_750,
                    modal_active: true,
                    fault_mode: true,
                    ..base_chatter
                }
            ),
            TDeckClickAction::FactoryResetWipe
        );
    }

    #[test]
    fn tdeck_roll_to_click_guard_and_page_change_cancel_dashboard_click() {
        let idle = TDeckRollPins::default();
        let right = |h: bool| TDeckRollPins { right: h, ..idle };
        let mut rf = TDeckRollFilter::new(idle);
        assert!(!rf.click_guard_active(1_000));

        // Audit Item 2 exact repro: on Page 2, 4 right edges by t=1_030 -> NextPage fires at
        // t=1_090 -> GPIO0 closes 6 ms later (t=1_096) on Page 3 -> release at 100 ms -> None!
        let _ = feed_edges_expect_none(&mut rf, right, 4, 1_000, 10, 2, false);
        let t_emit = 1_030 + TDECK_ROLL_PRE_CLICK_SETTLE_MS;
        assert_eq!(
            rf.poll(idle, t_emit, 2, false, false),
            TDeckRollAction::NextPage
        );
        assert_eq!(rf.last_action_ms(), Some(t_emit));

        // Audit v2 Item 4: test `TDeckRollFilter::click_guard_active` directly at 6 / 449 / 450 ms!
        assert!(rf.click_guard_active(t_emit + 6));
        assert!(rf.click_guard_active(t_emit + TDECK_CLICK_POST_ROLL_GUARD_MS - 1));
        assert!(!rf.click_guard_active(t_emit + TDECK_CLICK_POST_ROLL_GUARD_MS));

        let post_roll_ctx = TDeckClickContext {
            ui_page: 3,
            press_page: 3,
            max_low_run_ms: 100,
            total_low_ms: 3_000,
            modal_active: false,
            pressed_under_modal: false,
            recent_roll: rf.click_guard_active(t_emit + 6),
            fault_mode: false,
            pending_pairing: false,
            pending_confirm: false,
            enroll_open: false,
            since_last_press_ms: 1_000,
        };
        assert_eq!(
            classify_tdeck_click_release(100, post_roll_ctx),
            TDeckClickAction::None
        );
        // Deliberate 3 s ENROLL hold is still allowed even if recent_roll was latched at press.
        assert_eq!(
            classify_tdeck_click_release(3_000, post_roll_ctx),
            TDeckClickAction::OpenEnrollWindow
        );

        // At exact 450 ms boundary: click_guard_active == false -> DashboardClick(3) allowed.
        let after_guard_ctx = TDeckClickContext {
            recent_roll: rf.click_guard_active(t_emit + TDECK_CLICK_POST_ROLL_GUARD_MS),
            ..post_roll_ctx
        };
        assert_eq!(
            classify_tdeck_click_release(100, after_guard_ctx),
            TDeckClickAction::DashboardClick(3)
        );

        // Audit Item 3: press on Page 3, touch switches to Page 0 before release -> None!
        let moved_page_ctx = TDeckClickContext {
            ui_page: 0,
            press_page: 3,
            recent_roll: false,
            ..post_roll_ctx
        };
        assert_eq!(
            classify_tdeck_click_release(100, moved_page_ctx),
            TDeckClickAction::None
        );
    }

    #[test]
    fn tdeck_roll_exact_boundaries_for_guard_cooldown_window_settle_modal_and_flip() {
        let idle = TDeckRollPins::default();
        let right = |h: bool| TDeckRollPins { right: h, ..idle };
        let left = |h: bool| TDeckRollPins { left: h, ..idle };

        // 1. Exact post-click guard boundary: 349 ms blocked, exact 350 ms starts counting!
        let mut rf = TDeckRollFilter::new(idle);
        assert_eq!(rf.poll(idle, 1_000, 0, false, true), TDeckRollAction::None);
        assert_eq!(rf.poll(idle, 1_100, 0, false, false), TDeckRollAction::None);
        // Edge at 1_100 + 349 = 1_449 must be dropped.
        assert_eq!(
            rf.poll(
                right(true),
                1_100 + TDECK_ROLL_POST_CLICK_GUARD_MS - 1,
                0,
                false,
                false
            ),
            TDeckRollAction::None
        );
        // Edge at exact 1_100 + 350 = 1_450 starts counting (3 more edges -> 4 total -> NextPage!).
        let t_g = 1_100 + TDECK_ROLL_POST_CLICK_GUARD_MS;
        assert_eq!(
            rf.poll(right(false), t_g, 0, false, false),
            TDeckRollAction::None
        );
        assert_eq!(
            rf.poll(right(true), t_g + 10, 0, false, false),
            TDeckRollAction::None
        );
        assert_eq!(
            rf.poll(right(false), t_g + 20, 0, false, false),
            TDeckRollAction::None
        );
        assert_eq!(
            rf.poll(right(true), t_g + 30, 0, false, false),
            TDeckRollAction::None
        );
        // Poll between threshold and settle (59 ms -> None; 60 ms -> NextPage).
        assert_eq!(
            rf.poll(
                right(true),
                t_g + 30 + TDECK_ROLL_PRE_CLICK_SETTLE_MS - 1,
                0,
                false,
                false
            ),
            TDeckRollAction::None
        );
        let t_first_emit = t_g + 30 + TDECK_ROLL_PRE_CLICK_SETTLE_MS;
        assert_eq!(
            rf.poll(right(true), t_first_emit, 0, false, false),
            TDeckRollAction::NextPage
        );

        // 2. Audit v2 Item 3: Exact 280 ms cooldown boundary (discriminates 279 vs 280!).
        //    Edge at +279 MUST be dropped; 3 edges at +280/+290/+300 are only 3 (< 4) -> None at
        //    +360; 4th edge at +370 crosses threshold -> NextPage at +430!
        assert_eq!(
            rf.poll(
                right(false),
                t_first_emit + TDECK_ROLL_DEBOUNCE_MS - 1,
                0,
                false,
                false
            ),
            TDeckRollAction::None
        );
        let t_cd = t_first_emit + TDECK_ROLL_DEBOUNCE_MS;
        assert_eq!(
            rf.poll(right(true), t_cd, 0, false, false),
            TDeckRollAction::None
        );
        assert_eq!(
            rf.poll(right(false), t_cd + 10, 0, false, false),
            TDeckRollAction::None
        );
        assert_eq!(
            rf.poll(right(true), t_cd + 20, 0, false, false),
            TDeckRollAction::None
        );
        // At +360 (60 ms after 3rd edge): must still be None (proves +279 edge did NOT count!).
        assert_eq!(
            rf.poll(
                right(true),
                t_cd + 20 + TDECK_ROLL_PRE_CLICK_SETTLE_MS,
                0,
                false,
                false
            ),
            TDeckRollAction::None
        );
        // 4th valid edge at +370 (t_cd + 90, still inside 300 ms window) -> NextPage at +430!
        assert_eq!(
            rf.poll(right(false), t_cd + 90, 0, false, false),
            TDeckRollAction::None
        );
        assert_eq!(
            rf.poll(
                idle,
                t_cd + 90 + TDECK_ROLL_PRE_CLICK_SETTLE_MS,
                0,
                false,
                false
            ),
            TDeckRollAction::NextPage
        );

        // 3. Exact 300 vs 301 ms window expiry boundary.
        let mut rf_ok = TDeckRollFilter::new(idle);
        let _ = feed_edges_expect_none(&mut rf_ok, right, 3, 2_000, 10, 0, false);
        // 4th edge at exact 2_000 + 300 = 2_300 ms -> completes gesture and fires after 60 ms!
        assert_eq!(
            rf_ok.poll(
                right(false),
                2_000 + TDECK_ROLL_GESTURE_WINDOW_MS,
                0,
                false,
                false
            ),
            TDeckRollAction::None
        );
        assert_eq!(
            rf_ok.poll(
                idle,
                2_000 + TDECK_ROLL_GESTURE_WINDOW_MS + TDECK_ROLL_PRE_CLICK_SETTLE_MS,
                0,
                false,
                false
            ),
            TDeckRollAction::NextPage
        );

        let mut rf_exp = TDeckRollFilter::new(idle);
        let _ = feed_edges_expect_none(&mut rf_exp, right, 3, 2_000, 10, 0, false);
        // 4th edge at 2_000 + 301 = 2_301 ms -> window expired, restarts at count=1 -> None!
        assert_eq!(
            rf_exp.poll(
                right(false),
                2_000 + TDECK_ROLL_GESTURE_WINDOW_MS + 1,
                0,
                false,
                false
            ),
            TDeckRollAction::None
        );
        assert_eq!(
            rf_exp.poll(
                idle,
                2_000 + TDECK_ROLL_GESTURE_WINDOW_MS + 1 + TDECK_ROLL_PRE_CLICK_SETTLE_MS,
                0,
                false,
                false
            ),
            TDeckRollAction::None
        );

        // 4. Audit v2 Item 2: Flip throws old count away (kills mutant that keeps counting on flip):
        //    (a) 3R, 1L, rest past settle -> None AND last_action_ms() == None!
        let mut rf_flip_rest = TDeckRollFilter::new(idle);
        let _ = feed_edges_expect_none(&mut rf_flip_rest, right, 3, 3_000, 10, 0, false);
        let flip_pins = TDeckRollPins {
            right: true,
            left: true,
            ..idle
        };
        assert_eq!(
            rf_flip_rest.poll(flip_pins, 3_030, 0, false, false),
            TDeckRollAction::None
        );
        assert_eq!(
            rf_flip_rest.poll(
                flip_pins,
                3_030 + TDECK_ROLL_PRE_CLICK_SETTLE_MS,
                0,
                false,
                false
            ),
            TDeckRollAction::None
        );
        assert_eq!(
            rf_flip_rest.poll(
                flip_pins,
                3_030 + TDECK_ROLL_PRE_CLICK_SETTLE_MS + 100,
                0,
                false,
                false
            ),
            TDeckRollAction::None
        );
        assert_eq!(rf_flip_rest.last_action_ms(), None);

        //    (b) 1L, then 4R -> NextPage!
        let mut rf_flip_ok = TDeckRollFilter::new(idle);
        assert_eq!(
            rf_flip_ok.poll(left(true), 3_500, 0, false, false),
            TDeckRollAction::None
        );
        let t_4r = feed_edges_expect_none(
            &mut rf_flip_ok,
            |h| TDeckRollPins {
                left: true,
                right: h,
                ..idle
            },
            usize::from(TDECK_ROLL_EDGE_THRESHOLD),
            3_510,
            10,
            0,
            false,
        );
        assert_eq!(
            rf_flip_ok.poll(
                TDeckRollPins { left: true, ..idle },
                t_4r - 10 + TDECK_ROLL_PRE_CLICK_SETTLE_MS,
                0,
                false,
                false
            ),
            TDeckRollAction::NextPage
        );

        //    (c) 3R, 1L, 3R -> None!
        let mut rf_flip = TDeckRollFilter::new(idle);
        let _ = feed_edges_expect_none(&mut rf_flip, right, 3, 3_000, 10, 0, false);
        assert_eq!(
            rf_flip.poll(
                TDeckRollPins {
                    right: true,
                    left: true,
                    ..idle
                },
                3_030,
                0,
                false,
                false
            ),
            TDeckRollAction::None
        );
        assert_eq!(
            rf_flip.poll(
                TDeckRollPins {
                    right: false,
                    left: true,
                    ..idle
                },
                3_040,
                0,
                false,
                false
            ),
            TDeckRollAction::None
        );
        assert_eq!(
            rf_flip.poll(
                TDeckRollPins {
                    right: true,
                    left: true,
                    ..idle
                },
                3_050,
                0,
                false,
                false
            ),
            TDeckRollAction::None
        );
        assert_eq!(
            rf_flip.poll(
                TDeckRollPins {
                    right: false,
                    left: true,
                    ..idle
                },
                3_060,
                0,
                false,
                false
            ),
            TDeckRollAction::None
        );
        assert_eq!(
            rf_flip.poll(
                TDeckRollPins {
                    right: false,
                    left: true,
                    ..idle
                },
                3_060 + TDECK_ROLL_PRE_CLICK_SETTLE_MS,
                0,
                false,
                false
            ),
            TDeckRollAction::None
        );

        // 5. Pending roll cancelled by modal opening mid-settle, by opposite-dir reversal, by
        //    multi-axis squish, and by click after an intermediate poll tick; same-dir follow-through
        //    preserves pending roll.
        let mut rf_mod = TDeckRollFilter::new(idle);
        let _ = feed_edges_expect_none(&mut rf_mod, right, 4, 4_000, 10, 0, false);
        assert_eq!(
            rf_mod.poll(idle, 4_040, 0, false, false),
            TDeckRollAction::None
        ); // intermediate idle poll
        assert_eq!(
            rf_mod.poll(idle, 4_050, 0, true, false),
            TDeckRollAction::None
        ); // modal opens mid-settle!
        assert_eq!(
            rf_mod.poll(
                idle,
                4_030 + TDECK_ROLL_PRE_CLICK_SETTLE_MS + 10,
                0,
                false,
                false
            ),
            TDeckRollAction::None
        );
        assert_eq!(rf_mod.last_action_ms(), None);
        assert!(!rf_mod.click_guard_active(4_030 + TDECK_ROLL_PRE_CLICK_SETTLE_MS + 10));

        let mut rf_rev = TDeckRollFilter::new(idle);
        let _ = feed_edges_expect_none(&mut rf_rev, right, 4, 5_000, 10, 0, false);
        // Opposite-direction edge during settle cancels pending!
        assert_eq!(
            rf_rev.poll(left(true), 5_050, 0, false, false),
            TDeckRollAction::None
        );
        assert_eq!(
            rf_rev.poll(
                left(true),
                5_030 + TDECK_ROLL_PRE_CLICK_SETTLE_MS + 10,
                0,
                false,
                false
            ),
            TDeckRollAction::None
        );
        assert_eq!(rf_rev.last_action_ms(), None);
        assert!(!rf_rev.click_guard_active(5_030 + TDECK_ROLL_PRE_CLICK_SETTLE_MS + 10));

        let mut rf_sq = TDeckRollFilter::new(idle);
        let _ = feed_edges_expect_none(&mut rf_sq, right, 4, 6_000, 10, 0, false);
        // Simultaneous multi-axis squish during settle cancels pending!
        assert_eq!(
            rf_sq.poll(
                TDeckRollPins {
                    right: true,
                    up: true,
                    ..idle
                },
                6_050,
                0,
                false,
                false
            ),
            TDeckRollAction::None
        );
        assert_eq!(
            rf_sq.poll(
                TDeckRollPins {
                    right: true,
                    up: true,
                    ..idle
                },
                6_030 + TDECK_ROLL_PRE_CLICK_SETTLE_MS + 10,
                0,
                false,
                false
            ),
            TDeckRollAction::None
        );
        assert_eq!(rf_sq.last_action_ms(), None);
        assert!(!rf_sq.click_guard_active(6_030 + TDECK_ROLL_PRE_CLICK_SETTLE_MS + 10));

        let mut rf_same = TDeckRollFilter::new(idle);
        let _ = feed_edges_expect_none(&mut rf_same, right, 4, 7_000, 10, 0, false);
        // Same-direction follow-through edge during settle preserves pending -> NextPage fires!
        assert_eq!(
            rf_same.poll(right(true), 7_050, 0, false, false),
            TDeckRollAction::None
        );
        assert_eq!(
            rf_same.poll(
                right(true),
                7_030 + TDECK_ROLL_PRE_CLICK_SETTLE_MS,
                0,
                false,
                false
            ),
            TDeckRollAction::NextPage
        );

        let mut rf_clk = TDeckRollFilter::new(idle);
        let _ = feed_edges_expect_none(&mut rf_clk, right, 4, 8_000, 10, 0, false);
        // Explicit poll between threshold (8_030) and click press (8_050) -> still cancelled!
        assert_eq!(
            rf_clk.poll(idle, 8_040, 0, false, false),
            TDeckRollAction::None
        );
        assert_eq!(
            rf_clk.poll(idle, 8_050, 0, false, true),
            TDeckRollAction::None
        );
        assert_eq!(
            rf_clk.poll(idle, 8_100, 0, false, false),
            TDeckRollAction::None
        );
        assert_eq!(
            rf_clk.poll(
                idle,
                8_100 + TDECK_ROLL_POST_CLICK_GUARD_MS + 100,
                0,
                false,
                false
            ),
            TDeckRollAction::None
        );
        assert_eq!(rf_clk.last_action_ms(), None);
        assert!(!rf_clk.click_guard_active(8_100 + TDECK_ROLL_POST_CLICK_GUARD_MS + 100));
    }
}
