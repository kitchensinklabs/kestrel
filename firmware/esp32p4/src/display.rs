// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Clean-slate `#![no_std]` MIPI-DSI AMOLED dashboard driver for **LilyGO T-Display-P4 V1**
//! (**RM69A10** `568×1232` 2-lane RGB565 panel over `esp-hal::mipi_dsi` + PSRAM double-buffered VDMA).
//!
//! Features 5 direct-tap views (`DASH`, `CHAT`, `PEER`, `GW`, `RF`), user-selectable
//! **Dark** (AMOLED obsidian) and **Light** (outdoor high-contrast daylight) themes,
//! color-coded multi-mesh provenance & trust-tier badges, SX1262 RX watchdog telemetry,
//! and embedded offline `kestrel-geotz` local clock display.

use core::fmt::{self, Write};

use esp_hal::{
    clock::ll::{MipiDsiPhyPllRefclkConfig, MipiDsiPhyPllRefclkSclk},
    mipi_dsi::{
        dpi::{ColorFormat, DpiClockSource, DpiConfig, DsiDpi, FrameTiming},
        Config as DsiConfig, DataLanes, MipiDsi, VdmaDmaChannel,
    },
    peripherals::MIPI_DSI,
};
use kestrel_bench_app::{
    BleLinkUiState, ChatFilter, DisplaySink, DisplayState, SplashOutcome, UiTheme,
};
use kestrel_core::gateway::net_family;
use kestrel_geotz::format_utc_offset;

/// RM69A10 AMOLED portrait active width (pixels).
pub const WIDTH: usize = 568;
/// RM69A10 AMOLED portrait active height (pixels).
pub const HEIGHT: usize = 1232;
/// Single RGB565 framebuffer byte length (`568 * 1232 * 2 = 1,399,552` bytes).
pub const FB_BYTES: usize = WIDTH * HEIGHT * 2;
/// 64-byte aligned stride between back and front framebuffers inside PSRAM.
pub const FB_ALIGNED_STRIDE: usize = (FB_BYTES + 63) & !63;

const fn rgb565(r: u8, g: u8, b: u8) -> u16 {
    (((r as u16) & 0xF8) << 8) | (((g as u16) & 0xFC) << 3) | ((b as u16) >> 3)
}

#[derive(Clone, Copy)]
struct Palette {
    bg: u16,
    header: u16,
    card: u16,
    card_alt: u16,
    btn: u16,
    border: u16,
    text: u16,
    muted: u16,
    cyan: u16,
    green: u16,
    amber: u16,
    violet: u16,
    red: u16,
    pill_fg: u16,
}

const DARK_PALETTE: Palette = Palette {
    bg: rgb565(0, 0, 0),
    header: rgb565(10, 24, 38),
    card: rgb565(12, 17, 24),
    card_alt: rgb565(18, 28, 40),
    btn: rgb565(16, 28, 42),
    border: rgb565(36, 60, 82),
    text: rgb565(245, 250, 255),
    muted: rgb565(142, 166, 188),
    cyan: rgb565(56, 220, 255),
    green: rgb565(48, 235, 148),
    amber: rgb565(255, 196, 54),
    violet: rgb565(186, 128, 255),
    red: rgb565(255, 86, 86),
    pill_fg: rgb565(8, 12, 18),
};

const LIGHT_PALETTE: Palette = Palette {
    bg: rgb565(238, 242, 247),
    header: rgb565(20, 44, 68),
    card: rgb565(255, 255, 255),
    card_alt: rgb565(224, 234, 244),
    btn: rgb565(228, 236, 245),
    border: rgb565(176, 194, 212),
    text: rgb565(18, 28, 40),
    muted: rgb565(92, 110, 128),
    cyan: rgb565(0, 122, 168),
    green: rgb565(14, 138, 78),
    amber: rgb565(194, 114, 0),
    violet: rgb565(116, 62, 198),
    red: rgb565(204, 38, 46),
    pill_fg: rgb565(255, 255, 255),
};

const fn palette_for(theme: UiTheme) -> Palette {
    match theme {
        UiTheme::Dark => DARK_PALETTE,
        UiTheme::Light => LIGHT_PALETTE,
    }
}

/// Key action emitted by the on-screen touchscreen keyboard on the P4 AMOLED (`568×1232`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KbKey {
    /// Printable ASCII character key.
    Char(u8),
    /// Shift / Caps Lock modifier (`Lower -> ShiftOnce -> CapsLock -> Lower`).
    Shift,
    /// Backspace / delete last character (supports hold-to-repeat).
    Backspace,
    /// Toggle between Alpha (`abc`/`ABC`) and Numbers/Symbols (`123`) layers.
    ToggleNum,
    /// Toggle between `123` and Extra Symbols (`SYM`) layers.
    ToggleSym,
    /// Space bar (`' '`).
    Space,
    /// Send composed message (or initiate DM pairing if draft empty on unpaired DM target).
    Send,
}

/// Interactive touch hit-test action for the AMOLED display (`568×1232`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TouchAction {
    /// Broadcast an immediate signed Ed25519 node beacon.
    Beacon,
    /// Context-aware primary send action (`PING` in Group mode, `PAIR` or `DM TX` in DM mode).
    ActionButton,
    /// Jump directly to a specific UI tab (`0=DASH, 1=CHAT, 2=PEERS, 3=GW, 4=RF`).
    SelectPage(u8),
    /// Toggle between Dark and Light color themes (persisted in `KENC` flash).
    ToggleTheme,
    /// Cycle AMOLED panel brightness (`100% -> 55% -> 20% -> 100%`).
    CycleBrightness,
    /// Tap a peer row (`0..5`) on the `PEERS` page to select/deselect it as the DM target.
    SelectPeer(usize),
    /// Select a chat provenance filter pill on the `CHAT` page.
    SelectFilter(ChatFilter),
    /// Toggle the RFC-0006 selective cross-mesh bridge master switch on the `GW` page.
    ToggleBridgeMaster,
    /// Dedicated `3 s` hold target on the `RF` Settings page to open `ENROLL_WINDOW` (`E1`, `S-3`).
    EnrollWindow,
    /// Dedicated `2 s` hold target on the `RF` Settings page to toggle `companion_locked` (`E2`, Call B).
    ToggleCompanionLock,
    /// Tap the top-right `BLE` status pill to rescan/reconnect or inspect piconet status.
    BlePill,
    /// Open the on-screen touchscreen QWERTY keyboard on the `CHAT` page.
    OpenKeyboard,
    /// Dismiss the on-screen touchscreen keyboard (preserving any current draft).
    CloseKeyboard,
    /// Cycle message destination (`GRP <-> verified peers`) directly from the keyboard compose bar.
    KbCycleTarget,
    /// Clear the current keyboard compose draft.
    KbClear,
    /// Tactile key press on the 4-row touchscreen keyboard.
    KbKey { row: u8, col: u8, key: KbKey },
}

#[derive(Clone, Copy)]
struct KbKeySpec {
    x: usize,
    y: usize,
    w: usize,
    h: usize,
    label: &'static str,
    key: KbKey,
    row: u8,
    col: u8,
}

const KB_ROW_Y: [usize; 4] = [752, 866, 980, 1094];
const KB_KEY_H: usize = 104;

const KB_L0_R0: [&str; 10] = ["q", "w", "e", "r", "t", "y", "u", "i", "o", "p"];
const KB_L0_R1: [&str; 9] = ["a", "s", "d", "f", "g", "h", "j", "k", "l"];
const KB_L0_R2: [&str; 7] = ["z", "x", "c", "v", "b", "n", "m"];

const KB_L1_R0: [&str; 10] = ["Q", "W", "E", "R", "T", "Y", "U", "I", "O", "P"];
const KB_L1_R1: [&str; 9] = ["A", "S", "D", "F", "G", "H", "J", "K", "L"];
const KB_L1_R2: [&str; 7] = ["Z", "X", "C", "V", "B", "N", "M"];

const KB_L3_R0: [&str; 10] = ["1", "2", "3", "4", "5", "6", "7", "8", "9", "0"];
const KB_L3_R1: [&str; 9] = ["@", "#", "$", "%", "&", "-", "+", "(", ")"];
const KB_L3_R2: [&str; 7] = ["!", "\"", "'", ":", ";", "/", "?"];

const KB_L4_R0: [&str; 10] = ["[", "]", "{", "}", "#", "%", "^", "*", "+", "="];
const KB_L4_R1: [&str; 9] = ["_", "\\", "|", "~", "<", ">", "$", "&", "@"];
const KB_L4_R2: [&str; 7] = ["!", "?", ",", ".", "'", "\"", "/"];

fn for_each_kb_key(layer: u8, mut f: impl FnMut(KbKeySpec)) {
    // Row 0: 10 character keys (`x = 16..552`, w=50, gap=4)
    let r0 = match layer {
        0 => &KB_L0_R0,
        1 | 2 => &KB_L1_R0,
        3 => &KB_L3_R0,
        _ => &KB_L4_R0,
    };
    for (col, &lbl) in r0.iter().enumerate() {
        let ch = lbl.as_bytes().first().copied().unwrap_or(b' ');
        f(KbKeySpec {
            x: 16 + col * 54,
            y: KB_ROW_Y[0],
            w: 50,
            h: KB_KEY_H,
            label: lbl,
            key: KbKey::Char(ch),
            row: 0,
            col: col as u8,
        });
    }

    // Row 1: 9 staggered character keys (`x = 21..547`, w=54, gap=5)
    let r1 = match layer {
        0 => &KB_L0_R1,
        1 | 2 => &KB_L1_R1,
        3 => &KB_L3_R1,
        _ => &KB_L4_R1,
    };
    for (col, &lbl) in r1.iter().enumerate() {
        let ch = lbl.as_bytes().first().copied().unwrap_or(b' ');
        f(KbKeySpec {
            x: 21 + col * 59,
            y: KB_ROW_Y[1],
            w: 54,
            h: KB_KEY_H,
            label: lbl,
            key: KbKey::Char(ch),
            row: 1,
            col: col as u8,
        });
    }

    // Row 2: [SHIFT/CAPS/SYM/123] + 7 character keys + [DEL]
    let (left_lbl, left_key) = match layer {
        0 => ("SHF", KbKey::Shift),
        1 => ("SHF*", KbKey::Shift),
        2 => ("CAPS", KbKey::Shift),
        3 => ("SYM", KbKey::ToggleSym),
        _ => ("123", KbKey::ToggleSym),
    };
    f(KbKeySpec {
        x: 16,
        y: KB_ROW_Y[2],
        w: 76,
        h: KB_KEY_H,
        label: left_lbl,
        key: left_key,
        row: 2,
        col: 0,
    });

    let r2 = match layer {
        0 => &KB_L0_R2,
        1 | 2 => &KB_L1_R2,
        3 => &KB_L3_R2,
        _ => &KB_L4_R2,
    };
    for (i, &lbl) in r2.iter().enumerate() {
        let ch = lbl.as_bytes().first().copied().unwrap_or(b' ');
        f(KbKeySpec {
            x: 98 + i * 53,
            y: KB_ROW_Y[2],
            w: 49,
            h: KB_KEY_H,
            label: lbl,
            key: KbKey::Char(ch),
            row: 2,
            col: (i + 1) as u8,
        });
    }

    f(KbKeySpec {
        x: 471,
        y: KB_ROW_Y[2],
        w: 81,
        h: KB_KEY_H,
        label: "DEL",
        key: KbKey::Backspace,
        row: 2,
        col: 8,
    });

    // Row 3: [123/ABC] + [punct1] + [SPACE] + [punct2] + [SEND]
    let num_lbl = if layer >= 3 { "ABC" } else { "123" };
    f(KbKeySpec {
        x: 16,
        y: KB_ROW_Y[3],
        w: 96,
        h: KB_KEY_H,
        label: num_lbl,
        key: KbKey::ToggleNum,
        row: 3,
        col: 0,
    });

    let (p1_lbl, p1_ch, p2_lbl, p2_ch) = match layer {
        3 => ("_", b'_', "=", b'='),
        4 => ("-", b'-', ":", b':'),
        _ => (",", b',', ".", b'.'),
    };
    f(KbKeySpec {
        x: 118,
        y: KB_ROW_Y[3],
        w: 54,
        h: KB_KEY_H,
        label: p1_lbl,
        key: KbKey::Char(p1_ch),
        row: 3,
        col: 1,
    });
    f(KbKeySpec {
        x: 178,
        y: KB_ROW_Y[3],
        w: 192,
        h: KB_KEY_H,
        label: "SPACE",
        key: KbKey::Space,
        row: 3,
        col: 2,
    });
    f(KbKeySpec {
        x: 376,
        y: KB_ROW_Y[3],
        w: 54,
        h: KB_KEY_H,
        label: p2_lbl,
        key: KbKey::Char(p2_ch),
        row: 3,
        col: 3,
    });
    f(KbKeySpec {
        x: 436,
        y: KB_ROW_Y[3],
        w: 116,
        h: KB_KEY_H,
        label: "SEND",
        key: KbKey::Send,
        row: 3,
        col: 4,
    });
}

/// Map a portrait panel coordinate `(x, y)` in `0..WIDTH × 0..HEIGHT` to an on-screen action.
pub fn hit_test_touch(
    x: usize,
    y: usize,
    ui_page: u8,
    kb_open: bool,
    kb_layer: u8,
    modal_active: bool,
) -> Option<TouchAction> {
    // R-2 / A4 / H1: While ANY focus modal covers the screen, ONLY the modal's bottom `REJ` and
    // `PAIR+`/`OK+` buttons are live (regardless of underlying `ui_page` or keyboard state). Every
    // hidden dashboard zone (BLE pill, 5-tab bar, page cards, theme, brightness, keyboard) is dead.
    if modal_active {
        return match kestrel_bench_app::ui_modal::p4_modal_touch_zone(x, y) {
            Some(kestrel_bench_app::ui_modal::P4ModalTouchZone::Reject) => {
                Some(TouchAction::Beacon)
            }
            Some(kestrel_bench_app::ui_modal::P4ModalTouchZone::Confirm) => {
                Some(TouchAction::ActionButton)
            }
            None => None,
        };
    }

    // Top Header Bar BLE status pill (`x = 416..548, y = 28..104`)
    if (416..=548).contains(&x) && (28..=104).contains(&y) {
        return Some(TouchAction::BlePill);
    }

    // Top 5-Tab Bar (`y = 112..166`)
    if (108..=172).contains(&y) {
        for tab in 0..5usize {
            let x0 = 24 + tab * 105;
            if (x0..=x0 + 98).contains(&x) {
                return Some(TouchAction::SelectPage(tab as u8));
            }
        }
    }

    // Active Touchscreen Keyboard Overlay (`y = 624..1232`)
    if kb_open {
        // Compose Preview Bar controls (`y = 624..736`)
        if (624..=684).contains(&y) {
            if (20..=222).contains(&x) {
                return Some(TouchAction::KbCycleTarget);
            } else if (370..=456).contains(&x) {
                return Some(TouchAction::KbClear);
            } else if (458..=552).contains(&x) {
                return Some(TouchAction::CloseKeyboard);
            }
        }
        // 4-Row Touch Keyboard keys (`y = 746..1210`) — include tiny +/- 3px gutter forgiveness
        let mut hit = None;
        for_each_kb_key(kb_layer, |k| {
            if hit.is_none()
                && x >= k.x.saturating_sub(2)
                && x <= k.x + k.w + 2
                && y >= k.y.saturating_sub(3)
                && y <= k.y + k.h + 3
            {
                hit = Some(TouchAction::KbKey {
                    row: k.row,
                    col: k.col,
                    key: k.key,
                });
            }
        });
        return hit;
    }

    // Page-specific interactive targets
    if ui_page == 0 && (24..=544).contains(&x) && (794..=1074).contains(&y) {
        // Tapping the latest-message card on DASH jumps straight into CHAT compose keyboard!
        return Some(TouchAction::OpenKeyboard);
    } else if ui_page == 1 && (176..=234).contains(&y) {
        // CHAT filter pills (`ALL`, `KS`, `EXT`, `BLE`)
        if (24..=148).contains(&x) {
            return Some(TouchAction::SelectFilter(ChatFilter::All));
        } else if (156..=280).contains(&x) {
            return Some(TouchAction::SelectFilter(ChatFilter::Kestrel));
        } else if (288..=412).contains(&x) {
            return Some(TouchAction::SelectFilter(ChatFilter::External));
        } else if (420..=544).contains(&x) {
            return Some(TouchAction::SelectFilter(ChatFilter::Ble));
        }
    } else if ui_page == 1 && (24..=544).contains(&x) && (968..=1074).contains(&y) {
        // CHAT Compose Input Bar — tap anywhere to slide open the QWERTY keyboard!
        return Some(TouchAction::OpenKeyboard);
    } else if ui_page == 2 && (24..=544).contains(&x) && (278..=1066).contains(&y) {
        let rel = y - 278;
        let idx = rel / 158;
        if idx < 5 && (rel % 158) <= 144 {
            return Some(TouchAction::SelectPeer(idx));
        }
    } else if ui_page == 3 && (24..=544).contains(&x) && (178..=296).contains(&y) {
        return Some(TouchAction::ToggleBridgeMaster);
    } else if ui_page == 4 && (816..=1068).contains(&y) {
        if (24..=280).contains(&x) {
            return Some(TouchAction::ToggleTheme);
        } else if (288..=544).contains(&x) {
            if y <= 936 {
                return Some(TouchAction::EnrollWindow);
            } else if y >= 948 {
                return Some(TouchAction::ToggleCompanionLock);
            }
        }
    }

    // Bottom 4-button action bar (`y = 1084..1216`)
    if !(1084..=1216).contains(&y) {
        return None;
    }
    if (20..=152).contains(&x) {
        Some(TouchAction::Beacon)
    } else if (154..=284).contains(&x) {
        if ui_page == 1 {
            Some(TouchAction::OpenKeyboard)
        } else {
            Some(TouchAction::ActionButton)
        }
    } else if (286..=416).contains(&x) {
        Some(TouchAction::ToggleTheme)
    } else if (418..=548).contains(&x) {
        Some(TouchAction::CycleBrightness)
    } else {
        None
    }
}

/// Compact 5×7 ASCII bitmap glyphs (column-major, 5 columns × 7 rows).
fn glyph_5x7(c: u8) -> [u8; 5] {
    match c {
        b' ' => [0x00, 0x00, 0x00, 0x00, 0x00],
        b'!' => [0x00, 0x00, 0x5F, 0x00, 0x00],
        b'"' => [0x00, 0x07, 0x00, 0x07, 0x00],
        b'#' => [0x14, 0x7F, 0x14, 0x7F, 0x14],
        b'$' => [0x24, 0x2A, 0x7F, 0x2A, 0x12],
        b'%' => [0x23, 0x13, 0x08, 0x64, 0x62],
        b'&' => [0x36, 0x49, 0x55, 0x22, 0x50],
        b'\'' => [0x00, 0x05, 0x03, 0x00, 0x00],
        b'(' => [0x00, 0x1C, 0x22, 0x41, 0x00],
        b')' => [0x00, 0x41, 0x22, 0x1C, 0x00],
        b'*' => [0x14, 0x08, 0x3E, 0x08, 0x14],
        b'+' => [0x08, 0x08, 0x3E, 0x08, 0x08],
        b',' => [0x00, 0x50, 0x30, 0x00, 0x00],
        b'-' => [0x08, 0x08, 0x08, 0x08, 0x08],
        b'.' => [0x00, 0x60, 0x60, 0x00, 0x00],
        b'/' => [0x20, 0x10, 0x08, 0x04, 0x02],
        b'0' => [0x3E, 0x51, 0x49, 0x45, 0x3E],
        b'1' => [0x00, 0x42, 0x7F, 0x40, 0x00],
        b'2' => [0x42, 0x61, 0x51, 0x49, 0x46],
        b'3' => [0x21, 0x41, 0x45, 0x4B, 0x31],
        b'4' => [0x18, 0x14, 0x12, 0x7F, 0x10],
        b'5' => [0x27, 0x45, 0x45, 0x45, 0x39],
        b'6' => [0x3C, 0x4A, 0x49, 0x49, 0x30],
        b'7' => [0x01, 0x71, 0x09, 0x05, 0x03],
        b'8' => [0x36, 0x49, 0x49, 0x49, 0x36],
        b'9' => [0x06, 0x49, 0x49, 0x29, 0x1E],
        b':' => [0x00, 0x36, 0x36, 0x00, 0x00],
        b';' => [0x00, 0x56, 0x36, 0x00, 0x00],
        b'<' => [0x08, 0x14, 0x22, 0x41, 0x00],
        b'=' => [0x14, 0x14, 0x14, 0x14, 0x14],
        b'>' => [0x00, 0x41, 0x22, 0x14, 0x08],
        b'?' => [0x02, 0x01, 0x51, 0x09, 0x06],
        b'@' => [0x32, 0x49, 0x79, 0x41, 0x3E],
        b'A' => [0x7E, 0x11, 0x11, 0x11, 0x7E],
        b'B' => [0x7F, 0x49, 0x49, 0x49, 0x36],
        b'C' => [0x3E, 0x41, 0x41, 0x41, 0x22],
        b'D' => [0x7F, 0x41, 0x41, 0x22, 0x1C],
        b'E' => [0x7F, 0x49, 0x49, 0x49, 0x41],
        b'F' => [0x7F, 0x09, 0x09, 0x09, 0x01],
        b'G' => [0x3E, 0x41, 0x49, 0x49, 0x7A],
        b'H' => [0x7F, 0x08, 0x08, 0x08, 0x7F],
        b'I' => [0x00, 0x41, 0x7F, 0x41, 0x00],
        b'J' => [0x20, 0x40, 0x41, 0x3F, 0x01],
        b'K' => [0x7F, 0x08, 0x14, 0x22, 0x41],
        b'L' => [0x7F, 0x40, 0x40, 0x40, 0x40],
        b'M' => [0x7F, 0x02, 0x0C, 0x02, 0x7F],
        b'N' => [0x7F, 0x04, 0x08, 0x10, 0x7F],
        b'O' => [0x3E, 0x41, 0x41, 0x41, 0x3E],
        b'P' => [0x7F, 0x09, 0x09, 0x09, 0x06],
        b'Q' => [0x3E, 0x41, 0x51, 0x21, 0x5E],
        b'R' => [0x7F, 0x09, 0x19, 0x29, 0x46],
        b'S' => [0x46, 0x49, 0x49, 0x49, 0x31],
        b'T' => [0x01, 0x01, 0x7F, 0x01, 0x01],
        b'U' => [0x3F, 0x40, 0x40, 0x40, 0x3F],
        b'V' => [0x1F, 0x20, 0x40, 0x20, 0x1F],
        b'W' => [0x3F, 0x40, 0x38, 0x40, 0x3F],
        b'X' => [0x63, 0x14, 0x08, 0x14, 0x63],
        b'Y' => [0x07, 0x08, 0x70, 0x08, 0x07],
        b'Z' => [0x61, 0x51, 0x49, 0x45, 0x43],
        b'[' => [0x00, 0x7F, 0x41, 0x41, 0x00],
        b'\\' => [0x02, 0x04, 0x08, 0x10, 0x20],
        b']' => [0x00, 0x41, 0x41, 0x7F, 0x00],
        b'^' => [0x04, 0x02, 0x01, 0x02, 0x04],
        b'_' => [0x40, 0x40, 0x40, 0x40, 0x40],
        b'a' => [0x20, 0x54, 0x54, 0x54, 0x78],
        b'b' => [0x7F, 0x48, 0x44, 0x44, 0x38],
        b'c' => [0x38, 0x44, 0x44, 0x44, 0x20],
        b'd' => [0x38, 0x44, 0x44, 0x48, 0x7F],
        b'e' => [0x38, 0x54, 0x54, 0x54, 0x18],
        b'f' => [0x08, 0x7E, 0x09, 0x01, 0x02],
        b'g' => [0x0C, 0x52, 0x52, 0x52, 0x3E],
        b'h' => [0x7F, 0x08, 0x04, 0x04, 0x78],
        b'i' => [0x00, 0x44, 0x7D, 0x40, 0x00],
        b'j' => [0x20, 0x40, 0x44, 0x3D, 0x00],
        b'k' => [0x7F, 0x10, 0x28, 0x44, 0x00],
        b'l' => [0x00, 0x41, 0x7F, 0x40, 0x00],
        b'm' => [0x7C, 0x04, 0x18, 0x04, 0x78],
        b'n' => [0x7C, 0x08, 0x04, 0x04, 0x78],
        b'o' => [0x38, 0x44, 0x44, 0x44, 0x38],
        b'p' => [0x7C, 0x14, 0x14, 0x14, 0x08],
        b'q' => [0x08, 0x14, 0x14, 0x18, 0x7C],
        b'r' => [0x7C, 0x08, 0x04, 0x04, 0x08],
        b's' => [0x48, 0x54, 0x54, 0x54, 0x20],
        b't' => [0x04, 0x3F, 0x44, 0x40, 0x20],
        b'u' => [0x3C, 0x40, 0x40, 0x20, 0x7C],
        b'v' => [0x1C, 0x20, 0x40, 0x20, 0x1C],
        b'w' => [0x3C, 0x40, 0x30, 0x40, 0x3C],
        b'x' => [0x44, 0x28, 0x10, 0x28, 0x44],
        b'y' => [0x0C, 0x50, 0x50, 0x50, 0x3C],
        b'z' => [0x44, 0x64, 0x54, 0x4C, 0x44],
        b'{' => [0x00, 0x08, 0x36, 0x41, 0x00],
        b'|' => [0x00, 0x00, 0x7F, 0x00, 0x00],
        b'}' => [0x00, 0x41, 0x36, 0x08, 0x00],
        b'~' => [0x08, 0x04, 0x08, 0x10, 0x08],
        _ => [0x00, 0x00, 0x00, 0x00, 0x00],
    }
}

struct LineBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> LineBuf<N> {
    const fn new() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(self.buf.get(..self.len).unwrap_or(&[])).unwrap_or("")
    }
}

impl<const N: usize> Write for LineBuf<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for &b in s.as_bytes() {
            if let Some(dst) = self.buf.get_mut(self.len) {
                *dst = b;
                self.len += 1;
            } else {
                break;
            }
        }
        Ok(())
    }
}

/// Optional RM69A10 MIPI-DSI AMOLED display sink (degrades cleanly to no-op if PSRAM/DSI absent).
pub struct Rm69a10Display<'d> {
    dpi: Option<DsiDpi<'d>>,
    fb_ptrs: [*const u8; 2],
    front_idx: usize,
    shown_pair_sas: Option<u32>,
    shown_confirm_seq: Option<u32>,
}

impl<'d> Rm69a10Display<'d> {
    /// Disabled/headless placeholder when panel or PSRAM is unavailable.
    pub const fn disabled() -> Self {
        Self {
            dpi: None,
            fb_ptrs: [core::ptr::null(), core::ptr::null()],
            front_idx: 0,
            shown_pair_sas: None,
            shown_confirm_seq: None,
        }
    }

    /// Read live ESP32-P4 MIPI-DSI Host & Bridge hardware status registers for zero-error verification.
    pub fn dsi_telemetry(&self) -> (u32, u32, u32, u32, u32, u32) {
        // SAFETY: Read-only MMIO inspection of ESP32-P4 MIPI_DSI_HOST (0x500A_0000)
        // and MIPI_DSI_BRIDGE (0x500A_0800) status/timing registers.
        unsafe {
            let hi0 = core::ptr::read_volatile(0x500A_00BC as *const u32);
            let hi1 = core::ptr::read_volatile(0x500A_00C0 as *const u32);
            let brg_raw = core::ptr::read_volatile(0x500A_0858 as *const u32);
            let vid_mode = core::ptr::read_volatile(0x500A_0038 as *const u32);
            let vid_hline = core::ptr::read_volatile(0x500A_0050 as *const u32);
            let phy_st = core::ptr::read_volatile(0x500A_00B0 as *const u32);
            (hi0, hi1, brg_raw, vid_mode, vid_hline, phy_st)
        }
    }

    /// Update RM69A10 AMOLED brightness (`0..=255`) live during video-mode blanking via LP DCS `0x51`.
    pub fn set_brightness(&mut self, level: u8) {
        if self.dpi.is_none() {
            return;
        }
        // SAFETY: `MIPI_DSI_HOST::CMD_PKT_STATUS` (0x500A_0074) and `GEN_HDR` (0x500A_006C)
        // accept LP DCS short-write-1 (DT=0x15) packets while `VID_MODE_CFG.lp_cmd_en = 1`.
        unsafe {
            let cmd_st = 0x500A_0074 as *const u32;
            let gen_hdr = 0x500A_006C as *mut u32;
            for _ in 0..20_000u32 {
                if (core::ptr::read_volatile(cmd_st) & (1 << 1)) == 0 {
                    break;
                }
            }
            let hdr: u32 = 0x15 | (0x51u32 << 8) | (u32::from(level) << 16);
            core::ptr::write_volatile(gen_hdr, hdr);
        }
    }

    /// Initialize 2-lane 720 Mbps MIPI-DSI, program RM69A10 AMOLED DCS init registers,
    /// and start continuous double-buffered RGB565 VDMA scanout from PSRAM.
    ///
    /// # Safety
    /// `psram_ptr` must point to valid mapped PSRAM of at least `psram_len` bytes,
    /// with `psram_len >= FB_ALIGNED_STRIDE * 2`, exclusively reserved for the display.
    pub unsafe fn init(
        mipi_dsi: MIPI_DSI<'d>,
        vdma_ch: impl VdmaDmaChannel + 'd,
        psram_ptr: *mut u8,
        psram_len: usize,
        delay_ms: fn(u32),
    ) -> Result<Self, &'static str> {
        if psram_ptr.is_null() || psram_len < FB_ALIGNED_STRIDE * 2 {
            return Err("psram_too_small");
        }

        let mut bus = MipiDsi::new(
            mipi_dsi,
            vdma_ch,
            DsiConfig::default()
                .with_num_data_lanes(DataLanes::_2)
                .with_lane_bit_rate_mbps(720.0)
                .with_phy_pll_refclk(MipiDsiPhyPllRefclkConfig::new(
                    MipiDsiPhyPllRefclkSclk::Xtal,
                    1,
                ))
                .with_force_clock_lane_hs(false),
        )
        .map_err(|_| "mipi_dsi_bus_init")?;

        {
            let mut dbi = bus.dbi(0);
            unsafe {
                let cmd_mode_cfg = 0x500A_0068 as *mut u32;
                let v = core::ptr::read_volatile(cmd_mode_cfg);
                core::ptr::write_volatile(cmd_mode_cfg, v & !(1u32 << 1));
            }
            let _ = dbi.write_cmd(0xFE, &[0xFD]);
            let _ = dbi.write_cmd(0x80, &[0xFC]);
            let _ = dbi.write_cmd(0xFE, &[0x00]);
            let _ = dbi.write_cmd(0x2A, &[0x00, 0x00, 0x02, 0x37]);
            let _ = dbi.write_cmd(0x2B, &[0x00, 0x00, 0x04, 0xCF]);
            let _ = dbi.write_cmd(0x31, &[0x00, 0x03, 0x02, 0x34]);
            let _ = dbi.write_cmd(0x30, &[0x00, 0x00, 0x04, 0xCF]);
            let _ = dbi.write_cmd(0x12, &[0x00]);
            let _ = dbi.write_cmd(0x35, &[0x00]);
            let _ = dbi.write_cmd(0x3A, &[0x75]);
            let _ = dbi.write_cmd(0x51, &[0x00]);
            let _ = dbi.write_cmd(0x11, &[]);
            delay_ms(120);
            let _ = dbi.write_cmd(0x29, &[]);
            delay_ms(40);
            let _ = dbi.write_cmd(0x51, &[0xFF]);
            delay_ms(20);
            for _ in 0..50_000u32 {
                let st = unsafe { core::ptr::read_volatile(0x500A_0074 as *const u32) };
                if (st & 0x05) == 0x05 {
                    break;
                }
            }
        }

        let addr = psram_ptr as usize;
        let aligned0 = (addr + 63) & !63;
        let aligned1 = aligned0 + FB_ALIGNED_STRIDE;
        if (aligned1 + FB_BYTES) > (addr + psram_len) {
            return Err("psram_align_overflow");
        }
        let fb0: &'d mut [u8] =
            unsafe { core::slice::from_raw_parts_mut(aligned0 as *mut u8, FB_BYTES) };
        let fb1: &'d mut [u8] =
            unsafe { core::slice::from_raw_parts_mut(aligned1 as *mut u8, FB_BYTES) };
        fb0.fill(0);
        fb1.fill(0);
        // Leave framebuffer dark until engine's first render decides boot splash vs fault screen.

        let dpi_cfg = DpiConfig {
            virtual_channel: 0,
            pixel_clock_mhz: 60.0,
            dpi_clk_src: DpiClockSource::PllF240m,
            in_color_format: ColorFormat::Rgb565,
            out_color_format: ColorFormat::Rgb565,
            timing: FrameTiming {
                h_active: WIDTH as u32,
                hsw: 50,
                hbp: 150,
                hfp: 50,
                v_active: HEIGHT as u32,
                vsw: 40,
                vbp: 120,
                vfp: 80,
            },
        };

        let dpi = bus
            .dpi(dpi_cfg, &[fb0, fb1])
            .map_err(|_| "mipi_dsi_dpi_start")?;
        Ok(Self {
            dpi: Some(dpi),
            fb_ptrs: [aligned0 as *const u8, aligned1 as *const u8],
            front_idx: 0,
            shown_pair_sas: None,
            shown_confirm_seq: None,
        })
    }
}

const AMOLED_SPLASH_RLE4: &[u8] =
    include_bytes!("../../../assets/brand/splash/splash_k-wing_amoled_568x1232_rle4.bin");

#[inline(never)]
fn draw_boot_splash(fb: &mut [u8]) {
    use kestrel_bench_app::splash::{
        blend_rgb565_lut, decode_rle4_runs, SPLASH_BG_DARK, SPLASH_FG_RUSSET,
    };
    const LUT: [u16; 16] = blend_rgb565_lut(SPLASH_BG_DARK, SPLASH_FG_RUSSET);
    let mut byte_off = 0usize;
    decode_rle4_runs(AMOLED_SPLASH_RLE4, WIDTH * HEIGHT, |alpha, run| {
        let [lo, hi] = LUT
            .get(usize::from(alpha & 0x0F))
            .copied()
            .unwrap_or(0)
            .to_le_bytes();
        let end = byte_off.saturating_add(run.saturating_mul(2)).min(fb.len());
        if let Some(slice) = fb.get_mut(byte_off..end) {
            for px in slice.as_chunks_mut::<2>().0 {
                *px = [lo, hi];
            }
        }
        byte_off = end;
    });
}

fn fill_rect(fb: &mut [u8], x0: usize, y0: usize, w: usize, h: usize, color: u16) {
    let [lo, hi] = color.to_le_bytes();
    let x1 = (x0 + w).min(WIDTH);
    let y1 = (y0 + h).min(HEIGHT);
    for y in y0..y1 {
        let row_start = (y * WIDTH + x0) * 2;
        let row_end = (y * WIDTH + x1) * 2;
        if let Some(row) = fb.get_mut(row_start..row_end) {
            for px in row.as_chunks_mut::<2>().0 {
                *px = [lo, hi];
            }
        }
    }
}

fn draw_text(fb: &mut [u8], x0: usize, y0: usize, scale: usize, text: &str, fg: u16, bg: u16) {
    let cell_w = 6 * scale;
    for (ci, &ch) in text.as_bytes().iter().enumerate() {
        let gx = x0 + ci * cell_w;
        if gx + cell_w > WIDTH {
            break;
        }
        let cols = glyph_5x7(ch);
        for (col_idx, &bits) in cols.iter().enumerate() {
            for row in 0..7 {
                let c = if ((bits >> row) & 1) != 0 { fg } else { bg };
                fill_rect(fb, gx + col_idx * scale, y0 + row * scale, scale, scale, c);
            }
        }
        fill_rect(fb, gx + 5 * scale, y0, scale, 7 * scale, bg);
    }
}

fn draw_card(fb: &mut [u8], x: usize, y: usize, w: usize, h: usize, accent: u16, p: &Palette) {
    fill_rect(fb, x, y, w, h, p.border);
    if w > 4 && h > 4 {
        fill_rect(fb, x + 2, y + 2, w - 4, h - 4, p.card);
        fill_rect(fb, x + 2, y + 2, 6, h - 4, accent);
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_pill(
    fb: &mut [u8],
    x: usize,
    y: usize,
    w: usize,
    h: usize,
    fill: u16,
    fg: u16,
    scale: usize,
    label: &str,
) {
    fill_rect(fb, x, y, w, h, fill);
    let text_w = label.len() * 6 * scale;
    let text_h = 7 * scale;
    let tx = x + w.saturating_sub(text_w) / 2;
    let ty = y + h.saturating_sub(text_h) / 2;
    draw_text(fb, tx, ty, scale, label, fg, fill);
}

#[allow(clippy::too_many_arguments)]
fn draw_button(
    fb: &mut [u8],
    x: usize,
    y: usize,
    w: usize,
    h: usize,
    border: u16,
    label: &str,
    p: &Palette,
) {
    fill_rect(fb, x, y, w, h, border);
    if w > 4 && h > 4 {
        fill_rect(fb, x + 2, y + 2, w - 4, h - 4, p.btn);
    }
    let text_w = label.len() * 18;
    let tx = x + w.saturating_sub(text_w) / 2;
    let ty = y + h.saturating_sub(21) / 2;
    draw_text(fb, tx, ty, 3, label, p.text, p.btn);
}

fn fam_short(fam: u8) -> &'static str {
    match fam {
        net_family::KESTREL => "KS",
        net_family::EXT_LORA_PSK => "PSK",
        net_family::EXT_LORA_REPEATER => "RPT",
        net_family::EXT_CRYPTO_NET => "CRY",
        net_family::EXT_PACKET_RADIO => "PKT",
        _ => "EXT",
    }
}

fn origin_color(fam: u8, tier: u8, p: &Palette) -> u16 {
    if fam == net_family::KESTREL {
        p.cyan
    } else if fam == net_family::EXT_LORA_PSK {
        p.amber
    } else if fam == net_family::EXT_LORA_REPEATER {
        p.violet
    } else if tier >= 3 {
        p.red
    } else {
        p.muted
    }
}

fn tier_marker(tier: u8) -> char {
    match tier {
        0 => '*',
        1 => '+',
        2 => '~',
        _ => '!',
    }
}

fn draw_chat_card(
    fb: &mut [u8],
    entry: &kestrel_bench_app::ChatEntry,
    y0: usize,
    card_h: usize,
    p: &Palette,
) {
    let accent = origin_color(entry.src_net_family, entry.trust_tier, p);
    draw_card(fb, 24, y0, WIDTH - 48, card_h, accent, p);

    let mut badge = LineBuf::<12>::new();
    let _ = write!(
        badge,
        "{}{}",
        entry.net_tag_str(),
        tier_marker(entry.trust_tier)
    );
    draw_pill(
        fb,
        42,
        y0 + 14,
        112,
        32,
        accent,
        p.pill_fg,
        2,
        badge.as_str(),
    );

    let tr_bg = if entry.via_ble { p.cyan } else { p.card_alt };
    let tr_fg = if entry.via_ble { p.pill_fg } else { p.text };
    draw_pill(
        fb,
        162,
        y0 + 14,
        60,
        32,
        tr_bg,
        tr_fg,
        2,
        if entry.via_ble { "BLE" } else { "RF" },
    );

    let src_s = core::str::from_utf8(&entry.src_short).unwrap_or("????");
    let mut meta = LineBuf::<24>::new();
    if entry.ack_state == 2 {
        let _ = write!(meta, "{} ACK+", src_s);
    } else if entry.ack_state == 1 {
        let _ = write!(meta, "{} SENT", src_s);
    } else if entry.rssi != 0 {
        let _ = write!(meta, "{} {}H {}dB", src_s, entry.hops, entry.rssi);
    } else {
        let _ = write!(meta, "{} {}H", src_s, entry.hops);
    }
    draw_text(fb, 232, y0 + 23, 2, meta.as_str(), p.muted, p.card);

    if let Some((hh, mm)) = entry.local_hhmm {
        let mut ts = LineBuf::<6>::new();
        let _ = write!(ts, "{:02}:{:02}", hh, mm);
        draw_text(fb, 472, y0 + 23, 2, ts.as_str(), p.muted, p.card);
    }

    let txt_s = core::str::from_utf8(entry.text.get(..entry.text_len).unwrap_or(&[])).unwrap_or("");
    let la = txt_s.get(..txt_s.len().min(26)).unwrap_or("");
    let lb = if txt_s.len() > 26 {
        txt_s.get(26..txt_s.len().min(52)).unwrap_or("")
    } else {
        ""
    };
    let line1_y = y0 + 58;
    draw_text(fb, 42, line1_y, 3, la, p.text, p.card);
    if !lb.is_empty() && card_h >= 128 {
        draw_text(fb, 42, line1_y + 34, 3, lb, p.text, p.card);
    }
}

fn draw_touch_keyboard(fb: &mut [u8], s: &DisplayState, p: &Palette) {
    // 1. Live 3-message chat feed above the keyboard (`y = 176..616`)
    let mut matched = [0usize; 3];
    let mut mcount = 0usize;
    for i in (0..s.chat_count).rev() {
        if mcount >= 3 {
            break;
        }
        if let Some(e) = s.chat_log.get(i) {
            if s.chat_filter.matches(e) {
                if let Some(slot) = matched.get_mut(mcount) {
                    *slot = i;
                    mcount += 1;
                }
            }
        }
    }
    if mcount == 0 {
        draw_card(fb, 24, 184, WIDTH - 48, 160, p.cyan, p);
        draw_text(fb, 46, 224, 3, "No messages yet", p.muted, p.card);
        draw_text(
            fb,
            46,
            274,
            2,
            "Type below and tap SEND to transmit over LoRa",
            p.text,
            p.card,
        );
    } else {
        for slot in 0..mcount {
            if let Some(&idx) = matched.get(mcount - 1 - slot) {
                if let Some(entry) = s.chat_log.get(idx) {
                    draw_chat_card(fb, entry, 178 + slot * 144, 134, p);
                }
            }
        }
    }

    // 2. Rich Compose Preview Bar (`x = 16..552, y = 624..732`)
    let bar_accent = if s.selected_peer_dm_ready {
        p.green
    } else if s.selected_peer.is_some() {
        p.amber
    } else {
        p.cyan
    };
    fill_rect(fb, 16, 624, WIDTH - 32, 108, bar_accent);
    fill_rect(fb, 18, 626, WIDTH - 36, 104, p.card);

    // Tappable Target Pill (`x = 28..214, y = 634..672`)
    let mut tgt_lbl = LineBuf::<16>::new();
    if s.selected_peer.is_some() {
        let s4 = core::str::from_utf8(&s.selected_peer_hex[..4]).unwrap_or("????");
        if s.selected_peer_dm_ready {
            let _ = write!(tgt_lbl, "DM:{} OK", s4);
        } else {
            let _ = write!(tgt_lbl, "DM:{} PAIR", s4);
        }
    } else {
        let _ = write!(tgt_lbl, "GRP MODE-A");
    }
    draw_pill(
        fb,
        28,
        634,
        184,
        38,
        bar_accent,
        p.pill_fg,
        2,
        tgt_lbl.as_str(),
    );

    // Character counter (`x = 224, y = 645`)
    let mut cnt_lbl = LineBuf::<10>::new();
    let _ = write!(cnt_lbl, "{}/64", s.compose_len);
    draw_text(fb, 224, 646, 2, cnt_lbl.as_str(), p.muted, p.card);

    // CLR pill (`x = 376..452, y = 634..672`)
    let clr_fill = if s.compose_len > 0 { p.card_alt } else { p.bg };
    let clr_fg = if s.compose_len > 0 { p.red } else { p.muted };
    fill_rect(fb, 376, 634, 76, 38, p.border);
    fill_rect(fb, 378, 636, 72, 34, clr_fill);
    draw_text(fb, 396, 646, 2, "CLR", clr_fg, clr_fill);

    // HIDE pill (`x = 462..540, y = 634..672`)
    fill_rect(fb, 462, 634, 78, 38, p.border);
    fill_rect(fb, 464, 636, 74, 34, p.card_alt);
    draw_text(fb, 477, 646, 2, "HIDE", p.text, p.card_alt);

    // Live Typed Text Line (`y = 688`, scale 3 = 18px per char -> 27 visible chars + cursor)
    if s.compose_len > 0 {
        let typed =
            core::str::from_utf8(s.compose.get(..s.compose_len).unwrap_or(&[])).unwrap_or("");
        let start = typed.len().saturating_sub(26);
        let vis = typed.get(start..).unwrap_or("");
        draw_text(fb, 28, 690, 3, vis, p.text, p.card);
        let cursor_x = (28 + vis.len() * 18 + 2).min(WIDTH - 32);
        fill_rect(fb, cursor_x, 686, 5, 28, bar_accent);
    } else {
        draw_text(fb, 28, 690, 3, "Type a message...", p.muted, p.card);
        fill_rect(fb, 28, 686, 4, 28, bar_accent);
    }

    // 3. Recessed Keyboard Deck (`y = 740..1232`)
    let deck_bg = match s.theme {
        UiTheme::Dark => rgb565(6, 10, 16),
        UiTheme::Light => rgb565(212, 221, 232),
    };
    let bevel_shadow = match s.theme {
        UiTheme::Dark => rgb565(2, 4, 8),
        UiTheme::Light => rgb565(156, 172, 190),
    };
    fill_rect(fb, 0, 740, WIDTH, HEIGHT - 740, deck_bg);
    fill_rect(fb, 0, 740, WIDTH, 2, p.border);

    // 4. Tactile 4-Row Keycaps
    for_each_kb_key(s.kb_layer, |k| {
        let pressed = s.kb_pressed == Some((k.row, k.col));
        let (key_bg, key_fg, key_border, scale) = if pressed {
            (
                p.cyan,
                p.pill_fg,
                p.cyan,
                if k.label.len() == 1 { 4 } else { 3 },
            )
        } else {
            match k.key {
                KbKey::Send => {
                    if s.compose_len > 0 {
                        (p.green, p.pill_fg, p.green, 3)
                    } else if s.selected_peer.is_some() && !s.selected_peer_dm_ready {
                        (p.amber, p.pill_fg, p.amber, 3)
                    } else {
                        (p.card_alt, p.muted, p.border, 3)
                    }
                }
                KbKey::Shift => match s.kb_layer {
                    2 => (p.amber, p.pill_fg, p.amber, 2),
                    1 => (p.card_alt, p.cyan, p.cyan, 2),
                    _ => (p.card_alt, p.text, p.border, 2),
                },
                KbKey::Backspace => (p.card_alt, p.red, p.border, 2),
                KbKey::ToggleNum | KbKey::ToggleSym => (p.card_alt, p.cyan, p.border, 2),
                KbKey::Space => (p.card, p.muted, p.border, 2),
                KbKey::Char(_) => (p.card, p.text, p.border, 4),
            }
        };

        // Subtle tactile bottom bevel shadow + clean keycap
        fill_rect(fb, k.x + 2, k.y + k.h - 2, k.w - 4, 4, bevel_shadow);
        fill_rect(fb, k.x, k.y, k.w, k.h - 2, key_border);
        if k.w > 4 && k.h > 6 {
            fill_rect(fb, k.x + 2, k.y + 2, k.w - 4, k.h - 6, key_bg);
        }

        let lbl = if k.key == KbKey::Send
            && s.compose_len == 0
            && s.selected_peer.is_some()
            && !s.selected_peer_dm_ready
        {
            "PAIR"
        } else {
            k.label
        };
        let char_w = 6 * scale;
        let text_w = lbl.len() * char_w;
        let text_h = 7 * scale;
        let tx = k.x + k.w.saturating_sub(text_w) / 2;
        let ty = k.y + (k.h - 2).saturating_sub(text_h) / 2;
        draw_text(fb, tx, ty, scale, lbl, key_fg, key_bg);
    });
}

impl DisplaySink for Rm69a10Display<'_> {
    fn render_boot_splash(&mut self) -> SplashOutcome {
        let Some(dpi) = self.dpi.as_mut() else {
            return SplashOutcome::Unsupported;
        };
        let fb = dpi.framebuffer_mut();
        draw_boot_splash(fb);
        dpi.commit();
        self.front_idx ^= 1;
        self.shown_pair_sas = None;
        self.shown_confirm_seq = None;
        SplashOutcome::Shown
    }

    fn render(&mut self, s: &DisplayState) -> bool {
        let Some(dpi) = self.dpi.as_mut() else {
            return true;
        };
        let p = palette_for(s.theme);
        let fb = dpi.framebuffer_mut();

        // Full-screen pure-state focus modal (`D-1`, `A1`–`A8`): ignores dashboard/headline/last_msg.
        let family = kestrel_bench_app::ui_modal::DisplayFamily::AmoledP4_568x1232;
        if let Some(plan) =
            kestrel_bench_app::ui_modal::ModalRenderPlan::for_family(&s.modal, family)
        {
            const HDR_WHITE: u16 = rgb565(255, 255, 255);
            let geom = family.geometry();
            let (accent, hdr_fg) = match plan.severity {
                kestrel_bench_app::ui_modal::ModalSeverity::Danger => (p.red, HDR_WHITE),
                kestrel_bench_app::ui_modal::ModalSeverity::Caution => {
                    (p.amber, DARK_PALETTE.pill_fg)
                }
                kestrel_bench_app::ui_modal::ModalSeverity::Info => (p.cyan, DARK_PALETTE.pill_fg),
            };
            fill_rect(fb, 0, 0, WIDTH, HEIGHT, p.bg);

            // Outer border frame (double border on Danger).
            fill_rect(fb, 12, 12, WIDTH - 24, 4, accent);
            fill_rect(fb, 12, HEIGHT - 16, WIDTH - 24, 4, accent);
            fill_rect(fb, 12, 12, 4, HEIGHT - 24, accent);
            fill_rect(fb, WIDTH - 16, 12, 4, HEIGHT - 24, accent);
            if plan.severity == kestrel_bench_app::ui_modal::ModalSeverity::Danger {
                fill_rect(fb, 20, 124, WIDTH - 40, 3, accent);
                fill_rect(fb, 20, HEIGHT - 24, WIDTH - 40, 3, accent);
                fill_rect(fb, 20, 124, 3, HEIGHT - 148, accent);
                fill_rect(fb, WIDTH - 23, 124, 3, HEIGHT - 148, accent);
            }

            // Top severity banner (`y = 28..116`)
            fill_rect(fb, 24, 28, WIDTH - 48, 88, accent);
            let hdr_w = usize::from(plan.header.pixel_width(geom));
            let hdr_x = WIDTH.saturating_sub(hdr_w) / 2;
            draw_text(
                fb,
                hdr_x,
                60,
                usize::from(plan.header.scale),
                plan.header.as_str(),
                hdr_fg,
                accent,
            );

            // Center focus card (`y = 220..760`)
            fill_rect(fb, 28, 220, WIDTH - 56, 540, p.card);
            fill_rect(fb, 28, 220, WIDTH - 56, 6, accent);

            let pri_w = usize::from(plan.primary.pixel_width(geom));
            let pri_x = WIDTH.saturating_sub(pri_w) / 2;
            let pri_y = if plan.primary.scale >= 6 { 340 } else { 370 };
            let pri_fg = if plan.severity == kestrel_bench_app::ui_modal::ModalSeverity::Danger {
                p.red
            } else {
                p.text
            };
            draw_text(
                fb,
                pri_x,
                pri_y,
                usize::from(plan.primary.scale),
                plan.primary.as_str(),
                pri_fg,
                p.card,
            );

            if !plan.secondary.is_empty() {
                let sec_w = usize::from(plan.secondary.pixel_width(geom));
                let sec_x = WIDTH.saturating_sub(sec_w) / 2;
                let sec_fg = match plan.severity {
                    kestrel_bench_app::ui_modal::ModalSeverity::Info => p.cyan,
                    kestrel_bench_app::ui_modal::ModalSeverity::Caution
                    | kestrel_bench_app::ui_modal::ModalSeverity::Danger => p.amber,
                };
                draw_text(
                    fb,
                    sec_x,
                    540,
                    usize::from(plan.secondary.scale),
                    plan.secondary.as_str(),
                    sec_fg,
                    p.card,
                );
            }

            // Control hint strip (`y = 950..1040`)
            fill_rect(fb, 28, 950, WIDTH - 56, 84, p.card_alt);
            let ftr_w = usize::from(plan.footer.pixel_width(geom));
            let ftr_x = WIDTH.saturating_sub(ftr_w) / 2;
            draw_text(
                fb,
                ftr_x,
                984,
                usize::from(plan.footer.scale),
                plan.footer.as_str(),
                p.text,
                p.card_alt,
            );

            // Bottom touch targets aligned with `hit_test_touch` (`y = 1090..1188`).
            match s.modal {
                kestrel_bench_app::ui_modal::UiModal::PairingSasKey { .. } => {
                    draw_button(fb, 24, 1090, 124, 98, p.red, "REJ", &p);
                    draw_button(fb, 156, 1090, 124, 98, p.green, "PAIR+", &p);
                }
                kestrel_bench_app::ui_modal::UiModal::ActionConfirm { .. } => {
                    draw_button(fb, 24, 1090, 124, 98, p.red, "REJ", &p);
                    draw_button(fb, 156, 1090, 124, 98, p.green, "OK+", &p);
                }
                kestrel_bench_app::ui_modal::UiModal::EnrollOpen { .. } => {
                    draw_button(fb, 24, 1090, 124, 98, p.red, "REJ", &p);
                }
                _ => {}
            }

            dpi.commit();
            self.front_idx ^= 1;
            self.shown_pair_sas = match s.modal {
                kestrel_bench_app::ui_modal::UiModal::PairingSasKey { sas, .. } => Some(sas),
                _ => None,
            };
            self.shown_confirm_seq = s.modal.confirm_seq();
            return true;
        }

        // Full background fill in active theme
        fill_rect(fb, 0, 0, WIDTH, HEIGHT, p.bg);

        // Top Header Bar (y=28..104; always crisp dark navy chrome with white text)
        const HDR_WHITE: u16 = rgb565(255, 255, 255);
        let hdr_bg = if s.fault_reason.is_some() {
            p.red
        } else {
            p.header
        };
        fill_rect(fb, 24, 28, WIDTH - 48, 76, hdr_bg);
        let rx_only_hdr = s.region_code == "RX-ONLY" && s.fault_reason.is_none();
        fill_rect(
            fb,
            24,
            104,
            WIDTH - 48,
            4,
            if s.fault_reason.is_some() {
                p.red
            } else if rx_only_hdr {
                p.amber
            } else {
                p.cyan
            },
        );
        let mut pair_hdr = LineBuf::<24>::new();
        let page_title = if s.pending_pairing {
            let _ = write!(pair_hdr, "PAIR {:06}", s.pair_sas.unwrap_or(0));
            pair_hdr.as_str()
        } else if let Some(fault) = s.fault_reason {
            fault
        } else if rx_only_hdr {
            match s.ui_page {
                1 => "KS // CHAT",
                2 => "KS // PEERS",
                3 => "KS // GW",
                4 => "KS // RADIO",
                _ => "KS // P4",
            }
        } else {
            match s.ui_page {
                1 => "KESTREL // CHAT",
                2 => "KESTREL // PEERS",
                3 => "KESTREL // BRIDGE",
                4 => "KESTREL // RADIO",
                _ => "KESTREL // P4",
            }
        };
        draw_text(fb, 40, 54, 3, page_title, HDR_WHITE, hdr_bg);
        if rx_only_hdr && !s.pending_pairing && s.fault_reason.is_none() {
            draw_pill(
                fb,
                244,
                44,
                96,
                44,
                DARK_PALETTE.amber,
                DARK_PALETTE.pill_fg,
                2,
                "RX-ONLY",
            );
        } else if s.dev_mode {
            draw_pill(
                fb,
                276,
                44,
                64,
                44,
                DARK_PALETTE.amber,
                DARK_PALETTE.pill_fg,
                2,
                "DEV",
            );
        }

        // Right side of header: Local Geo-TZ clock (if anchored) + BLE status pill
        if let Some((hh, mm)) = s.geotz.local_hhmm {
            let mut clk = LineBuf::<6>::new();
            let _ = write!(clk, "{:02}:{:02}", hh, mm);
            draw_text(fb, 344, 58, 2, clk.as_str(), DARK_PALETTE.cyan, p.header);
        }
        let (ble_bg, ble_fg, ble_lbl) = match s.ble_ui_state {
            BleLinkUiState::Connected => (DARK_PALETTE.green, DARK_PALETTE.pill_fg, "BLE:UP"),
            BleLinkUiState::Connecting => (DARK_PALETTE.amber, DARK_PALETTE.pill_fg, "BLE:CON"),
            BleLinkUiState::Scanning => (rgb565(24, 86, 118), HDR_WHITE, "BLE:SCN"),
            BleLinkUiState::Idle => (rgb565(46, 66, 86), HDR_WHITE, "BLE:--"),
        };
        draw_pill(fb, 426, 44, 106, 44, ble_bg, ble_fg, 2, ble_lbl);

        // 5-Tab Direct-Tap Navigation Strip (`y = 114..166`)
        const TAB_LABELS: [&str; 5] = ["DASH", "CHAT", "PEER", "GW", "RF"];
        for (idx, lbl) in TAB_LABELS.iter().enumerate() {
            let x0 = 24 + idx * 105;
            let active = usize::from(s.ui_page) == idx;
            let fill = if active { p.cyan } else { p.card };
            let fg = if active { p.pill_fg } else { p.muted };
            fill_rect(fb, x0, 114, 98, 52, if active { p.cyan } else { p.border });
            fill_rect(fb, x0 + 2, 116, 94, 48, fill);
            let tw = lbl.len() * 12;
            draw_text(
                fb,
                x0 + (98usize.saturating_sub(tw)) / 2,
                133,
                2,
                lbl,
                fg,
                fill,
            );
        }

        if s.kb_open {
            draw_touch_keyboard(fb, s, &p);
            dpi.commit();
            self.front_idx ^= 1;
            return true;
        }

        match s.ui_page {
            1 => {
                // PAGE 1: Unified Multi-Mesh Chat Feed with Provenance Filter Pills
                const FILTERS: [(ChatFilter, &str); 4] = [
                    (ChatFilter::All, "ALL"),
                    (ChatFilter::Kestrel, "KS"),
                    (ChatFilter::External, "EXT"),
                    (ChatFilter::Ble, "BLE"),
                ];
                for (i, &(flt, lbl)) in FILTERS.iter().enumerate() {
                    let x0 = 24 + i * 132;
                    let active = s.chat_filter == flt;
                    let fill = if active { p.green } else { p.card };
                    let fg = if active { p.pill_fg } else { p.text };
                    fill_rect(
                        fb,
                        x0,
                        178,
                        124,
                        52,
                        if active { p.green } else { p.border },
                    );
                    fill_rect(fb, x0 + 2, 180, 120, 48, fill);
                    let tw = lbl.len() * 18;
                    draw_text(
                        fb,
                        x0 + (124usize.saturating_sub(tw)) / 2,
                        193,
                        3,
                        lbl,
                        fg,
                        fill,
                    );
                }

                // Collect up to 4 newest matching messages
                let mut matched = [0usize; 4];
                let mut mcount = 0usize;
                for i in (0..s.chat_count).rev() {
                    if mcount >= 4 {
                        break;
                    }
                    if let Some(e) = s.chat_log.get(i) {
                        if s.chat_filter.matches(e) {
                            if let Some(slot) = matched.get_mut(mcount) {
                                *slot = i;
                                mcount += 1;
                            }
                        }
                    }
                }
                if mcount == 0 {
                    draw_card(fb, 24, 244, WIDTH - 48, 210, p.muted, &p);
                    draw_text(fb, 46, 286, 4, "NO MESSAGES", p.muted, p.card);
                    draw_text(fb, 46, 350, 3, "TAP BELOW TO TYPE OR PING", p.text, p.card);
                } else {
                    for slot in 0..mcount {
                        if let Some(&idx) = matched.get(mcount - 1 - slot) {
                            if let Some(entry) = s.chat_log.get(idx) {
                                draw_chat_card(fb, entry, 242 + slot * 178, 166, &p);
                            }
                        }
                    }
                }

                // Interactive Compose Input Bar (`x = 24..544, y = 970..1072`)
                let bar_accent = if s.selected_peer_dm_ready {
                    p.green
                } else if s.selected_peer.is_some() {
                    p.amber
                } else {
                    p.cyan
                };
                draw_card(fb, 24, 970, WIDTH - 48, 102, bar_accent, &p);
                let mut tgt_s = LineBuf::<8>::new();
                if s.selected_peer.is_some() {
                    let s4 = core::str::from_utf8(&s.selected_peer_hex[..4]).unwrap_or("????");
                    let _ = write!(tgt_s, "DM:{}", s4);
                } else {
                    let _ = write!(tgt_s, "GRP");
                }
                draw_pill(
                    fb,
                    40,
                    996,
                    94,
                    50,
                    bar_accent,
                    p.pill_fg,
                    2,
                    tgt_s.as_str(),
                );
                if s.compose_len > 0 {
                    let draft = core::str::from_utf8(s.compose.get(..s.compose_len).unwrap_or(&[]))
                        .unwrap_or("");
                    let vis = draft.get(..draft.len().min(15)).unwrap_or("");
                    draw_text(fb, 146, 1011, 3, vis, p.text, p.card);
                } else {
                    draw_text(fb, 146, 1011, 3, "Tap to type...", p.muted, p.card);
                }
                draw_pill(fb, 444, 996, 86, 50, p.cyan, p.pill_fg, 2, "TYPE");
            }
            2 => {
                // PAGE 2: Verified KeyStore Peer Roster & Piconet Links
                draw_card(fb, 24, 178, WIDTH - 48, 86, p.amber, &p);
                let mut hdr_p = LineBuf::<28>::new();
                let _ = write!(hdr_p, "PEERS:{}  ROUTES:{}", s.peer_count, s.route_count);
                draw_text(fb, 44, 192, 3, hdr_p.as_str(), p.amber, p.card);
                let mut tgt_l = LineBuf::<32>::new();
                if s.selected_peer.is_some() {
                    let s4 = core::str::from_utf8(&s.selected_peer_hex[..4]).unwrap_or("????");
                    if let Some(sas) = s.selected_peer_sas {
                        let _ = write!(tgt_l, "TGT:DM {} SAS:{:06}", s4, sas);
                    } else {
                        let _ = write!(tgt_l, "TGT:DM {} (TAP PAIR)", s4);
                    }
                } else {
                    let _ = write!(tgt_l, "TGT:GROUP A (TAP PEER FOR DM)");
                }
                draw_text(
                    fb,
                    44,
                    228,
                    2,
                    tgt_l.as_str(),
                    if s.selected_peer_dm_ready {
                        p.green
                    } else if s.selected_peer.is_some() {
                        p.amber
                    } else {
                        p.cyan
                    },
                    p.card,
                );

                if s.peer_count == 0 {
                    draw_card(fb, 24, 278, WIDTH - 48, 210, p.muted, &p);
                    draw_text(fb, 44, 320, 4, "NO PEERS YET", p.muted, p.card);
                    draw_text(fb, 44, 384, 3, "WAITING FOR BEACONS", p.text, p.card);
                } else {
                    for (i, peer) in s.peer_list.iter().enumerate().take(s.peer_count.min(5)) {
                        let y0 = 278 + i * 158;
                        let is_sel = s.selected_peer == Some(peer.node_id);
                        let id_s = core::str::from_utf8(&peer.id_hex).unwrap_or("?");
                        let accent = if is_sel {
                            if peer.dm_ready {
                                p.green
                            } else {
                                p.amber
                            }
                        } else if peer.via_ble {
                            p.cyan
                        } else if peer.dm_ready {
                            p.green
                        } else if peer.pinned {
                            p.amber
                        } else {
                            p.border
                        };
                        draw_card(fb, 24, y0, WIDTH - 48, 144, accent, &p);
                        let mut id_l = LineBuf::<18>::new();
                        if is_sel {
                            let _ = write!(id_l, ">{}", id_s);
                        } else {
                            let _ = write!(id_l, "{}", id_s);
                        }
                        draw_text(
                            fb,
                            44,
                            y0 + 22,
                            4,
                            id_l.as_str(),
                            if is_sel { accent } else { p.text },
                            p.card,
                        );
                        draw_pill(
                            fb,
                            454,
                            y0 + 22,
                            72,
                            34,
                            if peer.via_ble { p.cyan } else { p.card_alt },
                            if peer.via_ble { p.pill_fg } else { p.muted },
                            2,
                            if peer.via_ble { "BLE" } else { "RF" },
                        );
                        let mut pinfo = LineBuf::<32>::new();
                        let pin_tag = if peer.pinned { " [PIN]" } else { "" };
                        if let Some(sas) = peer.dm_sas {
                            let _ = write!(pinfo, "EP:{:<2} SAS:{:06}{}", peer.epoch, sas, pin_tag);
                        } else if peer.next_hop != 0 {
                            let _ = write!(
                                pinfo,
                                "EP:{:<2} NH:{:04X}{}",
                                peer.epoch, peer.next_hop, pin_tag
                            );
                        } else {
                            let _ = write!(pinfo, "EP:{:<2} DIRECT{}", peer.epoch, pin_tag);
                        }
                        draw_text(fb, 44, y0 + 84, 3, pinfo.as_str(), accent, p.card);
                    }
                }
            }
            3 => {
                // PAGE 3: Gateways & Selective Bridge Policy (RFC-0006)
                let m_col = if s.gw_bridge_master { p.green } else { p.amber };
                draw_card(fb, 24, 178, WIDTH - 48, 118, m_col, &p);
                let mut ml = LineBuf::<24>::new();
                let _ = write!(
                    ml,
                    "BRIDGE: {}",
                    if s.gw_bridge_master {
                        "ON"
                    } else {
                        "FAIL-CLOSED"
                    }
                );
                draw_text(fb, 44, 198, 4, ml.as_str(), m_col, p.card);
                draw_text(
                    fb,
                    44,
                    250,
                    2,
                    "TAP CARD TO TOGGLE MASTER SWITCH",
                    p.muted,
                    p.card,
                );

                draw_card(fb, 24, 310, WIDTH - 48, 108, p.cyan, &p);
                let mut sl1 = LineBuf::<28>::new();
                let _ = write!(
                    sl1,
                    "ALLOW:{:<4} DROP:{:<4} RUL:{}",
                    s.gw_allow_count, s.gw_drop_count, s.gw_rule_count
                );
                draw_text(fb, 44, 330, 3, sl1.as_str(), p.text, p.card);
                let mut sl2 = LineBuf::<32>::new();
                let _ = write!(
                    sl2,
                    "OPAQUE UPLINK:{}  BLE TX/RX:{}/{}",
                    if s.opaque_bridge_enabled { "ON" } else { "OFF" },
                    s.ble_tx_count,
                    s.ble_rx_count
                );
                draw_text(fb, 44, 372, 2, sl2.as_str(), p.cyan, p.card);

                if s.gw_rule_count == 0 {
                    draw_card(fb, 24, 432, WIDTH - 48, 190, p.muted, &p);
                    draw_text(fb, 44, 468, 3, "NO BRIDGE RULES INSTALLED", p.muted, p.card);
                    draw_text(
                        fb,
                        44,
                        516,
                        2,
                        "USE KESTREL CONSOLE OR CLI:",
                        p.text,
                        p.card,
                    );
                    draw_text(fb, 44, 552, 2, "GW_RULE_ADD <ID> ...", p.cyan, p.card);
                } else {
                    for (i, r) in s
                        .gw_rules
                        .iter()
                        .enumerate()
                        .take(usize::from(s.gw_rule_count).min(4))
                    {
                        let y0 = 432 + i * 156;
                        let rc = origin_color(r.src_fam, r.max_trust_tier, &p);
                        draw_card(fb, 24, y0, WIDTH - 48, 142, rc, &p);
                        let st = core::str::from_utf8(
                            r.src_tag.get(..usize::from(r.src_tag_len)).unwrap_or(&[]),
                        )
                        .unwrap_or("*");
                        let dt = core::str::from_utf8(
                            r.dst_tag.get(..usize::from(r.dst_tag_len)).unwrap_or(&[]),
                        )
                        .unwrap_or("*");
                        let mut rl1 = LineBuf::<26>::new();
                        let _ = write!(
                            rl1,
                            "#{} {}({})->{}({})",
                            r.rule_id,
                            fam_short(r.src_fam),
                            st,
                            fam_short(r.dst_fam),
                            dt
                        );
                        draw_text(fb, 44, y0 + 26, 3, rl1.as_str(), rc, p.card);
                        let mut rl2 = LineBuf::<32>::new();
                        let _ = write!(
                            rl2,
                            "TIER<=T{}  RATE:{}/MIN  {}",
                            r.max_trust_tier,
                            r.max_msgs_per_min,
                            if r.enabled { "ACTIVE" } else { "PAUSED" }
                        );
                        draw_text(fb, 44, y0 + 82, 2, rl2.as_str(), p.text, p.card);
                    }
                }
            }
            4 => {
                // PAGE 4: Radio PHY, SX1262 RX Watchdog, Geo-TZ & Theme Settings
                draw_card(
                    fb,
                    24,
                    178,
                    WIDTH - 48,
                    170,
                    if s.radio_ok { p.green } else { p.red },
                    &p,
                );
                let mut phy_hdr = LineBuf::<32>::new();
                let _ = write!(phy_hdr, "SX1262 LORA PHY // {}", s.region_code);
                draw_text(fb, 44, 194, 2, phy_hdr.as_str(), p.muted, p.card);
                let mut r1 = LineBuf::<28>::new();
                let _ = write!(
                    r1,
                    "{}.{:03}M SF{} BW{}",
                    s.freq_hz / 1_000_000,
                    (s.freq_hz % 1_000_000) / 1_000,
                    s.sf,
                    s.bw_khz
                );
                draw_text(fb, 44, 226, 4, r1.as_str(), p.cyan, p.card);
                let mut r2 = LineBuf::<34>::new();
                if s.pa_gain_tenths_db > 0 {
                    let out = s.tx_output_tenths_dbm;
                    let sign = if out < 0 { "-" } else { "" };
                    let abs = out.unsigned_abs();
                    let _ = write!(
                        r2,
                        "SYNC:0x{:04X} OUT:{}{}.{}dBm(D{})",
                        s.sync_word,
                        sign,
                        abs / 10,
                        abs % 10,
                        s.tx_power_dbm
                    );
                } else {
                    let _ = write!(
                        r2,
                        "SYNC:0x{:04X} PWR:{}dBm RXGAIN:+3dB",
                        s.sync_word, s.tx_power_dbm
                    );
                }
                draw_text(fb, 44, 282, 2, r2.as_str(), p.text, p.card);
                let mut r3 = LineBuf::<34>::new();
                let _ = write!(
                    r3,
                    "TX:{} RX:{} RLY:{} CRC_ERR:{}",
                    s.tx_count, s.rx_count, s.relay_count, s.crc_errors
                );
                draw_text(fb, 44, 312, 2, r3.as_str(), p.muted, p.card);

                // SX1262 Continuous-RX Watchdog Card
                let wd_ok = s.watchdog.restarts_floor == 0 && s.watchdog.restarts_preamble == 0;
                draw_card(
                    fb,
                    24,
                    364,
                    WIDTH - 48,
                    210,
                    if wd_ok { p.green } else { p.amber },
                    &p,
                );
                draw_text(
                    fb,
                    44,
                    382,
                    2,
                    "SX1262 CONTINUOUS-RX WATCHDOG",
                    p.muted,
                    p.card,
                );
                let mut w1 = LineBuf::<26>::new();
                if let Some(inst) = s.watchdog.inst_rssi_half_db {
                    let _ = write!(w1, "INST:{}.{} BASE:", inst / 2, (inst % 2).abs() * 5);
                } else {
                    let _ = write!(w1, "INST:-- BASE:");
                }
                if let Some(base) = s.watchdog.baseline_half_db {
                    let _ = write!(w1, "{}.{}dBm", base / 2, (base % 2).abs() * 5);
                } else {
                    let _ = write!(w1, "--");
                }
                draw_text(fb, 44, 418, 3, w1.as_str(), p.green, p.card);
                let mut w2 = LineBuf::<28>::new();
                let _ = write!(
                    w2,
                    "FLR_RST:{}  PRE_RST:{}",
                    s.watchdog.restarts_floor, s.watchdog.restarts_preamble
                );
                draw_text(fb, 44, 470, 3, w2.as_str(), p.text, p.card);
                let mut w3 = LineBuf::<34>::new();
                let _ = write!(w3, "DEAF TIME RECOVERED: {} MS", s.watchdog.deaf_ms);
                draw_text(fb, 44, 522, 2, w3.as_str(), p.muted, p.card);

                // Embedded Geo-TZ & Local Clock Card
                draw_card(fb, 24, 590, WIDTH - 48, 210, p.violet, &p);
                draw_text(
                    fb,
                    44,
                    608,
                    2,
                    "EMBEDDED GEO-TZ & LOCAL CLOCK",
                    p.muted,
                    p.card,
                );
                let off_b = format_utc_offset(s.geotz.offset_min);
                let off_s = core::str::from_utf8(&off_b).unwrap_or("+00:00");
                let mut g1 = LineBuf::<24>::new();
                if let Some((hh, mm)) = s.geotz.local_hhmm {
                    let _ = write!(
                        g1,
                        "{:02}:{:02} UTC{} {}",
                        hh,
                        mm,
                        off_s,
                        if s.geotz.dst_active { "DST" } else { "STD" }
                    );
                } else {
                    let _ = write!(
                        g1,
                        "UTC{} {}",
                        off_s,
                        if s.geotz.manual { "MANUAL" } else { "AUTO" }
                    );
                }
                draw_text(fb, 44, 646, 3, g1.as_str(), p.violet, p.card);
                let mut g2 = LineBuf::<34>::new();
                if s.geotz.has_coords {
                    let _ = write!(
                        g2,
                        "POS: {}.{:02}, {}.{:02}",
                        s.geotz.lat_e5 / 100_000,
                        (s.geotz.lat_e5.abs() % 100_000) / 1000,
                        s.geotz.lon_e5 / 100_000,
                        (s.geotz.lon_e5.abs() % 100_000) / 1000,
                    );
                } else {
                    let _ = write!(g2, "POS: SYNC VIA GPS OR WEB SPA");
                }
                draw_text(fb, 44, 704, 2, g2.as_str(), p.text, p.card);
                draw_text(
                    fb,
                    44,
                    744,
                    2,
                    "OFFLINE 0.1 DEG GRID + DST",
                    p.muted,
                    p.card,
                );

                // Left Card: Theme & KENC Storage Toggle (`x = 24..280, y = 816..1068`)
                draw_card(fb, 24, 816, 256, 252, p.cyan, &p);
                draw_text(fb, 40, 834, 2, "THEME & KENC", p.muted, p.card);
                draw_text(fb, 40, 874, 4, s.theme.label(), p.cyan, p.card);
                let mut t2 = LineBuf::<20>::new();
                let _ = write!(t2, "KENC:{}", if s.persisted { "ACTIVE" } else { "RAM" });
                draw_text(fb, 40, 938, 2, t2.as_str(), p.text, p.card);
                let mut t3 = LineBuf::<16>::new();
                let _ = write!(t3, "EPOCH:{}", s.epoch);
                draw_text(fb, 40, 974, 2, t3.as_str(), p.text, p.card);
                draw_text(fb, 40, 1020, 2, "TAP TO SWITCH", p.muted, p.card);

                // Top-Right Card: Dedicated Companion Enroll Hold Target (`x = 288..544, y = 816..936`, `S-3`)
                let is_locked = s.companion_badge == "LOCKED";
                draw_card(
                    fb,
                    288,
                    816,
                    256,
                    120,
                    if is_locked { p.muted } else { p.amber },
                    &p,
                );
                draw_text(fb, 304, 830, 2, "COMPANION", p.muted, p.card);
                draw_text(
                    fb,
                    304,
                    858,
                    3,
                    "ENROLL",
                    if is_locked { p.muted } else { p.amber },
                    p.card,
                );
                draw_text(
                    fb,
                    304,
                    898,
                    2,
                    if is_locked {
                        "UNLOCK FIRST"
                    } else {
                        "HOLD 3S (120S)"
                    },
                    p.cyan,
                    p.card,
                );

                // Bottom-Right Card: Local UI Companion Port Lock Toggle (`x = 288..544, y = 948..1068`, `E2`)
                draw_card(
                    fb,
                    288,
                    948,
                    256,
                    120,
                    if is_locked { p.red } else { p.green },
                    &p,
                );
                draw_text(fb, 304, 962, 2, "COMPANION PORT", p.muted, p.card);
                draw_text(
                    fb,
                    304,
                    990,
                    3,
                    if is_locked { "LOCKED" } else { "OPEN" },
                    if is_locked { p.red } else { p.green },
                    p.card,
                );
                draw_text(
                    fb,
                    304,
                    1030,
                    2,
                    if is_locked {
                        "HOLD 2S UNLOCK"
                    } else {
                        "HOLD 2S LOCK"
                    },
                    p.text,
                    p.card,
                );
            }
            _ => {
                // PAGE 0: Primary Telemetry Dashboard
                draw_card(
                    fb,
                    24,
                    178,
                    WIDTH - 48,
                    124,
                    if s.radio_ok { p.green } else { p.red },
                    &p,
                );
                let rx_only = s.region_code == "RX-ONLY";
                let status_col = if !s.radio_ok {
                    p.red
                } else if rx_only {
                    p.amber
                } else {
                    p.green
                };
                let mut l1 = LineBuf::<24>::new();
                let _ = write!(l1, "ROLE:{}  EP:{}", s.role, s.epoch);
                draw_text(fb, 44, 196, 4, l1.as_str(), status_col, p.card);
                let off_b = format_utc_offset(s.geotz.offset_min);
                let off_s = core::str::from_utf8(&off_b).unwrap_or("+00:00");
                let mut l2 = LineBuf::<36>::new();
                let _ = write!(
                    l2,
                    "{} {} P:{} TZ:{}",
                    if !s.radio_ok {
                        "FAULT"
                    } else if rx_only {
                        "RX-ONLY"
                    } else {
                        s.region_code
                    },
                    if s.persisted { "KENC" } else { "RAM" },
                    s.peer_count,
                    off_s
                );
                draw_text(
                    fb,
                    44,
                    250,
                    2,
                    l2.as_str(),
                    if rx_only { p.amber } else { p.cyan },
                    p.card,
                );

                draw_card(fb, 24, 318, WIDTH - 48, 118, p.cyan, &p);
                draw_text(
                    fb,
                    44,
                    334,
                    2,
                    "NODE IDENTITY (BLAKE2S-256)",
                    p.muted,
                    p.card,
                );
                let nid = core::str::from_utf8(&s.node_id_hex).unwrap_or("?");
                draw_text(fb, 44, 366, 4, nid, p.text, p.card);
                let cfp = core::str::from_utf8(&s.companion_fp_hex).unwrap_or("?");
                let mut l_key = LineBuf::<24>::new();
                let _ = write!(l_key, "KEY:{}", cfp);
                draw_text(fb, 44, 412, 2, l_key.as_str(), p.muted, p.card);

                draw_card(fb, 24, 452, WIDTH - 48, 118, p.cyan, &p);
                draw_text(fb, 44, 468, 2, "LORA PHY + RX WATCHDOG", p.muted, p.card);
                let mut l3 = LineBuf::<28>::new();
                let _ = write!(
                    l3,
                    "{}.{:03}M SF{} 0x{:04X}",
                    s.freq_hz / 1_000_000,
                    (s.freq_hz % 1_000_000) / 1_000,
                    s.sf,
                    s.sync_word
                );
                draw_text(fb, 44, 504, 4, l3.as_str(), p.cyan, p.card);

                draw_card(
                    fb,
                    24,
                    586,
                    WIDTH - 48,
                    192,
                    if s.last_sas.is_some() {
                        p.amber
                    } else {
                        p.cyan
                    },
                    &p,
                );
                let mut l4 = LineBuf::<24>::new();
                let _ = write!(l4, "TX:{:<4} RX:{:<4}", s.tx_count, s.rx_count);
                draw_text(fb, 44, 608, 4, l4.as_str(), p.cyan, p.card);

                let mut l5 = LineBuf::<26>::new();
                if s.ble_connected || s.ble_tx_count > 0 || s.ble_rx_count > 0 {
                    let _ = write!(
                        l5,
                        "BLE:{}/{} RLY:{} GW:{}",
                        s.ble_tx_count,
                        s.ble_rx_count,
                        s.relay_count,
                        if s.gw_bridge_master { "ON" } else { "0" }
                    );
                } else {
                    let _ = write!(
                        l5,
                        "RLY:{:<3} CRC:{:<3} WD:{}",
                        s.relay_count,
                        s.crc_errors,
                        s.watchdog.restarts_floor + s.watchdog.restarts_preamble
                    );
                }
                draw_text(fb, 44, 666, 3, l5.as_str(), p.text, p.card);

                let mut l6 = LineBuf::<26>::new();
                if s.pending_pairing {
                    let _ = write!(l6, "PAIR SAS:{:06}", s.pair_sas.unwrap_or(0));
                    draw_text(fb, 44, 718, 4, l6.as_str(), p.amber, p.card);
                } else if s.fault_reason.is_some() {
                    let _ = write!(l6, "HOLD 5S TO WIPE KENC");
                    draw_text(fb, 44, 718, 3, l6.as_str(), p.red, p.card);
                } else if let Some(sas) = s.last_sas {
                    let _ = write!(l6, "SAS:{:06} {}dBm", sas, s.last_rssi);
                    draw_text(fb, 44, 718, 4, l6.as_str(), p.amber, p.card);
                } else {
                    let _ = write!(
                        l6,
                        "RSSI:{} SNR:{}.{}",
                        s.last_rssi,
                        s.last_snr_tenths / 10,
                        (s.last_snr_tenths % 10).abs()
                    );
                    draw_text(fb, 44, 718, 4, l6.as_str(), p.green, p.card);
                }

                draw_card(fb, 24, 794, WIDTH - 48, 280, p.green, &p);
                let hl = if s.tentative_pin {
                    "PINNING..."
                } else {
                    core::str::from_utf8(s.headline.get(..s.headline_len).unwrap_or(&[]))
                        .unwrap_or("")
                };
                draw_text(fb, 44, 818, 4, hl, p.green, p.card);

                let msg = core::str::from_utf8(s.last_msg.get(..s.last_msg_len).unwrap_or(&[]))
                    .unwrap_or("");
                let line_a = msg.get(..msg.len().min(25)).unwrap_or("");
                let line_b = if msg.len() > 25 {
                    msg.get(25..msg.len().min(48)).unwrap_or("")
                } else {
                    ""
                };
                draw_text(fb, 44, 886, 3, line_a, p.text, p.card);
                if !line_b.is_empty() {
                    draw_text(fb, 44, 930, 3, line_b, p.text, p.card);
                }
                let mut foot = LineBuf::<34>::new();
                let foot_col = if s.selected_peer.is_some() {
                    let s4 = core::str::from_utf8(&s.selected_peer_hex[..4]).unwrap_or("????");
                    if let Some(sas) = s.selected_peer_sas {
                        let _ = write!(foot, "TGT:DM {} SAS:{:06}", s4, sas);
                        p.amber
                    } else {
                        let _ = write!(foot, "TGT:DM {} (TAP PAIR)", s4);
                        p.cyan
                    }
                } else {
                    let _ = write!(foot, "NOISE_IK + MODE A ED25519 + GEOTZ");
                    p.muted
                };
                draw_text(fb, 44, 1020, 2, foot.as_str(), foot_col, p.card);
            }
        }

        // Bottom 4-Button Interactive Touch Action Bar (GT9895 @ I2C 0x5D)
        if s.pending_pairing {
            draw_button(fb, 24, 1090, 124, 98, p.red, "REJ", &p);
            draw_button(fb, 156, 1090, 124, 98, p.green, "PAIR+", &p);
        } else if s.pending_confirm {
            draw_button(fb, 24, 1090, 124, 98, p.red, "REJ", &p);
            draw_button(fb, 156, 1090, 124, 98, p.green, "OK+", &p);
        } else {
            draw_button(fb, 24, 1090, 124, 98, p.green, "BCN", &p);
            let (act_col, act_lbl) = if s.ui_page == 1 {
                (p.cyan, "TYPE")
            } else if s.selected_peer.is_none() {
                (p.cyan, "PING")
            } else if s.selected_peer_dm_ready {
                (p.green, "DM TX")
            } else {
                (p.amber, "PAIR")
            };
            draw_button(fb, 156, 1090, 124, 98, act_col, act_lbl, &p);
        }
        draw_button(
            fb,
            288,
            1090,
            124,
            98,
            p.violet,
            match s.theme {
                UiTheme::Dark => "LITE",
                UiTheme::Light => "DARK",
            },
            &p,
        );
        let mut br_lbl = LineBuf::<8>::new();
        let _ = write!(br_lbl, "BR{}", s.brightness_pct);
        draw_button(fb, 420, 1090, 124, 98, p.amber, br_lbl.as_str(), &p);

        dpi.commit();
        self.front_idx ^= 1;
        self.shown_pair_sas = None;
        self.shown_confirm_seq = None;
        true
    }

    fn visible_pair_sas(&mut self) -> Option<Option<u32>> {
        Some(if self.dpi.is_some() {
            self.shown_pair_sas
        } else {
            None
        })
    }

    fn visible_confirm_seq(&mut self) -> Option<Option<u32>> {
        Some(if self.dpi.is_some() {
            self.shown_confirm_seq
        } else {
            None
        })
    }

    fn dump_diagnostics(&mut self, include_fb: bool, emit: &mut dyn FnMut(&str)) {
        let (hi0, hi1, brg_raw, vid_mode, vid_hline, phy_st) = self.dsi_telemetry();
        let mut line = LineBuf::<160>::new();
        let _ = writeln!(
            line,
            "[KESTREL DSI_STAT] hi0=0x{:x} hi1=0x{:x} brg_raw=0x{:x} vid_mode=0x{:x} vid_hline={} phy=0x{:x} front={}",
            hi0, hi1, brg_raw, vid_mode, vid_hline, phy_st, self.front_idx
        );
        emit(line.as_str());

        if !include_fb || self.dpi.is_none() {
            return;
        }
        let Some(&ptr) = self.fb_ptrs.get(self.front_idx) else {
            return;
        };
        if ptr.is_null() {
            return;
        }
        let fb: &[u8] = unsafe { core::slice::from_raw_parts(ptr, FB_BYTES) };
        emit("[KESTREL FB_BEGIN 568 1232 RLE16_B64]\r\n");

        const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut raw_chunk = [0u8; 48];
        let mut raw_len = 0usize;
        let mut b64_line = [0u8; 72];

        let flush_chunk = |buf: &[u8], b64: &mut [u8; 72], emit: &mut dyn FnMut(&str)| {
            if buf.is_empty() {
                return;
            }
            let mut o = 0usize;
            for tri in buf.chunks(3) {
                let b0 = tri.first().copied().unwrap_or(0);
                let has1 = tri.len() > 1;
                let has2 = tri.len() > 2;
                let b1 = tri.get(1).copied().unwrap_or(0);
                let b2 = tri.get(2).copied().unwrap_or(0);
                let enc = [
                    B64.get(usize::from(b0 >> 2)).copied().unwrap_or(b'='),
                    B64.get(usize::from(((b0 & 0x03) << 4) | (b1 >> 4)))
                        .copied()
                        .unwrap_or(b'='),
                    if has1 {
                        B64.get(usize::from(((b1 & 0x0F) << 2) | (b2 >> 6)))
                            .copied()
                            .unwrap_or(b'=')
                    } else {
                        b'='
                    },
                    if has2 {
                        B64.get(usize::from(b2 & 0x3F)).copied().unwrap_or(b'=')
                    } else {
                        b'='
                    },
                ];
                if let Some(dst) = b64.get_mut(o..o + 4) {
                    dst.copy_from_slice(&enc);
                    o += 4;
                }
            }
            if let Some(tail) = b64.get_mut(o..o + 2) {
                tail.copy_from_slice(b"\r\n");
                o += 2;
            }
            if let Some(slice) = b64.get(..o) {
                if let Ok(s) = core::str::from_utf8(slice) {
                    emit(s);
                }
            }
        };

        let pixels = fb.as_chunks::<2>().0;
        let total_px = (WIDTH * HEIGHT).min(pixels.len());
        let mut px_idx = 0usize;
        while px_idx < total_px {
            let Some(&[lo, hi]) = pixels.get(px_idx) else {
                break;
            };
            let mut run: u16 = 1;
            px_idx += 1;
            while px_idx < total_px && run < u16::MAX {
                if pixels.get(px_idx) == Some(&[lo, hi]) {
                    run += 1;
                    px_idx += 1;
                } else {
                    break;
                }
            }
            let cnt = run.to_le_bytes();
            if let Some(dst) = raw_chunk.get_mut(raw_len..raw_len + 4) {
                dst.copy_from_slice(&[cnt[0], cnt[1], lo, hi]);
                raw_len += 4;
            }
            if raw_len == raw_chunk.len() {
                if let Some(chunk) = raw_chunk.get(..raw_len) {
                    flush_chunk(chunk, &mut b64_line, emit);
                }
                raw_len = 0;
            }
        }
        if let Some(chunk) = raw_chunk.get(..raw_len) {
            if !chunk.is_empty() {
                flush_chunk(chunk, &mut b64_line, emit);
            }
        }
        emit("[KESTREL FB_END]\r\n");
    }
}
