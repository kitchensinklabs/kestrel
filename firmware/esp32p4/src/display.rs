// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Clean-slate `#![no_std]` MIPI-DSI AMOLED dashboard driver for **LilyGO T-Display-P4 V1**
//! (**RM69A10** `568×1232` 2-lane RGB565 panel over `esp-hal::mipi_dsi` + PSRAM double-buffered VDMA).

use core::fmt::{self, Write};

use esp_hal::{
    clock::ll::{MipiDsiPhyPllRefclkConfig, MipiDsiPhyPllRefclkSclk},
    mipi_dsi::{
        dpi::{ColorFormat, DpiClockSource, DpiConfig, DsiDpi, FrameTiming},
        Config as DsiConfig, DataLanes, MipiDsi, VdmaDmaChannel,
    },
    peripherals::MIPI_DSI,
};
use kestrel_bench_app::{DisplaySink, DisplayState};

/// RM69A10 AMOLED portrait active width (pixels).
pub const WIDTH: usize = 568;
/// RM69A10 AMOLED portrait active height (pixels).
pub const HEIGHT: usize = 1232;
/// Single RGB565 framebuffer byte length (`568 * 1232 * 2 = 1,399,552` bytes).
pub const FB_BYTES: usize = WIDTH * HEIGHT * 2;
/// 64-byte aligned stride between back and front framebuffers inside PSRAM.
pub const FB_ALIGNED_STRIDE: usize = (FB_BYTES + 63) & !63;

// High-contrast AMOLED palette (true black canvas + obsidian cards + crisp neon accents).
const COL_HEADER: u16 = rgb565(8, 22, 36);
const COL_CARD: u16 = rgb565(10, 14, 20);
const COL_BTN: u16 = rgb565(16, 28, 42);
const COL_BORDER: u16 = rgb565(34, 58, 78);
const COL_WHITE: u16 = rgb565(255, 255, 255);
const COL_CYAN: u16 = rgb565(56, 220, 255);
const COL_GREEN: u16 = rgb565(48, 235, 148);
const COL_GOLD: u16 = rgb565(255, 200, 56);
const COL_MUTED: u16 = rgb565(140, 162, 182);
const COL_RED: u16 = rgb565(255, 84, 84);

const fn rgb565(r: u8, g: u8, b: u8) -> u16 {
    (((r as u16) & 0xF8) << 8) | (((g as u16) & 0xFC) << 3) | ((b as u16) >> 3)
}

/// Interactive touch hit-test action for the AMOLED display & bottom bar (`y = 1080..1216`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TouchAction {
    /// Broadcast an immediate signed Ed25519 node beacon.
    Beacon,
    /// Context-aware primary send action (`PING` in Group mode, `PAIR` or `DM TX` in DM mode).
    ActionButton,
    /// Cycle multi-page UI view (`DASH -> CHAT -> PEERS -> DASH`).
    CyclePage,
    /// Cycle AMOLED panel brightness (`100% -> 55% -> 20% -> 100%`).
    CycleBrightness,
    /// Tap a peer row (`0..5`) on the `PEERS` page to select/deselect it as the DM target.
    SelectPeer(usize),
}

/// Map a portrait panel coordinate `(x, y)` in `0..WIDTH × 0..HEIGHT` to an on-screen action.
pub fn hit_test_touch(x: usize, y: usize, ui_page: u8) -> Option<TouchAction> {
    if ui_page == 2 && (24..=544).contains(&x) && (258..1058).contains(&y) {
        let rel = y - 258;
        let idx = rel / 160;
        if idx < 5 && (rel % 160) <= 142 {
            return Some(TouchAction::SelectPeer(idx));
        }
    }
    if !(1080..=1216).contains(&y) {
        return None;
    }
    if (20..=152).contains(&x) {
        Some(TouchAction::Beacon)
    } else if (154..=284).contains(&x) {
        Some(TouchAction::ActionButton)
    } else if (286..=416).contains(&x) {
        Some(TouchAction::CyclePage)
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
        b'%' => [0x23, 0x13, 0x08, 0x64, 0x62],
        b'&' => [0x36, 0x49, 0x55, 0x22, 0x50],
        b'\'' => [0x00, 0x05, 0x03, 0x00, 0x00],
        b'(' => [0x00, 0x1C, 0x22, 0x41, 0x00],
        b')' => [0x00, 0x41, 0x22, 0x1C, 0x00],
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
        b'<' => [0x08, 0x14, 0x22, 0x41, 0x00],
        b'=' => [0x14, 0x14, 0x14, 0x14, 0x14],
        b'>' => [0x00, 0x41, 0x22, 0x14, 0x08],
        b'?' => [0x02, 0x01, 0x51, 0x09, 0x06],
        b'@' => [0x32, 0x49, 0x79, 0x41, 0x3E],
        b'A' | b'a' => [0x7E, 0x11, 0x11, 0x11, 0x7E],
        b'B' | b'b' => [0x7F, 0x49, 0x49, 0x49, 0x36],
        b'C' | b'c' => [0x3E, 0x41, 0x41, 0x41, 0x22],
        b'D' | b'd' => [0x7F, 0x41, 0x41, 0x22, 0x1C],
        b'E' | b'e' => [0x7F, 0x49, 0x49, 0x49, 0x41],
        b'F' | b'f' => [0x7F, 0x09, 0x09, 0x09, 0x01],
        b'G' | b'g' => [0x3E, 0x41, 0x49, 0x49, 0x7A],
        b'H' | b'h' => [0x7F, 0x08, 0x08, 0x08, 0x7F],
        b'I' | b'i' => [0x00, 0x41, 0x7F, 0x41, 0x00],
        b'J' | b'j' => [0x20, 0x40, 0x41, 0x3F, 0x01],
        b'K' | b'k' => [0x7F, 0x08, 0x14, 0x22, 0x41],
        b'L' | b'l' => [0x7F, 0x40, 0x40, 0x40, 0x40],
        b'M' | b'm' => [0x7F, 0x02, 0x0C, 0x02, 0x7F],
        b'N' | b'n' => [0x7F, 0x04, 0x08, 0x10, 0x7F],
        b'O' | b'o' => [0x3E, 0x41, 0x41, 0x41, 0x3E],
        b'P' | b'p' => [0x7F, 0x09, 0x09, 0x09, 0x06],
        b'Q' | b'q' => [0x3E, 0x41, 0x51, 0x21, 0x5E],
        b'R' | b'r' => [0x7F, 0x09, 0x19, 0x29, 0x46],
        b'S' | b's' => [0x46, 0x49, 0x49, 0x49, 0x31],
        b'T' | b't' => [0x01, 0x01, 0x7F, 0x01, 0x01],
        b'U' | b'u' => [0x3F, 0x40, 0x40, 0x40, 0x3F],
        b'V' | b'v' => [0x1F, 0x20, 0x40, 0x20, 0x1F],
        b'W' | b'w' => [0x3F, 0x40, 0x38, 0x40, 0x3F],
        b'X' | b'x' => [0x63, 0x14, 0x08, 0x14, 0x63],
        b'Y' | b'y' => [0x07, 0x08, 0x70, 0x08, 0x07],
        b'Z' | b'z' => [0x61, 0x51, 0x49, 0x45, 0x43],
        b'[' => [0x00, 0x7F, 0x41, 0x41, 0x00],
        b']' => [0x00, 0x41, 0x41, 0x7F, 0x00],
        b'_' => [0x40, 0x40, 0x40, 0x40, 0x40],
        b'|' => [0x00, 0x00, 0x7F, 0x00, 0x00],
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
}

impl<'d> Rm69a10Display<'d> {
    /// Disabled/headless placeholder when panel or PSRAM is unavailable.
    pub const fn disabled() -> Self {
        Self {
            dpi: None,
            fb_ptrs: [core::ptr::null(), core::ptr::null()],
            front_idx: 0,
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

    /// Initialize 2-lane 1000 Mbps MIPI-DSI, program RM69A10 AMOLED DCS init registers,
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

        // Use 20 MHz PHY PLL reference clock (`XTAL / 2` on ECO5; fixed `PLL_F20M` = 20 MHz on ECO2):
        // 720.0 Mbps/lane (`M=36, N=1`) yields an exact `ratio = 1.500` against 60 MHz RGB565 DPI
        // (120 MB/s fill vs 180 MB/s 2-lane drain -> 379 B peak Host FIFO < 512 B, zero
        // DPI_BUFF_PLD_UNDER in Burst mode with exact x=0 horizontal alignment on RM69A10).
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

        // RM69A10 AMOLED datasheet DCS command sequence (568×1232 RGB565)
        {
            let mut dbi = bus.dbi(0);
            // Disable per-command BTA ack request (`MIPI_DSI_HOST::CMD_MODE_CFG` bit 1):
            // RM69A10 does not return BTA ACKs on DCS writes; leaving `ack_rqst_en=1`
            // stalls lane 0 in RX direction and blocks all subsequent commands & DPI video.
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
            let _ = dbi.write_cmd(0x3A, &[0x75]); // 16-bit RGB565
            let _ = dbi.write_cmd(0x51, &[0x00]); // brightness 0 during sleep exit
            let _ = dbi.write_cmd(0x11, &[]); // SLPOUT
            delay_ms(120);
            let _ = dbi.write_cmd(0x29, &[]); // DISPON
            delay_ms(40);
            let _ = dbi.write_cmd(0x51, &[0xFF]); // full AMOLED brightness AFTER DISPON
            delay_ms(20);
            for _ in 0..50_000u32 {
                let st = unsafe { core::ptr::read_volatile(0x500A_0074 as *const u32) };
                if (st & 0x05) == 0x05 {
                    break;
                }
            }
        }

        // Carve out two 64-byte-aligned PSRAM framebuffers and pre-render header into fb0.
        let addr = psram_ptr as usize;
        let aligned0 = (addr + 63) & !63;
        let aligned1 = aligned0 + FB_ALIGNED_STRIDE;
        if (aligned1 + FB_BYTES) > (addr + psram_len) {
            return Err("psram_align_overflow");
        }
        // SAFETY: Bounds and non-overlap verified against exclusive PSRAM window above.
        let fb0: &'d mut [u8] =
            unsafe { core::slice::from_raw_parts_mut(aligned0 as *mut u8, FB_BYTES) };
        let fb1: &'d mut [u8] =
            unsafe { core::slice::from_raw_parts_mut(aligned1 as *mut u8, FB_BYTES) };
        fb0.fill(0);
        fb1.fill(0);
        fill_rect(fb0, 24, 30, WIDTH - 48, 86, COL_HEADER);
        fill_rect(fb0, 24, 116, WIDTH - 48, 4, COL_CYAN);
        draw_text(fb0, 44, 58, 4, "KESTREL v1 // P4", COL_WHITE, COL_HEADER);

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
        })
    }
}

fn fill_rect(fb: &mut [u8], x0: usize, y0: usize, w: usize, h: usize, color: u16) {
    let [lo, hi] = color.to_le_bytes();
    let x1 = (x0 + w).min(WIDTH);
    let y1 = (y0 + h).min(HEIGHT);
    for y in y0..y1 {
        let row_start = (y * WIDTH + x0) * 2;
        let row_end = (y * WIDTH + x1) * 2;
        if let Some(row) = fb.get_mut(row_start..row_end) {
            for px in row.chunks_exact_mut(2) {
                px[0] = lo;
                px[1] = hi;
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

fn draw_card(fb: &mut [u8], x: usize, y: usize, w: usize, h: usize, accent: u16) {
    fill_rect(fb, x, y, w, h, COL_BORDER);
    if w > 4 && h > 4 {
        fill_rect(fb, x + 2, y + 2, w - 4, h - 4, COL_CARD);
        fill_rect(fb, x + 2, y + 2, 6, h - 4, accent);
    }
}

fn draw_button(fb: &mut [u8], x: usize, y: usize, w: usize, h: usize, border: u16, label: &str) {
    fill_rect(fb, x, y, w, h, border);
    if w > 4 && h > 4 {
        fill_rect(fb, x + 2, y + 2, w - 4, h - 4, COL_BTN);
    }
    let text_w = label.len() * 18;
    let tx = x + w.saturating_sub(text_w) / 2;
    let ty = y + h.saturating_sub(21) / 2;
    draw_text(fb, tx, ty, 3, label, COL_WHITE, COL_BTN);
}

impl DisplaySink for Rm69a10Display<'_> {
    fn render(&mut self, s: &DisplayState) {
        let Some(dpi) = self.dpi.as_mut() else {
            return;
        };
        let fb = dpi.framebuffer_mut();

        // True obsidian-black AMOLED background
        fb.fill(0);

        // Top Header Card (inset safely inside rounded AMOLED bezel corners)
        fill_rect(fb, 24, 30, WIDTH - 48, 86, COL_HEADER);
        fill_rect(fb, 24, 116, WIDTH - 48, 4, COL_CYAN);
        let page_title = match s.ui_page {
            1 => "KESTREL // CHAT",
            2 => "KESTREL // PEERS",
            _ => "KESTREL // P4",
        };
        draw_text(fb, 42, 62, 3, page_title, COL_WHITE, COL_HEADER);
        let (ble_col, ble_lbl) = if s.ble_connected {
            (COL_GREEN, "BLE:UP")
        } else {
            (COL_MUTED, "BLE:--")
        };
        fill_rect(fb, 396, 46, 134, 52, ble_col);
        fill_rect(fb, 398, 48, 130, 48, COL_CARD);
        draw_text(fb, 410, 62, 3, ble_lbl, ble_col, COL_CARD);

        if s.ui_page == 1 {
            // PAGE 1: Live Rolling Chat Feed (4 obsidian message cards)
            draw_card(fb, 24, 138, WIDTH - 48, 88, COL_CYAN);
            let mut hdr_l = LineBuf::<28>::new();
            let _ = write!(
                hdr_l,
                "MSGS:{}  PEERS:{}  EP:{}",
                s.chat_count, s.peer_count, s.epoch
            );
            draw_text(fb, 46, 168, 3, hdr_l.as_str(), COL_CYAN, COL_CARD);

            if s.chat_count == 0 {
                draw_card(fb, 24, 246, WIDTH - 48, 220, COL_MUTED);
                draw_text(fb, 46, 288, 4, "NO MESSAGES YET", COL_MUTED, COL_CARD);
                draw_text(
                    fb,
                    46,
                    354,
                    3,
                    "TAP PING OR TYPE ON T-DECK",
                    COL_WHITE,
                    COL_CARD,
                );
            } else {
                for i in 0..s.chat_count.min(4) {
                    let y0 = 246 + i * 204;
                    let entry = &s.chat_log[i];
                    let tag_s = core::str::from_utf8(&entry.tag).unwrap_or("MSG ");
                    let src_s = core::str::from_utf8(&entry.src_short).unwrap_or("????");
                    let txt_s =
                        core::str::from_utf8(entry.text.get(..entry.text_len).unwrap_or(&[]))
                            .unwrap_or("");
                    let accent = if &entry.tag == b"GW~ "
                        || &entry.tag == b"GW! "
                        || &entry.tag == b"DM  "
                    {
                        COL_GOLD
                    } else if &entry.tag == b"GW+ "
                        || &entry.tag == b"TX  "
                        || &entry.tag == b"DM> "
                    {
                        COL_GREEN
                    } else {
                        COL_CYAN
                    };
                    draw_card(fb, 24, y0, WIDTH - 48, 184, accent);
                    let mut meta = LineBuf::<24>::new();
                    let _ = write!(meta, "[{}] FROM {}", tag_s.trim(), src_s);
                    draw_text(fb, 46, y0 + 24, 3, meta.as_str(), accent, COL_CARD);
                    let la = txt_s.get(..txt_s.len().min(20)).unwrap_or("");
                    let lb = if txt_s.len() > 20 {
                        txt_s.get(20..txt_s.len().min(28)).unwrap_or("")
                    } else {
                        ""
                    };
                    draw_text(fb, 46, y0 + 78, 4, la, COL_WHITE, COL_CARD);
                    if !lb.is_empty() {
                        draw_text(fb, 46, y0 + 126, 4, lb, COL_WHITE, COL_CARD);
                    }
                }
            }
        } else if s.ui_page == 2 {
            // PAGE 2: Verified KeyStore Peer Roster & NextHopTable Routes
            draw_card(fb, 24, 138, WIDTH - 48, 100, COL_GOLD);
            let mut hdr_p = LineBuf::<28>::new();
            let _ = write!(hdr_p, "PEERS:{}  ROUTES:{}", s.peer_count, s.route_count);
            draw_text(fb, 46, 160, 4, hdr_p.as_str(), COL_GOLD, COL_CARD);
            let mut tgt_l = LineBuf::<28>::new();
            if s.selected_peer.is_some() {
                let s4 = core::str::from_utf8(&s.selected_peer_hex[..4]).unwrap_or("????");
                if let Some(sas) = s.selected_peer_sas {
                    let _ = write!(tgt_l, "TGT:DM {} SAS:{:06}", s4, sas);
                } else {
                    let _ = write!(tgt_l, "TGT:DM {} (TAP PAIR)", s4);
                }
            } else if s.persisted {
                let _ = write!(tgt_l, "TGT:GROUP A (TAP PEER)");
            } else {
                let _ = write!(tgt_l, "RAM KEYSTORE (TAP PEER)");
            }
            draw_text(
                fb,
                46,
                204,
                3,
                tgt_l.as_str(),
                if s.selected_peer_dm_ready {
                    COL_GREEN
                } else if s.selected_peer.is_some() {
                    COL_GOLD
                } else {
                    COL_CYAN
                },
                COL_CARD,
            );

            if s.peer_count == 0 {
                draw_card(fb, 24, 258, WIDTH - 48, 220, COL_MUTED);
                draw_text(fb, 46, 300, 4, "NO PEERS YET", COL_MUTED, COL_CARD);
                draw_text(
                    fb,
                    46,
                    366,
                    3,
                    "WAITING FOR SIGNED BEACON",
                    COL_WHITE,
                    COL_CARD,
                );
            } else {
                for i in 0..s.peer_count.min(5) {
                    let y0 = 258 + i * 160;
                    let p = &s.peer_list[i];
                    let is_sel = s.selected_peer == Some(p.node_id);
                    let id_s = core::str::from_utf8(&p.id_hex).unwrap_or("?");
                    let accent = if is_sel {
                        if p.dm_ready {
                            COL_GREEN
                        } else {
                            COL_GOLD
                        }
                    } else if p.dm_ready {
                        COL_GREEN
                    } else if p.pinned {
                        COL_GOLD
                    } else {
                        COL_CYAN
                    };
                    draw_card(fb, 24, y0, WIDTH - 48, 142, accent);
                    let mut id_l = LineBuf::<18>::new();
                    if is_sel {
                        let _ = write!(id_l, ">{}", id_s);
                    } else {
                        let _ = write!(id_l, "{}", id_s);
                    }
                    draw_text(
                        fb,
                        46,
                        y0 + 24,
                        4,
                        id_l.as_str(),
                        if is_sel { accent } else { COL_WHITE },
                        COL_CARD,
                    );
                    let mut pinfo = LineBuf::<28>::new();
                    let pin_tag = if p.pinned { " [PIN]" } else { "" };
                    if let Some(sas) = p.dm_sas {
                        let _ = write!(pinfo, "EP:{:<2} SAS:{:06}{}", p.epoch, sas, pin_tag);
                    } else if p.next_hop != 0 {
                        let _ = write!(pinfo, "EP:{:<2} NH:{:04X}{}", p.epoch, p.next_hop, pin_tag);
                    } else if p.pinned {
                        let _ = write!(pinfo, "EP:{:<3} DIRECT [PIN]", p.epoch);
                    } else {
                        let _ = write!(pinfo, "EP:{:<3} DIRECT  NO DM", p.epoch);
                    }
                    draw_text(fb, 46, y0 + 84, 3, pinfo.as_str(), accent, COL_CARD);
                }
            }
        } else {
            // PAGE 0: Primary Telemetry Dashboard
            draw_card(
                fb,
                24,
                138,
                WIDTH - 48,
                124,
                if s.radio_ok { COL_GREEN } else { COL_RED },
            );
            let mut l1 = LineBuf::<24>::new();
            let _ = write!(l1, "ROLE:{}  EP:{}", s.role, s.epoch);
            draw_text(
                fb,
                46,
                158,
                4,
                l1.as_str(),
                if s.radio_ok { COL_GREEN } else { COL_RED },
                COL_CARD,
            );
            let mut l2 = LineBuf::<24>::new();
            let _ = write!(
                l2,
                "{} {} P:{} {}",
                if s.radio_ok { "SX1262" } else { "FAULT" },
                if s.persisted { "KENC" } else { "RAM" },
                s.peer_count,
                if s.ble_connected { "C6:BLE" } else { "C6:--" }
            );
            draw_text(fb, 46, 208, 3, l2.as_str(), COL_CYAN, COL_CARD);

            draw_card(fb, 24, 280, WIDTH - 48, 120, COL_CYAN);
            draw_text(
                fb,
                46,
                298,
                3,
                "NODE IDENTITY (BLAKE2S)",
                COL_MUTED,
                COL_CARD,
            );
            let nid = core::str::from_utf8(&s.node_id_hex).unwrap_or("?");
            draw_text(fb, 46, 342, 4, nid, COL_WHITE, COL_CARD);

            draw_card(fb, 24, 418, WIDTH - 48, 120, COL_CYAN);
            draw_text(fb, 46, 436, 3, "LORA PHY PROFILE", COL_MUTED, COL_CARD);
            let mut l3 = LineBuf::<28>::new();
            let _ = write!(l3, "906.875M SF{} 0x{:04X}", s.sf, s.sync_word);
            draw_text(fb, 46, 480, 4, l3.as_str(), COL_CYAN, COL_CARD);

            draw_card(
                fb,
                24,
                556,
                WIDTH - 48,
                192,
                if s.last_sas.is_some() {
                    COL_GOLD
                } else {
                    COL_CYAN
                },
            );
            let mut l4 = LineBuf::<24>::new();
            let _ = write!(l4, "TX:{:<4} RX:{:<4}", s.tx_count, s.rx_count);
            draw_text(fb, 46, 578, 4, l4.as_str(), COL_CYAN, COL_CARD);

            let mut l5 = LineBuf::<24>::new();
            if s.ble_connected || s.ble_tx_count > 0 || s.ble_rx_count > 0 {
                let _ = write!(
                    l5,
                    "BLE:{}/{} RLY:{}",
                    s.ble_tx_count, s.ble_rx_count, s.relay_count
                );
            } else {
                let _ = write!(l5, "RLY:{:<3} CRC:{:<3}", s.relay_count, s.crc_errors);
            }
            draw_text(fb, 46, 632, 4, l5.as_str(), COL_WHITE, COL_CARD);

            let mut l6 = LineBuf::<24>::new();
            if let Some(sas) = s.last_sas {
                let _ = write!(l6, "SAS:{:06} {}dBm", sas, s.last_rssi);
                draw_text(fb, 46, 690, 4, l6.as_str(), COL_GOLD, COL_CARD);
            } else {
                let _ = write!(
                    l6,
                    "RSSI:{} SNR:{}.{}",
                    s.last_rssi,
                    s.last_snr_tenths / 10,
                    (s.last_snr_tenths % 10).abs()
                );
                draw_text(fb, 46, 690, 4, l6.as_str(), COL_GREEN, COL_CARD);
            }

            draw_card(fb, 24, 766, WIDTH - 48, 294, COL_GREEN);
            let hl =
                core::str::from_utf8(s.headline.get(..s.headline_len).unwrap_or(&[])).unwrap_or("");
            draw_text(fb, 46, 792, 4, hl, COL_GREEN, COL_CARD);

            let msg =
                core::str::from_utf8(s.last_msg.get(..s.last_msg_len).unwrap_or(&[])).unwrap_or("");
            let line_a = msg.get(..msg.len().min(25)).unwrap_or("");
            let line_b = if msg.len() > 25 {
                msg.get(25..msg.len().min(48)).unwrap_or("")
            } else {
                ""
            };
            draw_text(fb, 46, 862, 3, line_a, COL_WHITE, COL_CARD);
            if !line_b.is_empty() {
                draw_text(fb, 46, 908, 3, line_b, COL_WHITE, COL_CARD);
            }
            let mut foot = LineBuf::<28>::new();
            let foot_col = if s.selected_peer.is_some() {
                let s4 = core::str::from_utf8(&s.selected_peer_hex[..4]).unwrap_or("????");
                if let Some(sas) = s.selected_peer_sas {
                    let _ = write!(foot, "TGT:DM {} SAS:{:06}", s4, sas);
                    COL_GOLD
                } else {
                    let _ = write!(foot, "TGT:DM {} (TAP PAIR)", s4);
                    COL_CYAN
                }
            } else {
                let _ = write!(foot, "NOISE_IK + MODE A ED25519");
                COL_MUTED
            };
            draw_text(fb, 46, 998, 3, foot.as_str(), foot_col, COL_CARD);
        }

        // Bottom 4-Button Interactive Touch Action Bar (GT9895 @ I2C 0x5D)
        draw_button(fb, 24, 1088, 124, 98, COL_GREEN, "BCN");
        let (act_col, act_lbl) = if s.selected_peer.is_none() {
            (COL_CYAN, "PING")
        } else if s.selected_peer_dm_ready {
            (COL_GREEN, "DM TX")
        } else {
            (COL_GOLD, "PAIR")
        };
        draw_button(fb, 156, 1088, 124, 98, act_col, act_lbl);
        let page_lbl = match s.ui_page {
            1 => "CHAT",
            2 => "PEER",
            _ => "DASH",
        };
        draw_button(fb, 288, 1088, 124, 98, COL_WHITE, page_lbl);
        let mut br_lbl = LineBuf::<8>::new();
        let _ = write!(br_lbl, "BR{}", s.brightness_pct);
        draw_button(fb, 420, 1088, 124, 98, COL_GOLD, br_lbl.as_str());

        dpi.commit();
        self.front_idx ^= 1;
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
        let ptr = self.fb_ptrs[self.front_idx];
        if ptr.is_null() {
            return;
        }
        // SAFETY: `fb_ptrs[front_idx]` points to our exclusively allocated `FB_BYTES` PSRAM front buffer.
        let fb: &[u8] = unsafe { core::slice::from_raw_parts(ptr, FB_BYTES) };
        emit("[KESTREL FB_BEGIN 568 1232 RLE16_B64]\r\n");

        // Stream lossless 4-byte RLE runs `(count: u16 LE, rgb565: u16 LE)` as 48-byte -> 64-char Base64 lines.
        const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut raw_chunk = [0u8; 48];
        let mut raw_len = 0usize;
        let mut b64_line = [0u8; 72];

        let flush_chunk = |buf: &[u8], b64: &mut [u8; 72], emit: &mut dyn FnMut(&str)| {
            if buf.is_empty() {
                return;
            }
            let mut o = 0usize;
            let mut i = 0usize;
            while i < buf.len() {
                let b0 = buf[i];
                let has1 = i + 1 < buf.len();
                let has2 = i + 2 < buf.len();
                let b1 = if has1 { buf[i + 1] } else { 0 };
                let b2 = if has2 { buf[i + 2] } else { 0 };
                b64[o] = B64[usize::from(b0 >> 2)];
                b64[o + 1] = B64[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))];
                b64[o + 2] = if has1 {
                    B64[usize::from(((b1 & 0x0F) << 2) | (b2 >> 6))]
                } else {
                    b'='
                };
                b64[o + 3] = if has2 {
                    B64[usize::from(b2 & 0x3F)]
                } else {
                    b'='
                };
                o += 4;
                i += 3;
            }
            b64[o] = b'\r';
            b64[o + 1] = b'\n';
            if let Ok(s) = core::str::from_utf8(&b64[..o + 2]) {
                emit(s);
            }
        };

        let mut px_idx = 0usize;
        let total_px = WIDTH * HEIGHT;
        while px_idx < total_px {
            let lo = fb[px_idx * 2];
            let hi = fb[px_idx * 2 + 1];
            let mut run: u16 = 1;
            px_idx += 1;
            while px_idx < total_px && run < u16::MAX {
                if fb[px_idx * 2] == lo && fb[px_idx * 2 + 1] == hi {
                    run += 1;
                    px_idx += 1;
                } else {
                    break;
                }
            }
            let cnt = run.to_le_bytes();
            raw_chunk[raw_len] = cnt[0];
            raw_chunk[raw_len + 1] = cnt[1];
            raw_chunk[raw_len + 2] = lo;
            raw_chunk[raw_len + 3] = hi;
            raw_len += 4;
            if raw_len == raw_chunk.len() {
                flush_chunk(&raw_chunk[..raw_len], &mut b64_line, emit);
                raw_len = 0;
            }
        }
        if raw_len > 0 {
            flush_chunk(&raw_chunk[..raw_len], &mut b64_line, emit);
        }
        emit("[KESTREL FB_END]\r\n");
    }
}
