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

// Little-endian RGB565 palette for crisp high-contrast AMOLED rendering (true black bg).
const COL_BG: u16 = rgb565(0, 0, 0);
const COL_HEADER: u16 = rgb565(12, 42, 74);
const COL_CARD: u16 = rgb565(16, 26, 40);
const COL_BORDER: u16 = rgb565(0, 180, 220);
const COL_WHITE: u16 = rgb565(255, 255, 255);
const COL_CYAN: u16 = rgb565(56, 210, 255);
const COL_GREEN: u16 = rgb565(52, 225, 150);
const COL_GOLD: u16 = rgb565(255, 200, 50);
const COL_MUTED: u16 = rgb565(150, 175, 195);
const COL_RED: u16 = rgb565(255, 90, 90);

const fn rgb565(r: u8, g: u8, b: u8) -> u16 {
    (((r as u16) & 0xF8) << 8) | (((g as u16) & 0xFC) << 3) | ((b as u16) >> 3)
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
}

impl<'d> Rm69a10Display<'d> {
    /// Disabled/headless placeholder when panel or PSRAM is unavailable.
    pub const fn disabled() -> Self {
        Self { dpi: None }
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

        let mut bus = MipiDsi::new(
            mipi_dsi,
            vdma_ch,
            DsiConfig::default()
                .with_num_data_lanes(DataLanes::_2)
                .with_lane_bit_rate_mbps(1000.0)
                .with_phy_pll_refclk(MipiDsiPhyPllRefclkConfig::new(
                    MipiDsiPhyPllRefclkSclk::Xtal,
                    0,
                ))
                .with_force_clock_lane_hs(false),
        )
        .map_err(|_| "mipi_dsi_bus_init")?;

        // RM69A10 AMOLED datasheet DCS command sequence (568×1232 RGB565)
        {
            let mut dbi = bus.dbi(0);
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
            let _ = dbi.write_cmd(0x51, &[0xE0]); // AMOLED brightness (~88%)
            let _ = dbi.write_cmd(0x11, &[]); // SLPOUT
            delay_ms(120);
            let _ = dbi.write_cmd(0x29, &[]); // DISPON
            delay_ms(20);
        }

        // Carve out two 64-byte-aligned PSRAM framebuffers and zero them to true AMOLED black.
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
        Ok(Self { dpi: Some(dpi) })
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
        // 1-column inter-character spacing
        fill_rect(fb, gx + 5 * scale, y0, scale, 7 * scale, bg);
    }
}

fn draw_card(fb: &mut [u8], x: usize, y: usize, w: usize, h: usize, border: u16) {
    fill_rect(fb, x, y, w, h, border);
    if w > 4 && h > 4 {
        fill_rect(fb, x + 2, y + 2, w - 4, h - 4, COL_CARD);
    }
}

impl DisplaySink for Rm69a10Display<'_> {
    fn render(&mut self, s: &DisplayState) {
        let Some(dpi) = self.dpi.as_mut() else {
            return;
        };
        let fb = dpi.framebuffer_mut();

        // Clear to true AMOLED black
        fb.fill(0);

        // Top header bar
        fill_rect(fb, 0, 0, WIDTH, 108, COL_HEADER);
        fill_rect(fb, 0, 108, WIDTH, 4, COL_BORDER);
        draw_text(fb, 28, 34, 4, "KESTREL v1 // P4", COL_WHITE, COL_HEADER);

        // Card 1: Status, Role, Epoch & KENC Flash
        draw_card(fb, 20, 134, WIDTH - 40, 128, COL_BORDER);
        let mut l1 = LineBuf::<24>::new();
        let _ = write!(l1, "ROLE:{} EP:{}", s.role, s.epoch);
        draw_text(
            fb,
            40,
            156,
            4,
            l1.as_str(),
            if s.radio_ok { COL_GREEN } else { COL_RED },
            COL_CARD,
        );
        let mut l2 = LineBuf::<24>::new();
        let _ = write!(
            l2,
            "{}  {}",
            if s.radio_ok { "SX1262 OK" } else { "RF FAULT" },
            if s.persisted {
                "KENC FLASH"
            } else {
                "EPHEMERAL"
            }
        );
        draw_text(fb, 40, 204, 3, l2.as_str(), COL_CYAN, COL_CARD);

        // Card 2: Node Identity
        draw_card(fb, 20, 286, WIDTH - 40, 126, COL_MUTED);
        draw_text(
            fb,
            40,
            304,
            3,
            "NODE IDENTITY (BLAKE2S)",
            COL_MUTED,
            COL_CARD,
        );
        let nid = core::str::from_utf8(&s.node_id_hex).unwrap_or("?");
        draw_text(fb, 40, 348, 4, nid, COL_WHITE, COL_CARD);

        // Card 3: Radio PHY
        draw_card(fb, 20, 436, WIDTH - 40, 126, COL_MUTED);
        draw_text(fb, 40, 454, 3, "LORA PHY PROFILE", COL_MUTED, COL_CARD);
        let mut l3 = LineBuf::<28>::new();
        let _ = write!(l3, "906.875M SF{} 0x{:04X}", s.sf, s.sync_word);
        draw_text(fb, 40, 498, 4, l3.as_str(), COL_CYAN, COL_CARD);

        // Card 4: Packet Counters & Link Signal / SAS
        draw_card(fb, 20, 586, WIDTH - 40, 196, COL_BORDER);
        let mut l4 = LineBuf::<24>::new();
        let _ = write!(l4, "TX:{:<4} RX:{:<4}", s.tx_count, s.rx_count);
        draw_text(fb, 40, 610, 4, l4.as_str(), COL_CYAN, COL_CARD);

        let mut l5 = LineBuf::<24>::new();
        let _ = write!(l5, "RLY:{:<3} CRC:{:<3}", s.relay_count, s.crc_errors);
        draw_text(fb, 40, 662, 4, l5.as_str(), COL_WHITE, COL_CARD);

        let mut l6 = LineBuf::<24>::new();
        if let Some(sas) = s.last_sas {
            let _ = write!(l6, "SAS:{:06} {}dBm", sas, s.last_rssi);
            draw_text(fb, 40, 718, 4, l6.as_str(), COL_GOLD, COL_CARD);
        } else {
            let _ = write!(
                l6,
                "RSSI:{} SNR:{}.{}",
                s.last_rssi,
                s.last_snr_tenths / 10,
                (s.last_snr_tenths % 10).abs()
            );
            draw_text(fb, 40, 718, 4, l6.as_str(), COL_GREEN, COL_CARD);
        }

        // Card 5: Live Event & Last Message
        draw_card(fb, 20, 806, WIDTH - 40, 290, COL_GREEN);
        let hl =
            core::str::from_utf8(s.headline.get(..s.headline_len).unwrap_or(&[])).unwrap_or("");
        draw_text(fb, 40, 832, 4, hl, COL_GREEN, COL_CARD);

        let msg =
            core::str::from_utf8(s.last_msg.get(..s.last_msg_len).unwrap_or(&[])).unwrap_or("");
        let line_a = msg.get(..msg.len().min(26)).unwrap_or("");
        let line_b = if msg.len() > 26 {
            msg.get(26..msg.len().min(48)).unwrap_or("")
        } else {
            ""
        };
        draw_text(fb, 40, 906, 3, line_a, COL_WHITE, COL_CARD);
        if !line_b.is_empty() {
            draw_text(fb, 40, 954, 3, line_b, COL_WHITE, COL_CARD);
        }
        draw_text(
            fb,
            40,
            1028,
            3,
            "NOISE_IK + MODE A ED25519",
            COL_MUTED,
            COL_CARD,
        );

        // Footer
        draw_text(
            fb,
            40,
            1148,
            3,
            "ESP32-P4 RISC-V  RM69A10 AMOLED",
            COL_MUTED,
            COL_BG,
        );

        dpi.commit();
    }
}
