// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Zero-dependency `#![no_std]` `#![forbid(unsafe_code)]` 2.13" monochrome E-Paper driver
//! for **Heltec Wireless Paper v1.1** (`LCMEN2R13EFC1` / Fitipower `JD79656` 250×122 visible landscape
//! over dedicated `SPI3`: `SCK=GPIO3`, `MOSI=GPIO2`, `CS=GPIO4`, `DC=GPIO5`, `RST=GPIO6`,
//! `BUSY=GPIO7` active-LOW, powered by `Vext=GPIO45` active-LOW).
//!
//! Renders Kestrel's 5-page UI (`DASH`, `CHAT`, `PEER`, `GW`, `RF`) in upright `250×122`
//! landscape with Light (black ink on white paper) and Dark (inverted) themes, non-blocking
//! autonomous refresh via JD79656 Auto Sequence (`0x17 0xA5`: `PON` + temp sample -> `DRF` -> `POF`
//! so the HV rail is powered OFF after every refresh), V1.2/missing-panel fail-closed detection,
//! 15 s wear-guard cooldown, PR #8 pairing visibility gate, and lossless `fb_snap` (`RLE16_B64`).

#![forbid(unsafe_code)]

use core::fmt::{self, Write};

use embassy_time::{Duration, Instant};
use esp_hal::delay::Delay;
use esp_hal::gpio::{Input, Output};
use esp_hal::spi::master::Spi;
use esp_hal::Blocking;
use kestrel_bench_app::{DisplaySink, DisplayState, SplashOutcome, UiTheme};
use kestrel_geotz::format_utc_offset;
use static_cell::StaticCell;

/// Visible landscape width in pixels (`LCMEN2R13EFC1` long axis = JD79656 250 gate lines).
pub const WIDTH: usize = 250;
/// Visible landscape height in pixels (`LCMEN2R13EFC1` short axis = 122 of 128 source lines).
pub const HEIGHT: usize = 122;
/// Logical framebuffer stride: `ceil(250 / 8) = 32` bytes per row.
const ROW_BYTES: usize = WIDTH.div_ceil(8);
const FB_BYTES: usize = ROW_BYTES * HEIGHT; // 3,904 bytes

/// JD79656 hardware RAM width (128 source lines = 16 bytes per hardware row).
const HW_ROW_BYTES: usize = 16;
/// JD79656 hardware RAM height (250 gate lines).
const HW_ROWS: usize = 250;

/// Static 1-bit logical framebuffer in `.bss` so `Jd79656Epaper` stays tiny on the Embassy stack.
static EPD213_FB: StaticCell<[u8; FB_BYTES]> = StaticCell::new();

/// Compact 128×64 1-bit K-wing logo (`1 = ink`), centered on the `250×122` paper splash.
const SPLASH_128X64_1BIT: &[u8] =
    include_bytes!("../../../assets/brand/splash/splash_k-wing_oled_128x64_1bit.bin");

fn glyph_5x7(ch: u8) -> [u8; 5] {
    let c = if ch.is_ascii_lowercase() {
        ch.to_ascii_uppercase()
    } else {
        ch
    };
    match c {
        b' ' => [0x00, 0x00, 0x00, 0x00, 0x00],
        b'!' => [0x00, 0x00, 0x5F, 0x00, 0x00],
        b'#' => [0x14, 0x7F, 0x14, 0x7F, 0x14],
        b'%' => [0x23, 0x13, 0x08, 0x64, 0x62],
        b'&' => [0x36, 0x49, 0x55, 0x22, 0x50],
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

/// Fitipower JD79656 monochrome E-Paper display sink for Heltec Wireless Paper v1.1 (`LCMEN2R13EFC1`).
///
/// Framebuffer convention: `1` = white paper, `0` = black ink.
/// Hardware `BUSY` pin convention (JD79656): `LOW` = busy, `HIGH` = idle.
/// High-voltage booster rails are kept powered OFF whenever idle via `POF` (`0x02`) at init
/// and Auto Sequence `0x17 0xA5` (`PON` -> temp sample -> `DRF` -> `POF`) on every refresh.
pub struct Jd79656Epaper<'d> {
    spi: Spi<'d, Blocking>,
    cs: Output<'d>,
    dc: Output<'d>,
    rst: Output<'d>,
    busy: Input<'d>,
    vext: Output<'d>,
    delay: Delay,
    fb: &'static mut [u8; FB_BYTES],
    panel_present: bool,
    last_refresh: Option<Instant>,
    last_hash: u32,
    last_sig_hash: u32,
    last_fault_key: u32,
    last_pair_sas: Option<u32>,
    last_page_theme: u8,
    spi_errors: u32,
    last_refresh_ms: u32,
    refresh_count: u32,
}

impl<'d> Jd79656Epaper<'d> {
    /// Hardware-reset, probe (`BUSY=HIGH` idle check for V1.1 JD79656 vs V1.2 SSD1680/missing),
    /// and initialize the Fitipower JD79656 controller without triggering an initial refresh.
    ///
    /// Caller MUST assert `vext` LOW (power ON) and settle `>= 100 ms` BEFORE configuring SPI3
    /// and panel GPIO outputs so no GPIO back-powers the unpowered panel through ESD diodes.
    /// Splash decision is deferred to the engine's first render once boot fault and radio state
    /// are known so fault boots never display the logo and startup never stalls on e-paper.
    pub fn init(
        spi: Spi<'d, Blocking>,
        cs: Output<'d>,
        dc: Output<'d>,
        rst: Output<'d>,
        busy: Input<'d>,
        vext: Output<'d>,
        delay: Delay,
    ) -> Self {
        let fb = EPD213_FB.init([0xFFu8; FB_BYTES]);
        let mut epd = Self {
            spi,
            cs,
            dc,
            rst,
            busy,
            vext,
            delay,
            fb,
            panel_present: false,
            last_refresh: None,
            last_hash: 0,
            last_sig_hash: 0,
            last_fault_key: 0,
            last_pair_sas: None,
            last_page_theme: 0xFF,
            spi_errors: 0,
            last_refresh_ms: 0,
            refresh_count: 0,
        };
        epd.reset_and_configure();
        epd
    }

    /// Returns `true` when a V1.1 JD79656 panel responded cleanly (`BUSY=HIGH` idle after reset).
    /// Returns `false` on a V1.2 (SSD1680, active-HIGH busy) or disconnected panel (fail-closed).
    #[inline]
    pub fn is_panel_present(&self) -> bool {
        self.panel_present
    }

    #[inline]
    fn is_hw_busy(&self) -> bool {
        // JD79656 / LCMEN2R13EFC1 BUSY is active-LOW (`LOW` = busy, `HIGH` = idle).
        self.busy.is_low()
    }

    fn wait_idle(&self, timeout_ms: u64) -> u32 {
        let start = Instant::now();
        let deadline = start + Duration::from_millis(timeout_ms);
        while self.is_hw_busy() && Instant::now() < deadline {}
        start.elapsed().as_millis() as u32
    }

    fn send_cmd(&mut self, cmd: u8) {
        self.dc.set_low();
        self.cs.set_low();
        if self.spi.write(&[cmd]).is_err() {
            self.spi_errors = self.spi_errors.saturating_add(1);
        }
        self.cs.set_high();
    }

    fn send_data(&mut self, data: &[u8]) {
        self.dc.set_high();
        self.cs.set_low();
        if self.spi.write(data).is_err() {
            self.spi_errors = self.spi_errors.saturating_add(1);
        }
        self.cs.set_high();
    }

    fn reset_and_configure(&mut self) {
        self.rst.set_high();
        self.delay.delay_millis(10);
        self.rst.set_low();
        self.delay.delay_millis(15);
        self.rst.set_high();
        self.delay.delay_millis(20);
        self.wait_idle(500);

        // V1.2 / missing-panel detection:
        // - V1.1 (JD79656, active-LOW BUSY) settles BUSY=HIGH once reset completes.
        // - V1.2 (SSD1680, active-HIGH BUSY) or an absent panel (with Pull::Down) stays BUSY=LOW.
        // Fail closed cleanly and de-energize panel control lines + Vext if BUSY never went HIGH.
        if self.is_hw_busy() {
            self.panel_present = false;
            self.cs.set_low();
            self.dc.set_low();
            self.rst.set_low();
            self.vext.set_high();
            return;
        }
        self.panel_present = true;

        // Panel Setting (PSR, 0x00): 0xDF = RES[1:0]=11 (use TRES 0x61 resolution), REG_EN=0
        // (OTP LUT), KW/R=1 (B/W mode), UD=1, SHL=1, SHD_N=1 (booster ON), RST_N=1.
        self.send_cmd(0x00);
        self.send_data(&[0xDF]);

        // Resolution Setting (TRES, 0x61): 128 source lines × 250 gate lines.
        self.send_cmd(0x61);
        self.send_data(&[128, 0x00, 250]);

        // Power ON (PON, 0x04) briefly so JD79656 latches CDI (0x50), which is ignored prior to PON.
        self.send_cmd(0x04);
        self.wait_idle(600);

        // VCOM and Data Interval Setting (CDI, 0x50) AFTER PON: 0x97 = white border, normal B/W
        // polarity (1 = white, 0 = black), 10 hsync interval.
        self.send_cmd(0x50);
        self.send_data(&[0x97]);

        // Power OFF (POF, 0x02): de-energize the HV charge pump immediately after init so the panel
        // never sits idle with HV bias applied. Every subsequent refresh uses Auto Sequence `0x17 0xA5`.
        self.send_cmd(0x02);
        self.wait_idle(600);
    }

    fn clear_fb(&mut self, white: bool) {
        self.fb.fill(if white { 0xFF } else { 0x00 });
    }

    fn set_px(&mut self, x: usize, y: usize, white: bool) {
        if x >= WIDTH || y >= HEIGHT {
            return;
        }
        let idx = y * ROW_BYTES + (x / 8);
        let bit = 0x80u8 >> (x & 7);
        if let Some(cell) = self.fb.get_mut(idx) {
            if white {
                *cell |= bit;
            } else {
                *cell &= !bit;
            }
        }
    }

    fn get_px_white(&self, x: usize, y: usize) -> bool {
        if x >= WIDTH || y >= HEIGHT {
            return true;
        }
        let idx = y * ROW_BYTES + (x / 8);
        (self.fb.get(idx).copied().unwrap_or(0xFF) & (0x80u8 >> (x & 7))) != 0
    }

    fn fill_rect(&mut self, x0: usize, y0: usize, w: usize, h: usize, white: bool) {
        let x1 = x0.saturating_add(w).min(WIDTH);
        let y1 = y0.saturating_add(h).min(HEIGHT);
        for y in y0..y1 {
            for x in x0..x1 {
                self.set_px(x, y, white);
            }
        }
    }

    fn draw_text(
        &mut self,
        x0: usize,
        y0: usize,
        scale: usize,
        text: &str,
        fg_white: bool,
        bg_white: bool,
    ) {
        let cell_w = 6 * scale;
        for (ci, &ch) in text.as_bytes().iter().enumerate() {
            let gx = x0.saturating_add(ci * cell_w);
            if gx + cell_w > WIDTH {
                break;
            }
            let cols = glyph_5x7(ch);
            for (c_i, &bits) in cols.iter().enumerate() {
                for r in 0..7 {
                    let on = ((bits >> r) & 1) != 0;
                    self.fill_rect(
                        gx + c_i * scale,
                        y0 + r * scale,
                        scale,
                        scale,
                        if on { fg_white } else { bg_white },
                    );
                }
            }
            self.fill_rect(gx + 5 * scale, y0, scale, 7 * scale, bg_white);
        }
    }

    fn load_brand_splash_fb(&mut self) {
        self.clear_fb(true);
        // Center the 128×64 row-major MSB-first K-wing bitmap (1 = ink) on the 250×122 paper.
        const SW: usize = 128;
        const SH: usize = 64;
        const SROW: usize = SW / 8;
        let x_off = (WIDTH - SW) / 2;
        let y_off = (HEIGHT - SH) / 2;
        for sy in 0..SH {
            for sx in 0..SW {
                let b = SPLASH_128X64_1BIT
                    .get(sy * SROW + (sx / 8))
                    .copied()
                    .unwrap_or(0);
                let ink = (b & (0x80u8 >> (sx & 7))) != 0;
                if ink {
                    self.set_px(x_off + sx, y_off + sy, false);
                }
            }
        }
    }

    fn fb_fnv1a(&self) -> u32 {
        let mut h = 0x811C_9DC5u32;
        for &b in self.fb.iter() {
            h ^= u32::from(b);
            h = h.wrapping_mul(0x0100_0193);
        }
        h
    }

    /// Stream logical landscape `250×122` framebuffer into JD79656 native `128×250` RAM
    /// (`py = lx`, `px = (HEIGHT - 1) - ly`, padding source bits `122..128` to white).
    fn write_ram(&mut self, cmd: u8, invert: bool) {
        self.send_cmd(cmd);
        let mut row = [0xFFu8; HW_ROW_BYTES];
        self.dc.set_high();
        self.cs.set_low();
        for py in 0..HW_ROWS {
            let lx = py;
            for (bx, dst) in row.iter_mut().enumerate() {
                let mut out = 0u8;
                let base_px = bx * 8;
                for bit in 0..8 {
                    let px = base_px + bit;
                    let is_white = if px < HEIGHT {
                        let ly = (HEIGHT - 1) - px;
                        self.get_px_white(lx, ly)
                    } else {
                        true
                    };
                    if is_white {
                        out |= 0x80u8 >> bit;
                    }
                }
                *dst = if invert { !out } else { out };
            }
            if self.spi.write(&row).is_err() {
                self.spi_errors = self.spi_errors.saturating_add(1);
            }
        }
        self.cs.set_high();
    }

    fn flush_panel(&mut self) -> bool {
        // Non-blocking & fail-closed: if no V1.1 JD79656 panel was detected, or the controller is
        // still executing its autonomous hardware sequence (`BUSY=LOW`), return immediately so
        // SX1262 LoRa RX is never starved during e-paper updates.
        if !self.panel_present || self.is_hw_busy() {
            return false;
        }
        let t0 = Instant::now();
        // Write inverted image to DTM1 (0x10, "old") and new image to DTM2 (0x13, "new") so the
        // OTP full-refresh LUT drives every pixel cleanly with crisp contrast.
        self.write_ram(0x10, true);
        self.write_ram(0x13, false);
        // Auto Sequence (AUTO, 0x17 0xA5): autonomously executes PON (power-on + temperature
        // sensor re-sample) -> DRF (display refresh) -> POF (HV booster power-off) while BUSY
        // stays LOW, leaving the high-voltage supply powered OFF once BUSY returns HIGH.
        self.send_cmd(0x17);
        self.send_data(&[0xA5]);
        self.last_refresh_ms = t0.elapsed().as_millis() as u32;
        self.refresh_count = self.refresh_count.saturating_add(1);
        true
    }
}

impl DisplaySink for Jd79656Epaper<'_> {
    fn render_boot_splash(&mut self) -> SplashOutcome {
        if !self.panel_present || self.is_hw_busy() {
            return SplashOutcome::Busy;
        }
        self.load_brand_splash_fb();
        self.last_pair_sas = None;
        if self.flush_panel() {
            SplashOutcome::Shown
        } else {
            SplashOutcome::Busy
        }
    }

    fn is_refreshing(&mut self) -> bool {
        self.is_hw_busy()
    }

    fn render(&mut self, s: &DisplayState) -> bool {
        let page_theme = (s.ui_page & 0x0F)
            | if s.theme == UiTheme::Light {
                0x80
            } else {
                0x00
            };
        let sig_hash = kestrel_bench_app::epaper_significant_hash(s);
        let fault_key = kestrel_bench_app::display_fault_key(s);
        let user_switched = page_theme != self.last_page_theme;

        if self.last_refresh.is_some() && sig_hash == self.last_sig_hash && !user_switched {
            return true;
        }
        let pairing_changed = (s.pending_pairing && s.pair_sas != self.last_pair_sas)
            || (!s.pending_pairing && self.last_pair_sas.is_some());
        let fault_changed = fault_key != self.last_fault_key;
        let should_flush = match self.last_refresh {
            None => true,
            Some(_) if user_switched || pairing_changed || fault_changed => true,
            Some(prev) => prev.elapsed() >= Duration::from_millis(15_000),
        };
        if !should_flush || self.is_hw_busy() {
            return false;
        }

        // Default e-paper readability: Light = black ink on white paper; Dark = inverted.
        let bg_w = s.theme == UiTheme::Light;
        let fg_w = !bg_w;

        self.clear_fb(bg_w);

        // Top inverted header bar (18 px high on 250×122 landscape).
        // Security: pending companion pairing SAS MUST ALWAYS take precedence over fault banners
        // so the user can never approve a companion bond blindly on a radio-faulted or faulted board.
        self.fill_rect(0, 0, WIDTH, 18, fg_w);
        if s.pending_pairing {
            let mut pl = LineBuf::<24>::new();
            let _ = write!(pl, "PAIR {:06} BTN=OK", s.pair_sas.unwrap_or(0));
            self.draw_text(4, 5, 1, pl.as_str(), bg_w, fg_w);
        } else if let Some(fault) = s.fault_reason {
            self.draw_text(4, 5, 1, fault, bg_w, fg_w);
        } else if !s.radio_ok {
            self.draw_text(4, 5, 1, "RADIO FAULT", bg_w, fg_w);
        } else if s.region_code == "RX-ONLY" {
            self.draw_text(
                4,
                5,
                1,
                if s.dev_mode {
                    "DEV RX-ONLY"
                } else {
                    "KESTREL RX-ONLY"
                },
                bg_w,
                fg_w,
            );
        } else if s.dev_mode {
            self.draw_text(4, 5, 1, "KESTREL DEV MODE", bg_w, fg_w);
        } else {
            self.draw_text(4, 5, 1, "KESTREL PAPER", bg_w, fg_w);
        }

        let p_lbl = match s.ui_page {
            1 => "CHAT",
            2 => "PEER",
            3 => "GW",
            4 => "RF",
            _ => "DASH",
        };
        let mut r_hdr = LineBuf::<14>::new();
        if let Some((hh, mm)) = s.geotz.local_hhmm {
            let _ = write!(r_hdr, "{:02}:{:02} {}", hh, mm, p_lbl);
            self.draw_text(WIDTH.saturating_sub(68), 5, 1, r_hdr.as_str(), bg_w, fg_w);
        } else {
            self.draw_text(WIDTH.saturating_sub(30), 5, 1, p_lbl, bg_w, fg_w);
        }

        // Page-specific body (y = 20..108, 40 chars wide at 5×7 font)
        match s.ui_page {
            1 => {
                self.draw_text(4, 21, 1, "RECENT MESSAGES:", fg_w, bg_w);
                self.fill_rect(4, 30, WIDTH - 8, 1, fg_w);
                if s.chat_count == 0 {
                    self.draw_text(4, 40, 1, "NO MESSAGES YET", fg_w, bg_w);
                } else {
                    let start = s.chat_count.saturating_sub(3);
                    for (slot, i) in (start..s.chat_count).enumerate() {
                        if let Some(e) = s.chat_log.get(i) {
                            let y = 34 + slot * 24;
                            let mut meta = LineBuf::<40>::new();
                            let src = core::str::from_utf8(&e.src_short).unwrap_or("????");
                            let _ = write!(
                                meta,
                                "[{}] {} H:{} {}dBm",
                                e.net_tag_str(),
                                src,
                                e.hops,
                                e.rssi
                            );
                            self.draw_text(4, y, 1, meta.as_str(), fg_w, bg_w);
                            let txt = core::str::from_utf8(e.text.get(..e.text_len).unwrap_or(&[]))
                                .unwrap_or("");
                            self.draw_text(
                                4,
                                y + 10,
                                1,
                                txt.get(..txt.len().min(40)).unwrap_or(txt),
                                fg_w,
                                bg_w,
                            );
                        }
                    }
                }
            }
            2 => {
                let mut l = LineBuf::<36>::new();
                let _ = write!(l, "PEERS:{}  ROUTES:{}", s.peer_count, s.route_count);
                self.draw_text(4, 21, 1, l.as_str(), fg_w, bg_w);
                self.fill_rect(4, 30, WIDTH - 8, 1, fg_w);
                for i in 0..s.peer_count.min(4) {
                    let p = &s.peer_list[i];
                    let y = 35 + i * 18;
                    let id_s = core::str::from_utf8(&p.id_hex).unwrap_or("?");
                    let mut row = LineBuf::<40>::new();
                    if let Some(sas) = p.dm_sas {
                        let _ = write!(row, "{} EP:{} SAS:{:06}", id_s, p.epoch, sas);
                    } else {
                        let _ = write!(row, "{} EP:{} NH:{:04X}", id_s, p.epoch, p.next_hop);
                    }
                    self.draw_text(4, y, 1, row.as_str(), fg_w, bg_w);
                }
            }
            3 => {
                let mut g1 = LineBuf::<36>::new();
                let _ = write!(
                    g1,
                    "BRIDGE: {}  OPAQUE: {}",
                    if s.gw_bridge_master {
                        "ON"
                    } else {
                        "FAIL-CLOSED"
                    },
                    if s.opaque_bridge_enabled { "ON" } else { "OFF" }
                );
                self.draw_text(4, 24, 1, g1.as_str(), fg_w, bg_w);
                let mut g2 = LineBuf::<36>::new();
                let _ = write!(
                    g2,
                    "RULES:{}  ALLOW:{}  DROP:{}",
                    s.gw_rule_count, s.gw_allow_count, s.gw_drop_count
                );
                self.draw_text(4, 42, 1, g2.as_str(), fg_w, bg_w);
                let mut g3 = LineBuf::<36>::new();
                let _ = write!(
                    g3,
                    "BLE: {}  BTX:{}  BRX:{}",
                    if s.ble_connected { "UP" } else { "SCAN" },
                    s.ble_tx_count,
                    s.ble_rx_count
                );
                self.draw_text(4, 62, 1, g3.as_str(), fg_w, bg_w);
            }
            4 => {
                let mut r1 = LineBuf::<40>::new();
                let _ = write!(
                    r1,
                    "{} {}.{:03}M SF{} BW{} CR4/{}",
                    s.region_code,
                    s.freq_hz / 1_000_000,
                    (s.freq_hz % 1_000_000) / 1_000,
                    s.sf,
                    s.bw_khz,
                    s.cr_denom
                );
                self.draw_text(4, 22, 1, r1.as_str(), fg_w, bg_w);
                let mut r2 = LineBuf::<40>::new();
                let _ = write!(
                    r2,
                    "PWR:{}dBm  CRC_ERR:{}  RSSI:{}dBm",
                    s.tx_power_dbm, s.crc_errors, s.last_rssi
                );
                self.draw_text(4, 38, 1, r2.as_str(), fg_w, bg_w);
                let off_b = format_utc_offset(s.geotz.offset_min);
                let off_s = core::str::from_utf8(&off_b).unwrap_or("+00:00");
                let mut r3 = LineBuf::<40>::new();
                let _ = write!(
                    r3,
                    "TZ:{} ({})  COORDS:{}",
                    off_s,
                    if s.geotz.dst_active { "DST" } else { "STD" },
                    if s.geotz.has_coords { "SET" } else { "NONE" }
                );
                self.draw_text(4, 56, 1, r3.as_str(), fg_w, bg_w);
                let mut r4 = LineBuf::<40>::new();
                let _ = write!(
                    r4,
                    "WD BASE:{} INST:{} FLR:{} PRE:{}",
                    s.watchdog.baseline_half_db.unwrap_or(0),
                    s.watchdog.inst_rssi_half_db.unwrap_or(0),
                    s.watchdog.restarts_floor,
                    s.watchdog.restarts_preamble
                );
                self.draw_text(4, 74, 1, r4.as_str(), fg_w, bg_w);
            }
            _ => {
                // Page 0: Compact 250×122 Landscape Dashboard
                let nid = core::str::from_utf8(&s.node_id_hex).unwrap_or("?");
                let mut l0 = LineBuf::<40>::new();
                let _ = write!(
                    l0,
                    "ID:{} {} {}",
                    nid,
                    s.role,
                    if s.persisted { "KENC" } else { "RAM" }
                );
                self.draw_text(4, 22, 1, l0.as_str(), fg_w, bg_w);

                let mut l1 = LineBuf::<40>::new();
                let _ = write!(
                    l1,
                    "{} {}.{:03}M SF{} {}dBm BLE:{}",
                    s.region_code,
                    s.freq_hz / 1_000_000,
                    (s.freq_hz % 1_000_000) / 1_000,
                    s.sf,
                    s.tx_power_dbm,
                    if s.ble_connected { "UP" } else { "SC" }
                );
                self.draw_text(4, 34, 1, l1.as_str(), fg_w, bg_w);
                self.fill_rect(4, 44, WIDTH - 8, 1, fg_w);

                let mut l2 = LineBuf::<40>::new();
                let _ = write!(
                    l2,
                    "PEERS:{} TX:{} RX:{} RLY:{} {}dB",
                    s.peer_count, s.tx_count, s.rx_count, s.relay_count, s.last_rssi
                );
                self.draw_text(4, 49, 1, l2.as_str(), fg_w, bg_w);

                let hl = core::str::from_utf8(s.headline.get(..s.headline_len).unwrap_or(&[]))
                    .unwrap_or("KESTREL READY");
                self.draw_text(
                    4,
                    63,
                    1,
                    hl.get(..hl.len().min(40)).unwrap_or(hl),
                    fg_w,
                    bg_w,
                );

                let msg = core::str::from_utf8(s.last_msg.get(..s.last_msg_len).unwrap_or(&[]))
                    .unwrap_or("LISTENING...");
                self.draw_text(
                    4,
                    76,
                    1,
                    msg.get(..msg.len().min(40)).unwrap_or(msg),
                    fg_w,
                    bg_w,
                );

                if let Some(sas) = s.last_sas {
                    let mut sl = LineBuf::<28>::new();
                    let _ = write!(sl, "NOISE_IK SAS: {:06}", sas);
                    self.draw_text(4, 90, 1, sl.as_str(), fg_w, bg_w);
                } else {
                    let off_b = format_utc_offset(s.geotz.offset_min);
                    let off_s = core::str::from_utf8(&off_b).unwrap_or("+00:00");
                    let mut tz = LineBuf::<36>::new();
                    let _ = write!(
                        tz,
                        "EP:{} TZ:{} {}",
                        s.epoch,
                        off_s,
                        if s.geotz.dst_active { "DST" } else { "STD" }
                    );
                    self.draw_text(4, 90, 1, tz.as_str(), fg_w, bg_w);
                }
            }
        }

        // Bottom footer bar (12 px high)
        self.fill_rect(0, HEIGHT.saturating_sub(12), WIDTH, 12, fg_w);
        self.draw_text(
            4,
            HEIGHT.saturating_sub(9),
            1,
            "PRG:PAGE  HOLD:BEACON  JD79656 250X122",
            bg_w,
            fg_w,
        );

        let hash = self.fb_fnv1a();
        if self.flush_panel() {
            self.last_hash = hash;
            self.last_sig_hash = sig_hash;
            self.last_fault_key = fault_key;
            self.last_pair_sas = if s.pending_pairing { s.pair_sas } else { None };
            self.last_page_theme = page_theme;
            self.last_refresh = Some(Instant::now());
            true
        } else {
            false
        }
    }

    fn visible_pair_sas(&mut self) -> Option<Option<u32>> {
        Some(if !self.panel_present || self.is_hw_busy() {
            None
        } else {
            self.last_pair_sas
        })
    }

    fn dump_diagnostics(&mut self, include_fb: bool, emit: &mut dyn FnMut(&str)) {
        let mut line = LineBuf::<160>::new();
        let _ = writeln!(
            line,
            "[KESTREL EPD_STAT] driver=JD79656 present={} width={} height={} hash=0x{:08x} refreshes={} last_ms={} spi_err={} busy={}",
            self.panel_present,
            WIDTH,
            HEIGHT,
            self.last_hash,
            self.refresh_count,
            self.last_refresh_ms,
            self.spi_errors,
            self.is_hw_busy()
        );
        emit(line.as_str());
        if !include_fb {
            return;
        }
        let mut hdr = LineBuf::<48>::new();
        let _ = writeln!(hdr, "[KESTREL FB_BEGIN {} {} RLE16_B64]", WIDTH, HEIGHT);
        emit(hdr.as_str());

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

        let mut run_color: u16 = 0;
        let mut run_len: u16 = 0;
        for y in 0..HEIGHT {
            for x in 0..WIDTH {
                let col: u16 = if self.get_px_white(x, y) {
                    0xFFFF
                } else {
                    0x0000
                };
                if run_len == 0 {
                    run_color = col;
                    run_len = 1;
                } else if col == run_color && run_len < u16::MAX {
                    run_len += 1;
                } else {
                    let c = run_len.to_le_bytes();
                    let p = run_color.to_le_bytes();
                    raw_chunk[raw_len..raw_len + 4].copy_from_slice(&[c[0], c[1], p[0], p[1]]);
                    raw_len += 4;
                    if raw_len == raw_chunk.len() {
                        flush_chunk(&raw_chunk[..raw_len], &mut b64_line, emit);
                        raw_len = 0;
                    }
                    run_color = col;
                    run_len = 1;
                }
            }
        }
        if run_len > 0 {
            let c = run_len.to_le_bytes();
            let p = run_color.to_le_bytes();
            raw_chunk[raw_len..raw_len + 4].copy_from_slice(&[c[0], c[1], p[0], p[1]]);
            raw_len += 4;
        }
        if raw_len > 0 {
            flush_chunk(&raw_chunk[..raw_len], &mut b64_line, emit);
        }
        emit("[KESTREL FB_END]\r\n");
    }
}
