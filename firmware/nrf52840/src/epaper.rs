// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Zero-dependency `#![no_std]` `#![forbid(unsafe_code)]` SSD1681 monochrome E-Paper driver
//! for **LilyGO T-Echo** (`200×200`, GDEH0154D67) and **LilyGO T-Echo Lite** (`192×176`, GDEM0122T61).
//!
//! Renders Kestrel's 5-page UI (`DASH`, `CHAT`, `PEER`, `GW`, `RF`) with crisp Light (paper-white)
//! and Dark (inverted) themes, throttled full refresh, and lossless `fb_snap` (`RLE16_B64`) output.

#![forbid(unsafe_code)]

use core::fmt::{self, Write};

use embassy_nrf::gpio::{Input, Output};
use embassy_nrf::spim::Spim;
use embassy_time::{Duration, Instant};
use kestrel_bench_app::{DisplaySink, DisplayState, SplashOutcome, UiTheme};
use kestrel_geotz::format_utc_offset;

#[cfg(not(feature = "techo-lite"))]
pub const WIDTH: usize = 200;
#[cfg(not(feature = "techo-lite"))]
pub const HEIGHT: usize = 200;

#[cfg(feature = "techo-lite")]
pub const WIDTH: usize = 192;
#[cfg(feature = "techo-lite")]
pub const HEIGHT: usize = 176;

const ROW_BYTES: usize = WIDTH / 8;
const FB_BYTES: usize = ROW_BYTES * HEIGHT;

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

fn delay_spin_ms(ms: u64) {
    let end = Instant::now() + Duration::from_millis(ms);
    while Instant::now() < end {}
}

/// SSD1681 monochrome E-Paper display sink (1 bit/px: `1` = white, `0` = black).
#[cfg(not(feature = "techo-lite"))]
const SPLASH_1BIT: &[u8] =
    include_bytes!("../../../assets/brand/splash/splash_k-wing_t-echo_200x200_1bit.bin");
#[cfg(feature = "techo-lite")]
const SPLASH_1BIT: &[u8] =
    include_bytes!("../../../assets/brand/splash/splash_k-wing_t-echo-lite_192x176_1bit.bin");

pub struct Ssd1681Epaper<'d> {
    spi: Spim<'d>,
    cs: Output<'d>,
    dc: Output<'d>,
    rst: Output<'d>,
    busy: Input<'d>,
    fb: [u8; FB_BYTES],
    last_refresh: Option<Instant>,
    last_hash: u32,
    last_sig_hash: u32,
    last_fault_key: u32,
    last_modal_fp: u32,
    last_pair_sas: Option<u32>,
    last_confirm_seq: Option<u32>,
    last_page_theme: u8,
    spi_errors: u32,
    last_refresh_ms: u32,
    refresh_count: u32,
}

impl<'d> Ssd1681Epaper<'d> {
    /// Hardware-reset and initialize the SSD1681 e-paper controller without starting a refresh.
    ///
    /// Splash decision is deferred to the engine's first render once boot fault and radio state
    /// are known so fault boots never display the logo and startup never blocks on e-paper.
    pub fn init(
        spi: Spim<'d>,
        cs: Output<'d>,
        dc: Output<'d>,
        rst: Output<'d>,
        busy: Input<'d>,
    ) -> Self {
        let mut epd = Self {
            spi,
            cs,
            dc,
            rst,
            busy,
            fb: [0xFFu8; FB_BYTES],
            last_refresh: None,
            last_hash: 0,
            last_sig_hash: 0,
            last_fault_key: 0,
            last_modal_fp: 0,
            last_pair_sas: None,
            last_confirm_seq: None,
            last_page_theme: 0xFF,
            spi_errors: 0,
            last_refresh_ms: 0,
            refresh_count: 0,
        };
        epd.reset_and_configure();
        epd
    }

    fn load_brand_splash_fb(&mut self) {
        // Asset is 1 = ink (black); framebuffer is 1 = white, 0 = black.
        for (dst, &src) in self.fb.iter_mut().zip(SPLASH_1BIT.iter()) {
            *dst = !src;
        }
    }

    fn wait_idle(&self, timeout_ms: u64) -> u32 {
        let start = Instant::now();
        let deadline = start + Duration::from_millis(timeout_ms);
        while self.busy.is_high() && Instant::now() < deadline {}
        start.elapsed().as_millis() as u32
    }

    fn send_cmd(&mut self, cmd: u8) {
        // Stack buffer guarantees RAM address for nRF52840 SPIM EasyDMA.
        let ram = [cmd];
        self.dc.set_low();
        self.cs.set_low();
        if self.spi.blocking_write(&ram).is_err() {
            self.spi_errors = self.spi_errors.saturating_add(1);
        }
        self.cs.set_high();
    }

    fn send_data(&mut self, data: &[u8]) {
        // Copy into a stack RAM buffer because Rust promotes `&[const]` literals to flash
        // (.rodata), which nRF52840 SPIM EasyDMA rejects with `Error::BufferNotInRAM`!
        let mut ram = [0u8; 128];
        self.dc.set_high();
        self.cs.set_low();
        for chunk in data.chunks(ram.len()) {
            if let Some(dst) = ram.get_mut(..chunk.len()) {
                dst.copy_from_slice(chunk);
                if self.spi.blocking_write(dst).is_err() {
                    self.spi_errors = self.spi_errors.saturating_add(1);
                }
            }
        }
        self.cs.set_high();
    }

    fn reset_and_configure(&mut self) {
        self.rst.set_high();
        delay_spin_ms(10);
        self.rst.set_low();
        delay_spin_ms(10);
        self.rst.set_high();
        delay_spin_ms(15);
        self.wait_idle(600);

        self.send_cmd(0x12); // SWRESET
        self.wait_idle(600);

        // Driver Output Control (0x01): MUX = HEIGHT - 1
        let mux = (HEIGHT as u16).saturating_sub(1);
        self.send_cmd(0x01);
        self.send_data(&[(mux & 0xFF) as u8, ((mux >> 8) & 0x01) as u8, 0x00]);

        // Data Entry Mode (0x11): X increment, Y increment
        self.send_cmd(0x11);
        self.send_data(&[0x03]);

        // Set RAM X address range (0 .. ROW_BYTES - 1)
        self.send_cmd(0x44);
        self.send_data(&[0x00, (ROW_BYTES.saturating_sub(1)) as u8]);

        // Set RAM Y address range (0 .. HEIGHT - 1)
        self.send_cmd(0x45);
        self.send_data(&[0x00, 0x00, (mux & 0xFF) as u8, ((mux >> 8) & 0x01) as u8]);

        // Border Waveform Control (0x3C): follow LUT1 white border
        self.send_cmd(0x3C);
        self.send_data(&[0x05]);

        // Internal temperature sensor (0x18)
        self.send_cmd(0x18);
        self.send_data(&[0x80]);

        // Set initial RAM pointers and wait for controller ready (keep POR 0x21 default
        // just like GxEPD2_154_D67; sending a 2-byte 0x80 suffix breaks 200x200 panels).
        self.send_cmd(0x4E);
        self.send_data(&[0x00]);
        self.send_cmd(0x4F);
        self.send_data(&[0x00, 0x00]);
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

    fn fb_fnv1a(&self) -> u32 {
        let mut h = 0x811C_9DC5u32;
        for &b in &self.fb {
            h ^= u32::from(b);
            h = h.wrapping_mul(0x0100_0193);
        }
        h
    }

    fn write_ram(&mut self, ram_cmd: u8, invert: bool) {
        self.send_cmd(0x4E);
        self.send_data(&[0x00]);
        self.send_cmd(0x4F);
        self.send_data(&[0x00, 0x00]);
        self.send_cmd(ram_cmd);
        #[cfg(not(feature = "techo-lite"))]
        {
            // LilyGO T-Echo mounts the 200x200 GDEH0154D67 panel 90 deg CW relative to the
            // upright case (antenna up, USB-C down). Rotate the upright logical framebuffer
            // 90 deg CCW when streaming into SSD1681 RAM so the physical screen is upright
            // while keeping `self.fb` (and `fb_snap`) upright:
            //   panel (px, py) <- logical (x = WIDTH - 1 - py, y = px)
            const _: () = assert!(WIDTH == HEIGHT && WIDTH.is_multiple_of(8));
            let mut row = [0u8; ROW_BYTES];
            self.dc.set_high();
            self.cs.set_low();
            for py in 0..HEIGHT {
                let src_x = (WIDTH - 1) - py;
                let src_byte_col = src_x / 8;
                let src_mask = 0x80u8 >> (src_x & 7);
                for (bx, dst) in row.iter_mut().enumerate() {
                    let mut out = 0u8;
                    let base_y = bx * 8;
                    for b in 0..8 {
                        let src_y = base_y + b;
                        if (self
                            .fb
                            .get(src_y * ROW_BYTES + src_byte_col)
                            .copied()
                            .unwrap_or(0)
                            & src_mask)
                            != 0
                        {
                            out |= 0x80u8 >> b;
                        }
                    }
                    *dst = if invert { !out } else { out };
                }
                if self.spi.blocking_write(&row).is_err() {
                    self.spi_errors = self.spi_errors.saturating_add(1);
                }
            }
            self.cs.set_high();
        }
        #[cfg(feature = "techo-lite")]
        {
            // Send via stack RAM buffer (128-byte chunks) so EasyDMA always reads from RAM.
            let mut ram = [0u8; 128];
            self.dc.set_high();
            self.cs.set_low();
            for chunk in self.fb.chunks(ram.len()) {
                if let Some(dst_slice) = ram.get_mut(..chunk.len()) {
                    if invert {
                        for (dst, &src) in dst_slice.iter_mut().zip(chunk.iter()) {
                            *dst = !src;
                        }
                    } else {
                        dst_slice.copy_from_slice(chunk);
                    }
                    if self.spi.blocking_write(dst_slice).is_err() {
                        self.spi_errors = self.spi_errors.saturating_add(1);
                    }
                }
            }
            self.cs.set_high();
        }
    }

    fn flush_panel(&mut self) -> bool {
        // Non-blocking: if the SSD1681 is still running its ~2s autonomous hardware refresh,
        // return immediately so SX1262 LoRa RX is never starved during e-paper updates!
        if self.busy.is_high() {
            return false;
        }
        let t0 = Instant::now();
        // Write new image to BW RAM (0x24) and inverted image to OLD/RED RAM (0x26) before
        // triggering Mode 1 full refresh (0x22=0xF7) so every pixel gets a full transition
        // even on differential OTP LUTs (DEPG0150BN / GDEH0154D67 / GDEY0154D67).
        self.write_ram(0x24, false);
        self.write_ram(0x26, true);

        self.send_cmd(0x22); // Display Update Control 2: Full refresh (Mode 1)
        self.send_data(&[0xF7]);
        self.send_cmd(0x20); // Master Activation (runs asynchronously in SSD1681!)
        self.last_refresh_ms = t0.elapsed().as_millis() as u32;
        self.refresh_count = self.refresh_count.saturating_add(1);
        true
    }
}

impl DisplaySink for Ssd1681Epaper<'_> {
    fn render_boot_splash(&mut self) -> SplashOutcome {
        if self.busy.is_high() {
            return SplashOutcome::Busy;
        }
        self.load_brand_splash_fb();
        self.last_pair_sas = None;
        self.last_confirm_seq = None;
        self.last_modal_fp = 0;
        if self.flush_panel() {
            SplashOutcome::Shown
        } else {
            SplashOutcome::Busy
        }
    }

    fn is_refreshing(&mut self) -> bool {
        self.busy.is_high()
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
        let modal_fp = s.modal.epaper_hash_fingerprint();
        let user_switched = page_theme != self.last_page_theme;

        // Avoid rasterizing the framebuffer when nothing significant changed (bare TX/RX/RLY
        // counter increments catch up at the next real event) or while BUSY / in cooldown.
        if self.last_refresh.is_some()
            && sig_hash == self.last_sig_hash
            && modal_fp == self.last_modal_fp
            && !user_switched
        {
            return true;
        }
        let modal_changed = modal_fp != self.last_modal_fp;
        let pairing_changed = (s.pending_pairing && s.pair_sas != self.last_pair_sas)
            || (!s.pending_pairing && self.last_pair_sas.is_some());
        let fault_changed = fault_key != self.last_fault_key;
        let should_flush = match self.last_refresh {
            None => true,
            Some(_) if user_switched || modal_changed || pairing_changed || fault_changed => true,
            Some(prev) => {
                prev.elapsed()
                    >= Duration::from_millis(kestrel_bench_app::EPAPER_STATUS_REFRESH_COOLDOWN_MS)
            }
        };
        if !should_flush || self.busy.is_high() {
            return false;
        }

        // Default e-paper readability: Light = black ink on white paper; Dark = inverted.
        let bg_w = s.theme == UiTheme::Light;
        let fg_w = !bg_w;

        self.clear_fb(bg_w);

        // Full-screen pure-state focus modal (`D-1`, `A1`–`A8`) with lower-side button pointer.
        let family = if cfg!(feature = "techo-lite") {
            kestrel_bench_app::ui_modal::DisplayFamily::EpaperTEchoLite192x176
        } else {
            kestrel_bench_app::ui_modal::DisplayFamily::EpaperTEcho200x200
        };
        if let Some(plan) =
            kestrel_bench_app::ui_modal::ModalRenderPlan::for_family(&s.modal, family)
        {
            let geom = family.geometry();
            // Outer border (double border on Danger).
            self.fill_rect(0, 0, WIDTH, 2, fg_w);
            self.fill_rect(0, HEIGHT - 2, WIDTH, 2, fg_w);
            self.fill_rect(0, 0, 2, HEIGHT, fg_w);
            self.fill_rect(WIDTH - 2, 0, 2, HEIGHT, fg_w);
            if plan.severity == kestrel_bench_app::ui_modal::ModalSeverity::Danger {
                self.fill_rect(4, 28, WIDTH - 8, 2, fg_w);
                self.fill_rect(4, HEIGHT - 28, WIDTH - 8, 2, fg_w);
                self.fill_rect(4, 28, 2, HEIGHT - 56, fg_w);
                self.fill_rect(WIDTH - 6, 28, 2, HEIGHT - 56, fg_w);
            }

            // Inverted header bar (`y = 0..24`)
            self.fill_rect(0, 0, WIDTH, 24, fg_w);
            let hdr_x = WIDTH.saturating_sub(usize::from(plan.header.pixel_width(geom))) / 2;
            self.draw_text(
                hdr_x,
                8,
                usize::from(plan.header.scale),
                plan.header.as_str(),
                bg_w,
                fg_w,
            );

            // Primary line (3x SAS `002 594` or 1x confirm key/detail)
            let pri_w = usize::from(plan.primary.pixel_width(geom));
            let pri_x = WIDTH.saturating_sub(pri_w) / 2;
            let pri_y = if plan.primary.scale >= 3 { 42 } else { 52 };
            self.draw_text(
                pri_x,
                pri_y,
                usize::from(plan.primary.scale),
                plan.primary.as_str(),
                fg_w,
                bg_w,
            );

            // Secondary line (`KEY:XXXX-XXXX-XXXX-XXXX` or `WINDOW <90s`)
            if !plan.secondary.is_empty() {
                let sec_w = usize::from(plan.secondary.pixel_width(geom));
                let sec_x = WIDTH.saturating_sub(sec_w) / 2;
                let sec_y = if plan.primary.scale >= 3 { 82 } else { 80 };
                self.draw_text(
                    sec_x,
                    sec_y,
                    usize::from(plan.secondary.scale),
                    plan.secondary.as_str(),
                    fg_w,
                    bg_w,
                );
            }

            // Positional button pointer:
            // - `LowerSideEdge` (T-Echo v1): leftward arrow pointing to the lower-left side user
            //   button (below the top Reset button on the left bezel).
            // - `BottomLeftEdge` (T-Echo Lite): downward arrow anchored near the bottom-left
            //   corner pointing toward the underside User/Boot button beneath the screen.
            match plan.control_pointer {
                kestrel_bench_app::ui_modal::ControlPointer::LowerSideEdge => {
                    let py = HEIGHT.saturating_sub(48);
                    // Bold arrowhead + horizontal shaft anchored near the left bezel (`x = 10..43`),
                    // pointing LEFT toward the physical lower-side user button.
                    let tip_x = 10usize;
                    for step in 0..7usize {
                        let h = 1usize + step * 2;
                        let y0 = (py + 3).saturating_sub(step);
                        self.fill_rect(tip_x + step, y0, 1, h, fg_w);
                    }
                    self.fill_rect(tip_x + 7, py + 2, 26, 3, fg_w);
                    self.draw_text(tip_x + 39, py, 1, "BOTTOM SIDE BTN", fg_w, bg_w);
                }
                kestrel_bench_app::ui_modal::ControlPointer::BottomLeftEdge => {
                    // Bold downward shaft + triangular arrowhead anchored at bottom-left (`x = 20`)
                    // above the footer (`y = HEIGHT-50..HEIGHT-26`), pointing straight DOWN toward
                    // the physical underside User/Boot button on T-Echo Lite.
                    let cx = 20usize;
                    let shaft_top = HEIGHT.saturating_sub(50);
                    let tip_y = HEIGHT.saturating_sub(26);
                    let head_top = tip_y.saturating_sub(6);
                    self.fill_rect(
                        cx.saturating_sub(1),
                        shaft_top,
                        3,
                        head_top - shaft_top,
                        fg_w,
                    );
                    for step in 0..7usize {
                        let half = 6usize - step;
                        let w = 1usize + half * 2;
                        self.fill_rect(cx.saturating_sub(half), head_top + step, w, 1, fg_w);
                    }
                    self.draw_text(cx + 14, shaft_top + 8, 1, "BOTTOM USER BTN", fg_w, bg_w);
                }
                _ => {}
            }

            // Inverted bottom footer (`y = HEIGHT-22..HEIGHT`)
            self.fill_rect(0, HEIGHT.saturating_sub(22), WIDTH, 22, fg_w);
            let ftr_w = usize::from(plan.footer.pixel_width(geom));
            let ftr_x = WIDTH.saturating_sub(ftr_w) / 2;
            self.draw_text(
                ftr_x,
                HEIGHT.saturating_sub(15),
                usize::from(plan.footer.scale),
                plan.footer.as_str(),
                bg_w,
                fg_w,
            );

            let hash = self.fb_fnv1a();
            if self.flush_panel() {
                self.last_hash = hash;
                self.last_sig_hash = sig_hash;
                self.last_fault_key = fault_key;
                self.last_modal_fp = modal_fp;
                self.last_pair_sas = match s.modal {
                    kestrel_bench_app::ui_modal::UiModal::PairingSasKey { sas, .. } => Some(sas),
                    _ => None,
                };
                self.last_confirm_seq = s.modal.confirm_seq();
                self.last_page_theme = page_theme;
                self.last_refresh = Some(Instant::now());
                return true;
            }
            return false;
        }

        // High-contrast inverted header banner (top 26 px) with bold scale-2 title.
        // Security: pending companion pairing SAS MUST ALWAYS take precedence over fault banners
        // so the user can never approve a companion bond blindly on a radio-faulted or faulted board.
        self.fill_rect(0, 0, WIDTH, 26, fg_w);
        if s.pending_pairing {
            let mut pl = LineBuf::<22>::new();
            let _ = write!(pl, "PAIR {:06} BTN=OK", s.pair_sas.unwrap_or(0));
            self.draw_text(4, 9, 1, pl.as_str(), bg_w, fg_w);
        } else if let Some(fault) = s.fault_reason {
            self.draw_text(4, 9, 1, fault, bg_w, fg_w);
        } else if !s.radio_ok {
            self.draw_text(4, 9, 1, "RADIO FAULT", bg_w, fg_w);
        } else if s.region_code == "RX-ONLY" {
            self.draw_text(
                4,
                9,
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
            self.draw_text(4, 6, 2, "DEV MODE", bg_w, fg_w);
        } else {
            self.draw_text(4, 6, 2, "KESTREL", bg_w, fg_w);
        }
        let p_lbl = match s.ui_page {
            1 => "CHAT",
            2 => "PEER",
            3 => "GW",
            4 => "RF",
            _ => "DASH",
        };
        if let Some((hh, mm)) = s.geotz.local_hhmm {
            let mut clk = LineBuf::<6>::new();
            let _ = write!(clk, "{:02}:{:02}", hh, mm);
            self.draw_text(WIDTH.saturating_sub(36), 4, 1, clk.as_str(), bg_w, fg_w);
            self.draw_text(WIDTH.saturating_sub(36), 14, 1, p_lbl, bg_w, fg_w);
        } else {
            self.draw_text(WIDTH.saturating_sub(32), 9, 1, p_lbl, bg_w, fg_w);
        }

        // Page-specific body
        match s.ui_page {
            1 => {
                self.draw_text(4, 28, 1, "RECENT MESSAGES:", fg_w, bg_w);
                self.fill_rect(4, 38, WIDTH - 8, 1, fg_w);
                if s.chat_count == 0 {
                    self.draw_text(4, 52, 1, "NO MESSAGES YET", fg_w, bg_w);
                } else {
                    let max_msgs = if HEIGHT >= 200 { 5 } else { 4 };
                    let start = s.chat_count.saturating_sub(max_msgs);
                    for (slot, i) in (start..s.chat_count).enumerate() {
                        if let Some(e) = s.chat_log.get(i) {
                            let y = 44 + slot * 26;
                            let mut meta = LineBuf::<28>::new();
                            let src = core::str::from_utf8(&e.src_short).unwrap_or("????");
                            let _ = write!(meta, "[{}] {} {}dB", e.net_tag_str(), src, e.rssi);
                            self.draw_text(4, y, 1, meta.as_str(), fg_w, bg_w);
                            let txt = core::str::from_utf8(e.text.get(..e.text_len).unwrap_or(&[]))
                                .unwrap_or("");
                            self.draw_text(4, y + 10, 1, txt, fg_w, bg_w);
                        }
                    }
                }
            }
            2 => {
                let mut l = LineBuf::<28>::new();
                let _ = write!(l, "PEERS:{} ROUTES:{}", s.peer_count, s.route_count);
                self.draw_text(4, 28, 1, l.as_str(), fg_w, bg_w);
                self.fill_rect(4, 38, WIDTH - 8, 1, fg_w);
                let max_peers = if HEIGHT >= 200 { 5 } else { 4 };
                for (i, p) in s
                    .peer_list
                    .iter()
                    .enumerate()
                    .take(s.peer_count.min(max_peers))
                {
                    let y = 44 + i * 24;
                    let id_s = core::str::from_utf8(&p.id_hex).unwrap_or("?");
                    self.draw_text(4, y, 1, id_s, fg_w, bg_w);
                    let mut p2 = LineBuf::<24>::new();
                    if let Some(sas) = p.dm_sas {
                        let _ = write!(p2, "EP:{} SAS:{:06}", p.epoch, sas);
                    } else {
                        let _ = write!(p2, "EP:{} NH:{:04X}", p.epoch, p.next_hop);
                    }
                    self.draw_text(4, y + 10, 1, p2.as_str(), fg_w, bg_w);
                }
            }
            3 => {
                let mut g1 = LineBuf::<26>::new();
                let _ = write!(
                    g1,
                    "BRIDGE: {}",
                    if s.gw_bridge_master {
                        "ON"
                    } else {
                        "FAIL-CLOSED"
                    }
                );
                self.draw_text(4, 30, 1, g1.as_str(), fg_w, bg_w);
                let mut g2 = LineBuf::<28>::new();
                let _ = write!(
                    g2,
                    "RULES:{} OK:{} DRP:{}",
                    s.gw_rule_count, s.gw_allow_count, s.gw_drop_count
                );
                self.draw_text(4, 48, 1, g2.as_str(), fg_w, bg_w);
                let mut g3 = LineBuf::<28>::new();
                let _ = write!(
                    g3,
                    "OPAQUE:{}",
                    if s.opaque_bridge_enabled { "ON" } else { "OFF" }
                );
                self.draw_text(4, 66, 1, g3.as_str(), fg_w, bg_w);
                let mut g4 = LineBuf::<28>::new();
                let _ = write!(g4, "BLE: {}", if s.ble_connected { "UP" } else { "SCAN" });
                self.draw_text(4, 86, 1, g4.as_str(), fg_w, bg_w);
                let mut g5 = LineBuf::<28>::new();
                let _ = write!(g5, "BTX:{} BRX:{}", s.ble_tx_count, s.ble_rx_count);
                self.draw_text(4, 102, 1, g5.as_str(), fg_w, bg_w);
            }
            4 => {
                let mut r1 = LineBuf::<28>::new();
                let _ = write!(
                    r1,
                    "{} {}.{:03}M SF{}",
                    s.region_code,
                    s.freq_hz / 1_000_000,
                    (s.freq_hz % 1_000_000) / 1_000,
                    s.sf
                );
                self.draw_text(4, 28, 1, r1.as_str(), fg_w, bg_w);
                let mut r2 = LineBuf::<28>::new();
                if s.pa_gain_tenths_db > 0 {
                    let out = s.tx_output_tenths_dbm;
                    let sign = if out < 0 { "-" } else { "" };
                    let abs = out.unsigned_abs();
                    let _ = write!(
                        r2,
                        "OUT:{}{}.{}dBm(D{}) CRC:{}",
                        sign,
                        abs / 10,
                        abs % 10,
                        s.tx_power_dbm,
                        s.crc_errors
                    );
                } else {
                    let _ = write!(r2, "PWR:{}dBm CRC_ERR:{}", s.tx_power_dbm, s.crc_errors);
                }
                self.draw_text(4, 44, 1, r2.as_str(), fg_w, bg_w);
                let off_b = format_utc_offset(s.geotz.offset_min);
                let off_s = core::str::from_utf8(&off_b).unwrap_or("+00:00");
                let mut r3 = LineBuf::<28>::new();
                let _ = write!(
                    r3,
                    "TZ:{} {}",
                    off_s,
                    if s.geotz.dst_active { "DST" } else { "STD" }
                );
                self.draw_text(4, 64, 1, r3.as_str(), fg_w, bg_w);
                let mut r4 = LineBuf::<28>::new();
                if s.geotz.has_coords {
                    let _ = write!(
                        r4,
                        "GPS:{}.{:02},{}.{:02}",
                        s.geotz.lat_e5 / 100_000,
                        (s.geotz.lat_e5.abs() % 100_000) / 1000,
                        s.geotz.lon_e5 / 100_000,
                        (s.geotz.lon_e5.abs() % 100_000) / 1000,
                    );
                } else {
                    let _ = write!(r4, "GPS: SEARCHING...");
                }
                self.draw_text(4, 80, 1, r4.as_str(), fg_w, bg_w);
                let mut r5 = LineBuf::<28>::new();
                let _ = write!(
                    r5,
                    "WD FLR:{} PRE:{}",
                    s.watchdog.restarts_floor, s.watchdog.restarts_preamble
                );
                self.draw_text(4, 100, 1, r5.as_str(), fg_w, bg_w);
            }
            _ => {
                // Page 0: Primary Dashboard (high-contrast e-paper card layout)
                let mut l0 = LineBuf::<28>::new();
                let _ = write!(
                    l0,
                    "{} {} {}",
                    s.board,
                    s.role,
                    if s.persisted { "KENC" } else { "RAM" }
                );
                self.draw_text(4, 30, 1, l0.as_str(), fg_w, bg_w);

                let nid = core::str::from_utf8(&s.node_id_hex).unwrap_or("?");
                self.draw_text(4, 42, 1, nid, fg_w, bg_w);
                let cfp = core::str::from_utf8(&s.companion_fp_hex).unwrap_or("?");
                let mut lk = LineBuf::<24>::new();
                let _ = write!(lk, "KEY:{}", cfp);
                self.draw_text(4, 52, 1, lk.as_str(), fg_w, bg_w);
                self.fill_rect(4, 62, WIDTH - 8, 2, fg_w);

                let mut l2 = LineBuf::<28>::new();
                let _ = write!(
                    l2,
                    "TX:{} RX:{} RLY:{}",
                    s.tx_count, s.rx_count, s.relay_count
                );
                self.draw_text(4, 68, 1, l2.as_str(), fg_w, bg_w);

                let mut l3 = LineBuf::<28>::new();
                let _ = write!(l3, "PEERS:{} RSSI:{}dB", s.peer_count, s.last_rssi);
                self.draw_text(4, 80, 1, l3.as_str(), fg_w, bg_w);

                let off_b = format_utc_offset(s.geotz.offset_min);
                let off_s = core::str::from_utf8(&off_b).unwrap_or("+00:00");
                let mut l4 = LineBuf::<28>::new();
                let _ = write!(l4, "EP:{} {} TZ:{}", s.epoch, s.region_code, off_s);
                self.draw_text(4, 92, 1, l4.as_str(), fg_w, bg_w);
                self.fill_rect(4, 102, WIDTH - 8, 1, fg_w);

                let hl = if s.tentative_pin {
                    "PINNING..."
                } else {
                    core::str::from_utf8(s.headline.get(..s.headline_len).unwrap_or(&[]))
                        .unwrap_or("")
                };
                self.draw_text(4, 106, 1, hl, fg_w, bg_w);

                let msg = core::str::from_utf8(s.last_msg.get(..s.last_msg_len).unwrap_or(&[]))
                    .unwrap_or("");
                let ma = msg.get(..msg.len().min(28)).unwrap_or("");
                let mb = if msg.len() > 28 {
                    msg.get(28..msg.len().min(48)).unwrap_or("")
                } else {
                    ""
                };
                self.draw_text(4, 120, 1, ma, fg_w, bg_w);
                if !mb.is_empty() {
                    self.draw_text(4, 132, 1, mb, fg_w, bg_w);
                }

                if let Some(sas) = s.last_sas {
                    let mut sl = LineBuf::<24>::new();
                    let _ = write!(sl, "NOISE_IK SAS:{:06}", sas);
                    self.draw_text(4, 146, 1, sl.as_str(), fg_w, bg_w);
                }
            }
        }

        // Bottom status footer
        self.fill_rect(0, HEIGHT.saturating_sub(14), WIDTH, 14, fg_w);
        self.draw_text(
            4,
            HEIGHT.saturating_sub(10),
            1,
            "BTN:PAGE  HOLD:BEACON",
            bg_w,
            fg_w,
        );

        let hash = self.fb_fnv1a();
        if kestrel_bench_app::should_skip_epaper_pixel_flush(
            self.last_refresh.is_some(),
            hash,
            self.last_hash,
            user_switched,
            modal_changed,
            pairing_changed,
            fault_changed,
        ) {
            self.last_sig_hash = sig_hash;
            return true;
        }
        if self.flush_panel() {
            self.last_hash = hash;
            self.last_sig_hash = sig_hash;
            self.last_fault_key = fault_key;
            self.last_modal_fp = modal_fp;
            self.last_pair_sas = None;
            self.last_confirm_seq = None;
            self.last_page_theme = page_theme;
            self.last_refresh = Some(Instant::now());
            true
        } else {
            // SSD1681 BUSY is high; engine keeps `display_dirty` and retries until accepted.
            false
        }
    }

    fn visible_pair_sas(&mut self) -> Option<Option<u32>> {
        Some(if self.busy.is_high() {
            None
        } else {
            self.last_pair_sas
        })
    }

    fn visible_confirm_seq(&mut self) -> Option<Option<u32>> {
        Some(if self.busy.is_high() {
            None
        } else {
            self.last_confirm_seq
        })
    }

    fn dump_diagnostics(&mut self, include_fb: bool, emit: &mut dyn FnMut(&str)) {
        let mut line = LineBuf::<128>::new();
        let _ = writeln!(
            line,
            "[KESTREL EPD_STAT] driver=SSD1681 width={} height={} hash=0x{:08x} refreshes={} last_ms={} spi_err={} busy={}",
            WIDTH,
            HEIGHT,
            self.last_hash,
            self.refresh_count,
            self.last_refresh_ms,
            self.spi_errors,
            self.busy.is_high()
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

        let mut run_color: u16 = 0;
        let mut run_len: u16 = 0;
        for y in 0..HEIGHT {
            for x in 0..WIDTH {
                let idx = y * ROW_BYTES + (x / 8);
                let is_w = (self.fb.get(idx).copied().unwrap_or(0xFF) & (0x80 >> (x & 7))) != 0;
                let col: u16 = if is_w { 0xFFFF } else { 0x0000 };
                if run_len == 0 {
                    run_color = col;
                    run_len = 1;
                } else if col == run_color && run_len < u16::MAX {
                    run_len += 1;
                } else {
                    let c = run_len.to_le_bytes();
                    let p = run_color.to_le_bytes();
                    if let Some(dst) = raw_chunk.get_mut(raw_len..raw_len + 4) {
                        dst.copy_from_slice(&[c[0], c[1], p[0], p[1]]);
                        raw_len += 4;
                    }
                    if raw_len == raw_chunk.len() {
                        if let Some(chunk) = raw_chunk.get(..raw_len) {
                            flush_chunk(chunk, &mut b64_line, emit);
                        }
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
            if let Some(dst) = raw_chunk.get_mut(raw_len..raw_len + 4) {
                dst.copy_from_slice(&[c[0], c[1], p[0], p[1]]);
                raw_len += 4;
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
