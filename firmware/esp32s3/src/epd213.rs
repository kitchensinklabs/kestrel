// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Zero-dependency `#![no_std]` `#![forbid(unsafe_code)]` 2.13" monochrome E-Paper driver
//! for **Heltec Wireless Paper** (`V1.1` `LCMEN2R13EFC1` / Fitipower `JD79656` active-LOW `BUSY`,
//! and `V1.0`/`V1.1.1`/`V1.2` `DEPG0213BN`/`E0213A367` / Solomon Systech `SSD1680` active-HIGH
//! `BUSY` — 250×122 visible landscape over dedicated `SPI3`: `SCK=GPIO3`, `MOSI=GPIO2`, `CS=GPIO4`,
//! `DC=GPIO5`, `RST=GPIO6`, `BUSY=GPIO7`, powered by `Vext=GPIO45` active-LOW).
//!
//! Auto-detects panel controller electrically after a 150 ms post-reset settle via dual-pull
//! (`Pull::Down` + `Pull::Up`) sampling on `GPIO7`, fails closed when disconnected, confirms
//! hardware `BUSY` assertion on every refresh before committing pairing SAS visibility (**M-B**),
//! and keeps HV rails powered OFF whenever idle.

#![forbid(unsafe_code)]

use core::fmt::{self, Write};

use embassy_time::{Duration, Instant};
use esp_hal::delay::Delay;
use esp_hal::gpio::{Input, InputConfig, Output, Pull};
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

/// Static 1-bit logical framebuffers in `.bss` so `Jd79656Epaper` stays tiny on the Embassy stack.
/// `EPD213_PREV_FB` tracks the last frame physically committed to the panel so JD79656's `0x10`
/// (old-plane) RAM receives the true previous frame instead of inverted data (prevents brown/tan
/// DC-imbalance over-drive on Heltec Wireless Paper V1.1 `LCMEN2R13EFC1`).
static EPD213_FB: StaticCell<[u8; FB_BYTES]> = StaticCell::new();
static EPD213_PREV_FB: StaticCell<[u8; FB_BYTES]> = StaticCell::new();

/// Minimum interval between routine background dashboard refreshes (modals, pairing, faults, and
/// manual page switches still flush immediately). Prevents wearing the e-paper panel on busy meshes.
const STATUS_REFRESH_COOLDOWN_MS: u64 = kestrel_bench_app::EPAPER_STATUS_REFRESH_COOLDOWN_MS;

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

/// Detected Heltec Wireless Paper 2.13" E-Paper controller silicon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PanelKind {
    /// No panel detected (`GPIO7` followed internal pull-down/pull-up).
    Missing,
    /// Heltec Wireless Paper V1.1 (`LCMEN2R13EFC1` / Fitipower `JD79656`, `BUSY` active-LOW).
    Jd79656,
    /// Heltec Wireless Paper V1.0/V1.1.1/V1.2 (`DEPG0213BN`/`E0213A367` / `SSD1680`, `BUSY` active-HIGH).
    Ssd1680,
}

impl PanelKind {
    /// Human-readable controller tag for boot logs and diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Missing => "MISSING",
            Self::Jd79656 => "JD79656",
            Self::Ssd1680 => "SSD1680",
        }
    }
}

/// Monochrome 2.13" E-Paper display sink for Heltec Wireless Paper (`JD79656` + `SSD1680`).
///
/// Framebuffer convention: `1` = white paper, `0` = black ink.
/// High-voltage booster rails are kept powered OFF whenever idle.
pub struct Jd79656Epaper<'d> {
    spi: Spi<'d, Blocking>,
    cs: Output<'d>,
    dc: Output<'d>,
    rst: Output<'d>,
    busy: Input<'d>,
    vext: Output<'d>,
    delay: Delay,
    fb: &'static mut [u8; FB_BYTES],
    prev_fb: &'static mut [u8; FB_BYTES],
    panel_kind: PanelKind,
    probe_pd_high: bool,
    probe_pu_high: bool,
    init_step1_ms: u32,
    init_step2_ms: u32,
    pending_jd_pof: bool,
    pof_count: u32,
    hv_on_since: Option<Instant>,
    last_hv_on_ms: u32,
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
    refresh_reject_count: u32,
}

impl<'d> Jd79656Epaper<'d> {
    /// Hardware-reset, electrically probe `GPIO7` (`BUSY`) under both `Pull::Down` and `Pull::Up`
    /// after a 150 ms post-reset settle, and initialize the detected controller (`JD79656` or
    /// `SSD1680`) without triggering an initial refresh.
    ///
    /// Caller MUST assert `vext` LOW (power ON) and settle `>= 100 ms` BEFORE configuring SPI3
    /// and panel GPIO outputs so no GPIO back-powers the unpowered panel through ESD diodes.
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
        let prev_fb = EPD213_PREV_FB.init([0xFFu8; FB_BYTES]);
        let mut epd = Self {
            spi,
            cs,
            dc,
            rst,
            busy,
            vext,
            delay,
            fb,
            prev_fb,
            panel_kind: PanelKind::Missing,
            probe_pd_high: false,
            probe_pu_high: false,
            init_step1_ms: 0,
            init_step2_ms: 0,
            pending_jd_pof: false,
            pof_count: 0,
            hv_on_since: None,
            last_hv_on_ms: 0,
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
            refresh_reject_count: 0,
        };
        epd.reset_and_configure();
        epd
    }

    /// Returns the electrically detected panel controller kind.
    #[inline]
    pub fn panel_kind(&self) -> PanelKind {
        self.panel_kind
    }

    /// Returns `true` when a supported Heltec Wireless Paper panel responded cleanly.
    #[inline]
    pub fn is_panel_present(&self) -> bool {
        self.panel_kind != PanelKind::Missing
    }

    /// Number of completed `POF` (`0x02`) charge-pump shutdowns since boot.
    #[inline]
    pub fn pof_count(&self) -> u32 {
        self.pof_count
    }

    /// Return `(probe_pd_high, probe_pu_high, init_step1_ms, init_step2_ms, busy_now)` for boot logs.
    #[inline]
    pub fn probe_telemetry(&self) -> (bool, bool, u32, u32, bool) {
        (
            self.probe_pd_high,
            self.probe_pu_high,
            self.init_step1_ms,
            self.init_step2_ms,
            self.is_hw_busy(),
        )
    }

    #[inline]
    fn is_hw_busy(&self) -> bool {
        match self.panel_kind {
            PanelKind::Jd79656 => self.busy.is_low(),
            PanelKind::Ssd1680 => self.busy.is_high(),
            PanelKind::Missing => true,
        }
    }

    fn wait_idle(&self, timeout_ms: u64) -> u32 {
        let start = Instant::now();
        let deadline = start + Duration::from_millis(timeout_ms);
        while self.is_hw_busy() && Instant::now() < deadline {}
        start.elapsed().as_millis() as u32
    }

    /// Confirm that hardware `BUSY` actually asserts within `timeout_ms` after issuing a refresh
    /// command (`M-B`: prevents committing `last_pair_sas` / `last_refresh` on silent no-op).
    fn wait_busy_assert(&self, timeout_ms: u64) -> bool {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        while Instant::now() < deadline {
            if self.is_hw_busy() {
                return true;
            }
        }
        self.is_hw_busy()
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
        // Wait 150 ms so BOTH JD79656 (active-LOW BUSY) and SSD1680 (active-HIGH BUSY) have
        // completely finished their internal power-on reset pulse before sampling GPIO7.
        self.delay.delay_millis(150);

        self.busy
            .apply_config(&InputConfig::default().with_pull(Pull::Down));
        self.delay.delay_millis(2);
        self.probe_pd_high = self.busy.is_high();

        self.busy
            .apply_config(&InputConfig::default().with_pull(Pull::Up));
        self.delay.delay_millis(2);
        self.probe_pu_high = self.busy.is_high();

        self.busy
            .apply_config(&InputConfig::default().with_pull(Pull::None));

        self.panel_kind = match (self.probe_pd_high, self.probe_pu_high) {
            (true, true) => PanelKind::Jd79656,
            (false, false) => PanelKind::Ssd1680,
            _ => PanelKind::Missing,
        };

        match self.panel_kind {
            PanelKind::Missing => {
                self.cs.set_low();
                self.dc.set_low();
                self.rst.set_low();
                self.vext.set_high();
            }
            PanelKind::Jd79656 => {
                // Heltec Wireless Paper V1.1 (`LCMEN2R13EFC1` / JD79656) vendor init sequence.
                // Note: Do NOT send `0x61` (TRES) on LCMEN2R13EFC1 (locks the V1.1 refresh state
                // machine), and do NOT overwrite `0x06` (BTST) so factory OTP booster drive
                // strength for this glass stays intact.
                self.send_cmd(0x4D);
                self.send_data(&[0x55]);
                self.send_cmd(0xA9);
                self.send_data(&[0x25]);
                self.send_cmd(0xF3);
                self.send_data(&[0x0A]);

                // Panel Setting (PSR, 0x00): 0xDF = OTP resolution & LUT, B/W, UD=1, SHL=1.
                self.send_cmd(0x00);
                self.send_data(&[0xDF]);

                // Power ON (PON, 0x04) briefly to verify charge pump & latch CDI (0x50).
                self.send_cmd(0x04);
                self.init_step1_ms = self.wait_idle(1_000);

                // VCOM and Data Interval Setting (CDI, 0x50): 0x97 = white border, normal B/W.
                self.send_cmd(0x50);
                self.send_data(&[0x97]);

                // Power OFF (POF, 0x02): keep HV charge pump de-energized while idle.
                self.send_cmd(0x02);
                self.init_step2_ms = self.wait_idle(1_000);
            }
            PanelKind::Ssd1680 => {
                // Heltec Wireless Paper V1.0/V1.1.1/V1.2 (`DEPG0213BN`/`E0213A367` / SSD1680).
                self.send_cmd(0x12); // SWRESET
                self.init_step1_ms = self.wait_idle(1_000);

                // Driver Output Control (0x01): MUX = 249 (250 gate lines).
                self.send_cmd(0x01);
                self.send_data(&[0xF9, 0x00, 0x00]);

                // Data Entry Mode (0x11): X increment, Y increment.
                self.send_cmd(0x11);
                self.send_data(&[0x03]);

                // Set RAM X address range (0 .. 15 = 16 bytes = 128 source pixels).
                self.send_cmd(0x44);
                self.send_data(&[0x00, (HW_ROW_BYTES - 1) as u8]);

                // Set RAM Y address range (0 .. 249 = 250 gate rows).
                self.send_cmd(0x45);
                self.send_data(&[0x00, 0x00, 0xF9, 0x00]);

                // Border Waveform Control (0x3C): follow LUT1 white border.
                self.send_cmd(0x3C);
                self.send_data(&[0x05]);

                // Display Update Control 1 (0x21): normal B/W mode, source S8..S167.
                self.send_cmd(0x21);
                self.send_data(&[0x00, 0x80]);

                // Internal temperature sensor (0x18).
                self.send_cmd(0x18);
                self.send_data(&[0x80]);

                // Initialize RAM counters and confirm controller ready.
                self.send_cmd(0x4E);
                self.send_data(&[0x00]);
                self.send_cmd(0x4F);
                self.send_data(&[0x00, 0x00]);
                self.init_step2_ms = self.wait_idle(1_000);
            }
        }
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

    /// Stream logical landscape `250×122` framebuffer into JD79656/SSD1680 native `128×250` RAM,
    /// oriented right-side-up with USB-C on the right (`py = (WIDTH - 1) - lx`, `px = ly`,
    /// padding source bits `122..128` to white).
    ///
    /// When `use_prev` is `true`, streams `self.prev_fb` (the last frame physically committed to
    /// the panel); otherwise streams `self.fb` (the new frame).
    fn write_ram(&mut self, cmd: u8, use_prev: bool) {
        self.send_cmd(cmd);
        let mut row = [0xFFu8; HW_ROW_BYTES];
        self.dc.set_high();
        self.cs.set_low();
        for py in 0..HW_ROWS {
            let lx = (WIDTH - 1) - py;
            for (bx, dst) in row.iter_mut().enumerate() {
                let mut out = 0u8;
                let base_px = bx * 8;
                for bit in 0..8 {
                    let px = base_px + bit;
                    let is_white = if px < HEIGHT {
                        let ly = px;
                        let idx = ly * ROW_BYTES + (lx / 8);
                        let src = if use_prev { &*self.prev_fb } else { &*self.fb };
                        (src.get(idx).copied().unwrap_or(0xFF) & (0x80u8 >> (lx & 7))) != 0
                    } else {
                        true
                    };
                    if is_white {
                        out |= 0x80u8 >> bit;
                    }
                }
                *dst = out;
            }
            if self.spi.write(&row).is_err() {
                self.spi_errors = self.spi_errors.saturating_add(1);
            }
        }
        self.cs.set_high();
    }

    fn finish_pending_jd_pof(&mut self) {
        if self.panel_kind == PanelKind::Jd79656 && self.pending_jd_pof && !self.is_hw_busy() {
            self.send_cmd(0x02);
            let _ = self.wait_idle(600);
            if let Some(t_on) = self.hv_on_since.take() {
                self.last_hv_on_ms = t_on.elapsed().as_millis() as u32;
            }
            self.pof_count = self.pof_count.saturating_add(1);
            self.pending_jd_pof = false;
        }
    }

    fn flush_panel(&mut self) -> bool {
        // Non-blocking & fail-closed: if no panel was detected, or the controller is still
        // executing a refresh cycle, return immediately so SX1262 LoRa RX is never starved.
        if !self.is_panel_present() || self.is_hw_busy() {
            return false;
        }
        self.finish_pending_jd_pof();
        let t0 = Instant::now();
        let busy_asserted = match self.panel_kind {
            PanelKind::Missing => false,
            PanelKind::Jd79656 => {
                // Proven LCMEN2R13EFC1 / JD79656 sequence (never send `0x17 0xA5` AUTO, which
                // hung BUSY low on V1.1 glass in `e70e64a`):
                //   CDI (0x50) -> RAM 0x10 (true prev_fb) -> RAM 0x13 (fb) -> PON (0x04) -> DRF (0x12)
                // followed by prompt POF (0x02) on the first app loop tick after BUSY releases.
                // Uploading RAM before PON keeps HV rails off during the SPI transfer, and writing
                // true un-inverted `prev_fb` to `0x10` prevents brown/tan DC-imbalance over-drive.
                self.send_cmd(0x50); // CDI: white border, normal B/W
                self.send_data(&[0x97]);
                self.write_ram(0x10, true);
                self.write_ram(0x13, false);
                self.send_cmd(0x04); // PON
                let _ = self.wait_idle(600);
                self.hv_on_since = Some(Instant::now());
                self.send_cmd(0x12); // DRF
                if self.wait_busy_assert(150) {
                    self.pending_jd_pof = true;
                    true
                } else {
                    self.send_cmd(0x02); // POF fail-safe
                    let _ = self.wait_idle(600);
                    if let Some(t_on) = self.hv_on_since.take() {
                        self.last_hv_on_ms = t_on.elapsed().as_millis() as u32;
                    }
                    self.pof_count = self.pof_count.saturating_add(1);
                    false
                }
            }
            PanelKind::Ssd1680 => {
                self.send_cmd(0x4E);
                self.send_data(&[0x00]);
                self.send_cmd(0x4F);
                self.send_data(&[0x00, 0x00]);
                self.write_ram(0x24, false);

                self.send_cmd(0x4E);
                self.send_data(&[0x00]);
                self.send_cmd(0x4F);
                self.send_data(&[0x00, 0x00]);
                self.write_ram(0x26, false);

                // Display Update Control 2 (`0xF7` = temp + LUT + full display + auto power-off).
                self.send_cmd(0x22);
                self.send_data(&[0xF7]);
                self.send_cmd(0x20); // Master Activation
                self.wait_busy_assert(30)
            }
        };
        if !busy_asserted {
            self.refresh_reject_count = self.refresh_reject_count.saturating_add(1);
            return false;
        }
        self.prev_fb.copy_from_slice(self.fb);
        self.last_refresh_ms = t0.elapsed().as_millis() as u32;
        self.refresh_count = self.refresh_count.saturating_add(1);
        true
    }
}

impl DisplaySink for Jd79656Epaper<'_> {
    fn render_boot_splash(&mut self) -> SplashOutcome {
        if !self.is_panel_present() || self.is_hw_busy() {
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
        self.finish_pending_jd_pof();
        self.is_hw_busy()
    }

    fn render(&mut self, s: &DisplayState) -> bool {
        // Always complete any pending POF before early-returning so HV booster rails never
        // remain energized when the dashboard is idle.
        self.finish_pending_jd_pof();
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
            Some(prev) => prev.elapsed() >= Duration::from_millis(STATUS_REFRESH_COOLDOWN_MS),
        };
        if !should_flush || self.is_hw_busy() {
            return false;
        }

        // Default e-paper readability: Light = black ink on white paper; Dark = inverted.
        let bg_w = s.theme == UiTheme::Light;
        let fg_w = !bg_w;

        self.clear_fb(bg_w);

        // Full-screen pure-state focus modal (`D-1`, `A1`–`A8`, `MUST 2` Heltec local-confirm guard).
        let family = kestrel_bench_app::ui_modal::DisplayFamily::EpaperHeltec250x122;
        if let Some(plan) =
            kestrel_bench_app::ui_modal::ModalRenderPlan::for_family(&s.modal, family)
        {
            let geom = family.geometry();
            if plan.severity == kestrel_bench_app::ui_modal::ModalSeverity::Danger {
                self.fill_rect(0, 0, WIDTH, 2, fg_w);
                self.fill_rect(0, HEIGHT - 2, WIDTH, 2, fg_w);
                self.fill_rect(0, 0, 2, HEIGHT, fg_w);
                self.fill_rect(WIDTH - 2, 0, 2, HEIGHT, fg_w);
            }
            self.fill_rect(0, 0, WIDTH, 18, fg_w);
            let hdr_x = WIDTH.saturating_sub(usize::from(plan.header.pixel_width(geom))) / 2;
            self.draw_text(
                hdr_x,
                5,
                usize::from(plan.header.scale),
                plan.header.as_str(),
                bg_w,
                fg_w,
            );

            let pri_w = usize::from(plan.primary.pixel_width(geom));
            let pri_x = WIDTH.saturating_sub(pri_w) / 2;
            let pri_y = if plan.primary.scale >= 3 { 28 } else { 36 };
            self.draw_text(
                pri_x,
                pri_y,
                usize::from(plan.primary.scale),
                plan.primary.as_str(),
                fg_w,
                bg_w,
            );

            if !plan.secondary.is_empty() {
                let sec_w = usize::from(plan.secondary.pixel_width(geom));
                let sec_x = WIDTH.saturating_sub(sec_w) / 2;
                self.draw_text(
                    sec_x,
                    66,
                    usize::from(plan.secondary.scale),
                    plan.secondary.as_str(),
                    fg_w,
                    bg_w,
                );
            }

            self.fill_rect(0, HEIGHT.saturating_sub(16), WIDTH, 16, fg_w);
            let ftr_w = usize::from(plan.footer.pixel_width(geom));
            let ftr_x = WIDTH.saturating_sub(ftr_w) / 2;
            self.draw_text(
                ftr_x,
                HEIGHT.saturating_sub(11),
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
                for (i, p) in s.peer_list.iter().enumerate().take(s.peer_count.min(4)) {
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
                let cfp = core::str::from_utf8(&s.companion_fp_hex).unwrap_or("?");
                let mut r5 = LineBuf::<40>::new();
                let _ = write!(r5, "KEY:{}", cfp);
                self.draw_text(4, 92, 1, r5.as_str(), fg_w, bg_w);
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

                let hl = if s.tentative_pin {
                    "PINNING..."
                } else {
                    core::str::from_utf8(s.headline.get(..s.headline_len).unwrap_or(&[]))
                        .unwrap_or("KESTREL READY")
                };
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
        let footer = match self.panel_kind {
            PanelKind::Ssd1680 => "PRG:PAGE  HOLD:BEACON  SSD1680 250X122",
            _ => "PRG:PAGE  HOLD:BEACON  JD79656 250X122",
        };
        self.draw_text(4, HEIGHT.saturating_sub(9), 1, footer, bg_w, fg_w);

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
            false
        }
    }

    fn visible_pair_sas(&mut self) -> Option<Option<u32>> {
        self.finish_pending_jd_pof();
        Some(if !self.is_panel_present() || self.is_hw_busy() {
            None
        } else {
            self.last_pair_sas
        })
    }

    fn visible_confirm_seq(&mut self) -> Option<Option<u32>> {
        self.finish_pending_jd_pof();
        Some(if !self.is_panel_present() || self.is_hw_busy() {
            None
        } else {
            self.last_confirm_seq
        })
    }

    fn dump_diagnostics(&mut self, include_fb: bool, emit: &mut dyn FnMut(&str)) {
        let mut line = LineBuf::<256>::new();
        let _ = writeln!(
            line,
            "[KESTREL EPD_STAT] driver={} present={} pd={} pu={} init_ms={}/{} width={} height={} hash=0x{:08x} refreshes={} rej={} last_ms={} pof={} hv_on_ms={} pof_pend={} spi_err={} busy={}",
            self.panel_kind.as_str(),
            self.is_panel_present(),
            self.probe_pd_high as u8,
            self.probe_pu_high as u8,
            self.init_step1_ms,
            self.init_step2_ms,
            WIDTH,
            HEIGHT,
            self.last_hash,
            self.refresh_count,
            self.refresh_reject_count,
            self.last_refresh_ms,
            self.pof_count,
            self.last_hv_on_ms,
            self.pending_jd_pof as u8,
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
