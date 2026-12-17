// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Zero-dependency `#![no_std]` `#![forbid(unsafe_code)]` display drivers for Kestrel boards:
//! - **LilyGO T3-S3 V1.x:** 128x64 monochrome SSD1306 OLED over I2C0 (`0x3C`, `SDA=18`, `SCL=17`)
//! - **LilyGO T-Deck:** 320x240 color IPS ST7789V TFT over shared SPI2 (`CS=12`, `DC=11`, `BL=42`)

#![forbid(unsafe_code)]

#[cfg(not(any(feature = "t5s3-pro", feature = "heltec-paper")))]
use core::fmt::{self, Write};

#[cfg(not(any(feature = "t5s3-pro", feature = "heltec-paper")))]
use kestrel_bench_app::DisplayState;
#[cfg(not(any(feature = "t5s3-pro", feature = "heltec-paper")))]
use kestrel_geotz::format_utc_offset;

/// Compact 5x7 uppercase/lowercase/digit/symbol bitmap font (ASCII 0x20..=0x7E).
/// Each glyph is 5 columns (LSB = top pixel, bit 6 = bottom pixel).
#[cfg(not(any(feature = "t5s3-pro", feature = "heltec-paper")))]
fn glyph_5x7(ch: u8) -> [u8; 5] {
    let c = if ch.is_ascii_lowercase() {
        ch.to_ascii_uppercase()
    } else {
        ch
    };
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
        b']' => [0x00, 0x41, 0x41, 0x7F, 0x00],
        b'_' => [0x40, 0x40, 0x40, 0x40, 0x40],
        b'|' => [0x00, 0x00, 0x7F, 0x00, 0x00],
        b'~' => [0x08, 0x04, 0x08, 0x10, 0x08],
        _ => [0x00, 0x00, 0x00, 0x00, 0x00],
    }
}

#[cfg(not(any(feature = "t5s3-pro", feature = "heltec-paper")))]
struct LineBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

#[cfg(not(any(feature = "t5s3-pro", feature = "heltec-paper")))]
impl<const N: usize> LineBuf<N> {
    const fn new() -> Self {
        Self {
            buf: [b' '; N],
            len: 0,
        }
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(self.buf.get(..self.len).unwrap_or(&[])).unwrap_or("")
    }
}

#[cfg(not(any(feature = "t5s3-pro", feature = "heltec-paper")))]
impl<const N: usize> Write for LineBuf<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for &b in s.as_bytes() {
            if self.len < N {
                if let Some(slot) = self.buf.get_mut(self.len) {
                    *slot = b;
                    self.len += 1;
                }
            }
        }
        Ok(())
    }
}

/// Zero-heap streaming lossless RLE16 + Base64 framebuffer encoder (`[KESTREL FB_BEGIN W H RLE16_B64]`).
#[cfg(not(any(feature = "t5s3-pro", feature = "heltec-paper")))]
struct Rle16B64Encoder<'a> {
    emit: &'a mut dyn FnMut(&str),
    raw_chunk: [u8; 48],
    raw_len: usize,
    cur_color: u16,
    cur_run: u16,
    has_run: bool,
}

#[cfg(not(any(feature = "t5s3-pro", feature = "heltec-paper")))]
impl<'a> Rle16B64Encoder<'a> {
    fn new(width: usize, height: usize, emit: &'a mut dyn FnMut(&str)) -> Self {
        let mut hdr = LineBuf::<64>::new();
        let _ = writeln!(hdr, "[KESTREL FB_BEGIN {} {} RLE16_B64]", width, height);
        emit(hdr.as_str());
        Self {
            emit,
            raw_chunk: [0u8; 48],
            raw_len: 0,
            cur_color: 0,
            cur_run: 0,
            has_run: false,
        }
    }

    fn flush_b64(&mut self) {
        if self.raw_len == 0 {
            return;
        }
        const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut b64 = [0u8; 72];
        let mut o = 0usize;
        for tri in self.raw_chunk.get(..self.raw_len).unwrap_or(&[]).chunks(3) {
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
        if let Ok(s) = core::str::from_utf8(b64.get(..o).unwrap_or(&[])) {
            (self.emit)(s);
        }
        self.raw_len = 0;
    }

    fn emit_run(&mut self, count: u16, color: u16) {
        let cnt = count.to_le_bytes();
        let col = color.to_le_bytes();
        if let Some(dst) = self.raw_chunk.get_mut(self.raw_len..self.raw_len + 4) {
            dst.copy_from_slice(&[cnt[0], cnt[1], col[0], col[1]]);
            self.raw_len += 4;
        }
        if self.raw_len == self.raw_chunk.len() {
            self.flush_b64();
        }
    }

    fn push_pixel(&mut self, color: u16) {
        if self.has_run && self.cur_color == color && self.cur_run < u16::MAX {
            self.cur_run += 1;
        } else {
            if self.has_run {
                let (cnt, col) = (self.cur_run, self.cur_color);
                self.emit_run(cnt, col);
            }
            self.cur_color = color;
            self.cur_run = 1;
            self.has_run = true;
        }
    }

    fn finish(mut self) {
        if self.has_run {
            let (cnt, col) = (self.cur_run, self.cur_color);
            self.emit_run(cnt, col);
        }
        self.flush_b64();
        (self.emit)("[KESTREL FB_END]\r\n");
    }
}

// ---------------------------------------------------------------------------
// 128x64 I2C OLED (SSD1306 on T3-S3/XIAO-S3; SH1107 1.3" on Station G2)
// ---------------------------------------------------------------------------
#[cfg(any(feature = "t3s3", feature = "xiao-s3", feature = "station-g2"))]
pub mod oled {
    use super::*;
    use esp_hal::{i2c::master::I2c, Blocking};
    use kestrel_bench_app::{ui_modal, DisplaySink, SplashOutcome};

    const OLED_ADDR: u8 = 0x3C;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum OledController {
        #[cfg(any(feature = "t3s3", feature = "xiao-s3"))]
        Ssd1306,
        #[cfg(feature = "station-g2")]
        Sh1107,
    }

    const OLED_SPLASH_1BIT: &[u8] =
        include_bytes!("../../../assets/brand/splash/splash_k-wing_oled_128x64_1bit.bin");

    pub struct Ssd1306Oled<'d> {
        i2c: I2c<'d, Blocking>,
        fb: [u8; 1024],
        present: bool,
        controller: OledController,
        status_byte: u8,
        shown_pair_sas: Option<u32>,
        shown_confirm_seq: Option<u32>,
    }

    impl<'d> Ssd1306Oled<'d> {
        #[cfg(any(feature = "t3s3", feature = "xiao-s3"))]
        pub fn init(mut i2c: I2c<'d, Blocking>) -> Self {
            const INIT_CMDS: &[u8] = &[
                0xAE, // Display OFF
                0xD5,
                0xF0, // Max oscillator freq, divide=1 (~140Hz: eliminates camera scan banding)
                0xA8, 0x3F, // Multiplex 64
                0xD3, 0x00, // Display offset 0
                0x40, // Start line 0
                0x8D, 0x14, // Charge pump ON
                0x20, 0x00, // Horizontal addressing mode
                0xA1, // Segment remap
                0xC8, // COM scan dec
                0xDA, 0x12, // COM pins
                0x81, 0xCF, // Contrast
                0xD9, 0x22, // Balanced pre-charge for crisp high-refresh pixels
                0xDB, 0x30, // VCOMH deselect
                0xA4, // Resume RAM content
                0xA6, // Normal display
                0xAF, // Display ON
            ];
            let mut st = [0u8; 1];
            let _ = i2c.read(OLED_ADDR, &mut st);
            let mut present = true;
            for &cmd in INIT_CMDS {
                if i2c.write(OLED_ADDR, &[0x00, cmd]).is_err() {
                    present = false;
                    break;
                }
            }
            let mut oled = Self {
                i2c,
                fb: [0u8; 1024],
                present,
                controller: OledController::Ssd1306,
                status_byte: st[0],
                shown_pair_sas: None,
                shown_confirm_seq: None,
            };
            oled.flush();
            oled
        }

        /// Initialize a 1.3" 128x64 SH1107 monochrome OLED over I2C (`0x3C`, page addressing).
        #[cfg(feature = "station-g2")]
        pub fn init_sh1107(mut i2c: I2c<'d, Blocking>) -> Self {
            // Sino Wealth SH1107 datasheet init for 128x64 landscape panel (8 pages x 128 cols).
            const INIT_CMDS: &[u8] = &[
                0xAE, // Display OFF
                0xDC, 0x00, // Display start line = 0
                0x81, 0x8F, // Contrast control
                0x20, // Page addressing mode (SH1107 1-byte command)
                0xA1, // Segment remap (mirror X for upright Station G2 panel)
                0xC8, // COM output scan direction (flipped Y for upright Station G2 panel)
                0xA8, 0x3F, // Multiplex ratio = 64 (1/64 duty)
                0xD3, 0x00, // Display offset = 0
                0xD5, 0x50, // Display clock divide / oscillator freq
                0xD9, 0x22, // Pre-charge period
                0xDB, 0x35, // VCOMH deselect level
                0xAD, 0x81, // Built-in DC-DC ON
                0xA4, // Resume RAM content
                0xA6, // Normal display (non-inverted)
                0xAF, // Display ON
            ];
            let mut st = [0u8; 1];
            let _ = i2c.read(OLED_ADDR, &mut st);
            let mut present = true;
            for &cmd in INIT_CMDS {
                if i2c.write(OLED_ADDR, &[0x00, cmd]).is_err() {
                    present = false;
                    break;
                }
            }
            let mut oled = Self {
                i2c,
                fb: [0u8; 1024],
                present,
                controller: OledController::Sh1107,
                status_byte: st[0],
                shown_pair_sas: None,
                shown_confirm_seq: None,
            };
            oled.flush();
            oled
        }

        #[cfg(feature = "station-g2")]
        pub fn is_present(&self) -> bool {
            self.present
        }

        #[cfg(feature = "station-g2")]
        pub fn status_byte(&self) -> u8 {
            self.status_byte
        }

        fn set_pixel(&mut self, x: usize, y: usize, on: bool) {
            if x >= 128 || y >= 64 {
                return;
            }
            let idx = (y / 8) * 128 + x;
            let bit = 1u8 << (y % 8);
            if let Some(cell) = self.fb.get_mut(idx) {
                if on {
                    *cell |= bit;
                } else {
                    *cell &= !bit;
                }
            }
        }

        fn draw_text_scaled(&mut self, x0: usize, y0: usize, text: &str, scale: usize) {
            let s = scale.max(1);
            let mut x = x0;
            for &ch in text.as_bytes() {
                if x + 6 * s > 128 {
                    break;
                }
                let g = glyph_5x7(ch);
                for (col, &bits) in g.iter().enumerate() {
                    for row in 0..7usize {
                        if (bits & (1 << row)) != 0 {
                            for dy in 0..s {
                                for dx in 0..s {
                                    self.set_pixel(x + col * s + dx, y0 + row * s + dy, true);
                                }
                            }
                        }
                    }
                }
                x += 6 * s;
            }
        }

        fn draw_str_page(&mut self, page: usize, x0: usize, text: &str, invert: bool) {
            if page >= 8 {
                return;
            }
            let base = page * 128;
            if invert {
                for x in 0..128 {
                    if let Some(p) = self.fb.get_mut(base + x) {
                        // Leave bit 7 clear as a crisp 1px gap under the inverted title bar.
                        *p = 0x7F;
                    }
                }
            }
            let mut x = x0;
            for &ch in text.as_bytes() {
                if x + 6 > 128 {
                    break;
                }
                let g = glyph_5x7(ch);
                for (i, &col) in g.iter().enumerate() {
                    if let Some(p) = self.fb.get_mut(base + x + i) {
                        *p = if invert { (!col) & 0x7F } else { col };
                    }
                }
                if let Some(p) = self.fb.get_mut(base + x + 5) {
                    *p = if invert { 0x7F } else { 0x00 };
                }
                x += 6;
            }
        }

        fn flush(&mut self) {
            if !self.present {
                return;
            }
            let mut pkt = [0u8; 17];
            pkt[0] = 0x40;
            match self.controller {
                #[cfg(any(feature = "t3s3", feature = "xiao-s3"))]
                OledController::Ssd1306 => {
                    let _ = self.i2c.write(OLED_ADDR, &[0x00, 0x21, 0x00, 0x7F]);
                    let _ = self.i2c.write(OLED_ADDR, &[0x00, 0x22, 0x00, 0x07]);
                    let mut offset = 0usize;
                    while offset < 1024 {
                        if let Some(chunk) = self.fb.get(offset..offset + 16) {
                            pkt[1..17].copy_from_slice(chunk);
                            let _ = self.i2c.write(OLED_ADDR, &pkt);
                        }
                        offset += 16;
                    }
                }
                #[cfg(feature = "station-g2")]
                OledController::Sh1107 => {
                    // Page-addressing flush: 8 pages x 128 columns (SH1107 native mode).
                    for page in 0..8usize {
                        let _ = self
                            .i2c
                            .write(OLED_ADDR, &[0x00, 0xB0 | (page as u8), 0x00, 0x10]);
                        let page_base = page * 128;
                        let mut col = 0usize;
                        while col < 128 {
                            if let Some(chunk) = self.fb.get(page_base + col..page_base + col + 16)
                            {
                                pkt[1..17].copy_from_slice(chunk);
                                let _ = self.i2c.write(OLED_ADDR, &pkt);
                            }
                            col += 16;
                        }
                    }
                }
            }
        }
    }

    impl DisplaySink for Ssd1306Oled<'_> {
        fn render_boot_splash(&mut self) -> SplashOutcome {
            if !self.present {
                return SplashOutcome::Unsupported;
            }
            kestrel_bench_app::splash::blit_1bit_to_oled_pages(OLED_SPLASH_1BIT, &mut self.fb);
            self.flush();
            SplashOutcome::Shown
        }

        fn render(&mut self, s: &DisplayState) -> bool {
            if !self.present {
                return true;
            }
            self.fb.fill(0);

            // Full-screen pure-state focus modal (`D-1`, `A1`–`A8`): ignores `headline`/`last_msg`/`ui_page`.
            let family = ui_modal::DisplayFamily::from_board_name(s.board)
                .unwrap_or(ui_modal::DisplayFamily::OledT3S3_128x64);
            if let Some(plan) = ui_modal::ModalRenderPlan::for_family(&s.modal, family) {
                let geom = family.geometry();
                let hdr_x = usize::from(128u16.saturating_sub(plan.header.pixel_width(geom)) / 2);
                self.draw_str_page(0, hdr_x, plan.header.as_str(), true);

                let pri_w = usize::from(plan.primary.pixel_width(geom));
                let pri_x = 128usize.saturating_sub(pri_w) / 2;
                if plan.primary.scale >= 2 {
                    self.draw_text_scaled(pri_x, 14, plan.primary.as_str(), 2);
                } else {
                    self.draw_str_page(2, pri_x, plan.primary.as_str(), false);
                }

                if !plan.secondary.is_empty() {
                    let sec_w = usize::from(plan.secondary.pixel_width(geom));
                    let sec_x = 128usize.saturating_sub(sec_w) / 2;
                    self.draw_str_page(5, sec_x, plan.secondary.as_str(), false);
                }

                let ftr_w = usize::from(plan.footer.pixel_width(geom));
                let ftr_x = 128usize.saturating_sub(ftr_w) / 2;
                let invert_ftr = plan.severity == ui_modal::ModalSeverity::Danger;
                self.draw_str_page(7, ftr_x, plan.footer.as_str(), invert_ftr);

                self.flush();
                self.shown_pair_sas = match s.modal {
                    ui_modal::UiModal::PairingSasKey { sas, .. } => Some(sas),
                    _ => None,
                };
                self.shown_confirm_seq = s.modal.confirm_seq();
                return true;
            }

            let oled_page = s.ui_page % 3;

            // Page 0: inverted title bar with fault / pairing / DEV MODE / BLE / clock / page
            let mut l0 = LineBuf::<22>::new();
            let ble_s = if s.ble_connected { "BLE" } else { "RF " };
            if s.pending_pairing {
                if let Some(sas) = s.pair_sas {
                    let _ = write!(l0, " PAIR {:06} BTN=OK", sas);
                } else {
                    let _ = write!(l0, " PAIR PENDING BTN=OK");
                }
            } else if let Some(fault) = s.fault_reason {
                let _ = write!(l0, " !{}", fault);
            } else if !s.radio_ok {
                let _ = write!(l0, " !RADIO FAULT");
            } else if s.region_code == "RX-ONLY" {
                let _ = write!(l0, " RX-ONLY {} {}/3", ble_s, oled_page + 1);
            } else if s.dev_mode {
                let _ = write!(l0, " DEV MODE {} {}/3", ble_s, oled_page + 1);
            } else if let Some((hh, mm)) = s.geotz.local_hhmm {
                let _ = write!(l0, " KS {} {:02}:{:02} {}/3", ble_s, hh, mm, oled_page + 1);
            } else {
                let _ = write!(l0, " KESTREL {} E:{} {}", ble_s, s.epoch, oled_page + 1);
            }
            self.draw_str_page(0, 0, l0.as_str(), true);

            if oled_page == 1 {
                // OLED Page 2/3: Recent Multi-Mesh Chat with Provenance Tags
                if s.chat_count == 0 {
                    self.draw_str_page(2, 0, "NO MESSAGES YET", false);
                    let mut fl = LineBuf::<22>::new();
                    let _ = write!(
                        fl,
                        "LISTENING {}.{:03}M",
                        s.freq_hz / 1_000_000,
                        (s.freq_hz % 1_000_000) / 1_000
                    );
                    self.draw_str_page(4, 0, fl.as_str(), false);
                } else {
                    let start = s.chat_count.saturating_sub(3);
                    for (slot, e) in s
                        .chat_log
                        .get(start..s.chat_count)
                        .unwrap_or(&[])
                        .iter()
                        .enumerate()
                    {
                        let row_meta = 1 + slot * 2;
                        let row_txt = 2 + slot * 2;
                        let src_s = core::str::from_utf8(&e.src_short).unwrap_or("????");
                        let tr = if e.via_ble { "B" } else { "R" };
                        let tm = match e.trust_tier {
                            0 => '*',
                            1 => '+',
                            2 => '~',
                            _ => '!',
                        };
                        let mut ml = LineBuf::<22>::new();
                        let _ = write!(
                            ml,
                            "[{}{}] {} {} {}H",
                            e.net_tag_str(),
                            tm,
                            tr,
                            src_s,
                            e.hops
                        );
                        self.draw_str_page(row_meta, 0, ml.as_str(), false);
                        let txt = core::str::from_utf8(e.text.get(..e.text_len).unwrap_or(&[]))
                            .unwrap_or("");
                        self.draw_str_page(
                            row_txt,
                            0,
                            txt.get(..txt.len().min(21)).unwrap_or(""),
                            false,
                        );
                    }
                }
            } else if oled_page == 2 {
                // OLED Page 3/3: SX1262 RX Watchdog, Geo-TZ & Bridge Policy
                let mut l1 = LineBuf::<22>::new();
                if s.pa_gain_tenths_db > 0 {
                    let out = s.tx_output_tenths_dbm;
                    let sign = if out < 0 { "-" } else { "" };
                    let abs = out.unsigned_abs();
                    let _ = write!(
                        l1,
                        "SF{} OUT:{}{}.{} D{}",
                        s.sf,
                        sign,
                        abs / 10,
                        abs % 10,
                        s.tx_power_dbm
                    );
                } else {
                    let _ = write!(
                        l1,
                        "{}.{:03}M SF{} PWR:{}",
                        s.freq_hz / 1_000_000,
                        (s.freq_hz % 1_000_000) / 1_000,
                        s.sf,
                        s.tx_power_dbm
                    );
                }
                self.draw_str_page(1, 0, l1.as_str(), false);

                let mut l2 = LineBuf::<22>::new();
                let inst = s.watchdog.inst_rssi_half_db.unwrap_or(0);
                let base = s.watchdog.baseline_half_db.unwrap_or(0);
                let _ = write!(l2, "WD I:{} B:{} dBm", inst / 2, base / 2);
                self.draw_str_page(2, 0, l2.as_str(), false);

                let mut l3 = LineBuf::<22>::new();
                let _ = write!(
                    l3,
                    "RST F:{} P:{} D:{}ms",
                    s.watchdog.restarts_floor, s.watchdog.restarts_preamble, s.watchdog.deaf_ms
                );
                self.draw_str_page(3, 0, l3.as_str(), false);

                let off_b = format_utc_offset(s.geotz.offset_min);
                let off_s = core::str::from_utf8(&off_b).unwrap_or("+00:00");
                let mut l4 = LineBuf::<22>::new();
                let _ = write!(
                    l4,
                    "TZ:{} {}",
                    off_s,
                    if s.geotz.dst_active { "DST" } else { "STD" }
                );
                self.draw_str_page(4, 0, l4.as_str(), false);

                let mut l5 = LineBuf::<22>::new();
                let _ = write!(
                    l5,
                    "GW:{} R:{} A:{} D:{}",
                    if s.gw_bridge_master { "ON" } else { "OFF" },
                    s.gw_rule_count,
                    s.gw_allow_count,
                    s.gw_drop_count
                );
                self.draw_str_page(5, 0, l5.as_str(), false);

                let mut l6 = LineBuf::<22>::new();
                let _ = write!(
                    l6,
                    "BLE:{}/{} P:{} R:{}",
                    s.ble_tx_count, s.ble_rx_count, s.peer_count, s.route_count
                );
                self.draw_str_page(6, 0, l6.as_str(), false);

                let cfp = core::str::from_utf8(&s.companion_fp_hex).unwrap_or("?");
                let mut l7 = LineBuf::<22>::new();
                let _ = write!(l7, "KEY:{}", cfp);
                self.draw_str_page(7, 0, l7.as_str(), false);
            } else {
                // OLED Page 1/3: Primary Telemetry Summary
                let nid = core::str::from_utf8(&s.node_id_hex).unwrap_or("?");
                let mut l1 = LineBuf::<22>::new();
                let _ = write!(l1, "ID:{}", nid);
                self.draw_str_page(1, 0, l1.as_str(), false);

                let mut l2 = LineBuf::<22>::new();
                let _ = write!(
                    l2,
                    "{} {}.{:03}M SF{}",
                    s.region_code,
                    s.freq_hz / 1_000_000,
                    (s.freq_hz % 1_000_000) / 1_000,
                    s.sf
                );
                self.draw_str_page(2, 0, l2.as_str(), false);

                let mut l3 = LineBuf::<22>::new();
                let _ = write!(
                    l3,
                    "TX:{} RX:{} RLY:{}",
                    s.tx_count, s.rx_count, s.relay_count
                );
                self.draw_str_page(3, 0, l3.as_str(), false);

                let mut l4 = LineBuf::<22>::new();
                if let Some(sas) = s.last_sas {
                    let _ = write!(l4, "SAS:{:06} {}dBm", sas, s.last_rssi);
                } else {
                    let _ = write!(
                        l4,
                        "RSSI:{} SNR:{}.{}",
                        s.last_rssi,
                        s.last_snr_tenths / 10,
                        (s.last_snr_tenths % 10).abs()
                    );
                }
                self.draw_str_page(4, 0, l4.as_str(), false);

                if s.tentative_pin {
                    self.draw_str_page(5, 0, "PINNING...", false);
                } else {
                    let hl = core::str::from_utf8(s.headline.get(..s.headline_len).unwrap_or(&[]))
                        .unwrap_or("");
                    self.draw_str_page(5, 0, hl, false);

                    let msg = core::str::from_utf8(s.last_msg.get(..s.last_msg_len).unwrap_or(&[]))
                        .unwrap_or("");
                    let line_a = msg.get(..msg.len().min(21)).unwrap_or("");
                    let line_b = if msg.len() > 21 {
                        msg.get(21..msg.len().min(42)).unwrap_or("")
                    } else {
                        ""
                    };
                    self.draw_str_page(6, 0, line_a, false);
                    self.draw_str_page(7, 0, line_b, false);
                }
            }

            self.flush();
            self.shown_pair_sas = None;
            self.shown_confirm_seq = None;
            true
        }

        fn visible_pair_sas(&mut self) -> Option<Option<u32>> {
            Some(if self.present {
                self.shown_pair_sas
            } else {
                None
            })
        }

        fn visible_confirm_seq(&mut self) -> Option<Option<u32>> {
            Some(if self.present {
                self.shown_confirm_seq
            } else {
                None
            })
        }

        fn dump_diagnostics(&mut self, include_fb: bool, emit: &mut dyn FnMut(&str)) {
            let mut info = LineBuf::<112>::new();
            #[cfg(feature = "station-g2")]
            let (board_s, panel_s) = ("station-g2", "SH1107_128x64");
            #[cfg(feature = "xiao-s3")]
            let (board_s, panel_s) = ("xiao-s3", "SSD1306_128x64");
            #[cfg(all(
                feature = "t3s3",
                not(any(feature = "xiao-s3", feature = "station-g2"))
            ))]
            let (board_s, panel_s) = ("t3-s3", "SSD1306_128x64");
            let _ = writeln!(
                info,
                "[KESTREL DISP_STAT] board={} panel={} present={} status=0x{:02x}",
                board_s, panel_s, self.present, self.status_byte
            );
            emit(info.as_str());
            if !include_fb || !self.present {
                return;
            }
            const OLED_ON: u16 = ((64u16 & 0xF8) << 8) | ((196u16 & 0xFC) << 3) | (255u16 >> 3);
            // RGB565(6, 10, 16): R=6 maps to 0 in 5-bit red channel.
            const OLED_OFF: u16 = ((10u16 & 0xFC) << 3) | (16u16 >> 3);
            let mut enc = Rle16B64Encoder::new(128, 64, emit);
            for y in 0..64usize {
                let page = y / 8;
                let bit = 1u8 << (y % 8);
                let row_base = page * 128;
                for x in 0..128usize {
                    let on = (self.fb.get(row_base + x).copied().unwrap_or(0) & bit) != 0;
                    enc.push_pixel(if on { OLED_ON } else { OLED_OFF });
                }
            }
            enc.finish();
        }
    }
}

// ---------------------------------------------------------------------------
// LilyGO T-Deck: 320x240 ST7789V Color IPS TFT on shared SPI2
// ---------------------------------------------------------------------------
#[cfg(all(
    feature = "tdeck",
    not(any(
        feature = "t3s3",
        feature = "xiao-s3",
        feature = "t5s3-pro",
        feature = "station-g2",
        feature = "heltec-paper",
        feature = "tdongle-s3"
    ))
))]
pub mod tft {
    use super::*;
    use core::cell::RefCell;
    use esp_hal::{
        delay::Delay,
        gpio::Output,
        spi::{
            master::{Config as SpiConfig, Spi},
            Mode as SpiMode,
        },
        time::Rate,
        Blocking,
    };
    use kestrel_bench_app::{ui_modal, DisplaySink, SplashOutcome, UiTheme};
    use kestrel_core::gateway::net_family;

    const WIDTH: u16 = 320;
    const HEIGHT: u16 = 240;

    /// Direct-tap touch actions for LilyGO T-Deck's 320×240 GT911 capacitive screen.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum TouchAction {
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
        /// Tap theme/Geo-TZ card on RF to switch Dark/Light theme.
        ToggleTheme,
        /// Deliberate 2 s touch hold on companion port lock badge on RF (`E2`, Call B, `S-1`).
        ToggleCompanionLock,
        /// Tap left side of bottom compose bar to cycle target (`GRP <-> peers`).
        CycleTarget,
        /// Tap right `SEND` zone of bottom compose bar to transmit / pair / beacon.
        SendOrAction,
    }

    /// Map a landscape panel coordinate `(x, y)` in `0..320 × 0..240` to a T-Deck UI action.
    pub fn hit_test_touch(x: u16, y: u16, ui_page: u8) -> Option<TouchAction> {
        // Top Header BLE pill (`x = 256..320, y = 0..24`)
        if y <= 24 {
            if x >= 256 {
                return Some(TouchAction::BlePill);
            }
            return None;
        }

        // 5-Tab Navigation Strip (`y = 25..42`)
        if (25..=42).contains(&y) {
            let tab = match x {
                0..=66 => 0,
                67..=128 => 1,
                129..=190 => 2,
                191..=252 => 3,
                _ => 4,
            };
            return Some(TouchAction::SelectPage(tab));
        }

        // Bottom Compose Bar (`y = 208..239`)
        if y >= 208 {
            return if x >= 248 {
                Some(TouchAction::SendOrAction)
            } else {
                Some(TouchAction::CycleTarget)
            };
        }

        // Page-specific direct-tap zones (`y = 43..207`)
        match ui_page {
            0 => {
                if (43..=102).contains(&y) {
                    Some(TouchAction::TriggerBeacon)
                } else if (155..=207).contains(&y) {
                    Some(TouchAction::SelectPage(1))
                } else {
                    None
                }
            }
            1 => {
                if (43..=62).contains(&y) {
                    Some(TouchAction::CycleChatFilter)
                } else {
                    None
                }
            }
            2 => {
                if (43..=70).contains(&y) {
                    Some(TouchAction::PeerSummaryTap)
                } else if (71..=202).contains(&y) {
                    let idx = usize::from((y - 71) / 32);
                    if idx < 4 {
                        Some(TouchAction::SelectPeer(idx))
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            3 => {
                if (43..=84).contains(&y) {
                    Some(TouchAction::ToggleBridgeMaster)
                } else {
                    None
                }
            }
            4 => {
                if (172..=207).contains(&y) && x >= 164 {
                    Some(TouchAction::ToggleCompanionLock)
                } else if (125..=207).contains(&y) {
                    Some(TouchAction::ToggleTheme)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    const fn rgb565(r: u8, g: u8, b: u8) -> u16 {
        (((r as u16) & 0xF8) << 8) | (((g as u16) & 0xFC) << 3) | ((b as u16) >> 3)
    }

    #[derive(Clone, Copy)]
    struct Palette {
        bg: u16,
        header: u16,
        card: u16,
        border: u16,
        input: u16,
        text: u16,
        muted: u16,
        cyan: u16,
        green: u16,
        amber: u16,
        violet: u16,
        red: u16,
        pill_fg: u16,
    }

    const DARK_PAL: Palette = Palette {
        bg: rgb565(4, 6, 10),
        header: rgb565(8, 28, 46),
        card: rgb565(12, 18, 26),
        border: rgb565(32, 62, 86),
        input: rgb565(10, 24, 34),
        text: rgb565(250, 252, 255),
        muted: rgb565(142, 166, 188),
        cyan: rgb565(56, 224, 255),
        green: rgb565(52, 232, 148),
        amber: rgb565(255, 200, 56),
        violet: rgb565(186, 130, 255),
        red: rgb565(255, 86, 86),
        pill_fg: rgb565(8, 12, 18),
    };

    const LIGHT_PAL: Palette = Palette {
        bg: rgb565(236, 241, 246),
        header: rgb565(20, 44, 68),
        card: rgb565(255, 255, 255),
        border: rgb565(172, 190, 208),
        input: rgb565(226, 236, 246),
        text: rgb565(18, 28, 40),
        muted: rgb565(90, 108, 126),
        cyan: rgb565(0, 122, 168),
        green: rgb565(14, 138, 78),
        amber: rgb565(194, 114, 0),
        violet: rgb565(116, 62, 198),
        red: rgb565(204, 38, 46),
        pill_fg: rgb565(255, 255, 255),
    };

    const fn palette_for(theme: UiTheme) -> Palette {
        match theme {
            UiTheme::Dark => DARK_PAL,
            UiTheme::Light => LIGHT_PAL,
        }
    }

    pub struct St7789Tft<'a, 'd> {
        spi: &'a RefCell<Spi<'d, Blocking>>,
        cs: Output<'d>,
        dc: Output<'d>,
        _bl: Output<'d>,
        last_state: Option<DisplayState>,
        shown_pair_sas: Option<u32>,
        shown_confirm_seq: Option<u32>,
    }

    trait TftCanvas {
        fn fill_rect(&mut self, x: u16, y: u16, w: u16, h: u16, color: u16);
        fn draw_char_1x(&mut self, x: u16, y: u16, ch: u8, fg: u16, bg: u16);
        fn draw_char_2x(&mut self, x: u16, y: u16, ch: u8, fg: u16, bg: u16);
    }

    struct BandCanvas {
        y_start: u16,
        y_end: u16,
        pixels: [u16; 320 * 16],
    }

    impl BandCanvas {
        fn new(y_start: u16, bg: u16) -> Self {
            Self {
                y_start,
                y_end: (y_start + 16).min(HEIGHT),
                pixels: [bg; 320 * 16],
            }
        }
    }

    impl TftCanvas for BandCanvas {
        fn fill_rect(&mut self, x: u16, y: u16, w: u16, h: u16, color: u16) {
            if w == 0 || h == 0 || x >= WIDTH || y >= HEIGHT {
                return;
            }
            let x1 = (x + w).min(WIDTH);
            let y0 = y.max(self.y_start);
            let y1 = (y + h).min(self.y_end);
            if y0 >= y1 {
                return;
            }
            for py in y0..y1 {
                let row = usize::from(py - self.y_start) * usize::from(WIDTH);
                if let Some(dst) = self
                    .pixels
                    .get_mut(row + usize::from(x)..row + usize::from(x1))
                {
                    dst.fill(color);
                }
            }
        }

        fn draw_char_1x(&mut self, x: u16, y: u16, ch: u8, fg: u16, bg: u16) {
            if x + 6 > WIDTH || y + 8 > HEIGHT {
                return;
            }
            if y + 8 <= self.y_start || y >= self.y_end {
                return;
            }
            let g = glyph_5x7(ch);
            for row in 0..8usize {
                let py = y + row as u16;
                if py < self.y_start || py >= self.y_end {
                    continue;
                }
                let dst_row = usize::from(py - self.y_start) * usize::from(WIDTH);
                for col in 0..6usize {
                    let on = row < 7 && g.get(col).is_some_and(|&bits| (bits & (1 << row)) != 0);
                    if let Some(px) = self.pixels.get_mut(dst_row + usize::from(x) + col) {
                        *px = if on { fg } else { bg };
                    }
                }
            }
        }

        fn draw_char_2x(&mut self, x: u16, y: u16, ch: u8, fg: u16, bg: u16) {
            if x + 12 > WIDTH || y + 16 > HEIGHT {
                return;
            }
            if y + 16 <= self.y_start || y >= self.y_end {
                return;
            }
            let g = glyph_5x7(ch);
            for row in 0..8usize {
                for col in 0..6usize {
                    let on = row < 7 && g.get(col).is_some_and(|&bits| (bits & (1 << row)) != 0);
                    let color = if on { fg } else { bg };
                    for dy in 0..2usize {
                        let py = y + (row * 2 + dy) as u16;
                        if py < self.y_start || py >= self.y_end {
                            continue;
                        }
                        let dst_row = usize::from(py - self.y_start) * usize::from(WIDTH);
                        for dx in 0..2usize {
                            let px = usize::from(x) + col * 2 + dx;
                            if let Some(cell) = self.pixels.get_mut(dst_row + px) {
                                *cell = color;
                            }
                        }
                    }
                }
            }
        }
    }

    fn draw_text_1x<C: TftCanvas>(
        c: &mut C,
        x0: u16,
        y: u16,
        text: &str,
        max_chars: usize,
        fg: u16,
        bg: u16,
    ) {
        let bytes = text.as_bytes();
        for i in 0..max_chars {
            let ch = bytes.get(i).copied().unwrap_or(b' ');
            c.draw_char_1x(x0 + (i as u16) * 6, y, ch, fg, bg);
        }
    }

    fn draw_text_2x<C: TftCanvas>(
        c: &mut C,
        x0: u16,
        y: u16,
        text: &str,
        max_chars: usize,
        fg: u16,
        bg: u16,
    ) {
        let bytes = text.as_bytes();
        for i in 0..max_chars {
            let ch = bytes.get(i).copied().unwrap_or(b' ');
            c.draw_char_2x(x0 + (i as u16) * 12, y, ch, fg, bg);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_card<C: TftCanvas>(
        c: &mut C,
        x: u16,
        y: u16,
        w: u16,
        h: u16,
        accent: u16,
        fill: u16,
        border: u16,
        full_chrome: bool,
    ) {
        if full_chrome {
            c.fill_rect(x, y, w, h, border);
            if w > 2 && h > 2 {
                c.fill_rect(x + 1, y + 1, w - 2, h - 2, fill);
                c.fill_rect(x + 1, y + 1, 3, h - 2, accent);
            }
        } else if w > 4 && h > 2 {
            // In-place update: refresh only the 3px left accent stripe without wiping text grey!
            c.fill_rect(x + 1, y + 1, 3, h - 2, accent);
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

    fn draw_text_scaled<C: TftCanvas>(
        c: &mut C,
        x0: u16,
        y0: u16,
        text: &str,
        scale: u8,
        fg: u16,
        bg: u16,
    ) {
        if scale <= 1 {
            draw_text_1x(c, x0, y0, text, text.len(), fg, bg);
            return;
        }
        if scale == 2 {
            draw_text_2x(c, x0, y0, text, text.len(), fg, bg);
            return;
        }
        let s = u16::from(scale);
        for (idx, &ch) in text.as_bytes().iter().enumerate() {
            let cx = x0.saturating_add((idx as u16).saturating_mul(6 * s));
            if cx.saturating_add(6 * s) > WIDTH {
                break;
            }
            let g = glyph_5x7(ch);
            for (col, &bits) in g.iter().enumerate() {
                for row in 0..7u16 {
                    if (bits & (1 << row)) != 0 {
                        c.fill_rect(cx + (col as u16) * s, y0 + row * s, s, s, fg);
                    }
                }
            }
        }
    }

    fn render_modal_screen<C: TftCanvas>(
        c: &mut C,
        s: &DisplayState,
        plan: &ui_modal::ModalRenderPlan,
    ) {
        let p = palette_for(s.theme);
        let geom = ui_modal::DisplayFamily::TftTDeck320x240.geometry();
        const HDR_WHITE: u16 = rgb565(255, 255, 255);
        let (accent, hdr_fg) = match plan.severity {
            ui_modal::ModalSeverity::Danger => (p.red, HDR_WHITE),
            ui_modal::ModalSeverity::Caution => (p.amber, DARK_PAL.pill_fg),
            ui_modal::ModalSeverity::Info => (p.cyan, DARK_PAL.pill_fg),
        };

        // Full-screen opaque modal background (ignores dashboard chrome, tabs, headline, last_msg).
        c.fill_rect(0, 0, WIDTH, HEIGHT, p.bg);
        // Severity frame border (double border on Danger).
        c.fill_rect(0, 0, WIDTH, 3, accent);
        c.fill_rect(0, HEIGHT - 3, WIDTH, 3, accent);
        c.fill_rect(0, 0, 3, HEIGHT, accent);
        c.fill_rect(WIDTH - 3, 0, 3, HEIGHT, accent);
        if plan.severity == ui_modal::ModalSeverity::Danger {
            c.fill_rect(5, 36, WIDTH - 10, 2, accent);
            c.fill_rect(5, HEIGHT - 7, WIDTH - 10, 2, accent);
            c.fill_rect(5, 36, 2, HEIGHT - 43, accent);
            c.fill_rect(WIDTH - 7, 36, 2, HEIGHT - 43, accent);
        }

        // Top severity banner (`y = 0..34`)
        c.fill_rect(0, 0, WIDTH, 34, accent);
        let hdr_x = WIDTH.saturating_sub(plan.header.pixel_width(geom)) / 2;
        draw_text_scaled(
            c,
            hdr_x,
            9,
            plan.header.as_str(),
            plan.header.scale,
            hdr_fg,
            accent,
        );

        // Primary focus text (4x SAS `002 594` or 2x confirm key/detail)
        let pri_w = plan.primary.pixel_width(geom);
        let pri_x = WIDTH.saturating_sub(pri_w) / 2;
        let pri_y = if plan.primary.scale >= 4 { 56 } else { 72 };
        let pri_fg = if plan.severity == ui_modal::ModalSeverity::Danger {
            p.red
        } else {
            p.text
        };
        draw_text_scaled(
            c,
            pri_x,
            pri_y,
            plan.primary.as_str(),
            plan.primary.scale,
            pri_fg,
            p.bg,
        );

        // Secondary text (2x full 64-bit grouped KEY or `WINDOW <90s`)
        if !plan.secondary.is_empty() {
            let sec_w = plan.secondary.pixel_width(geom);
            let sec_x = WIDTH.saturating_sub(sec_w) / 2;
            let sec_fg = match plan.severity {
                ui_modal::ModalSeverity::Danger => p.amber,
                ui_modal::ModalSeverity::Caution => p.amber,
                ui_modal::ModalSeverity::Info => p.cyan,
            };
            draw_text_scaled(
                c,
                sec_x,
                118,
                plan.secondary.as_str(),
                plan.secondary.scale,
                sec_fg,
                p.bg,
            );
        }

        // Bottom control hint bar (`y = 182..218`) + downward trackball pointer (`BottomTrackball`)
        c.fill_rect(8, 182, WIDTH - 16, 2, accent);
        c.fill_rect(8, 184, WIDTH - 16, 34, p.card);
        let ftr_w = plan.footer.pixel_width(geom);
        let ftr_x = WIDTH.saturating_sub(ftr_w) / 2;
        draw_text_scaled(
            c,
            ftr_x,
            194,
            plan.footer.as_str(),
            plan.footer.scale,
            p.text,
            p.card,
        );

        if plan.control_pointer == ui_modal::ControlPointer::BottomTrackball {
            // Downward chevron pointing toward the center trackball below the screen.
            for row in 0..7u16 {
                let half = 7 - row;
                c.fill_rect(WIDTH / 2 - half, 222 + row, half * 2, 1, accent);
            }
        }
    }

    fn render_dashboard<C: TftCanvas>(c: &mut C, s: &DisplayState, full_chrome: bool) {
        if let Some(plan) = ui_modal::ModalRenderPlan::for_family(
            &s.modal,
            ui_modal::DisplayFamily::TftTDeck320x240,
        ) {
            render_modal_screen(c, s, &plan);
            return;
        }
        let p = palette_for(s.theme);
        const HDR_WHITE: u16 = rgb565(255, 255, 255);

        if full_chrome {
            c.fill_rect(0, 0, WIDTH, HEIGHT, p.bg);

            // Top Header Bar (`y=0..24`)
            c.fill_rect(0, 0, WIDTH, 23, p.header);
            c.fill_rect(0, 23, WIDTH, 2, p.cyan);
            let mut pair_hdr = LineBuf::<20>::new();
            let hdr_title = if s.pending_pairing {
                let _ = write!(pair_hdr, "PAIR {:06} HOLD", s.pair_sas.unwrap_or(0));
                pair_hdr.as_str()
            } else if let Some(fault) = s.fault_reason {
                fault
            } else {
                match s.ui_page {
                    1 => "KESTREL // CHAT",
                    2 => "KESTREL // PEERS",
                    3 => "KESTREL // BRIDGE",
                    4 => "KESTREL // RADIO",
                    _ => "KESTREL // T-DECK",
                }
            };
            draw_text_1x(c, 8, 8, hdr_title, 18, HDR_WHITE, p.header);
            if s.region_code == "RX-ONLY" && s.fault_reason.is_none() {
                c.fill_rect(152, 5, 62, 14, DARK_PAL.amber);
                draw_text_1x(c, 160, 8, "RX-ONLY", 7, DARK_PAL.pill_fg, DARK_PAL.amber);
            } else if s.dev_mode {
                c.fill_rect(152, 5, 62, 14, DARK_PAL.amber);
                draw_text_1x(c, 157, 8, "DEV MODE", 8, DARK_PAL.pill_fg, DARK_PAL.amber);
            }
        }
        if let Some((hh, mm)) = s.geotz.local_hhmm {
            let mut clk = LineBuf::<6>::new();
            let _ = write!(clk, "{:02}:{:02}", hh, mm);
            draw_text_1x(c, 224, 8, clk.as_str(), 5, DARK_PAL.cyan, p.header);
        }
        let ble_bg = if s.ble_connected {
            DARK_PAL.green
        } else {
            rgb565(46, 66, 86)
        };
        if full_chrome {
            c.fill_rect(264, 5, 50, 14, ble_bg);
        }
        draw_text_1x(
            c,
            271,
            8,
            if s.ble_connected { "BLE:UP" } else { "BLE:--" },
            6,
            if s.ble_connected {
                DARK_PAL.pill_fg
            } else {
                HDR_WHITE
            },
            ble_bg,
        );

        // 5-Tab Navigation Strip (`y=26..40`) — only drawn on full chrome / page switch
        if full_chrome {
            const TABS: [&str; 5] = ["DASH", "CHAT", "PEER", "GW", "RF"];
            for (idx, lbl) in TABS.iter().enumerate() {
                let x0 = 6 + (idx as u16) * 62;
                let active = usize::from(s.ui_page) == idx;
                let fill = if active { p.cyan } else { p.card };
                let fg = if active { p.pill_fg } else { p.muted };
                c.fill_rect(x0, 26, 59, 14, if active { p.cyan } else { p.border });
                c.fill_rect(x0 + 1, 27, 57, 12, fill);
                let tx = x0 + (59u16.saturating_sub((lbl.len() as u16) * 6)) / 2;
                draw_text_1x(c, tx, 29, lbl, lbl.len(), fg, fill);
            }
        }

        match s.ui_page {
            1 => {
                // PAGE 1: Unified Multi-Mesh Chat Feed with Provenance Filter
                draw_card(
                    c,
                    6,
                    43,
                    WIDTH - 12,
                    164,
                    p.cyan,
                    p.card,
                    p.border,
                    full_chrome,
                );
                let mut flt_hdr = LineBuf::<48>::new();
                let _ = write!(
                    flt_hdr,
                    "FILTER:[{}]  MSGS:{}  (UP/DN=FILTER)",
                    s.chat_filter.label(),
                    s.chat_count
                );
                draw_text_1x(c, 13, 47, flt_hdr.as_str(), 48, p.cyan, p.card);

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
                    draw_text_2x(c, 14, 92, "NO MESSAGES YET", 24, p.muted, p.card);
                    draw_text_1x(
                        c,
                        14,
                        120,
                        "TYPE BELOW + ENTER OR CHANGE FILTER",
                        44,
                        p.text,
                        p.card,
                    );
                } else {
                    for slot in 0..mcount {
                        let Some(&idx) = matched.get(mcount - 1 - slot) else {
                            continue;
                        };
                        let Some(entry) = s.chat_log.get(idx) else {
                            continue;
                        };
                        let y0 = 60 + (slot as u16) * 36;
                        let col = origin_color(entry.src_net_family, entry.trust_tier, &p);
                        let tm = match entry.trust_tier {
                            0 => '*',
                            1 => '+',
                            2 => '~',
                            _ => '!',
                        };
                        let src_s = core::str::from_utf8(&entry.src_short).unwrap_or("????");
                        let ack_s = match entry.ack_state {
                            2 => " ACK+",
                            1 => " SENT",
                            _ => "",
                        };
                        let mut meta = LineBuf::<48>::new();
                        if let Some((hh, mm)) = entry.local_hhmm {
                            let _ = write!(
                                meta,
                                "[{}{}] {} {} {}H{} {:02}:{:02}",
                                entry.net_tag_str(),
                                tm,
                                if entry.via_ble { "BLE" } else { "RF" },
                                src_s,
                                entry.hops,
                                ack_s,
                                hh,
                                mm
                            );
                        } else {
                            let _ = write!(
                                meta,
                                "[{}{}] {} {} {}H {}dB{}",
                                entry.net_tag_str(),
                                tm,
                                if entry.via_ble { "BLE" } else { "RF" },
                                src_s,
                                entry.hops,
                                entry.rssi,
                                ack_s
                            );
                        }
                        draw_text_1x(c, 13, y0, meta.as_str(), 48, col, p.card);
                        let txt_s =
                            core::str::from_utf8(entry.text.get(..entry.text_len).unwrap_or(&[]))
                                .unwrap_or("");
                        draw_text_2x(
                            c,
                            13,
                            y0 + 11,
                            txt_s.get(..txt_s.len().min(24)).unwrap_or(""),
                            24,
                            p.text,
                            p.card,
                        );
                    }
                }
            }
            2 => {
                // PAGE 2: Verified KeyStore Peer Roster & Piconet Links
                draw_card(
                    c,
                    6,
                    43,
                    WIDTH - 12,
                    164,
                    p.amber,
                    p.card,
                    p.border,
                    full_chrome,
                );
                let mut sum = LineBuf::<24>::new();
                let sum_col = if s.selected_peer.is_some() {
                    let s4 = core::str::from_utf8(&s.selected_peer_hex[..4]).unwrap_or("????");
                    if let Some(sas) = s.selected_peer_sas {
                        let _ = write!(sum, "TGT:{} SAS:{:06}", s4, sas);
                        p.green
                    } else {
                        let _ = write!(sum, "TGT:{} [CLK=PAIR]", s4);
                        p.amber
                    }
                } else {
                    let _ = write!(sum, "PEERS:{} RTS:{} TGT:GRP", s.peer_count, s.route_count);
                    p.amber
                };
                draw_text_2x(c, 14, 49, sum.as_str(), 24, sum_col, p.card);
                if s.peer_count == 0 {
                    draw_text_2x(c, 14, 100, "WAITING FOR BEACONS...", 24, p.muted, p.card);
                } else {
                    for (i, peer) in s.peer_list.iter().enumerate().take(s.peer_count.min(4)) {
                        let y0 = 72 + (i as u16) * 32;
                        let is_sel = s.selected_peer == Some(peer.node_id);
                        let id_s = core::str::from_utf8(&peer.id_hex).unwrap_or("?");
                        let id8 = id_s.get(..8).unwrap_or("?");
                        let tr = if peer.via_ble { "B" } else { "R" };
                        let mut row = LineBuf::<24>::new();
                        let pfx = if is_sel { ">" } else { " " };
                        if let Some(sas) = peer.dm_sas {
                            if peer.pinned {
                                let _ = write!(row, "{}{} {} {:06}P", pfx, tr, id8, sas);
                            } else {
                                let _ = write!(row, "{}{} {} {:06}", pfx, tr, id8, sas);
                            }
                        } else if peer.pinned {
                            let _ = write!(row, "{}{} {} [PIN]", pfx, tr, id8);
                        } else if peer.next_hop != 0 {
                            let _ = write!(row, "{}{} {} {:04X}", pfx, tr, id8, peer.next_hop);
                        } else {
                            let _ = write!(row, "{}{} {} E:{}", pfx, tr, id8, peer.epoch);
                        }
                        let row_col = if is_sel {
                            if peer.dm_ready {
                                p.green
                            } else {
                                p.amber
                            }
                        } else if peer.via_ble {
                            p.cyan
                        } else if peer.pinned {
                            p.amber
                        } else if peer.dm_ready {
                            p.green
                        } else {
                            p.text
                        };
                        draw_text_2x(c, 14, y0, row.as_str(), 24, row_col, p.card);
                    }
                }
            }
            3 => {
                // PAGE 3: Gateways & Selective Cross-Mesh Bridge Policy
                let m_col = if s.gw_bridge_master { p.green } else { p.amber };
                draw_card(
                    c,
                    6,
                    43,
                    WIDTH - 12,
                    38,
                    m_col,
                    p.card,
                    p.border,
                    full_chrome,
                );
                let mut m1 = LineBuf::<24>::new();
                let _ = write!(
                    m1,
                    "BRIDGE: {}",
                    if s.gw_bridge_master {
                        "ON"
                    } else {
                        "FAIL-CLOSED"
                    }
                );
                draw_text_2x(c, 14, 48, m1.as_str(), 24, m_col, p.card);
                draw_text_1x(
                    c,
                    14,
                    68,
                    "CLICK OR UP/DN TO TOGGLE MASTER",
                    44,
                    p.muted,
                    p.card,
                );

                draw_card(
                    c,
                    6,
                    85,
                    WIDTH - 12,
                    32,
                    p.cyan,
                    p.card,
                    p.border,
                    full_chrome,
                );
                let mut st = LineBuf::<48>::new();
                let _ = write!(
                    st,
                    "ALLOW:{} DROP:{} RULES:{} OPAQUE:{} BLE:{}/{}",
                    s.gw_allow_count,
                    s.gw_drop_count,
                    s.gw_rule_count,
                    if s.opaque_bridge_enabled { "ON" } else { "OFF" },
                    s.ble_tx_count,
                    s.ble_rx_count
                );
                draw_text_1x(c, 14, 97, st.as_str(), 48, p.text, p.card);

                draw_card(
                    c,
                    6,
                    121,
                    WIDTH - 12,
                    86,
                    p.violet,
                    p.card,
                    p.border,
                    full_chrome,
                );
                draw_text_1x(
                    c,
                    14,
                    127,
                    "INSTALLED BRIDGE POLICY RULES:",
                    44,
                    p.violet,
                    p.card,
                );
                if s.gw_rule_count == 0 {
                    draw_text_1x(
                        c,
                        14,
                        150,
                        "NONE (FAIL-CLOSED DEFAULT)",
                        44,
                        p.muted,
                        p.card,
                    );
                    draw_text_1x(
                        c,
                        14,
                        166,
                        "ADD VIA KESTREL CONSOLE OR CLI",
                        44,
                        p.text,
                        p.card,
                    );
                } else {
                    for (i, r) in s
                        .gw_rules
                        .iter()
                        .enumerate()
                        .take(usize::from(s.gw_rule_count).min(4))
                    {
                        let st_s = core::str::from_utf8(
                            r.src_tag.get(..usize::from(r.src_tag_len)).unwrap_or(&[]),
                        )
                        .unwrap_or("*");
                        let dt_s = core::str::from_utf8(
                            r.dst_tag.get(..usize::from(r.dst_tag_len)).unwrap_or(&[]),
                        )
                        .unwrap_or("*");
                        let mut rl = LineBuf::<48>::new();
                        let _ = write!(
                            rl,
                            "#{} {}({})->{}({}) T<={} {}/M",
                            r.rule_id,
                            fam_short(r.src_fam),
                            st_s,
                            fam_short(r.dst_fam),
                            dt_s,
                            r.max_trust_tier,
                            r.max_msgs_per_min
                        );
                        draw_text_1x(
                            c,
                            14,
                            143 + (i as u16) * 15,
                            rl.as_str(),
                            48,
                            origin_color(r.src_fam, r.max_trust_tier, &p),
                            p.card,
                        );
                    }
                }
            }
            4 => {
                // PAGE 4: Radio PHY, SX1262 RX Watchdog, Geo-TZ & Theme
                let wd_ok = s.watchdog.restarts_floor == 0 && s.watchdog.restarts_preamble == 0;
                draw_card(
                    c,
                    6,
                    43,
                    WIDTH - 12,
                    78,
                    if wd_ok { p.green } else { p.amber },
                    p.card,
                    p.border,
                    full_chrome,
                );
                let mut r1 = LineBuf::<24>::new();
                if s.pa_gain_tenths_db > 0 {
                    let out = s.tx_output_tenths_dbm;
                    let sign = if out < 0 { "-" } else { "" };
                    let abs = out.unsigned_abs();
                    let _ = write!(
                        r1,
                        "SF{} {}{}.{}dBm(D{})",
                        s.sf,
                        sign,
                        abs / 10,
                        abs % 10,
                        s.tx_power_dbm
                    );
                } else {
                    let _ = write!(
                        r1,
                        "{}.{:03}M SF{} {}dBm",
                        s.freq_hz / 1_000_000,
                        (s.freq_hz % 1_000_000) / 1_000,
                        s.sf,
                        s.tx_power_dbm
                    );
                }
                draw_text_2x(c, 14, 48, r1.as_str(), 24, p.cyan, p.card);
                let mut r2 = LineBuf::<48>::new();
                let inst = s.watchdog.inst_rssi_half_db.unwrap_or(0);
                let base = s.watchdog.baseline_half_db.unwrap_or(0);
                let _ = write!(
                    r2,
                    "WD INST:{}.{} BASE:{}.{}dBm  GAIN:+3dB",
                    inst / 2,
                    (inst % 2).abs() * 5,
                    base / 2,
                    (base % 2).abs() * 5
                );
                draw_text_1x(c, 14, 72, r2.as_str(), 48, p.green, p.card);
                let mut r3 = LineBuf::<48>::new();
                let _ = write!(
                    r3,
                    "RST FLOOR:{} PRE:{} DEAF:{}MS CRC:{}",
                    s.watchdog.restarts_floor,
                    s.watchdog.restarts_preamble,
                    s.watchdog.deaf_ms,
                    s.crc_errors
                );
                draw_text_1x(c, 14, 92, r3.as_str(), 48, p.text, p.card);

                draw_card(
                    c,
                    6,
                    125,
                    WIDTH - 12,
                    82,
                    p.violet,
                    p.card,
                    p.border,
                    full_chrome,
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
                    let _ = write!(g1, "GEOTZ UTC{}", off_s);
                }
                draw_text_2x(c, 14, 132, g1.as_str(), 24, p.violet, p.card);
                let mut g2 = LineBuf::<48>::new();
                if s.geotz.has_coords {
                    let _ = write!(
                        g2,
                        "POS: {}.{:02}, {}.{:02}  KENC:{}",
                        s.geotz.lat_e5 / 100_000,
                        (s.geotz.lat_e5.abs() % 100_000) / 1000,
                        s.geotz.lon_e5 / 100_000,
                        (s.geotz.lon_e5.abs() % 100_000) / 1000,
                        if s.persisted { "OK" } else { "RAM" }
                    );
                } else {
                    let _ = write!(
                        g2,
                        "POS: SYNC VIA GPS/SPA  KENC:{}",
                        if s.persisted { "OK" } else { "RAM" }
                    );
                }
                draw_text_1x(c, 14, 158, g2.as_str(), 48, p.text, p.card);
                let is_locked = s.companion_badge == "LOCKED";
                let mut g3 = LineBuf::<24>::new();
                let _ = write!(g3, "THEME:[{}] (UP/DN)", s.theme.label());
                draw_text_1x(c, 14, 174, g3.as_str(), 24, p.cyan, p.card);
                draw_text_1x(
                    c,
                    170,
                    174,
                    if is_locked {
                        "PORT:LOCKED [HOLD2S]"
                    } else {
                        "PORT:OPEN   [HOLD2S]"
                    },
                    22,
                    if is_locked { p.red } else { p.green },
                    p.card,
                );
                let cfp = core::str::from_utf8(&s.companion_fp_hex).unwrap_or("?");
                let mut g4 = LineBuf::<24>::new();
                let _ = write!(g4, "KEY:{}", cfp);
                draw_text_1x(c, 14, 190, g4.as_str(), 24, p.muted, p.card);
                draw_text_1x(
                    c,
                    170,
                    190,
                    if is_locked {
                        "LOCAL UI UNLOCK OK"
                    } else {
                        "LOCK TO BLOCK ENROLL"
                    },
                    22,
                    p.muted,
                    p.card,
                );
            }
            _ => {
                // PAGE 0: Primary Telemetry Dashboard
                let rx_only = s.region_code == "RX-ONLY";
                let status_col = if !s.radio_ok {
                    p.red
                } else if rx_only {
                    p.amber
                } else {
                    p.green
                };
                draw_card(
                    c,
                    6,
                    43,
                    WIDTH - 12,
                    58,
                    status_col,
                    p.card,
                    p.border,
                    full_chrome,
                );
                let mut l1 = LineBuf::<25>::new();
                let _ = write!(
                    l1,
                    "{} EP:{} {}",
                    s.role,
                    s.epoch,
                    if !s.radio_ok {
                        "FAULT"
                    } else if rx_only {
                        "RX-ONLY"
                    } else {
                        s.region_code
                    }
                );
                draw_text_2x(c, 14, 47, l1.as_str(), 24, status_col, p.card);

                let nid = core::str::from_utf8(&s.node_id_hex).unwrap_or("?");
                let mut l2 = LineBuf::<25>::new();
                let _ = write!(l2, "ID:{}", nid);
                draw_text_2x(c, 14, 66, l2.as_str(), 24, p.text, p.card);

                let off_b = format_utc_offset(s.geotz.offset_min);
                let off_s = core::str::from_utf8(&off_b).unwrap_or("+00:00");
                let mut l3 = LineBuf::<48>::new();
                let _ = write!(
                    l3,
                    "{}.{:03}M SF{} BW{} P:{} TZ:{} GW:{}",
                    s.freq_hz / 1_000_000,
                    (s.freq_hz % 1_000_000) / 1_000,
                    s.sf,
                    s.bw_khz,
                    s.peer_count,
                    off_s,
                    if s.gw_bridge_master { "ON" } else { "OFF" }
                );
                draw_text_1x(c, 14, 87, l3.as_str(), 48, p.cyan, p.card);

                draw_card(
                    c,
                    6,
                    105,
                    WIDTH - 12,
                    46,
                    if s.last_sas.is_some() {
                        p.amber
                    } else {
                        p.cyan
                    },
                    p.card,
                    p.border,
                    full_chrome,
                );
                let mut l4 = LineBuf::<25>::new();
                let _ = write!(
                    l4,
                    "TX:{:<3} RX:{:<3} RLY:{:<3}",
                    s.tx_count, s.rx_count, s.relay_count
                );
                draw_text_2x(c, 14, 110, l4.as_str(), 24, p.cyan, p.card);

                let mut l5 = LineBuf::<25>::new();
                if s.pending_pairing {
                    let _ = write!(l5, "PAIR SAS:{:06} HOLD", s.pair_sas.unwrap_or(0));
                    draw_text_2x(c, 14, 130, l5.as_str(), 24, p.amber, p.card);
                } else if s.fault_reason.is_some() {
                    let _ = write!(l5, "HOLD CLK 5S TO WIPE");
                    draw_text_2x(c, 14, 130, l5.as_str(), 24, p.red, p.card);
                } else if let Some(sas) = s.last_sas {
                    let _ = write!(l5, "SAS:{:06}  {}dBm", sas, s.last_rssi);
                    draw_text_2x(c, 14, 130, l5.as_str(), 24, p.amber, p.card);
                } else {
                    let _ = write!(
                        l5,
                        "RSSI:{}dBm SNR:{}.{}dB",
                        s.last_rssi,
                        s.last_snr_tenths / 10,
                        (s.last_snr_tenths % 10).abs()
                    );
                    draw_text_2x(c, 14, 130, l5.as_str(), 24, p.text, p.card);
                }

                draw_card(
                    c,
                    6,
                    155,
                    WIDTH - 12,
                    52,
                    p.green,
                    p.card,
                    p.border,
                    full_chrome,
                );
                if s.tentative_pin {
                    draw_text_2x(c, 14, 161, "PINNING...", 24, p.amber, p.card);
                    draw_text_2x(c, 14, 183, "", 24, p.text, p.card);
                } else {
                    let hl = core::str::from_utf8(s.headline.get(..s.headline_len).unwrap_or(&[]))
                        .unwrap_or("");
                    draw_text_2x(c, 14, 161, hl, 24, p.green, p.card);

                    let msg = core::str::from_utf8(s.last_msg.get(..s.last_msg_len).unwrap_or(&[]))
                        .unwrap_or("");
                    let line_a = msg.get(..msg.len().min(24)).unwrap_or("");
                    draw_text_2x(c, 14, 183, line_a, 24, p.text, p.card);
                }
            }
        }

        // Bottom T-Deck Keyboard Compose Bar (always active on every page!)
        render_compose_bar(c, s, full_chrome);
    }

    fn format_compose_bar(s: &DisplayState, p: Palette) -> (LineBuf<25>, u16) {
        let mut comp = LineBuf::<25>::new();
        let fg = if s.compose_len > 0 {
            let typed =
                core::str::from_utf8(s.compose.get(..s.compose_len).unwrap_or(&[])).unwrap_or("");
            // Leave columns 20..24 clear for the tappable green `SEND` pill!
            if s.selected_peer.is_some() {
                let start = typed.len().saturating_sub(13);
                let _ = write!(comp, ">DM:{}_", typed.get(start..).unwrap_or(""));
            } else {
                let start = typed.len().saturating_sub(12);
                let _ = write!(comp, ">GRP:{}_", typed.get(start..).unwrap_or(""));
            }
            p.amber
        } else if s.selected_peer.is_some() {
            let s4 = core::str::from_utf8(&s.selected_peer_hex[..4]).unwrap_or("????");
            if s.selected_peer_dm_ready {
                let _ = write!(comp, "> DM {}: TYPE + ENT", s4);
                p.green
            } else {
                let _ = write!(comp, "> DM {} [ENT=PAIR]", s4);
                p.amber
            }
        } else {
            let _ = write!(comp, "> GRP: TYPE MSG + ENT");
            p.muted
        };
        (comp, fg)
    }

    fn only_compose_changed(a: &DisplayState, b: &DisplayState) -> bool {
        if a.modal != b.modal
            || a.modal.is_modal()
            || b.modal.is_modal()
            || a.tentative_pin != b.tentative_pin
            || a.theme != b.theme
            || a.ui_page != b.ui_page
            || a.selected_peer != b.selected_peer
            || a.selected_peer_dm_ready != b.selected_peer_dm_ready
            || a.selected_peer_sas != b.selected_peer_sas
            || a.ble_connected != b.ble_connected
            || a.region_code != b.region_code
            || a.pending_pairing != b.pending_pairing
            || a.pair_sas != b.pair_sas
            || a.fault_reason != b.fault_reason
            || a.geotz.local_hhmm != b.geotz.local_hhmm
        {
            return false;
        }
        match a.ui_page {
            1 => {
                // CHAT page: only redraw body when filter or visible chat messages actually changed!
                if a.chat_filter != b.chat_filter || a.chat_count != b.chat_count {
                    return false;
                }
                for (ea, eb) in a
                    .chat_log
                    .iter()
                    .zip(b.chat_log.iter())
                    .take(a.chat_count.min(6))
                {
                    if ea.text_len != eb.text_len
                        || ea.ack_state != eb.ack_state
                        || ea.src_short != eb.src_short
                        || ea.text.get(..ea.text_len) != eb.text.get(..eb.text_len)
                    {
                        return false;
                    }
                }
                true
            }
            2 => a.peer_count == b.peer_count && a.route_count == b.route_count,
            3 => {
                a.gw_bridge_master == b.gw_bridge_master
                    && a.opaque_bridge_enabled == b.opaque_bridge_enabled
                    && a.gw_rule_count == b.gw_rule_count
                    && a.gw_allow_count == b.gw_allow_count
                    && a.gw_drop_count == b.gw_drop_count
                    && a.ble_rx_count == b.ble_rx_count
                    && a.ble_tx_count == b.ble_tx_count
            }
            4 => {
                a.watchdog.restarts_floor == b.watchdog.restarts_floor
                    && a.watchdog.restarts_preamble == b.watchdog.restarts_preamble
                    && a.crc_errors == b.crc_errors
                    && a.geotz.offset_min == b.geotz.offset_min
                    && a.geotz.has_coords == b.geotz.has_coords
            }
            _ => {
                // DASH page: ignore live background watchdog RSSI fluctuations (not shown on DASH!)
                a.role == b.role
                    && a.epoch == b.epoch
                    && a.radio_ok == b.radio_ok
                    && a.tx_count == b.tx_count
                    && a.rx_count == b.rx_count
                    && a.relay_count == b.relay_count
                    && a.last_rssi == b.last_rssi
                    && a.last_snr_tenths == b.last_snr_tenths
                    && a.last_sas == b.last_sas
                    && a.peer_count == b.peer_count
                    && a.gw_bridge_master == b.gw_bridge_master
                    && a.geotz.offset_min == b.geotz.offset_min
                    && a.headline_len == b.headline_len
                    && a.headline.get(..a.headline_len) == b.headline.get(..b.headline_len)
                    && a.last_msg_len == b.last_msg_len
                    && a.last_msg.get(..a.last_msg_len) == b.last_msg.get(..b.last_msg_len)
            }
        }
    }

    fn needs_full_chrome(prev: &DisplayState, next: &DisplayState) -> bool {
        prev.modal != next.modal
            || prev.tentative_pin != next.tentative_pin
            || prev.ui_page != next.ui_page
            || prev.theme != next.theme
            || prev.ble_connected != next.ble_connected
            || prev.region_code != next.region_code
            || prev.pending_pairing != next.pending_pairing
            || prev.pair_sas != next.pair_sas
            || prev.fault_reason != next.fault_reason
            || (next.ui_page == 1
                && (prev.chat_filter != next.chat_filter
                    || (prev.chat_count == 0) != (next.chat_count == 0)))
            || (next.ui_page == 2 && prev.peer_count != next.peer_count)
            || (next.ui_page == 3 && prev.gw_rule_count != next.gw_rule_count)
    }

    fn draw_compose_send_pill<C: TftCanvas>(c: &mut C, s: &DisplayState, p: Palette) {
        if s.compose_len > 0 {
            c.fill_rect(260, 214, 50, 19, p.green);
            draw_text_1x(c, 273, 220, "SEND", 4, p.pill_fg, p.green);
        }
    }

    fn render_compose_bar<C: TftCanvas>(c: &mut C, s: &DisplayState, full_chrome: bool) {
        let p = palette_for(s.theme);
        let bar_accent = if s.selected_peer_dm_ready {
            p.green
        } else if s.selected_peer.is_some() {
            p.amber
        } else {
            p.cyan
        };
        draw_card(
            c,
            6,
            211,
            WIDTH - 12,
            25,
            bar_accent,
            p.input,
            p.border,
            full_chrome,
        );
        let (comp, fg) = format_compose_bar(s, p);
        let text_cols = if s.compose_len > 0 { 20 } else { 24 };
        draw_text_2x(c, 14, 216, comp.as_str(), text_cols, fg, p.input);
        draw_compose_send_pill(c, s, p);
    }

    const TDECK_SPLASH_RLE4: &[u8] =
        include_bytes!("../../../assets/brand/splash/splash_k-wing_t-deck_320x240_rle4.bin");

    impl<'a, 'd> St7789Tft<'a, 'd> {
        pub fn init(
            spi: &'a RefCell<Spi<'d, Blocking>>,
            cs: Output<'d>,
            dc: Output<'d>,
            mut bl: Output<'d>,
            delay: &Delay,
        ) -> Self {
            bl.set_low();
            let mut tft = Self {
                spi,
                cs,
                dc,
                _bl: bl,
                last_state: None,
                shown_pair_sas: None,
                shown_confirm_seq: None,
            };
            tft.set_spi_fast(true);
            tft.write_cmd(0x01, &[]); // SWRESET
            delay.delay_millis(120);
            tft.write_cmd(0x11, &[]); // SLPOUT
            delay.delay_millis(120);
            tft.write_cmd(0x3A, &[0x55]); // 16-bit RGB565
            tft.write_cmd(0x36, &[0x60]); // Landscape 320x240 (MX | MV)
            tft.write_cmd(0x21, &[]); // INVON (IPS)
            tft.write_cmd(0x13, &[]); // NORON
            tft.fill_rect(0, 0, WIDTH, HEIGHT, DARK_PAL.bg);
            tft.write_cmd(0x29, &[]); // DISPON
            tft.set_spi_fast(false);
            delay.delay_millis(20);
            tft._bl.set_high(); // Backlight ON; engine decides boot splash vs fault screen!
            tft
        }

        #[inline(never)]
        fn draw_boot_splash(&mut self) {
            use kestrel_bench_app::splash::{
                blend_rgb565_lut, decode_rle4_runs, SPLASH_BG_DARK, SPLASH_FG_RUSSET,
            };
            const LUT: [u16; 16] = blend_rgb565_lut(SPLASH_BG_DARK, SPLASH_FG_RUSSET);
            self.set_window(0, 0, WIDTH - 1, HEIGHT - 1);
            let mut spi = self.spi.borrow_mut();
            self.dc.set_low();
            self.cs.set_low();
            let _ = spi.write(&[0x2C]); // RAMWR
            self.dc.set_high();
            let mut buf = [0u8; 512];
            let mut pos = 0usize;
            decode_rle4_runs(
                TDECK_SPLASH_RLE4,
                usize::from(WIDTH) * usize::from(HEIGHT),
                |alpha, mut run| {
                    let [hi, lo] = LUT
                        .get(usize::from(alpha & 0x0F))
                        .copied()
                        .unwrap_or(0)
                        .to_be_bytes();
                    while run > 0 {
                        let space = (buf.len() - pos) / 2;
                        let n = run.min(space);
                        for _ in 0..n {
                            if let Some(dst) = buf.get_mut(pos..pos + 2) {
                                dst.copy_from_slice(&[hi, lo]);
                                pos += 2;
                            }
                        }
                        run -= n;
                        if pos == buf.len() {
                            let _ = spi.write(&buf);
                            pos = 0;
                        }
                    }
                },
            );
            if let Some(tail) = buf.get(..pos) {
                if !tail.is_empty() {
                    let _ = spi.write(tail);
                }
            }
            self.cs.set_high();
        }

        fn set_spi_fast(&self, fast: bool) {
            let mhz = if fast { 40 } else { 8 };
            let cfg = SpiConfig::default()
                .with_frequency(Rate::from_mhz(mhz))
                .with_mode(SpiMode::_0);
            let _ = self.spi.borrow_mut().apply_config(&cfg);
        }

        fn write_cmd(&mut self, cmd: u8, data: &[u8]) {
            let mut spi = self.spi.borrow_mut();
            self.dc.set_low();
            self.cs.set_low();
            let _ = spi.write(&[cmd]);
            if !data.is_empty() {
                self.dc.set_high();
                let _ = spi.write(data);
            }
            self.cs.set_high();
        }

        fn set_window(&mut self, x0: u16, y0: u16, x1: u16, y1: u16) {
            let xa = x0.to_be_bytes();
            let xb = x1.to_be_bytes();
            let ya = y0.to_be_bytes();
            let yb = y1.to_be_bytes();
            self.write_cmd(0x2A, &[xa[0], xa[1], xb[0], xb[1]]);
            self.write_cmd(0x2B, &[ya[0], ya[1], yb[0], yb[1]]);
        }

        fn fill_rect(&mut self, x: u16, y: u16, w: u16, h: u16, color: u16) {
            if w == 0 || h == 0 || x >= WIDTH || y >= HEIGHT {
                return;
            }
            let x1 = (x + w - 1).min(WIDTH - 1);
            let y1 = (y + h - 1).min(HEIGHT - 1);
            self.set_window(x, y, x1, y1);
            let [hi, lo] = color.to_be_bytes();
            let mut chunk = [0u8; 1024];
            for px in chunk.chunks_exact_mut(2) {
                px.copy_from_slice(&[hi, lo]);
            }
            let mut pixels = usize::from(x1 - x + 1) * usize::from(y1 - y + 1);
            let mut spi = self.spi.borrow_mut();
            self.dc.set_low();
            self.cs.set_low();
            let _ = spi.write(&[0x2C]); // RAMWR
            self.dc.set_high();
            while pixels > 0 {
                let n = pixels.min(512);
                if let Some(slice) = chunk.get(..n * 2) {
                    let _ = spi.write(slice);
                }
                pixels -= n;
            }
            self.cs.set_high();
        }

        fn draw_char_1x(&mut self, x: u16, y: u16, ch: u8, fg: u16, bg: u16) {
            if x + 6 > WIDTH || y + 8 > HEIGHT {
                return;
            }
            let g = glyph_5x7(ch);
            self.set_window(x, y, x + 5, y + 7);
            let [fg_hi, fg_lo] = fg.to_be_bytes();
            let [bg_hi, bg_lo] = bg.to_be_bytes();
            let mut buf = [0u8; 96];
            for row in 0..8usize {
                for col in 0..6usize {
                    let on = row < 7 && g.get(col).is_some_and(|&bits| (bits & (1 << row)) != 0);
                    let (hi, lo) = if on { (fg_hi, fg_lo) } else { (bg_hi, bg_lo) };
                    let idx = (row * 6 + col) * 2;
                    if let Some(dst) = buf.get_mut(idx..idx + 2) {
                        dst.copy_from_slice(&[hi, lo]);
                    }
                }
            }
            let mut spi = self.spi.borrow_mut();
            self.dc.set_low();
            self.cs.set_low();
            let _ = spi.write(&[0x2C]);
            self.dc.set_high();
            let _ = spi.write(&buf);
            self.cs.set_high();
        }

        fn draw_char_2x(&mut self, x: u16, y: u16, ch: u8, fg: u16, bg: u16) {
            if x + 12 > WIDTH || y + 16 > HEIGHT {
                return;
            }
            let g = glyph_5x7(ch);
            self.set_window(x, y, x + 11, y + 15);
            let [fg_hi, fg_lo] = fg.to_be_bytes();
            let [bg_hi, bg_lo] = bg.to_be_bytes();
            // 12x16 pixels * 2 bytes = 384 bytes per glyph (fast single SPI burst!)
            let mut buf = [0u8; 384];
            for row in 0..8usize {
                for col in 0..6usize {
                    let on = row < 7 && g.get(col).is_some_and(|&bits| (bits & (1 << row)) != 0);
                    let (hi, lo) = if on { (fg_hi, fg_lo) } else { (bg_hi, bg_lo) };
                    for dy in 0..2usize {
                        for dx in 0..2usize {
                            let idx = ((row * 2 + dy) * 12 + (col * 2 + dx)) * 2;
                            if let Some(dst) = buf.get_mut(idx..idx + 2) {
                                dst.copy_from_slice(&[hi, lo]);
                            }
                        }
                    }
                }
            }
            let mut spi = self.spi.borrow_mut();
            self.dc.set_low();
            self.cs.set_low();
            let _ = spi.write(&[0x2C]);
            self.dc.set_high();
            let _ = spi.write(&buf);
            self.cs.set_high();
        }
    }

    impl TftCanvas for St7789Tft<'_, '_> {
        fn fill_rect(&mut self, x: u16, y: u16, w: u16, h: u16, color: u16) {
            St7789Tft::fill_rect(self, x, y, w, h, color);
        }

        fn draw_char_1x(&mut self, x: u16, y: u16, ch: u8, fg: u16, bg: u16) {
            St7789Tft::draw_char_1x(self, x, y, ch, fg, bg);
        }

        fn draw_char_2x(&mut self, x: u16, y: u16, ch: u8, fg: u16, bg: u16) {
            St7789Tft::draw_char_2x(self, x, y, ch, fg, bg);
        }
    }

    impl DisplaySink for St7789Tft<'_, '_> {
        fn render_boot_splash(&mut self) -> SplashOutcome {
            self.set_spi_fast(true);
            self.draw_boot_splash();
            self.set_spi_fast(false);
            self.last_state = None;
            self.shown_pair_sas = None;
            self.shown_confirm_seq = None;
            SplashOutcome::Shown
        }

        fn render(&mut self, s: &DisplayState) -> bool {
            self._bl.set_high();
            self.set_spi_fast(true);
            if let Some(prev) = self.last_state {
                if only_compose_changed(&prev, s) {
                    // Ultra-fast ~0.15ms partial compose-bar character-cell diff @ 40 MHz SPI:
                    // only redraws the specific 12x16 cells that actually changed!
                    let p = palette_for(s.theme);
                    let (old_line, old_fg) = format_compose_bar(&prev, p);
                    let (new_line, new_fg) = format_compose_bar(s, p);
                    let old_b = old_line.as_str().as_bytes();
                    let new_b = new_line.as_str().as_bytes();
                    let had_pill = prev.compose_len > 0;
                    let has_pill = s.compose_len > 0;
                    let max_cols = if has_pill { 20 } else { 24 };
                    if had_pill != has_pill {
                        // Clear right edge cleanly when toggling the `SEND` pill on/off
                        self.fill_rect(254, 213, 58, 21, p.input);
                    }
                    for i in 0..max_cols {
                        let oc = old_b.get(i).copied().unwrap_or(b' ');
                        let nc = new_b.get(i).copied().unwrap_or(b' ');
                        if oc != nc || old_fg != new_fg || (had_pill != has_pill && i >= 20) {
                            self.draw_char_2x(14 + (i as u16) * 12, 216, nc, new_fg, p.input);
                        }
                    }
                    if has_pill && !had_pill {
                        draw_compose_send_pill(self, s, p);
                    }
                    self.last_state = Some(*s);
                    self.shown_pair_sas = None;
                    self.shown_confirm_seq = None;
                    self.set_spi_fast(false);
                    return true;
                }
                let full_chrome = needs_full_chrome(&prev, s);
                self.last_state = Some(*s);
                render_dashboard(self, s, full_chrome);
                self.shown_pair_sas = match s.modal {
                    ui_modal::UiModal::PairingSasKey { sas, .. } => Some(sas),
                    _ => None,
                };
                self.shown_confirm_seq = s.modal.confirm_seq();
                self.set_spi_fast(false);
                return true;
            }
            self.last_state = Some(*s);
            render_dashboard(self, s, true);
            self.shown_pair_sas = match s.modal {
                ui_modal::UiModal::PairingSasKey { sas, .. } => Some(sas),
                _ => None,
            };
            self.shown_confirm_seq = s.modal.confirm_seq();
            self.set_spi_fast(false);
            true
        }

        fn visible_pair_sas(&mut self) -> Option<Option<u32>> {
            Some(self.shown_pair_sas)
        }

        fn visible_confirm_seq(&mut self) -> Option<Option<u32>> {
            Some(self.shown_confirm_seq)
        }

        fn dump_diagnostics(&mut self, include_fb: bool, emit: &mut dyn FnMut(&str)) {
            emit("[KESTREL DISP_STAT] board=t-deck panel=ST7789V_320x240\r\n");
            if !include_fb {
                return;
            }
            let Some(state) = self.last_state else {
                return;
            };
            let pal = palette_for(state.theme);
            let mut enc = Rle16B64Encoder::new(usize::from(WIDTH), usize::from(HEIGHT), emit);
            let mut y = 0u16;
            while y < HEIGHT {
                let mut band = BandCanvas::new(y, pal.bg);
                render_dashboard(&mut band, &state, true);
                let rows = usize::from(band.y_end - band.y_start);
                for &px in band.pixels.get(..rows * usize::from(WIDTH)).unwrap_or(&[]) {
                    enc.push_pixel(px);
                }
                y += 16;
            }
            enc.finish();
        }
    }
}

// ---------------------------------------------------------------------------
// LilyGO T-Dongle-S3: 160x80 ST7735S 0.96" Color IPS TFT (SPI2, active-low BL=GPIO38)
// ---------------------------------------------------------------------------
#[cfg(feature = "tdongle-s3")]
pub mod st7735 {
    use super::*;
    use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};
    use esp_hal::{delay::Delay, gpio::Output, spi::master::Spi, Blocking};
    use kestrel_bench_app::{ui_modal, BleLinkUiState, DisplaySink, SplashOutcome, UiTheme};

    const TDONGLE_SPLASH_RLE4: &[u8] =
        include_bytes!("../../../assets/brand/splash/splash_k-wing_t-dongle_160x80_rle4.bin");

    /// Bumped only when a new real incoming user chat message (DM/group/BLE) lands — never on
    /// beacons or protocol chatter — so the T-Dongle-S3 APA102 LED pulses only for real messages.
    pub static INCOMING_MSG_SEQ: AtomicU32 = AtomicU32::new(0);
    /// Bumped only when the local node sends a real user chat message (`TX`/`DM>`/`BTX`/`BDM>`).
    pub static OUTGOING_MSG_SEQ: AtomicU32 = AtomicU32::new(0);
    /// Tracks whether at least one BLE piconet peer is currently linked.
    pub static BLE_LINKED: AtomicBool = AtomicBool::new(false);
    /// Active BLE hub peer count (`0..=4`) displayed on the ST7735S status strip.
    pub static BLE_PEER_COUNT: AtomicU8 = AtomicU8::new(0);
    /// Whether Slot 3 cross-piconet uplink (`KS-T3S3`) is enabled.
    pub static UPLINK_ENABLED: AtomicBool = AtomicBool::new(false);
    /// Whether Slot 3 cross-piconet uplink (`KS-T3S3`) is currently connected.
    pub static UPLINK_CONNECTED: AtomicBool = AtomicBool::new(false);

    const WIDTH: u16 = 160;
    const HEIGHT: u16 = 80;
    const COL_OFFSET: u16 = 1;
    const ROW_OFFSET: u16 = 26;
    const BAND_ROWS: u16 = 16;

    const fn rgb565(r: u8, g: u8, b: u8) -> u16 {
        (((r as u16) & 0xF8) << 8) | (((g as u16) & 0xFC) << 3) | ((b as u16) >> 3)
    }

    #[derive(Copy, Clone)]
    struct Palette {
        bg: u16,
        header: u16,
        footer: u16,
        divider: u16,
        fg: u16,
        muted: u16,
        accent: u16,
        good: u16,
        warn: u16,
        danger: u16,
        ble: u16,
    }

    fn palette_for(theme: UiTheme) -> Palette {
        match theme {
            UiTheme::Dark => Palette {
                bg: rgb565(10, 14, 22),
                header: rgb565(18, 28, 46),
                footer: rgb565(16, 22, 34),
                divider: rgb565(42, 56, 78),
                fg: rgb565(242, 246, 255),
                muted: rgb565(142, 160, 186),
                accent: rgb565(56, 189, 248),
                good: rgb565(52, 211, 153),
                warn: rgb565(251, 191, 36),
                danger: rgb565(248, 113, 113),
                ble: rgb565(96, 165, 250),
            },
            UiTheme::Light => Palette {
                bg: rgb565(245, 248, 252),
                header: rgb565(24, 52, 88),
                footer: rgb565(226, 234, 244),
                divider: rgb565(188, 200, 218),
                fg: rgb565(16, 24, 40),
                muted: rgb565(82, 98, 122),
                accent: rgb565(14, 116, 144),
                good: rgb565(5, 150, 105),
                warn: rgb565(180, 83, 9),
                danger: rgb565(220, 38, 38),
                ble: rgb565(37, 99, 235),
            },
        }
    }

    struct BandCanvas {
        y_start: u16,
        y_end: u16,
        pixels: [u16; (WIDTH as usize) * (BAND_ROWS as usize)],
    }

    impl BandCanvas {
        fn new(y_start: u16, bg: u16) -> Self {
            Self {
                y_start,
                y_end: (y_start + BAND_ROWS).min(HEIGHT),
                pixels: [bg; (WIDTH as usize) * (BAND_ROWS as usize)],
            }
        }

        fn fill_rect(&mut self, x: u16, y: u16, w: u16, h: u16, color: u16) {
            if w == 0 || h == 0 || x >= WIDTH || y >= HEIGHT {
                return;
            }
            let x1 = x.saturating_add(w).min(WIDTH);
            let y0 = y.max(self.y_start);
            let y1 = y.saturating_add(h).min(self.y_end);
            if y0 >= y1 {
                return;
            }
            for py in y0..y1 {
                let row = usize::from(py - self.y_start) * usize::from(WIDTH);
                if let Some(dst) = self
                    .pixels
                    .get_mut(row + usize::from(x)..row + usize::from(x1))
                {
                    dst.fill(color);
                }
            }
        }

        fn draw_char_1x(&mut self, x: u16, y: u16, ch: u8, fg: u16, bg: u16) {
            if x + 6 > WIDTH || y + 8 > HEIGHT {
                return;
            }
            if y + 8 <= self.y_start || y >= self.y_end {
                return;
            }
            let g = glyph_5x7(ch);
            for row in 0..8usize {
                let py = y + row as u16;
                if py < self.y_start || py >= self.y_end {
                    continue;
                }
                let dst_row = usize::from(py - self.y_start) * usize::from(WIDTH);
                for col in 0..6usize {
                    let on = row < 7 && g.get(col).is_some_and(|&bits| (bits & (1 << row)) != 0);
                    if let Some(px) = self.pixels.get_mut(dst_row + usize::from(x) + col) {
                        *px = if on { fg } else { bg };
                    }
                }
            }
        }

        fn draw_text(&mut self, x0: u16, y: u16, text: &str, max_chars: usize, fg: u16, bg: u16) {
            let bytes = text.as_bytes();
            for i in 0..max_chars {
                let x = x0.saturating_add((i as u16) * 6);
                if x + 6 > WIDTH {
                    break;
                }
                let ch = bytes.get(i).copied().unwrap_or(b' ');
                self.draw_char_1x(x, y, ch, fg, bg);
            }
        }
        fn draw_text_scaled(&mut self, x0: u16, y0: u16, text: &str, scale: u8, fg: u16, bg: u16) {
            if scale <= 1 {
                self.draw_text(x0, y0, text, text.len(), fg, bg);
                return;
            }
            let s = u16::from(scale);
            for (idx, &ch) in text.as_bytes().iter().enumerate() {
                let cx = x0.saturating_add((idx as u16).saturating_mul(6 * s));
                if cx.saturating_add(6 * s) > WIDTH {
                    break;
                }
                let g = glyph_5x7(ch);
                for (col, &bits) in g.iter().enumerate() {
                    for row in 0..7u16 {
                        if (bits & (1 << row)) != 0 {
                            self.fill_rect(cx + (col as u16) * s, y0 + row * s, s, s, fg);
                        }
                    }
                }
            }
        }
    }

    fn render_band(c: &mut BandCanvas, s: &DisplayState) {
        let p = palette_for(s.theme);
        let hdr_fg = rgb565(245, 249, 255);

        // Full-screen pure-state focus modal (`B1-F1`, `D-1`, `A1`–`A8`):
        // never swallowed by `!s.radio_ok` and never reads `headline`/`last_msg`/`ui_page`.
        if let Some(plan) = ui_modal::ModalRenderPlan::for_family(
            &s.modal,
            ui_modal::DisplayFamily::St7735TDongle160x80,
        ) {
            let geom = ui_modal::DisplayFamily::St7735TDongle160x80.geometry();
            let (banner_bg, banner_fg) = match plan.severity {
                ui_modal::ModalSeverity::Danger => (p.danger, hdr_fg),
                ui_modal::ModalSeverity::Caution => (p.warn, rgb565(12, 16, 24)),
                ui_modal::ModalSeverity::Info => (p.accent, rgb565(12, 16, 24)),
            };
            c.fill_rect(0, 0, WIDTH, 13, banner_bg);
            let hdr_x = WIDTH.saturating_sub(plan.header.pixel_width(geom)) / 2;
            c.draw_text(
                hdr_x,
                3,
                plan.header.as_str(),
                plan.header.len(),
                banner_fg,
                banner_bg,
            );

            let pri_w = plan.primary.pixel_width(geom);
            let pri_x = WIDTH.saturating_sub(pri_w) / 2;
            let pri_y = if plan.primary.scale >= 3 { 17 } else { 22 };
            let pri_fg = if plan.severity == ui_modal::ModalSeverity::Danger {
                p.danger
            } else {
                p.fg
            };
            c.draw_text_scaled(
                pri_x,
                pri_y,
                plan.primary.as_str(),
                plan.primary.scale,
                pri_fg,
                p.bg,
            );

            if !plan.secondary.is_empty() {
                let sec_w = plan.secondary.pixel_width(geom);
                let sec_x = WIDTH.saturating_sub(sec_w) / 2;
                let sec_fg = match plan.severity {
                    ui_modal::ModalSeverity::Info => p.accent,
                    ui_modal::ModalSeverity::Caution | ui_modal::ModalSeverity::Danger => p.warn,
                };
                c.draw_text(
                    sec_x,
                    45,
                    plan.secondary.as_str(),
                    plan.secondary.len(),
                    sec_fg,
                    p.bg,
                );
            }

            c.fill_rect(0, 62, WIDTH, 1, banner_bg);
            c.fill_rect(0, 63, WIDTH, 17, p.footer);
            let ftr_w = plan.footer.pixel_width(geom);
            let ftr_x = WIDTH.saturating_sub(ftr_w) / 2;
            c.draw_text(
                ftr_x,
                68,
                plan.footer.as_str(),
                plan.footer.len(),
                p.fg,
                p.footer,
            );
            return;
        }

        let hdr_bg = if s.fault_reason.is_some() {
            p.danger
        } else if s.pending_pairing {
            p.warn
        } else if s.dev_mode {
            rgb565(124, 45, 18)
        } else {
            p.header
        };
        c.fill_rect(0, 0, WIDTH, 13, hdr_bg);

        if let Some(fault) = s.fault_reason {
            c.draw_text(3, 3, fault, 20, hdr_fg, hdr_bg);
        } else if s.pending_pairing {
            let mut pl = LineBuf::<24>::new();
            if let Some(sas) = s.pair_sas {
                let _ = write!(pl, "PAIR? SAS {:06}", sas);
            } else {
                let _ = write!(pl, "PAIR? HOLD BTN");
            }
            c.draw_text(3, 3, pl.as_str(), 20, rgb565(15, 20, 30), hdr_bg);
        } else if s.dev_mode {
            c.draw_text(3, 3, "KESTREL DEV", 12, hdr_fg, hdr_bg);
        } else {
            c.draw_text(3, 3, "KESTREL", 8, hdr_fg, hdr_bg);
        }

        let ble_dot = match s.ble_ui_state {
            BleLinkUiState::Connected => p.good,
            BleLinkUiState::Connecting => p.warn,
            BleLinkUiState::Scanning => p.accent,
            BleLinkUiState::Idle => p.muted,
        };
        c.fill_rect(122, 4, 5, 5, ble_dot);
        let page_lbl = match s.ui_page {
            0 => "1/5",
            1 => "2/5",
            2 => "3/5",
            3 => "4/5",
            _ => "5/5",
        };
        c.draw_text(136, 3, page_lbl, 3, hdr_fg, hdr_bg);
        c.fill_rect(0, 13, WIDTH, 1, p.divider);

        let node_hex = core::str::from_utf8(&s.node_id_hex).unwrap_or("0000000000000000");
        match s.ui_page {
            1 => {
                c.draw_text(3, 16, "CHAT LOG:", 12, p.accent, p.bg);
                if s.chat_count == 0 {
                    c.draw_text(3, 32, "NO MESSAGES YET", 18, p.muted, p.bg);
                } else {
                    let start = s.chat_count.saturating_sub(2);
                    for (idx, entry) in s
                        .chat_log
                        .get(start..s.chat_count)
                        .unwrap_or(&[])
                        .iter()
                        .enumerate()
                    {
                        let y = 26 + (idx as u16) * 20;
                        let tag = core::str::from_utf8(&entry.tag).unwrap_or("MSG ");
                        let src = core::str::from_utf8(&entry.src_short).unwrap_or("----");
                        let txt =
                            core::str::from_utf8(entry.text.get(..entry.text_len).unwrap_or(&[]))
                                .unwrap_or("");
                        let mut meta = LineBuf::<26>::new();
                        let _ = write!(meta, "{} {}", tag.trim(), src);
                        let meta_col = if entry.via_ble { p.ble } else { p.good };
                        c.draw_text(3, y, meta.as_str(), 26, meta_col, p.bg);
                        c.draw_text(3, y + 9, txt, 26, p.fg, p.bg);
                    }
                }
            }
            2 => {
                let mut hdr = LineBuf::<26>::new();
                let _ = write!(hdr, "PEERS:{} ROUTES:{}", s.peer_count, s.route_count);
                c.draw_text(3, 16, hdr.as_str(), 26, p.accent, p.bg);
                if s.peer_count == 0 {
                    c.draw_text(3, 32, "SCANNING BLE MESH...", 22, p.muted, p.bg);
                } else {
                    for (i, pr) in s.peer_list.iter().take(s.peer_count.min(4)).enumerate() {
                        let y = 27 + (i as u16) * 10;
                        let id_s = core::str::from_utf8(&pr.id_hex).unwrap_or("?");
                        let mut pl = LineBuf::<26>::new();
                        let pin = if pr.pinned { "*" } else { " " };
                        let _ = write!(
                            pl,
                            "{}{} E{}",
                            pin,
                            id_s.get(..12.min(id_s.len())).unwrap_or("?"),
                            pr.epoch
                        );
                        c.draw_text(3, y, pl.as_str(), 26, p.fg, p.bg);
                    }
                }
            }
            3 => {
                let ble_role = if cfg!(feature = "ble-peripheral") {
                    "KS-TDONG 4-SLOT HUB"
                } else {
                    "CENTRAL DONGLE"
                };
                let slots = BLE_PEER_COUNT.load(Ordering::Relaxed);
                let ul_en = UPLINK_ENABLED.load(Ordering::Relaxed);
                let ul_up = UPLINK_CONNECTED.load(Ordering::Relaxed);
                let ul_s = if ul_up {
                    "UP"
                } else if ul_en {
                    "SCAN"
                } else {
                    "OFF"
                };
                c.draw_text(3, 16, ble_role, 26, p.ble, p.bg);
                let mut b1 = LineBuf::<26>::new();
                let _ = write!(b1, "SLOTS:{}/4  UL:{}", slots, ul_s);
                c.draw_text(
                    3,
                    27,
                    b1.as_str(),
                    26,
                    if s.ble_connected { p.good } else { p.ble },
                    p.bg,
                );
                let mut b2 = LineBuf::<26>::new();
                let _ = write!(b2, "BLE TX:{} RX:{}", s.ble_tx_count, s.ble_rx_count);
                c.draw_text(3, 38, b2.as_str(), 26, p.fg, p.bg);
                let mut b3 = LineBuf::<26>::new();
                let _ = write!(
                    b3,
                    "GW:{} RULES:{} OK:{}",
                    if s.gw_bridge_master { "ON" } else { "OFF" },
                    s.gw_rule_count,
                    s.gw_allow_count
                );
                c.draw_text(3, 49, b3.as_str(), 26, p.muted, p.bg);
            }
            4 => {
                c.draw_text(3, 16, "T-DONGLE-S3 BLE HUB", 26, p.accent, p.bg);
                let mut i1 = LineBuf::<26>::new();
                let _ = write!(i1, "ID:{}", node_hex);
                c.draw_text(3, 27, i1.as_str(), 26, p.fg, p.bg);
                let grouped = ui_modal::format_key_4x4x4x4(&s.companion_fp_hex);
                let grouped_s = core::str::from_utf8(&grouped).unwrap_or("?");
                let mut i2 = LineBuf::<26>::new();
                let _ = write!(
                    i2,
                    "EP:{} {} {}",
                    s.epoch,
                    if s.persisted { "OK" } else { "RAM" },
                    s.companion_badge
                );
                c.draw_text(3, 38, i2.as_str(), 26, p.good, p.bg);
                let mut i3 = LineBuf::<26>::new();
                let _ = write!(i3, "KEY:{}", grouped_s);
                c.draw_text(3, 49, i3.as_str(), 26, p.warn, p.bg);
            }
            _ => {
                let mut l1 = LineBuf::<26>::new();
                let _ = write!(l1, "ID:{}", node_hex);
                c.draw_text(3, 16, l1.as_str(), 26, p.accent, p.bg);

                let slots = BLE_PEER_COUNT.load(Ordering::Relaxed);
                let ul_up = UPLINK_CONNECTED.load(Ordering::Relaxed);
                let mut l2 = LineBuf::<26>::new();
                if cfg!(feature = "ble-peripheral") {
                    let ul_tag = if ul_up { "+UL" } else { "" };
                    let _ = write!(
                        l2,
                        "HUB:{}/4{} P:{} E:{}",
                        slots, ul_tag, s.peer_count, s.epoch
                    );
                } else {
                    let ble_s = match s.ble_ui_state {
                        BleLinkUiState::Connected => "BLE:LINKED",
                        BleLinkUiState::Connecting => "BLE:CONN..",
                        BleLinkUiState::Scanning | BleLinkUiState::Idle => "BLE:SCAN",
                    };
                    let _ = write!(l2, "{} P:{} E:{}", ble_s, s.peer_count, s.epoch);
                }
                c.draw_text(
                    3,
                    27,
                    l2.as_str(),
                    26,
                    if s.ble_connected { p.good } else { p.ble },
                    p.bg,
                );

                let mut l3 = LineBuf::<26>::new();
                let _ = write!(
                    l3,
                    "BTX:{} BRX:{} GW:{}",
                    s.ble_tx_count,
                    s.ble_rx_count,
                    if s.gw_bridge_master { "ON" } else { "OFF" }
                );
                c.draw_text(3, 38, l3.as_str(), 26, p.fg, p.bg);

                let hl = core::str::from_utf8(s.headline.get(..s.headline_len).unwrap_or(&[]))
                    .unwrap_or("");
                let lm = core::str::from_utf8(s.last_msg.get(..s.last_msg_len).unwrap_or(&[]))
                    .unwrap_or("");
                let line4 = if s.tentative_pin {
                    "PINNING..."
                } else if !lm.is_empty() {
                    lm
                } else if !s.radio_ok {
                    if cfg!(feature = "ble-peripheral") {
                        "KS-TDONG 4-SLOT READY"
                    } else {
                        "BLE 5.0 PICONET READY"
                    }
                } else {
                    hl
                };
                c.draw_text(
                    3,
                    50,
                    line4,
                    26,
                    if s.tentative_pin { p.warn } else { p.muted },
                    p.bg,
                );
            }
        }

        c.fill_rect(0, 67, WIDTH, 1, p.divider);
        c.fill_rect(0, 68, WIDTH, 12, p.footer);
        let mut ft = LineBuf::<26>::new();
        if let Some((hh, mm)) = s.geotz.local_hhmm {
            let tz_b = format_utc_offset(s.geotz.offset_min);
            let tz_s = core::str::from_utf8(&tz_b).unwrap_or("UTC");
            let _ = write!(ft, "TDONGLE {:02}:{:02} {}", hh, mm, tz_s);
        } else {
            let _ = write!(ft, "T-DONGLE-S3  BTN:PG/BCN");
        }
        c.draw_text(3, 70, ft.as_str(), 26, p.muted, p.footer);
    }

    pub struct St7735Tft<'d> {
        spi: Spi<'d, Blocking>,
        cs: Output<'d>,
        dc: Output<'d>,
        _rst: Output<'d>,
        _bl: Output<'d>,
        last_state: Option<DisplayState>,
        last_chat_sig: u32,
        shown_pair_sas: Option<u32>,
        shown_confirm_seq: Option<u32>,
    }

    impl<'d> St7735Tft<'d> {
        pub fn init(
            spi: Spi<'d, Blocking>,
            cs: Output<'d>,
            dc: Output<'d>,
            mut rst: Output<'d>,
            mut bl: Output<'d>,
            delay: &Delay,
        ) -> Self {
            rst.set_high();
            delay.delay_millis(5);
            rst.set_low();
            delay.delay_millis(15);
            rst.set_high();
            delay.delay_millis(120);

            // LilyGO T-Dongle-S3 backlight (GPIO38) is active-LOW via P-MOSFET.
            bl.set_low();

            let mut tft = Self {
                spi,
                cs,
                dc,
                _rst: rst,
                _bl: bl,
                last_state: None,
                last_chat_sig: 0,
                shown_pair_sas: None,
                shown_confirm_seq: None,
            };

            tft.write_cmd(0x01); // SWRESET
            delay.delay_millis(120);
            tft.write_cmd(0x11); // SLPOUT
            delay.delay_millis(120);

            tft.write_cmd_data(0xB1, &[0x05, 0x3C, 0x3C]);
            tft.write_cmd_data(0xB2, &[0x05, 0x3C, 0x3C]);
            tft.write_cmd_data(0xB3, &[0x05, 0x3C, 0x3C, 0x05, 0x3C, 0x3C]);
            tft.write_cmd_data(0xB4, &[0x03]);

            tft.write_cmd_data(0xC0, &[0x28, 0x08, 0x04]);
            tft.write_cmd_data(0xC1, &[0xC0]);
            tft.write_cmd_data(0xC2, &[0x0D, 0x00]);
            tft.write_cmd_data(0xC3, &[0x8D, 0x2A]);
            tft.write_cmd_data(0xC4, &[0x8D, 0xEE]);
            tft.write_cmd_data(0xC5, &[0x1A]);

            // MADCTL: landscape 160x80 (MV=1, MX=1, MY=0, BGR=1 -> 0x68)
            tft.write_cmd_data(0x36, &[0x68]);
            tft.write_cmd_data(0x3A, &[0x05]); // RGB565
            tft.write_cmd(0x21); // INVON (required for 0.96" IPS ST7735S)
            tft.write_cmd(0x13); // NORON
            delay.delay_millis(10);
            tft.write_cmd(0x29); // DISPON
            delay.delay_millis(20);

            tft
        }

        fn write_cmd(&mut self, cmd: u8) {
            self.dc.set_low();
            self.cs.set_low();
            let _ = self.spi.write(&[cmd]);
            self.cs.set_high();
        }

        fn write_cmd_data(&mut self, cmd: u8, data: &[u8]) {
            self.dc.set_low();
            self.cs.set_low();
            let _ = self.spi.write(&[cmd]);
            self.dc.set_high();
            if !data.is_empty() {
                let _ = self.spi.write(data);
            }
            self.cs.set_high();
        }

        fn set_window(&mut self, x0: u16, y0: u16, x1: u16, y1: u16) {
            let cx0 = x0 + COL_OFFSET;
            let cx1 = x1 + COL_OFFSET;
            let cy0 = y0 + ROW_OFFSET;
            let cy1 = y1 + ROW_OFFSET;
            self.write_cmd_data(
                0x2A,
                &[
                    (cx0 >> 8) as u8,
                    (cx0 & 0xFF) as u8,
                    (cx1 >> 8) as u8,
                    (cx1 & 0xFF) as u8,
                ],
            );
            self.write_cmd_data(
                0x2B,
                &[
                    (cy0 >> 8) as u8,
                    (cy0 & 0xFF) as u8,
                    (cy1 >> 8) as u8,
                    (cy1 & 0xFF) as u8,
                ],
            );
            self.write_cmd(0x2C);
        }

        #[inline(never)]
        fn draw_boot_splash(&mut self) {
            use kestrel_bench_app::splash::{
                blend_rgb565_lut, decode_rle4_runs, SPLASH_BG_DARK, SPLASH_FG_RUSSET,
            };
            const LUT: [u16; 16] = blend_rgb565_lut(SPLASH_BG_DARK, SPLASH_FG_RUSSET);
            self.set_window(0, 0, WIDTH - 1, HEIGHT - 1);
            self.dc.set_high();
            self.cs.set_low();
            let mut buf = [0u8; 320];
            let mut pos = 0usize;
            decode_rle4_runs(
                TDONGLE_SPLASH_RLE4,
                usize::from(WIDTH) * usize::from(HEIGHT),
                |alpha, mut run| {
                    let [hi, lo] = LUT
                        .get(usize::from(alpha & 0x0F))
                        .copied()
                        .unwrap_or(0)
                        .to_be_bytes();
                    while run > 0 {
                        let space = (buf.len() - pos) / 2;
                        let n = run.min(space);
                        for _ in 0..n {
                            if let Some(dst) = buf.get_mut(pos..pos + 2) {
                                dst.copy_from_slice(&[hi, lo]);
                                pos += 2;
                            }
                        }
                        run -= n;
                        if pos == buf.len() {
                            let _ = self.spi.write(&buf);
                            pos = 0;
                        }
                    }
                },
            );
            if let Some(tail) = buf.get(..pos) {
                if !tail.is_empty() {
                    let _ = self.spi.write(tail);
                }
            }
            self.cs.set_high();
        }

        fn push_band(&mut self, y_start: u16, y_end: u16, pixels: &[u16]) {
            self.set_window(0, y_start, WIDTH - 1, y_end - 1);
            self.dc.set_high();
            self.cs.set_low();
            let mut buf = [0u8; 320];
            for row in pixels.chunks(usize::from(WIDTH)) {
                for (dst, &px) in buf.chunks_exact_mut(2).zip(row.iter()) {
                    dst.copy_from_slice(&px.to_be_bytes());
                }
                if let Some(slice) = buf.get(..row.len() * 2) {
                    let _ = self.spi.write(slice);
                }
            }
            self.cs.set_high();
        }
    }

    fn chat_tail_sig(s: &DisplayState) -> (u32, bool) {
        let Some(e) = s.chat_count.checked_sub(1).and_then(|i| s.chat_log.get(i)) else {
            return (0, false);
        };
        let is_outgoing = matches!(&e.tag, b"TX  " | b"BTX " | b"DM> " | b"BDM>");
        let mut h = 0x811C_9DC5u32 ^ (s.chat_count as u32);
        for &b in e
            .tag
            .iter()
            .chain(e.src_short.iter())
            .chain(e.text.get(..e.text_len).unwrap_or(&[]).iter())
        {
            h ^= u32::from(b);
            h = h.wrapping_mul(0x0100_0193);
        }
        (h, !is_outgoing)
    }

    impl DisplaySink for St7735Tft<'_> {
        fn render_boot_splash(&mut self) -> SplashOutcome {
            self.draw_boot_splash();
            self.last_state = None;
            self.shown_pair_sas = None;
            self.shown_confirm_seq = None;
            SplashOutcome::Shown
        }

        fn render(&mut self, s: &DisplayState) -> bool {
            BLE_LINKED.store(s.ble_connected, Ordering::Relaxed);
            let (sig, is_incoming) = chat_tail_sig(s);
            if sig != 0 && sig != self.last_chat_sig {
                self.last_chat_sig = sig;
                if is_incoming {
                    INCOMING_MSG_SEQ.fetch_add(1, Ordering::Relaxed);
                } else {
                    OUTGOING_MSG_SEQ.fetch_add(1, Ordering::Relaxed);
                }
            }
            self.last_state = Some(*s);
            let pal = palette_for(s.theme);
            let mut y = 0u16;
            while y < HEIGHT {
                let mut band = BandCanvas::new(y, pal.bg);
                render_band(&mut band, s);
                let rows = usize::from(band.y_end - band.y_start);
                if let Some(slice) = band.pixels.get(..rows * usize::from(WIDTH)) {
                    self.push_band(band.y_start, band.y_end, slice);
                }
                y += BAND_ROWS;
            }
            self.shown_pair_sas = match s.modal {
                ui_modal::UiModal::PairingSasKey { sas, .. } => Some(sas),
                _ => None,
            };
            self.shown_confirm_seq = s.modal.confirm_seq();
            true
        }

        fn visible_pair_sas(&mut self) -> Option<Option<u32>> {
            Some(self.shown_pair_sas)
        }

        fn visible_confirm_seq(&mut self) -> Option<Option<u32>> {
            Some(self.shown_confirm_seq)
        }

        fn dump_diagnostics(&mut self, include_fb: bool, emit: &mut dyn FnMut(&str)) {
            emit("[KESTREL DISP_STAT] board=t-dongle-s3 panel=ST7735S_160x80\r\n");
            if !include_fb {
                return;
            }
            let Some(state) = self.last_state else {
                return;
            };
            let pal = palette_for(state.theme);
            let mut enc = Rle16B64Encoder::new(usize::from(WIDTH), usize::from(HEIGHT), emit);
            let mut y = 0u16;
            while y < HEIGHT {
                let mut band = BandCanvas::new(y, pal.bg);
                render_band(&mut band, &state);
                let rows = usize::from(band.y_end - band.y_start);
                for &px in band.pixels.get(..rows * usize::from(WIDTH)).unwrap_or(&[]) {
                    enc.push_pixel(px);
                }
                y += BAND_ROWS;
            }
            enc.finish();
        }
    }
}
