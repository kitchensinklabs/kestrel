// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Zero-dependency `#![no_std]` `#![forbid(unsafe_code)]` display drivers for Kestrel boards:
//! - **LilyGO T3-S3 V1.x:** 128x64 monochrome SSD1306 OLED over I2C0 (`0x3C`, `SDA=18`, `SCL=17`)
//! - **LilyGO T-Deck:** 320x240 color IPS ST7789V TFT over shared SPI2 (`CS=12`, `DC=11`, `BL=42`)

#![forbid(unsafe_code)]

use core::fmt::{self, Write};

use kestrel_bench_app::DisplayState;

/// Compact 5x7 uppercase/lowercase/digit/symbol bitmap font (ASCII 0x20..=0x7E).
/// Each glyph is 5 columns (LSB = top pixel, bit 6 = bottom pixel).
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

struct LineBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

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
struct Rle16B64Encoder<'a> {
    emit: &'a mut dyn FnMut(&str),
    raw_chunk: [u8; 48],
    raw_len: usize,
    cur_color: u16,
    cur_run: u16,
    has_run: bool,
}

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
        let mut i = 0usize;
        while i < self.raw_len {
            let b0 = self.raw_chunk[i];
            let has1 = i + 1 < self.raw_len;
            let has2 = i + 2 < self.raw_len;
            let b1 = if has1 { self.raw_chunk[i + 1] } else { 0 };
            let b2 = if has2 { self.raw_chunk[i + 2] } else { 0 };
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
        if let Ok(s) = core::str::from_utf8(b64.get(..o + 2).unwrap_or(&[])) {
            (self.emit)(s);
        }
        self.raw_len = 0;
    }

    fn emit_run(&mut self, count: u16, color: u16) {
        let cnt = count.to_le_bytes();
        let col = color.to_le_bytes();
        self.raw_chunk[self.raw_len] = cnt[0];
        self.raw_chunk[self.raw_len + 1] = cnt[1];
        self.raw_chunk[self.raw_len + 2] = col[0];
        self.raw_chunk[self.raw_len + 3] = col[1];
        self.raw_len += 4;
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
// LilyGO T3-S3 V1.x: 128x64 SSD1306 I2C OLED (SDA=GPIO18, SCL=GPIO17, 0x3C)
// ---------------------------------------------------------------------------
#[cfg(feature = "t3s3")]
pub mod oled {
    use super::*;
    use esp_hal::{i2c::master::I2c, Blocking};
    use kestrel_bench_app::DisplaySink;

    const SSD1306_ADDR: u8 = 0x3C;

    pub struct Ssd1306Oled<'d> {
        i2c: I2c<'d, Blocking>,
        fb: [u8; 1024],
        present: bool,
    }

    impl<'d> Ssd1306Oled<'d> {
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
            let mut present = true;
            for &cmd in INIT_CMDS {
                if i2c.write(SSD1306_ADDR, &[0x00, cmd]).is_err() {
                    present = false;
                    break;
                }
            }
            let mut oled = Self {
                i2c,
                fb: [0u8; 1024],
                present,
            };
            oled.flush();
            oled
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
            let _ = self.i2c.write(SSD1306_ADDR, &[0x00, 0x21, 0x00, 0x7F]);
            let _ = self.i2c.write(SSD1306_ADDR, &[0x00, 0x22, 0x00, 0x07]);
            let mut pkt = [0u8; 17];
            pkt[0] = 0x40;
            let mut offset = 0usize;
            while offset < 1024 {
                if let Some(chunk) = self.fb.get(offset..offset + 16) {
                    pkt[1..17].copy_from_slice(chunk);
                    let _ = self.i2c.write(SSD1306_ADDR, &pkt);
                }
                offset += 16;
            }
        }
    }

    impl DisplaySink for Ssd1306Oled<'_> {
        fn render(&mut self, s: &DisplayState) {
            if !self.present {
                return;
            }
            self.fb.fill(0);

            // Page 0: inverted title bar with persisted boot epoch + BLE status
            let mut l0 = LineBuf::<22>::new();
            let ble_s = if s.ble_connected { "BLE" } else { "RF " };
            let _ = write!(l0, " KESTREL {} EP:{}", ble_s, s.epoch);
            self.draw_str_page(0, 0, l0.as_str(), true);

            // Page 1: Node ID
            let nid = core::str::from_utf8(&s.node_id_hex).unwrap_or("?");
            let mut l1 = LineBuf::<22>::new();
            let _ = write!(l1, "ID:{}", nid);
            self.draw_str_page(1, 0, l1.as_str(), false);

            // Page 2: RF profile
            let mut l2 = LineBuf::<22>::new();
            let _ = write!(l2, "906.8M SF{} 0x{:04X}", s.sf, s.sync_word);
            self.draw_str_page(2, 0, l2.as_str(), false);

            // Page 3: Packet counters
            let mut l3 = LineBuf::<22>::new();
            let _ = write!(
                l3,
                "TX:{} RX:{} RLY:{}",
                s.tx_count, s.rx_count, s.relay_count
            );
            self.draw_str_page(3, 0, l3.as_str(), false);

            // Page 4: Signal & SAS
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

            // Page 5: Headline
            let hl =
                core::str::from_utf8(s.headline.get(..s.headline_len).unwrap_or(&[])).unwrap_or("");
            self.draw_str_page(5, 0, hl, false);

            // Page 6 & 7: Last received message (wrapped across 2 lines)
            let msg =
                core::str::from_utf8(s.last_msg.get(..s.last_msg_len).unwrap_or(&[])).unwrap_or("");
            let line_a = msg.get(..msg.len().min(21)).unwrap_or("");
            let line_b = if msg.len() > 21 {
                msg.get(21..msg.len().min(42)).unwrap_or("")
            } else {
                ""
            };
            self.draw_str_page(6, 0, line_a, false);
            self.draw_str_page(7, 0, line_b, false);

            self.flush();
        }

        fn dump_diagnostics(&mut self, include_fb: bool, emit: &mut dyn FnMut(&str)) {
            let mut info = LineBuf::<96>::new();
            let _ = writeln!(
                info,
                "[KESTREL DISP_STAT] board=t3-s3 panel=SSD1306_128x64 present={}",
                self.present
            );
            emit(info.as_str());
            if !include_fb || !self.present {
                return;
            }
            const OLED_ON: u16 = ((64u16 & 0xF8) << 8) | ((196u16 & 0xFC) << 3) | (255u16 >> 3);
            const OLED_OFF: u16 = ((6u16 & 0xF8) << 8) | ((10u16 & 0xFC) << 3) | (16u16 >> 3);
            let mut enc = Rle16B64Encoder::new(128, 64, emit);
            for y in 0..64usize {
                let page = y / 8;
                let bit = 1u8 << (y % 8);
                let row_base = page * 128;
                for x in 0..128usize {
                    let on = (self.fb[row_base + x] & bit) != 0;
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
#[cfg(all(feature = "tdeck", not(feature = "t3s3")))]
pub mod tft {
    use super::*;
    use core::cell::RefCell;
    use esp_hal::{delay::Delay, gpio::Output, spi::master::Spi, Blocking};
    use kestrel_bench_app::DisplaySink;

    const WIDTH: u16 = 320;
    const HEIGHT: u16 = 240;

    // RGB565 high-contrast dark obsidian palette (true deep neutral dark on ST7789V IPS)
    const fn rgb565(r: u8, g: u8, b: u8) -> u16 {
        (((r as u16) & 0xF8) << 8) | (((g as u16) & 0xFC) << 3) | ((b as u16) >> 3)
    }
    const COL_BG: u16 = rgb565(4, 6, 10);
    const COL_HEADER: u16 = rgb565(8, 28, 46);
    const COL_CARD: u16 = rgb565(12, 18, 26);
    const COL_BORDER: u16 = rgb565(32, 62, 86);
    const COL_INPUT: u16 = rgb565(10, 24, 34);
    const COL_WHITE: u16 = rgb565(255, 255, 255);
    const COL_CYAN: u16 = rgb565(56, 224, 255);
    const COL_GREEN: u16 = rgb565(52, 232, 148);
    const COL_GOLD: u16 = rgb565(255, 200, 56);
    const COL_MUTED: u16 = rgb565(142, 166, 188);

    pub struct St7789Tft<'a, 'd> {
        spi: &'a RefCell<Spi<'d, Blocking>>,
        cs: Output<'d>,
        dc: Output<'d>,
        _bl: Output<'d>,
        last_state: Option<DisplayState>,
    }

    trait TftCanvas {
        fn fill_rect(&mut self, x: u16, y: u16, w: u16, h: u16, color: u16);
        fn draw_char_2x(&mut self, x: u16, y: u16, ch: u8, fg: u16, bg: u16);
    }

    struct BandCanvas {
        y_start: u16,
        y_end: u16,
        pixels: [u16; 320 * 16],
    }

    impl BandCanvas {
        fn new(y_start: u16) -> Self {
            Self {
                y_start,
                y_end: (y_start + 16).min(HEIGHT),
                pixels: [COL_BG; 320 * 16],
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
                for px in x..x1 {
                    self.pixels[row + usize::from(px)] = color;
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
                    let on = if row < 7 && col < 5 {
                        (g[col] & (1 << row)) != 0
                    } else {
                        false
                    };
                    let color = if on { fg } else { bg };
                    for dy in 0..2usize {
                        let py = y + (row * 2 + dy) as u16;
                        if py < self.y_start || py >= self.y_end {
                            continue;
                        }
                        let dst_row = usize::from(py - self.y_start) * usize::from(WIDTH);
                        for dx in 0..2usize {
                            let px = usize::from(x) + col * 2 + dx;
                            self.pixels[dst_row + px] = color;
                        }
                    }
                }
            }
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

    fn draw_card<C: TftCanvas>(c: &mut C, x: u16, y: u16, w: u16, h: u16, accent: u16, fill: u16) {
        c.fill_rect(x, y, w, h, COL_BORDER);
        if w > 2 && h > 2 {
            c.fill_rect(x + 1, y + 1, w - 2, h - 2, fill);
            c.fill_rect(x + 1, y + 1, 3, h - 2, accent);
        }
    }

    fn render_dashboard<C: TftCanvas>(c: &mut C, s: &DisplayState) {
        c.fill_rect(0, 0, WIDTH, 30, COL_HEADER);
        c.fill_rect(0, 30, WIDTH, 2, COL_CYAN);
        let hdr_title = match s.ui_page {
            1 => "KESTREL // CHAT [2/3]",
            2 => "KESTREL // PEERS [3/3]",
            _ => "KESTREL // T-DECK [1/3]",
        };
        draw_text_2x(c, 8, 7, hdr_title, 25, COL_WHITE, COL_HEADER);

        if s.ui_page == 1 {
            // PAGE 1: Live Rolling Chat Feed
            draw_card(c, 6, 38, WIDTH - 12, 168, COL_CYAN, COL_CARD);
            if s.chat_count == 0 {
                draw_text_2x(c, 14, 72, "NO MESSAGES YET", 24, COL_MUTED, COL_CARD);
                draw_text_2x(c, 14, 104, "TYPE BELOW + ENTER", 24, COL_WHITE, COL_CARD);
            } else {
                for i in 0..s.chat_count.min(4) {
                    let y0 = 44 + (i as u16) * 40;
                    let entry = &s.chat_log[i];
                    let tag_s = core::str::from_utf8(&entry.tag).unwrap_or("MSG ");
                    let src_s = core::str::from_utf8(&entry.src_short).unwrap_or("????");
                    let txt_s =
                        core::str::from_utf8(entry.text.get(..entry.text_len).unwrap_or(&[]))
                            .unwrap_or("");
                    let col = if &entry.tag == b"DM  "
                        || &entry.tag == b"BDM "
                        || &entry.tag == b"GW~ "
                        || &entry.tag == b"GW! "
                    {
                        COL_GOLD
                    } else if &entry.tag == b"TX  "
                        || &entry.tag == b"DM> "
                        || &entry.tag == b"BTX "
                        || &entry.tag == b"BDM>"
                        || &entry.tag == b"GW+ "
                    {
                        COL_GREEN
                    } else {
                        COL_CYAN
                    };
                    let mut top = LineBuf::<24>::new();
                    let _ = write!(top, "{} {}", tag_s.trim(), src_s);
                    draw_text_2x(c, 14, y0, top.as_str(), 24, col, COL_CARD);
                    draw_text_2x(
                        c,
                        14,
                        y0 + 18,
                        txt_s.get(..txt_s.len().min(24)).unwrap_or(""),
                        24,
                        COL_WHITE,
                        COL_CARD,
                    );
                }
            }
        } else if s.ui_page == 2 {
            // PAGE 2: Verified KeyStore Peer Roster, NextHop Routes & DM Target Selection
            draw_card(c, 6, 38, WIDTH - 12, 168, COL_GOLD, COL_CARD);
            let mut sum = LineBuf::<24>::new();
            let sum_col = if s.selected_peer.is_some() {
                let s4 = core::str::from_utf8(&s.selected_peer_hex[..4]).unwrap_or("????");
                if let Some(sas) = s.selected_peer_sas {
                    let _ = write!(sum, "TGT:{} SAS:{:06}", s4, sas);
                    COL_GREEN
                } else {
                    let _ = write!(sum, "TGT:{} [CLK=PAIR]", s4);
                    COL_GOLD
                }
            } else {
                let _ = write!(sum, "PEERS:{} RTS:{} TGT:GRP", s.peer_count, s.route_count);
                COL_GOLD
            };
            draw_text_2x(c, 14, 44, sum.as_str(), 24, sum_col, COL_CARD);
            if s.peer_count == 0 {
                draw_text_2x(c, 14, 92, "WAITING FOR BEACONS...", 24, COL_MUTED, COL_CARD);
            } else {
                for i in 0..s.peer_count.min(4) {
                    let y0 = 68 + (i as u16) * 34;
                    let p = &s.peer_list[i];
                    let is_sel = s.selected_peer == Some(p.node_id);
                    let id_s = core::str::from_utf8(&p.id_hex).unwrap_or("?");
                    let id8 = id_s.get(..8).unwrap_or("?");
                    let mut row = LineBuf::<24>::new();
                    let pfx = if is_sel { ">" } else { " " };
                    if let Some(sas) = p.dm_sas {
                        if p.pinned {
                            let _ = write!(row, "{}{} {:06} PIN", pfx, id8, sas);
                        } else {
                            let _ = write!(row, "{}{} SAS:{:06}", pfx, id8, sas);
                        }
                    } else if p.pinned {
                        let _ = write!(row, "{}{} EP:{} [PIN]", pfx, id8, p.epoch);
                    } else if p.next_hop != 0 {
                        let _ = write!(row, "{}{} NH:{:04X}", pfx, id8, p.next_hop);
                    } else {
                        let _ = write!(row, "{}{} EP:{} NO DM", pfx, id8, p.epoch);
                    }
                    let row_col = if is_sel {
                        if p.dm_ready {
                            COL_GREEN
                        } else {
                            COL_GOLD
                        }
                    } else if p.pinned {
                        COL_GOLD
                    } else if p.dm_ready {
                        COL_GREEN
                    } else {
                        COL_WHITE
                    };
                    draw_text_2x(c, 14, y0, row.as_str(), 24, row_col, COL_CARD);
                }
            }
        } else {
            // PAGE 0: Primary Telemetry Dashboard
            draw_card(
                c,
                6,
                38,
                WIDTH - 12,
                64,
                if s.radio_ok { COL_GREEN } else { COL_GOLD },
                COL_CARD,
            );
            let mut l1 = LineBuf::<25>::new();
            let _ = write!(
                l1,
                "{} EP:{} {}",
                s.role,
                s.epoch,
                if s.radio_ok { "SX1262 OK" } else { "FAULT" }
            );
            draw_text_2x(
                c,
                14,
                43,
                l1.as_str(),
                24,
                if s.radio_ok { COL_GREEN } else { COL_GOLD },
                COL_CARD,
            );

            let nid = core::str::from_utf8(&s.node_id_hex).unwrap_or("?");
            let mut l2 = LineBuf::<25>::new();
            let _ = write!(l2, "ID:{}", nid);
            draw_text_2x(c, 14, 63, l2.as_str(), 24, COL_WHITE, COL_CARD);

            let mut l3 = LineBuf::<25>::new();
            let ble_tag = if s.ble_connected { "BLE:UP" } else { "BLE:--" };
            let _ = write!(
                l3,
                "906.8M SF{} P:{} {}",
                s.sf, s.peer_count, ble_tag
            );
            draw_text_2x(
                c,
                14,
                83,
                l3.as_str(),
                24,
                if s.ble_connected { COL_CYAN } else { COL_MUTED },
                COL_CARD,
            );

            draw_card(
                c,
                6,
                108,
                WIDTH - 12,
                46,
                if s.last_sas.is_some() {
                    COL_GOLD
                } else {
                    COL_CYAN
                },
                COL_CARD,
            );
            let mut l4 = LineBuf::<25>::new();
            let _ = write!(
                l4,
                "TX:{:<3} RX:{:<3} RLY:{:<3}",
                s.tx_count, s.rx_count, s.relay_count
            );
            draw_text_2x(c, 14, 114, l4.as_str(), 24, COL_CYAN, COL_CARD);

            let mut l5 = LineBuf::<25>::new();
            if let Some(sas) = s.last_sas {
                let _ = write!(l5, "SAS:{:06}  {}dBm", sas, s.last_rssi);
                draw_text_2x(c, 14, 134, l5.as_str(), 24, COL_GOLD, COL_CARD);
            } else {
                let _ = write!(
                    l5,
                    "RSSI:{}dBm SNR:{}.{}dB",
                    s.last_rssi,
                    s.last_snr_tenths / 10,
                    (s.last_snr_tenths % 10).abs()
                );
                draw_text_2x(c, 14, 134, l5.as_str(), 24, COL_WHITE, COL_CARD);
            }

            draw_card(c, 6, 160, WIDTH - 12, 46, COL_GREEN, COL_CARD);
            let hl =
                core::str::from_utf8(s.headline.get(..s.headline_len).unwrap_or(&[])).unwrap_or("");
            draw_text_2x(c, 14, 166, hl, 24, COL_GREEN, COL_CARD);

            let msg =
                core::str::from_utf8(s.last_msg.get(..s.last_msg_len).unwrap_or(&[])).unwrap_or("");
            let line_a = msg.get(..msg.len().min(24)).unwrap_or("");
            draw_text_2x(c, 14, 186, line_a, 24, COL_WHITE, COL_CARD);
        }

        // Bottom T-Deck Keyboard Compose Bar (always active on every page!)
        let bar_accent = if s.selected_peer_dm_ready {
            COL_GREEN
        } else if s.selected_peer.is_some() {
            COL_GOLD
        } else {
            COL_CYAN
        };
        draw_card(c, 6, 211, WIDTH - 12, 25, bar_accent, COL_INPUT);
        let mut comp = LineBuf::<25>::new();
        if s.compose_len > 0 {
            let typed =
                core::str::from_utf8(s.compose.get(..s.compose_len).unwrap_or(&[])).unwrap_or("");
            if s.selected_peer.is_some() {
                let start = typed.len().saturating_sub(17);
                let _ = write!(comp, "> DM:{}_", typed.get(start..).unwrap_or(""));
            } else {
                let start = typed.len().saturating_sub(16);
                let _ = write!(comp, "> GRP:{}_", typed.get(start..).unwrap_or(""));
            }
            draw_text_2x(c, 14, 216, comp.as_str(), 24, COL_GOLD, COL_INPUT);
        } else if s.selected_peer.is_some() {
            let s4 = core::str::from_utf8(&s.selected_peer_hex[..4]).unwrap_or("????");
            if s.selected_peer_dm_ready {
                let _ = write!(comp, "> DM {}: TYPE + ENT", s4);
                draw_text_2x(c, 14, 216, comp.as_str(), 24, COL_GREEN, COL_INPUT);
            } else {
                let _ = write!(comp, "> DM {} [ENT=PAIR]", s4);
                draw_text_2x(c, 14, 216, comp.as_str(), 24, COL_GOLD, COL_INPUT);
            }
        } else {
            let _ = write!(comp, "> GRP: TYPE MSG + ENT");
            draw_text_2x(c, 14, 216, comp.as_str(), 24, COL_MUTED, COL_INPUT);
        }
    }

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
            };
            tft.write_cmd(0x01, &[]); // SWRESET
            delay.delay_millis(120);
            tft.write_cmd(0x11, &[]); // SLPOUT
            delay.delay_millis(120);
            tft.write_cmd(0x3A, &[0x55]); // 16-bit RGB565
            tft.write_cmd(0x36, &[0x60]); // Landscape 320x240 (MX | MV)
            tft.write_cmd(0x21, &[]); // INVON (IPS)
            tft.write_cmd(0x13, &[]); // NORON
            tft.fill_rect(0, 0, WIDTH, HEIGHT, COL_BG);
            tft.write_cmd(0x29, &[]); // DISPON
            delay.delay_millis(20);
            tft._bl.set_high(); // Steady backlight ON once framebuffer is painted!
            tft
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
            let mut chunk = [0u8; 256];
            for i in 0..128 {
                chunk[i * 2] = hi;
                chunk[i * 2 + 1] = lo;
            }
            let mut pixels = usize::from(x1 - x + 1) * usize::from(y1 - y + 1);
            let mut spi = self.spi.borrow_mut();
            self.dc.set_low();
            self.cs.set_low();
            let _ = spi.write(&[0x2C]); // RAMWR
            self.dc.set_high();
            while pixels > 0 {
                let n = pixels.min(128);
                if let Some(slice) = chunk.get(..n * 2) {
                    let _ = spi.write(slice);
                }
                pixels -= n;
            }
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
                    let on = if row < 7 && col < 5 {
                        (g[col] & (1 << row)) != 0
                    } else {
                        false
                    };
                    let (hi, lo) = if on { (fg_hi, fg_lo) } else { (bg_hi, bg_lo) };
                    for dy in 0..2usize {
                        for dx in 0..2usize {
                            let idx = ((row * 2 + dy) * 12 + (col * 2 + dx)) * 2;
                            if let Some(dst) = buf.get_mut(idx..idx + 2) {
                                dst[0] = hi;
                                dst[1] = lo;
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

        fn draw_char_2x(&mut self, x: u16, y: u16, ch: u8, fg: u16, bg: u16) {
            St7789Tft::draw_char_2x(self, x, y, ch, fg, bg);
        }
    }

    impl DisplaySink for St7789Tft<'_, '_> {
        fn render(&mut self, s: &DisplayState) {
            self.last_state = Some(*s);
            render_dashboard(self, s);
        }

        fn dump_diagnostics(&mut self, include_fb: bool, emit: &mut dyn FnMut(&str)) {
            emit("[KESTREL DISP_STAT] board=t-deck panel=ST7789V_320x240\r\n");
            if !include_fb {
                return;
            }
            let Some(state) = self.last_state else {
                return;
            };
            let mut enc = Rle16B64Encoder::new(usize::from(WIDTH), usize::from(HEIGHT), emit);
            let mut y = 0u16;
            while y < HEIGHT {
                let mut band = BandCanvas::new(y);
                render_dashboard(&mut band, &state);
                let rows = usize::from(band.y_end - band.y_start);
                for &px in &band.pixels[..rows * usize::from(WIDTH)] {
                    enc.push_pixel(px);
                }
                y += 16;
            }
            enc.finish();
        }
    }
}
