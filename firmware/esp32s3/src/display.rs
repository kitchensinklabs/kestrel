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
                0xD5, 0x80, // Clock divide
                0xA8, 0x3F, // Multiplex 64
                0xD3, 0x00, // Display offset 0
                0x40, // Start line 0
                0x8D, 0x14, // Charge pump ON
                0x20, 0x00, // Horizontal addressing mode
                0xA1, // Segment remap
                0xC8, // COM scan dec
                0xDA, 0x12, // COM pins
                0x81, 0xCF, // Contrast
                0xD9, 0xF1, // Pre-charge
                0xDB, 0x40, // VCOMH deselect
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
                        *p = 0xFF;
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
                        *p = if invert { !col } else { col };
                    }
                }
                if let Some(p) = self.fb.get_mut(base + x + 5) {
                    *p = if invert { 0xFF } else { 0x00 };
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

            // Page 0: inverted title bar with persisted boot epoch
            let mut l0 = LineBuf::<22>::new();
            let _ = write!(l0, " KESTREL T3S3 EP:{}", s.epoch);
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

    // RGB565 dark-theme palette
    const COL_BG: u16 = 0x0842; // deep slate
    const COL_HEADER: u16 = 0x0A6B; // kestrel teal-navy
    const COL_CARD: u16 = 0x10A4; // elevated card
    const COL_WHITE: u16 = 0xFFFF;
    const COL_CYAN: u16 = 0x57FF;
    const COL_GREEN: u16 = 0x3F6A;
    const COL_GOLD: u16 = 0xFEA0;
    const COL_MUTED: u16 = 0x9CF3;

    pub struct St7789Tft<'a, 'd> {
        spi: &'a RefCell<Spi<'d, Blocking>>,
        cs: Output<'d>,
        dc: Output<'d>,
        _bl: Output<'d>,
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

        fn draw_text_2x(
            &mut self,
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
                self.draw_char_2x(x0 + (i as u16) * 12, y, ch, fg, bg);
            }
        }
    }

    impl DisplaySink for St7789Tft<'_, '_> {
        fn render(&mut self, s: &DisplayState) {
            // Top header bar
            self.fill_rect(0, 0, WIDTH, 34, COL_HEADER);
            self.draw_text_2x(10, 9, "KESTREL v1 // T-DECK", 24, COL_WHITE, COL_HEADER);

            // Role, epoch & radio status
            let mut l1 = LineBuf::<25>::new();
            let _ = write!(
                l1,
                "{} EP:{} {}",
                s.role,
                s.epoch,
                if s.radio_ok { "SX1262 OK" } else { "FAULT" }
            );
            self.draw_text_2x(
                10,
                44,
                l1.as_str(),
                25,
                if s.radio_ok { COL_GREEN } else { COL_GOLD },
                COL_BG,
            );

            // Node ID
            let nid = core::str::from_utf8(&s.node_id_hex).unwrap_or("?");
            let mut l2 = LineBuf::<25>::new();
            let _ = write!(l2, "ID: {}", nid);
            self.draw_text_2x(10, 68, l2.as_str(), 25, COL_WHITE, COL_BG);

            // RF parameters
            let mut l3 = LineBuf::<25>::new();
            let _ = write!(l3, "RF: 906.875M SF{} 0x{:04X}", s.sf, s.sync_word);
            self.draw_text_2x(10, 92, l3.as_str(), 25, COL_MUTED, COL_BG);

            // Telemetry card
            self.fill_rect(6, 114, WIDTH - 12, 54, COL_CARD);
            let mut l4 = LineBuf::<25>::new();
            let _ = write!(
                l4,
                "TX:{:<3} RX:{:<3} RLY:{:<3}",
                s.tx_count, s.rx_count, s.relay_count
            );
            self.draw_text_2x(12, 122, l4.as_str(), 24, COL_CYAN, COL_CARD);

            let mut l5 = LineBuf::<25>::new();
            if let Some(sas) = s.last_sas {
                let _ = write!(l5, "SAS:{:06}  {}dBm", sas, s.last_rssi);
                self.draw_text_2x(12, 144, l5.as_str(), 24, COL_GOLD, COL_CARD);
            } else {
                let _ = write!(
                    l5,
                    "RSSI:{}dBm SNR:{}.{}dB",
                    s.last_rssi,
                    s.last_snr_tenths / 10,
                    (s.last_snr_tenths % 10).abs()
                );
                self.draw_text_2x(12, 144, l5.as_str(), 24, COL_WHITE, COL_CARD);
            }

            // Event headline + last message
            let hl =
                core::str::from_utf8(s.headline.get(..s.headline_len).unwrap_or(&[])).unwrap_or("");
            self.draw_text_2x(10, 178, hl, 25, COL_GREEN, COL_BG);

            let msg =
                core::str::from_utf8(s.last_msg.get(..s.last_msg_len).unwrap_or(&[])).unwrap_or("");
            let line_a = msg.get(..msg.len().min(25)).unwrap_or("");
            let line_b = if msg.len() > 25 {
                msg.get(25..msg.len().min(48)).unwrap_or("")
            } else {
                ""
            };
            self.draw_text_2x(10, 200, line_a, 25, COL_WHITE, COL_BG);
            self.draw_text_2x(10, 220, line_b, 25, COL_MUTED, COL_BG);
        }
    }
}
