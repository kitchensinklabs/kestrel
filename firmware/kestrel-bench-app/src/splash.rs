// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Shared `#![no_std]` boot-splash decoders and palette helpers for all Kestrel displays.
//!
//! Decodes compact 4-bit alpha RLE assets (`assets/brand/splash/*.rle4.bin`) and 1-bit
//! row-major bitmaps (`assets/brand/splash/*_1bit.bin`) with zero heap allocation and
//! bounded, panic-free writes.

/// Obsidian dark background (`#0B0B0C`).
pub const SPLASH_BG_DARK: (u8, u8, u8) = (0x0B, 0x0B, 0x0C);
/// Paper light background (`#F4F2EE`).
pub const SPLASH_BG_PAPER: (u8, u8, u8) = (0xF4, 0xF2, 0xEE);
/// Russet kestrel accent foreground (`#C8622E`).
pub const SPLASH_FG_RUSSET: (u8, u8, u8) = (0xC8, 0x62, 0x2E);
/// Ink dark foreground (`#111111`).
pub const SPLASH_FG_INK: (u8, u8, u8) = (0x11, 0x11, 0x11);

/// Pack 8-bit `(r, g, b)` channels into 16-bit RGB565.
pub const fn rgb565_from_rgb(r: u8, g: u8, b: u8) -> u16 {
    (((r as u16) & 0xF8) << 8) | (((g as u16) & 0xFC) << 3) | ((b as u16) >> 3)
}

/// Build a 16-entry RGB565 anti-aliasing lookup table linearly blending `bg` (`alpha = 0`)
/// to `fg` (`alpha = 15`).
pub const fn blend_rgb565_lut(bg: (u8, u8, u8), fg: (u8, u8, u8)) -> [u16; 16] {
    const fn entry(bg: (u8, u8, u8), fg: (u8, u8, u8), a: u16) -> u16 {
        let inv = 15 - a;
        let r = ((bg.0 as u16 * inv + fg.0 as u16 * a + 7) / 15) as u8;
        let g = ((bg.1 as u16 * inv + fg.1 as u16 * a + 7) / 15) as u8;
        let b = ((bg.2 as u16 * inv + fg.2 as u16 * a + 7) / 15) as u8;
        rgb565_from_rgb(r, g, b)
    }
    [
        entry(bg, fg, 0),
        entry(bg, fg, 1),
        entry(bg, fg, 2),
        entry(bg, fg, 3),
        entry(bg, fg, 4),
        entry(bg, fg, 5),
        entry(bg, fg, 6),
        entry(bg, fg, 7),
        entry(bg, fg, 8),
        entry(bg, fg, 9),
        entry(bg, fg, 10),
        entry(bg, fg, 11),
        entry(bg, fg, 12),
        entry(bg, fg, 13),
        entry(bg, fg, 14),
        entry(bg, fg, 15),
    ]
}

/// Decode a `*.rle4.bin` stream into `(alpha_0_to_15, pixel_run_len)` callbacks.
///
/// Guarantees that total emitted pixels never exceed `max_pixels` and never panics on
/// truncated or malformed streams. Returns the total number of pixels emitted.
pub fn decode_rle4_runs(data: &[u8], max_pixels: usize, mut emit: impl FnMut(u8, usize)) -> usize {
    let mut i = 0usize;
    let mut emitted = 0usize;
    while emitted < max_pixels {
        let Some(&b) = data.get(i) else {
            break;
        };
        i += 1;
        let alpha = b >> 4;
        let short = usize::from(b & 0x0F);
        let run = if short != 0 {
            short
        } else {
            let (Some(&lo), Some(&hi)) = (data.get(i), data.get(i + 1)) else {
                break;
            };
            let r = usize::from(u16::from_le_bytes([lo, hi]));
            i += 2;
            if r == 0 {
                break;
            }
            r
        };
        let clamped = run.min(max_pixels - emitted);
        emit(alpha, clamped);
        emitted += clamped;
    }
    emitted
}

/// Decode a `*.rle4.bin` stream into a 1-bit row-major MSB-first framebuffer (`1 = white`,
/// `0 = black`), thresholding at `alpha >= 8` for ink.
pub fn decode_rle4_to_1bit_fb(data: &[u8], width: usize, height: usize, fb: &mut [u8]) -> usize {
    fb.fill(0xFF);
    let max_pixels = width.saturating_mul(height);
    let row_bytes = width.div_ceil(8);
    let mut px = 0usize;
    decode_rle4_runs(data, max_pixels, |alpha, run| {
        if alpha >= 8 {
            for p in px..px.saturating_add(run) {
                let y = p / width;
                let x = p % width;
                let idx = y * row_bytes + (x / 8);
                if let Some(cell) = fb.get_mut(idx) {
                    *cell &= !(0x80u8 >> (x & 7));
                }
            }
        }
        px = px.saturating_add(run);
    })
}

/// Convert a `128x64` row-major MSB-first 1-bit bitmap (`1 = ink`) into the 8-page × 128-column
/// vertical-byte framebuffer used by SSD1306 and SH1107 OLED displays (`1 = lit pixel`).
pub fn blit_1bit_to_oled_pages(src_1bit: &[u8], dst_pages: &mut [u8; 1024]) {
    dst_pages.fill(0);
    for y in 0..64usize {
        let page_off = (y / 8) * 128;
        let bit_mask = 1u8 << (y & 7);
        let row_off = y * 16;
        for bx in 0..16usize {
            let byte = src_1bit.get(row_off + bx).copied().unwrap_or(0);
            if byte == 0 {
                continue;
            }
            let base_x = bx * 8;
            for bit in 0..8usize {
                if (byte & (0x80u8 >> bit)) != 0 {
                    if let Some(cell) = dst_pages.get_mut(page_off + base_x + bit) {
                        *cell |= bit_mask;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TDECK_RLE4: &[u8] =
        include_bytes!("../../../assets/brand/splash/splash_k-wing_t-deck_320x240_rle4.bin");
    const EPD47_RLE4: &[u8] =
        include_bytes!("../../../assets/brand/splash/splash_k-wing_epaper_480x270_rle4.bin");
    const AMOLED_RLE4: &[u8] =
        include_bytes!("../../../assets/brand/splash/splash_k-wing_amoled_568x1232_rle4.bin");
    const TDONGLE_RLE4: &[u8] =
        include_bytes!("../../../assets/brand/splash/splash_k-wing_t-dongle_160x80_rle4.bin");
    const OLED_1BIT: &[u8] =
        include_bytes!("../../../assets/brand/splash/splash_k-wing_oled_128x64_1bit.bin");
    const TECHO_1BIT: &[u8] =
        include_bytes!("../../../assets/brand/splash/splash_k-wing_t-echo_200x200_1bit.bin");
    const TECHO_LITE_1BIT: &[u8] =
        include_bytes!("../../../assets/brand/splash/splash_k-wing_t-echo-lite_192x176_1bit.bin");

    #[test]
    fn embedded_splash_assets_have_exact_dimensions_and_nonzero_ink() {
        assert_eq!(OLED_1BIT.len(), 128 * 64 / 8);
        assert_eq!(TECHO_1BIT.len(), 200 * 200 / 8);
        assert_eq!(TECHO_LITE_1BIT.len(), 192 * 176 / 8);

        for (name, blob, expected) in [
            ("t-deck", TDECK_RLE4, 320 * 240),
            ("epaper47", EPD47_RLE4, 480 * 270),
            ("amoled", AMOLED_RLE4, 568 * 1232),
            ("t-dongle", TDONGLE_RLE4, 160 * 80),
        ] {
            let mut ink = 0usize;
            let total = decode_rle4_runs(blob, expected + 1024, |alpha, run| {
                if alpha >= 8 {
                    ink += run;
                }
            });
            assert_eq!(total, expected, "{name} decoded pixel count mismatch");
            assert!(
                ink > expected / 50 && ink < expected / 2,
                "{name} unexpected ink ratio: {ink}/{expected}"
            );
        }
    }

    #[test]
    fn rle4_decoder_handles_truncated_zero_and_overflow_safely() {
        assert_eq!(decode_rle4_runs(&[0xF0], 100, |_, _| {}), 0);
        assert_eq!(decode_rle4_runs(&[0xF0, 0x05], 100, |_, _| {}), 0);
        assert_eq!(
            decode_rle4_runs(&[0xF0, 0x00, 0x00, 0xF5], 100, |_, _| {}),
            0
        );
        let mut seen = 0usize;
        let emitted = decode_rle4_runs(&[0xF0, 0xFF, 0xFF], 42, |a, r| {
            assert_eq!(a, 15);
            seen += r;
        });
        assert_eq!(emitted, 42);
        assert_eq!(seen, 42);
    }

    #[test]
    fn rgb565_lut_endpoints_and_oled_blit_match() {
        let lut = blend_rgb565_lut(SPLASH_BG_DARK, SPLASH_FG_RUSSET);
        assert_eq!(lut[0], rgb565_from_rgb(0x0B, 0x0B, 0x0C));
        assert_eq!(lut[15], rgb565_from_rgb(0xC8, 0x62, 0x2E));

        let mut pages = [0u8; 1024];
        blit_1bit_to_oled_pages(OLED_1BIT, &mut pages);
        let lit_bits: u32 = pages.iter().map(|b| b.count_ones()).sum();
        let src_bits: u32 = OLED_1BIT.iter().map(|b| b.count_ones()).sum();
        assert_eq!(lit_bits, src_bits);
        assert!(lit_bits > 400);
    }
}
