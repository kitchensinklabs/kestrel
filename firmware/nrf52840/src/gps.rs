// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Zero-heap `#![no_std]` `#![forbid(unsafe_code)]` NMEA `$GNRMC`/`$GPRMC` GPS parser
//! for L76K GNSS receivers on LilyGO T-Echo & T-Echo Lite.
//!
//! Feeds verified active (`status == 'A'`) latitude, longitude, and UTC Unix seconds
//! directly into `BenchApp::set_gps_fix` -> `kestrel-geotz` for offline timezone + DST resolution.

#![forbid(unsafe_code)]

/// Validated GNSS fix extracted from an NMEA `$GNRMC` / `$GPRMC` sentence.
#[derive(Clone, Copy, Debug)]
pub struct GpsFix {
    /// Latitude in decimal degrees (`-90.0..=90.0`).
    pub lat_deg: f64,
    /// Longitude in decimal degrees (`-180.0..=180.0`).
    pub lon_deg: f64,
    /// UTC Unix timestamp in seconds.
    pub unix_secs: u64,
    /// Deep review a5-2: the most recent `$xxGGA` reported a fix with at least 4 satellites
    /// (a 3D-capable solution). RMC alone cannot tell 2D from 3D.
    pub three_d: bool,
    /// Satellite count from the most recent valid `$xxGGA`.
    pub sats: u8,
    /// HDOP in tenths from `$xxGGA` field 8 (e.g. `1.2` -> `12`, `0` if absent).
    pub hdop_tenths: u16,
    /// Mean-sea-level altitude in meters from `$xxGGA` field 9 (clamped to `-1000..=30000`).
    pub alt_m: i16,
}

/// Streaming byte-at-a-time NMEA line assembler & `$xxRMC` parser.
pub struct NmeaParser {
    buf: [u8; 128],
    len: usize,
    in_sentence: bool,
    /// Deep review a5-2 / Medium #1: quality, sats, HDOP (tenths), and MSL altitude (m) from
    /// the last valid `$xxGGA`.
    gga_quality: u8,
    gga_sats: u8,
    gga_hdop_tenths: u16,
    gga_alt_m: i16,
}

impl NmeaParser {
    /// Construct a fresh parser.
    pub const fn new() -> Self {
        Self {
            buf: [0u8; 128],
            len: 0,
            in_sentence: false,
            gga_quality: 0,
            gga_sats: 0,
            gga_hdop_tenths: 0,
            gga_alt_m: 0,
        }
    }

    /// Feed one UART byte; returns `Some(GpsFix)` whenever a valid active RMC sentence completes.
    pub fn push_byte(&mut self, b: u8) -> Option<GpsFix> {
        if b == b'$' {
            self.len = 0;
            self.in_sentence = true;
            return None;
        }
        if !self.in_sentence {
            return None;
        }
        if b == b'\r' || b == b'\n' {
            self.in_sentence = false;
            let n = self.len;
            self.len = 0;
            let line = self.buf.get(..n)?;
            if let Some((quality, sats, hdop_tenths, alt_m)) = parse_gga_meta(line) {
                self.gga_quality = quality;
                self.gga_sats = sats;
                self.gga_hdop_tenths = hdop_tenths;
                self.gga_alt_m = alt_m;
                return None;
            }
            let three_d = self.gga_quality > 0 && self.gga_sats >= 4;
            return parse_rmc_body(line).map(|fix| GpsFix {
                three_d,
                sats: self.gga_sats,
                hdop_tenths: self.gga_hdop_tenths,
                alt_m: self.gga_alt_m,
                ..fix
            });
        }
        if let Some(dst) = self.buf.get_mut(self.len) {
            *dst = b;
            self.len += 1;
        } else {
            self.in_sentence = false;
            self.len = 0;
        }
        None
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'A'..=b'F' => Some(b - b'A' + 10),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn parse_u32_ascii(s: &[u8]) -> Option<u32> {
    if s.is_empty() {
        return None;
    }
    let mut v = 0u32;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(v)
}

fn parse_nmea_coord(field: &[u8], deg_digits: usize, hemi: &[u8]) -> Option<f64> {
    let dot = field.iter().position(|&b| b == b'.')?;
    if dot < deg_digits + 2 {
        return None;
    }
    let deg = parse_u32_ascii(field.get(..deg_digits)?)?;
    let min_int = parse_u32_ascii(field.get(deg_digits..dot)?)?;
    if min_int >= 60 {
        return None;
    }
    let frac_slice = field.get(dot + 1..)?;
    let mut frac_val = 0u32;
    let mut frac_scale = 1.0f64;
    for &b in frac_slice.iter().take(6) {
        if !b.is_ascii_digit() {
            return None;
        }
        frac_val = frac_val * 10 + u32::from(b - b'0');
        frac_scale *= 10.0;
    }
    let mins = f64::from(min_int) + f64::from(frac_val) / frac_scale;
    let mut val = f64::from(deg) + mins / 60.0;
    match hemi.first().copied()? {
        b'N' | b'E' => {}
        b'S' | b'W' => val = -val,
        _ => return None,
    }
    Some(val)
}

/// Howard Hinnant civil-from-days inverse: `(year, month 1..=12, day 1..=31)` -> days since 1970-01-01.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if m > 2 {
        i64::from(m - 3)
    } else {
        i64::from(m + 9)
    };
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn parse_rmc_body(body: &[u8]) -> Option<GpsFix> {
    let star = body.iter().position(|&b| b == b'*')?;
    let data = body.get(..star)?;
    let cks = body.get(star + 1..star + 3)?;
    let expected = (hex_nibble(*cks.first()?)? << 4) | hex_nibble(*cks.get(1)?)?;
    let mut actual = 0u8;
    for &b in data {
        actual ^= b;
    }
    if actual != expected {
        return None;
    }

    let mut fields: [&[u8]; 12] = [&[]; 12];
    let mut fi = 0usize;
    let mut start = 0usize;
    for (i, &b) in data.iter().enumerate() {
        if b == b',' {
            if let Some(slot) = fields.get_mut(fi) {
                *slot = data.get(start..i).unwrap_or(&[]);
                fi += 1;
            }
            start = i + 1;
        }
    }
    if let Some(slot) = fields.get_mut(fi) {
        *slot = data.get(start..).unwrap_or(&[]);
        fi += 1;
    }
    if fi < 10 {
        return None;
    }

    // Talker sentence must end in "RMC" (e.g. GPRMC, GNRMC, GLRMC).
    let tag = fields[0];
    if tag.len() != 5 || tag.get(2..5) != Some(b"RMC") {
        return None;
    }
    // Status field must be 'A' (active valid fix).
    if fields[2] != b"A" {
        return None;
    }

    // Time: hhmmss(.ss)
    let tf = fields[1];
    if tf.len() < 6 {
        return None;
    }
    let hh = parse_u32_ascii(tf.get(0..2)?)?;
    let mm = parse_u32_ascii(tf.get(2..4)?)?;
    let ss = parse_u32_ascii(tf.get(4..6)?)?;
    if hh > 23 || mm > 59 || ss > 60 {
        return None;
    }

    // Date: ddmmyy
    let df = fields[9];
    if df.len() != 6 {
        return None;
    }
    let dd = parse_u32_ascii(df.get(0..2)?)?;
    let mo = parse_u32_ascii(df.get(2..4)?)?;
    let yy = parse_u32_ascii(df.get(4..6)?)?;
    if !(1..=12).contains(&mo) {
        return None;
    }
    let year = 2000i64 + i64::from(yy);
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match mo {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap {
                29
            } else {
                28
            }
        }
        _ => return None,
    };
    if dd < 1 || dd > max_day {
        return None;
    }
    let days = days_from_civil(year, mo, dd);
    if days < 0 {
        return None;
    }
    let unix_secs =
        (days as u64) * 86_400 + u64::from(hh) * 3600 + u64::from(mm) * 60 + u64::from(ss);

    let lat_deg = parse_nmea_coord(fields[3], 2, fields[4])?;
    let lon_deg = parse_nmea_coord(fields[5], 3, fields[6])?;
    if !(-90.0..=90.0).contains(&lat_deg) || !(-180.0..=180.0).contains(&lon_deg) {
        return None;
    }

    Some(GpsFix {
        lat_deg,
        lon_deg,
        unix_secs,
        three_d: false,
        sats: 0,
        hdop_tenths: 0,
        alt_m: 0,
    })
}

/// Parse an unsigned decimal string (e.g. `1.2` -> `12`) into tenths, `0` on empty/invalid.
fn parse_tenths_u16(s: &[u8]) -> u16 {
    let mut val = 0u16;
    let mut saw = false;
    let mut after_dot = false;
    for &b in s {
        if b == b'.' && !after_dot {
            after_dot = true;
            continue;
        }
        if !b.is_ascii_digit() {
            return 0;
        }
        saw = true;
        let d = u16::from(b - b'0');
        if after_dot {
            return val.saturating_mul(10).saturating_add(d);
        }
        val = val.saturating_mul(10).saturating_add(d);
    }
    if saw {
        val.saturating_mul(10)
    } else {
        0
    }
}

/// Parse a signed decimal altitude in meters (e.g. `545.4` -> `545`, `-12.3` -> `-12`),
/// clamped to `[-1000, 30000]`.
fn parse_alt_m_i16(s: &[u8]) -> i16 {
    let mut neg = false;
    let mut i = 0usize;
    if let Some(&b'-') = s.first() {
        neg = true;
        i = 1;
    } else if let Some(&b'+') = s.first() {
        i = 1;
    }
    let mut mag = 0i32;
    let mut saw = false;
    while let Some(&b) = s.get(i) {
        if b == b'.' {
            break;
        }
        if !b.is_ascii_digit() {
            return 0;
        }
        saw = true;
        mag = mag.saturating_mul(10).saturating_add(i32::from(b - b'0'));
        if mag > 30_000 {
            mag = 30_000;
            break;
        }
        i += 1;
    }
    if !saw {
        return 0;
    }
    let v = if neg { -mag } else { mag };
    if v < -1_000 {
        -1_000
    } else if v > 30_000 {
        30_000
    } else {
        v as i16
    }
}

/// Deep review a5-2 / Medium #1: parse a checksummed `$xxGGA` sentence into
/// `(fix quality, satellites, hdop_tenths, alt_m)`.
fn parse_gga_meta(body: &[u8]) -> Option<(u8, u8, u16, i16)> {
    let star = body.iter().position(|&b| b == b'*')?;
    let data = body.get(..star)?;
    let cks = body.get(star + 1..star + 3)?;
    let expected = (hex_nibble(*cks.first()?)? << 4) | hex_nibble(*cks.get(1)?)?;
    let actual = data.iter().fold(0u8, |acc, &b| acc ^ b);
    if actual != expected {
        return None;
    }
    let mut fields = data.split(|&b| b == b',');
    let tag = fields.next()?;
    if tag.len() != 5 || tag.get(2..5) != Some(b"GGA") {
        return None;
    }
    // Fields after the tag: time(0), lat(1), N/S(2), lon(3), E/W(4), quality(5), sats(6),
    // hdop(7), altitude_m(8).
    let quality = fields.nth(5)?;
    let sats = fields.next()?;
    let hdop = fields.next().unwrap_or(&[]);
    let alt = fields.next().unwrap_or(&[]);
    let quality = u8::try_from(parse_u32_ascii(quality).unwrap_or(0)).unwrap_or(0);
    let sats = u8::try_from(parse_u32_ascii(sats).unwrap_or(0)).unwrap_or(u8::MAX);
    let hdop_tenths = parse_tenths_u16(hdop);
    let alt_m = parse_alt_m_i16(alt);
    Some((quality, sats, hdop_tenths, alt_m))
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use super::*;

    fn push_nmea(p: &mut NmeaParser, body: &str) -> Option<GpsFix> {
        let mut cks = 0u8;
        for &b in body.as_bytes() {
            cks ^= b;
        }
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        let mut got = None;
        let _ = p.push_byte(b'$');
        for &b in body.as_bytes() {
            if let Some(f) = p.push_byte(b) {
                got = Some(f);
            }
        }
        for b in [
            b'*',
            HEX[usize::from(cks >> 4)],
            HEX[usize::from(cks & 0x0F)],
            b'\r',
            b'\n',
        ] {
            if let Some(f) = p.push_byte(b) {
                got = Some(f);
            }
        }
        got
    }

    #[test]
    fn gga_extracts_sats_hdop_and_altitude_for_rmc_fix() {
        let mut p = NmeaParser::new();
        let rmc = "GNRMC,123519,A,4807.038,N,01131.000,E,022.4,084.4,230326,003.1,W";
        assert!(push_nmea(
            &mut p,
            "GNGGA,123519,4807.038,N,01131.000,E,1,08,1.4,545.4,M,46.9,M,,"
        )
        .is_none());
        let fix = push_nmea(&mut p, rmc).expect("valid active RMC fix");
        assert!(fix.three_d);
        assert_eq!(fix.sats, 8);
        assert_eq!(fix.hdop_tenths, 14);
        assert_eq!(fix.alt_m, 545);

        // Negative altitude (Death Valley / below sea level) and missing HDOP.
        assert!(push_nmea(
            &mut p,
            "GPGGA,123520,3614.000,N,11649.000,W,1,05,,-85.7,M,0.0,M,,"
        )
        .is_none());
        let fix2 = push_nmea(&mut p, rmc).expect("valid active RMC fix 2");
        assert!(fix2.three_d);
        assert_eq!(fix2.sats, 5);
        assert_eq!(fix2.hdop_tenths, 0);
        assert_eq!(fix2.alt_m, -85);

        // Point 7 edge cases (`@claude` 1798874965923):
        // - Trailing-dot HDOP `9.` must parse as 90 tenths (9.0 -> 45 m), NOT 9 (0.9 -> 5 m).
        // - Explicit `+` sign on altitude `+12.3` must parse as 12 m, NOT 0.
        assert!(push_nmea(
            &mut p,
            "GNGGA,123521,4807.038,N,01131.000,E,1,07,9.,+12.3,M,0.0,M,,"
        )
        .is_none());
        let fix3 = push_nmea(&mut p, rmc).expect("valid active RMC fix 3");
        assert!(fix3.three_d);
        assert_eq!(fix3.sats, 7);
        assert_eq!(fix3.hdop_tenths, 90);
        assert_eq!(fix3.alt_m, 12);

        // Non-integer quality (`1.0`) / sats (`8.0`) must be rejected cleanly (0).
        assert!(push_nmea(
            &mut p,
            "GNGGA,123522,4807.038,N,01131.000,E,1.0,8.0,1.2,100.0,M,0.0,M,,"
        )
        .is_none());
        let fix4 = push_nmea(&mut p, rmc).expect("valid active RMC fix 4");
        assert!(!fix4.three_d);
        assert_eq!(fix4.sats, 0);
    }
}
