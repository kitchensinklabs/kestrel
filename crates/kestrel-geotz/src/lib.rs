// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Zero-heap `#![no_std]` `#![forbid(unsafe_code)]` offline coordinate-to-timezone
//! resolver with local-hour DST support for Kestrel nodes.
//!
//! Adapted and enhanced from `geotz-embedded` (Copyright (c) 2026 Off by One /
//! John Stockdale, BSD-3-Clause). Timezone boundary grid (`data/tz_grid.bin`) is
//! © OpenStreetMap contributors via `timezone-boundary-builder` (ODbL 1.0);
//! offsets and DST rules come from the public-domain IANA Time Zone Database.
//!
//! ## Enhancements over C `geotz-embedded` 0.1.0
//! - **Local-hour DST transitions** via [`lookup_unix`]: DST flips at the real
//!   transition hour (`02:00` local time for US/AU/NZ/etc., `01:00 UTC` for EU)
//!   instead of UTC midnight, eliminating the ~24-hour boundary skew.
//! - **Zero global mutable state:** manual override & coordinate state live in
//!   [`GeoTzResolver`], safe for multi-instance and concurrent use.
//! - **Works on GPS and non-GPS nodes alike:** [`GeoTzResolver`] anchors a UTC
//!   epoch + monotonic clock timestamp + coordinates (from onboard GPS, Web SPA /
//!   companion sync, or peer position telemetry) and computes exact local wall
//!   time (`YYYY-MM-DD HH:MM UTC±HH:MM`) with zero heap allocation.
//! - **Memory-safe bounds-checked `.rodata` RLE binary (`176,331` bytes).**

#![no_std]
#![forbid(unsafe_code)]

const TZ_LAT_CELLS: usize = 1800;
const TZ_LON_CELLS: usize = 3600;
const ROW_OFFSETS_BYTES: usize = TZ_LAT_CELLS * 4;

/// Embedded binary grid: `1800 * u32 LE` row offsets followed by `169,131` bytes of
/// 3-byte RLE entries `(region_id: u8, run_len: u16 LE)`.
static TZ_GRID_BIN: &[u8] = include_bytes!("../data/tz_grid.bin");

/// DST rule entry describing start/end Nth-weekday transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DstRule {
    start_month: u8,
    start_week: u8,
    start_dow: u8,
    end_month: u8,
    end_week: u8,
    end_dow: u8,
    dst_offset_qh: i8,
    southern: bool,
    /// `true` for EU-style synchronized `01:00 UTC` transitions (`rule 2` / `rule 7`).
    eu_utc_01: bool,
}

/// Region table entry: standard offset in quarter-hours + DST rule index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Region {
    base_offset_qh: i8,
    dst_rule_id: u8,
}

const DST_RULES: [DstRule; 11] = [
    DstRule {
        start_month: 0,
        start_week: 0,
        start_dow: 0,
        end_month: 0,
        end_week: 0,
        end_dow: 0,
        dst_offset_qh: 0,
        southern: false,
        eu_utc_01: false,
    }, // 0: none
    DstRule {
        start_month: 4,
        start_week: 5,
        start_dow: 5,
        end_month: 10,
        end_week: 5,
        end_dow: 5,
        dst_offset_qh: 4,
        southern: false,
        eu_utc_01: false,
    }, // 1: Egypt
    DstRule {
        start_month: 3,
        start_week: 5,
        start_dow: 0,
        end_month: 10,
        end_week: 5,
        end_dow: 0,
        dst_offset_qh: 4,
        southern: false,
        eu_utc_01: true,
    }, // 2: EU (01:00 UTC)
    DstRule {
        start_month: 3,
        start_week: 2,
        start_dow: 0,
        end_month: 11,
        end_week: 1,
        end_dow: 0,
        dst_offset_qh: 4,
        southern: false,
        eu_utc_01: false,
    }, // 3: US/NA (02:00 local)
    DstRule {
        start_month: 9,
        start_week: 1,
        start_dow: 0,
        end_month: 4,
        end_week: 1,
        end_dow: 0,
        dst_offset_qh: 4,
        southern: true,
        eu_utc_01: false,
    }, // 4: Chile
    DstRule {
        start_month: 10,
        start_week: 1,
        start_dow: 0,
        end_month: 4,
        end_week: 1,
        end_dow: 0,
        dst_offset_qh: 4,
        southern: true,
        eu_utc_01: false,
    }, // 5: Australia
    DstRule {
        start_month: 9,
        start_week: 5,
        start_dow: 0,
        end_month: 4,
        end_week: 1,
        end_dow: 0,
        dst_offset_qh: 4,
        southern: true,
        eu_utc_01: false,
    }, // 6: New Zealand
    DstRule {
        start_month: 3,
        start_week: 5,
        start_dow: 0,
        end_month: 10,
        end_week: 5,
        end_dow: 0,
        dst_offset_qh: 8,
        southern: false,
        eu_utc_01: true,
    }, // 7: Troll (Antarctica)
    DstRule {
        start_month: 4,
        start_week: 2,
        start_dow: 6,
        end_month: 10,
        end_week: 5,
        end_dow: 6,
        dst_offset_qh: 4,
        southern: false,
        eu_utc_01: false,
    }, // 8: Palestine
    DstRule {
        start_month: 3,
        start_week: 5,
        start_dow: 5,
        end_month: 10,
        end_week: 5,
        end_dow: 0,
        dst_offset_qh: 4,
        southern: false,
        eu_utc_01: false,
    }, // 9: Israel
    DstRule {
        start_month: 10,
        start_week: 1,
        start_dow: 0,
        end_month: 4,
        end_week: 1,
        end_dow: 0,
        dst_offset_qh: 2,
        southern: true,
        eu_utc_01: false,
    }, // 10: Lord Howe (+30m)
];

const REGIONS: [Region; 61] = [
    Region {
        base_offset_qh: 0,
        dst_rule_id: 0,
    },
    Region {
        base_offset_qh: 12,
        dst_rule_id: 0,
    },
    Region {
        base_offset_qh: 4,
        dst_rule_id: 0,
    },
    Region {
        base_offset_qh: 8,
        dst_rule_id: 0,
    },
    Region {
        base_offset_qh: 8,
        dst_rule_id: 1,
    },
    Region {
        base_offset_qh: 4,
        dst_rule_id: 2,
    },
    Region {
        base_offset_qh: -40,
        dst_rule_id: 3,
    },
    Region {
        base_offset_qh: -36,
        dst_rule_id: 3,
    },
    Region {
        base_offset_qh: -16,
        dst_rule_id: 0,
    },
    Region {
        base_offset_qh: -12,
        dst_rule_id: 0,
    },
    Region {
        base_offset_qh: -20,
        dst_rule_id: 0,
    },
    Region {
        base_offset_qh: -24,
        dst_rule_id: 0,
    },
    Region {
        base_offset_qh: -28,
        dst_rule_id: 3,
    },
    Region {
        base_offset_qh: -24,
        dst_rule_id: 3,
    },
    Region {
        base_offset_qh: -28,
        dst_rule_id: 0,
    },
    Region {
        base_offset_qh: -20,
        dst_rule_id: 3,
    },
    Region {
        base_offset_qh: -16,
        dst_rule_id: 3,
    },
    Region {
        base_offset_qh: -32,
        dst_rule_id: 3,
    },
    Region {
        base_offset_qh: -12,
        dst_rule_id: 3,
    },
    Region {
        base_offset_qh: -8,
        dst_rule_id: 0,
    },
    Region {
        base_offset_qh: -8,
        dst_rule_id: 2,
    },
    Region {
        base_offset_qh: -16,
        dst_rule_id: 4,
    },
    Region {
        base_offset_qh: -14,
        dst_rule_id: 3,
    },
    Region {
        base_offset_qh: 32,
        dst_rule_id: 0,
    },
    Region {
        base_offset_qh: 28,
        dst_rule_id: 0,
    },
    Region {
        base_offset_qh: 40,
        dst_rule_id: 0,
    },
    Region {
        base_offset_qh: 40,
        dst_rule_id: 5,
    },
    Region {
        base_offset_qh: 20,
        dst_rule_id: 0,
    },
    Region {
        base_offset_qh: 48,
        dst_rule_id: 6,
    },
    Region {
        base_offset_qh: 0,
        dst_rule_id: 7,
    },
    Region {
        base_offset_qh: 48,
        dst_rule_id: 0,
    },
    Region {
        base_offset_qh: 16,
        dst_rule_id: 0,
    },
    Region {
        base_offset_qh: 8,
        dst_rule_id: 2,
    },
    Region {
        base_offset_qh: 24,
        dst_rule_id: 0,
    },
    Region {
        base_offset_qh: 36,
        dst_rule_id: 0,
    },
    Region {
        base_offset_qh: 22,
        dst_rule_id: 0,
    },
    Region {
        base_offset_qh: 8,
        dst_rule_id: 8,
    },
    Region {
        base_offset_qh: 8,
        dst_rule_id: 9,
    },
    Region {
        base_offset_qh: 18,
        dst_rule_id: 0,
    },
    Region {
        base_offset_qh: 23,
        dst_rule_id: 0,
    },
    Region {
        base_offset_qh: 44,
        dst_rule_id: 0,
    },
    Region {
        base_offset_qh: 14,
        dst_rule_id: 0,
    },
    Region {
        base_offset_qh: 26,
        dst_rule_id: 0,
    },
    Region {
        base_offset_qh: -4,
        dst_rule_id: 2,
    },
    Region {
        base_offset_qh: 0,
        dst_rule_id: 2,
    },
    Region {
        base_offset_qh: -4,
        dst_rule_id: 0,
    },
    Region {
        base_offset_qh: 38,
        dst_rule_id: 5,
    },
    Region {
        base_offset_qh: 38,
        dst_rule_id: 0,
    },
    Region {
        base_offset_qh: 35,
        dst_rule_id: 0,
    },
    Region {
        base_offset_qh: 42,
        dst_rule_id: 10,
    },
    Region {
        base_offset_qh: -40,
        dst_rule_id: 0,
    },
    Region {
        base_offset_qh: -44,
        dst_rule_id: 0,
    },
    Region {
        base_offset_qh: -48,
        dst_rule_id: 0,
    },
    Region {
        base_offset_qh: -32,
        dst_rule_id: 0,
    },
    Region {
        base_offset_qh: -36,
        dst_rule_id: 0,
    },
    Region {
        base_offset_qh: 52,
        dst_rule_id: 0,
    },
    Region {
        base_offset_qh: 51,
        dst_rule_id: 6,
    },
    Region {
        base_offset_qh: -24,
        dst_rule_id: 4,
    },
    Region {
        base_offset_qh: 56,
        dst_rule_id: 0,
    },
    Region {
        base_offset_qh: -38,
        dst_rule_id: 0,
    },
    Region {
        base_offset_qh: 44,
        dst_rule_id: 5,
    },
];

/// Result of an offline timezone lookup.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TzResult {
    /// Total UTC offset in minutes (`std_offset_min + dst_offset_min`).
    pub total_offset_min: i16,
    /// Standard (non-DST) UTC offset in minutes.
    pub std_offset_min: i16,
    /// Active DST offset in minutes (`0` when DST is inactive or absent).
    pub dst_offset_min: i16,
    /// `true` if this region observes daylight-saving time.
    pub has_dst: bool,
    /// `true` if daylight-saving time is active at the queried instant/date.
    pub dst_active: bool,
    /// Internal region table index (`0..61`, `0` = UTC/manual).
    pub region_id: u8,
}

/// Proleptic Gregorian civil calendar date & time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CivilDateTime {
    /// Calendar year (e.g. `2026`).
    pub year: i32,
    /// Calendar month (`1..=12`).
    pub month: u8,
    /// Day of month (`1..=31`).
    pub day: u8,
    /// Hour (`0..=23`).
    pub hour: u8,
    /// Minute (`0..=59`).
    pub minute: u8,
    /// Second (`0..=59`).
    pub second: u8,
}

/// Convert Unix epoch seconds (signed) to proleptic Gregorian [`CivilDateTime`] in O(1)
/// integer math (Howard Hinnant's civil-from-days algorithm).
/// Clamps extreme timestamps to `1970-01-01..=9999-12-31` (`KST-24`).
#[must_use]
pub fn unix_to_civil(unix_secs: i64) -> CivilDateTime {
    // 9999-12-31T23:59:59Z = 253_402_300_799
    let clamped = unix_secs.clamp(0, 253_402_300_799);
    let days = clamped.div_euclid(86_400);
    let secs_of_day = clamped.rem_euclid(86_400);

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (y + i64::from(m <= 2)) as i32;

    let hour = (secs_of_day / 3600) as u8;
    let minute = ((secs_of_day % 3600) / 60) as u8;
    let second = (secs_of_day % 60) as u8;

    CivilDateTime {
        year,
        month: m as u8,
        day: d as u8,
        hour,
        minute,
        second,
    }
}

/// Convert civil date (midnight `00:00:00`) to Unix epoch days (inverse of [`unix_to_civil`]).
#[must_use]
pub fn civil_to_days(year: i32, month: u8, day: u8) -> i64 {
    let m = i64::from(month.clamp(1, 12));
    let d = i64::from(day.clamp(1, 31));
    let y = i64::from(year) - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = (if m > 2 { m - 3 } else { m + 9 }) as u64;
    let doy = (153 * mp + 2) / 5 + (d as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Format a UTC offset in minutes as `±HH:MM` (e.g. `"-08:00"`, `"+05:45"`, `"+00:00"`).
#[must_use]
pub fn format_utc_offset(offset_min: i16) -> [u8; 6] {
    let neg = offset_min < 0;
    let abs_m = i32::from(offset_min).unsigned_abs();
    let hh = (abs_m / 60).min(99) as u8;
    let mm = (abs_m % 60) as u8;
    [
        if neg { b'-' } else { b'+' },
        b'0' + (hh / 10),
        b'0' + (hh % 10),
        b':',
        b'0' + (mm / 10),
        b'0' + (mm % 10),
    ]
}

fn days_in_month(year: i32, month: u8) -> u8 {
    const DIM: [u8; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if month == 2 && (year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)) {
        return 29;
    }
    let idx = usize::from(month.saturating_sub(1));
    DIM.get(idx).copied().unwrap_or(30)
}

fn day_of_week(year: i32, month: u8, day: u8) -> u8 {
    const T: [i64; 12] = [0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4];
    let mut y = i64::from(year);
    let m = month.clamp(1, 12);
    if m < 3 {
        y -= 1;
    }
    let t_val = T.get(usize::from(m - 1)).copied().unwrap_or(0);
    let dow =
        (y + y.div_euclid(4) - y.div_euclid(100) + y.div_euclid(400) + t_val + i64::from(day))
            .rem_euclid(7);
    dow as u8
}

fn nth_weekday_of_month(year: i32, month: u8, week: u8, dow: u8) -> u8 {
    if week == 5 {
        let last_day = days_in_month(year, month);
        let last_dow = day_of_week(year, month, last_day);
        let diff = (last_dow + 7 - dow) % 7;
        return last_day.saturating_sub(diff);
    }
    let first_dow = day_of_week(year, month, 1);
    let first_occ = 1 + ((dow + 7 - first_dow) % 7);
    first_occ.saturating_add(week.saturating_sub(1).saturating_mul(7))
}

fn is_dst_active_date(year: i32, month: u8, day: u8, rule: &DstRule) -> bool {
    let start_day = nth_weekday_of_month(year, rule.start_month, rule.start_week, rule.start_dow);
    let end_day = nth_weekday_of_month(year, rule.end_month, rule.end_week, rule.end_dow);
    let cur = u16::from(month) * 100 + u16::from(day);
    let start = u16::from(rule.start_month) * 100 + u16::from(start_day);
    let end = u16::from(rule.end_month) * 100 + u16::from(end_day);
    if rule.southern {
        cur >= start || cur < end
    } else {
        cur >= start && cur < end
    }
}

/// Evaluate whether DST is active at exact UTC Unix timestamp `utc_unix_secs`.
///
/// - For EU rules (`eu_utc_01 == true`): transitions occur at `01:00 UTC`.
/// - For non-EU rules: spring-forward occurs at `02:00` local standard time, and
///   fall-back occurs at `02:00` local DST time (`= 02:00 - dst_offset` local standard time).
fn is_dst_active_unix(utc_unix_secs: i64, std_offset_min: i16, rule: &DstRule) -> bool {
    let std_offset_s = i64::from(std_offset_min) * 60;
    let dst_offset_s = i64::from(rule.dst_offset_qh) * 900;
    let ref_civil = if rule.eu_utc_01 {
        unix_to_civil(utc_unix_secs)
    } else {
        unix_to_civil(utc_unix_secs.saturating_add(std_offset_s))
    };
    let year = ref_civil.year;
    let start_day = nth_weekday_of_month(year, rule.start_month, rule.start_week, rule.start_dow);
    let end_day = nth_weekday_of_month(year, rule.end_month, rule.end_week, rule.end_dow);

    let (start_utc, end_utc) = if rule.eu_utc_01 {
        let s = civil_to_days(year, rule.start_month, start_day) * 86_400 + 3_600;
        let e = civil_to_days(year, rule.end_month, end_day) * 86_400 + 3_600;
        (s, e)
    } else {
        // Spring forward at 02:00 local standard time -> UTC = local_midnight + 7200 - std_offset
        let s = civil_to_days(year, rule.start_month, start_day) * 86_400 + 7_200 - std_offset_s;
        // Fall back at 02:00 local DST time -> UTC = local_midnight + 7200 - (std_offset + dst_offset)
        let e = civil_to_days(year, rule.end_month, end_day) * 86_400 + 7_200
            - (std_offset_s + dst_offset_s);
        (s, e)
    };

    if rule.southern {
        utc_unix_secs >= start_utc || utc_unix_secs < end_utc
    } else {
        utc_unix_secs >= start_utc && utc_unix_secs < end_utc
    }
}

/// Look up the region ID (`0..61`) from the embedded 0.1° RLE grid.
#[must_use]
pub fn grid_region_id(lat: f64, lon: f64) -> u8 {
    if lat.is_nan() || lon.is_nan() {
        return 0;
    }
    let lat_c = lat.clamp(-90.0, 89.99);
    let lon_c = lon.clamp(-180.0, 179.99);

    let lat_idx = (((lat_c + 90.0) * 10.0) as usize).min(TZ_LAT_CELLS - 1);
    let lon_idx = (((lon_c + 180.0) * 10.0) as usize).min(TZ_LON_CELLS - 1);

    let off_pos = lat_idx * 4;
    let Some(&[b0, b1, b2, b3]) = TZ_GRID_BIN.get(off_pos..off_pos + 4) else {
        return 0;
    };
    let row_off = u32::from_le_bytes([b0, b1, b2, b3]) as usize;
    let Some(rle) = TZ_GRID_BIN.get(ROW_OFFSETS_BYTES..) else {
        return 0;
    };

    let mut offset = row_off;
    let mut col = 0usize;
    while col <= lon_idx {
        let Some(&[value, c0, c1]) = rle.get(offset..offset + 3) else {
            return 0;
        };
        let count = usize::from(u16::from_le_bytes([c0, c1]));
        if count == 0 {
            return 0;
        }
        if col + count > lon_idx {
            return value;
        }
        col += count;
        offset += 3;
    }
    0
}

/// Stateless date-granularity timezone lookup (compatible with C `geotz-embedded` `tz_lookup`).
#[must_use]
pub fn lookup_date(lat: f64, lon: f64, utc_year: i32, utc_month: u8, utc_day: u8) -> TzResult {
    let region_id = grid_region_id(lat, lon);
    let region = REGIONS
        .get(usize::from(region_id))
        .copied()
        .unwrap_or(REGIONS[0]);
    let std_offset_min = i16::from(region.base_offset_qh) * 15;
    let mut res = TzResult {
        total_offset_min: std_offset_min,
        std_offset_min,
        dst_offset_min: 0,
        has_dst: false,
        dst_active: false,
        region_id,
    };

    if region.dst_rule_id > 0 {
        if let Some(rule) = DST_RULES.get(usize::from(region.dst_rule_id)) {
            res.has_dst = true;
            if is_dst_active_date(utc_year, utc_month.clamp(1, 12), utc_day.clamp(1, 31), rule) {
                res.dst_active = true;
                res.dst_offset_min = i16::from(rule.dst_offset_qh) * 15;
                res.total_offset_min = res.std_offset_min.saturating_add(res.dst_offset_min);
            }
        }
    }
    res
}

/// Stateless local-hour-accurate timezone lookup at an exact Unix UTC timestamp.
#[must_use]
pub fn lookup_unix(lat: f64, lon: f64, utc_unix_secs: i64) -> TzResult {
    let region_id = grid_region_id(lat, lon);
    let region = REGIONS
        .get(usize::from(region_id))
        .copied()
        .unwrap_or(REGIONS[0]);
    let std_offset_min = i16::from(region.base_offset_qh) * 15;
    let mut res = TzResult {
        total_offset_min: std_offset_min,
        std_offset_min,
        dst_offset_min: 0,
        has_dst: false,
        dst_active: false,
        region_id,
    };

    if region.dst_rule_id > 0 {
        if let Some(rule) = DST_RULES.get(usize::from(region.dst_rule_id)) {
            res.has_dst = true;
            if is_dst_active_unix(utc_unix_secs, std_offset_min, rule) {
                res.dst_active = true;
                res.dst_offset_min = i16::from(rule.dst_offset_qh) * 15;
                res.total_offset_min = res.std_offset_min.saturating_add(res.dst_offset_min);
            }
        }
    }
    res
}

/// Stateful per-node timezone & local wall-clock resolver usable on both GPS-equipped
/// and non-GPS Kestrel nodes (synced via GPS fix, Web SPA, companion CLI, or manual offset).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GeoTzResolver {
    /// Optional manual UTC offset override in minutes (`Some(min)` bypasses coordinate grid).
    manual_offset_min: Option<i16>,
    /// Last known position in `1e-5` degrees (`(lat_e5, lon_e5)`).
    coords_e5: Option<(i32, i32)>,
    /// Last resolved timezone result.
    cached_tz: TzResult,
    /// UTC Unix timestamp anchor (seconds) paired with monotonic clock anchor (ms).
    utc_anchor_secs: Option<i64>,
    /// Monotonic clock milliseconds corresponding to `utc_anchor_secs`.
    mono_anchor_ms: u64,
}

impl Default for GeoTzResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl GeoTzResolver {
    /// Construct an unpositioned UTC resolver (`UTC+00:00`, auto mode).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            manual_offset_min: None,
            coords_e5: None,
            cached_tz: TzResult {
                total_offset_min: 0,
                std_offset_min: 0,
                dst_offset_min: 0,
                has_dst: false,
                dst_active: false,
                region_id: 0,
            },
            utc_anchor_secs: None,
            mono_anchor_ms: 0,
        }
    }

    /// Set a manual UTC offset override in minutes (clamped to `-720..=840`).
    pub fn set_manual_offset(&mut self, offset_min: i16) {
        let clamped = offset_min.clamp(-720, 840);
        self.manual_offset_min = Some(clamped);
        self.cached_tz = TzResult {
            total_offset_min: clamped,
            std_offset_min: clamped,
            dst_offset_min: 0,
            has_dst: false,
            dst_active: false,
            region_id: 0,
        };
    }

    /// Clear manual override and resume automatic coordinate-based resolution.
    pub fn set_auto(&mut self, now_ms: u64) {
        self.manual_offset_min = None;
        self.recompute(now_ms);
    }

    /// Whether a manual timezone override is active.
    #[must_use]
    pub const fn is_manual(&self) -> bool {
        self.manual_offset_min.is_some()
    }

    /// Update the node's geographic coordinates (degrees) from GPS or companion/SPA sync.
    pub fn set_coords(&mut self, lat: f64, lon: f64, now_ms: u64) -> TzResult {
        if !lat.is_nan() && !lon.is_nan() {
            let lat_e5 = (lat.clamp(-90.0, 90.0) * 100_000.0) as i32;
            let lon_e5 = (lon.clamp(-180.0, 180.0) * 100_000.0) as i32;
            self.coords_e5 = Some((lat_e5, lon_e5));
        }
        self.recompute(now_ms)
    }

    /// Anchor the node's UTC clock from GPS PPS/NMEA or companion/SPA sync.
    pub fn set_utc_clock(&mut self, utc_unix_secs: i64, now_ms: u64) -> TzResult {
        self.utc_anchor_secs = Some(utc_unix_secs);
        self.mono_anchor_ms = now_ms;
        self.recompute(now_ms)
    }

    /// Atomically update coordinates and UTC time (e.g. from a GPS fix or Web SPA sync).
    pub fn update_fix(&mut self, lat: f64, lon: f64, utc_unix_secs: i64, now_ms: u64) -> TzResult {
        self.utc_anchor_secs = Some(utc_unix_secs);
        self.mono_anchor_ms = now_ms;
        self.set_coords(lat, lon, now_ms)
    }

    /// Current estimated UTC Unix seconds (`None` if clock has not yet been anchored).
    #[must_use]
    pub fn current_utc_secs(&self, now_ms: u64) -> Option<i64> {
        let anchor = self.utc_anchor_secs?;
        let delta_s = (now_ms.saturating_sub(self.mono_anchor_ms) / 1000) as i64;
        Some(anchor.saturating_add(delta_s))
    }

    /// Last known coordinates in `1e-5` degrees (`(lat_e5, lon_e5)`).
    #[must_use]
    pub const fn coords_e5(&self) -> Option<(i32, i32)> {
        self.coords_e5
    }

    /// Most recently resolved timezone result.
    #[must_use]
    pub const fn current_tz(&self) -> TzResult {
        self.cached_tz
    }

    /// Re-evaluate timezone (handling DST crossings automatically) and return it.
    pub fn resolve(&mut self, now_ms: u64) -> TzResult {
        self.recompute(now_ms)
    }

    /// Current local civil date/time if UTC clock is anchored.
    #[must_use]
    pub fn local_datetime(&mut self, now_ms: u64) -> Option<(CivilDateTime, TzResult)> {
        let utc = self.current_utc_secs(now_ms)?;
        let tz = self.recompute(now_ms);
        let local_secs = utc.saturating_add(i64::from(tz.total_offset_min) * 60);
        Some((unix_to_civil(local_secs), tz))
    }

    fn recompute(&mut self, now_ms: u64) -> TzResult {
        if let Some(m) = self.manual_offset_min {
            self.cached_tz = TzResult {
                total_offset_min: m,
                std_offset_min: m,
                dst_offset_min: 0,
                has_dst: false,
                dst_active: false,
                region_id: 0,
            };
            return self.cached_tz;
        }
        let Some((lat_e5, lon_e5)) = self.coords_e5 else {
            self.cached_tz = TzResult::default();
            return self.cached_tz;
        };
        let lat = f64::from(lat_e5) / 100_000.0;
        let lon = f64::from(lon_e5) / 100_000.0;
        self.cached_tz = match self.current_utc_secs(now_ms) {
            Some(utc) => lookup_unix(lat, lon, utc),
            None => lookup_date(lat, lon, 2026, 1, 15),
        };
        self.cached_tz
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::too_many_arguments)]
    fn assert_date(
        name: &str,
        lat: f64,
        lon: f64,
        y: i32,
        m: u8,
        d: u8,
        total: i16,
        has_dst: bool,
        dst_active: bool,
    ) {
        let r = lookup_date(lat, lon, y, m, d);
        assert_eq!(
            (r.total_offset_min, r.has_dst, r.dst_active),
            (total, has_dst, dst_active),
            "{name} {y:04}-{m:02}-{d:02}: got {r:?}"
        );
        assert_eq!(r.total_offset_min, r.std_offset_min + r.dst_offset_min);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn geotz_embedded_regression_suite() {
        assert_date(
            "Oakland winter",
            37.80,
            -122.27,
            2026,
            1,
            15,
            -480,
            true,
            false,
        );
        assert_date(
            "Oakland summer",
            37.80,
            -122.27,
            2026,
            7,
            15,
            -420,
            true,
            true,
        );
        assert_date("London winter", 51.51, -0.13, 2026, 1, 15, 0, true, false);
        assert_date("London summer", 51.51, -0.13, 2026, 7, 15, 60, true, true);
        assert_date("Berlin summer", 52.52, 13.40, 2026, 7, 15, 120, true, true);
        assert_date(
            "Oakland pre-spring",
            37.80,
            -122.27,
            2026,
            3,
            7,
            -480,
            true,
            false,
        );
        assert_date(
            "Oakland spring",
            37.80,
            -122.27,
            2026,
            3,
            8,
            -420,
            true,
            true,
        );
        assert_date(
            "Oakland pre-fall",
            37.80,
            -122.27,
            2026,
            10,
            31,
            -420,
            true,
            true,
        );
        assert_date(
            "Oakland fall",
            37.80,
            -122.27,
            2026,
            11,
            1,
            -480,
            true,
            false,
        );
        assert_date(
            "Berlin pre-spring",
            52.52,
            13.40,
            2026,
            3,
            28,
            60,
            true,
            false,
        );
        assert_date("Berlin spring", 52.52, 13.40, 2026, 3, 29, 120, true, true);
        assert_date("Berlin fall", 52.52, 13.40, 2026, 10, 25, 60, true, false);
        assert_date(
            "Queenstown summer",
            -45.03,
            168.66,
            2026,
            1,
            15,
            780,
            true,
            true,
        );
        assert_date(
            "Queenstown winter",
            -45.03,
            168.66,
            2026,
            7,
            15,
            720,
            true,
            false,
        );
        assert_date(
            "Sydney summer",
            -33.87,
            151.21,
            2026,
            1,
            15,
            660,
            true,
            true,
        );
        assert_date(
            "Sydney winter",
            -33.87,
            151.21,
            2026,
            7,
            15,
            600,
            true,
            false,
        );
        assert_date("Phoenix", 33.45, -112.07, 2026, 7, 15, -420, false, false);
        assert_date("Honolulu", 21.31, -157.86, 2026, 7, 15, -600, false, false);
        assert_date("Tokyo", 35.68, 139.69, 2026, 7, 15, 540, false, false);
        assert_date(
            "Kolkata +5:30",
            22.57,
            88.36,
            2026,
            1,
            15,
            330,
            false,
            false,
        );
        assert_date(
            "Kathmandu +5:45",
            27.72,
            85.32,
            2026,
            1,
            15,
            345,
            false,
            false,
        );
        assert_date(
            "St Johns winter",
            47.56,
            -52.71,
            2026,
            1,
            15,
            -210,
            true,
            false,
        );
        assert_date(
            "St Johns summer",
            47.56,
            -52.71,
            2026,
            7,
            15,
            -150,
            true,
            true,
        );
        assert_date(
            "Chatham summer",
            -43.95,
            -176.55,
            2026,
            1,
            15,
            825,
            true,
            true,
        );
        assert_date(
            "Chatham winter",
            -43.95,
            -176.55,
            2026,
            7,
            15,
            765,
            true,
            false,
        );
        assert_date(
            "Lord Howe summer",
            -31.55,
            159.08,
            2026,
            1,
            15,
            660,
            true,
            true,
        );
        assert_date(
            "Lord Howe winter",
            -31.55,
            159.08,
            2026,
            7,
            15,
            630,
            true,
            false,
        );
        assert_date(
            "Mid-Atlantic 30W",
            0.0,
            -30.0,
            2026,
            7,
            15,
            -120,
            false,
            false,
        );
        assert_date("NaN lat", f64::NAN, 10.0, 2026, 7, 15, 0, false, false);
        assert_date("NaN lon", 10.0, f64::NAN, 2026, 7, 15, 0, false, false);
        assert_date(
            "Oakland leap day",
            37.80,
            -122.27,
            2028,
            2,
            29,
            -480,
            true,
            false,
        );
    }

    #[test]
    fn local_hour_dst_transitions_exact() {
        // 2026-03-08 Oakland spring-forward: 02:00 PST == 10:00 UTC
        let day_start = civil_to_days(2026, 3, 8) * 86_400;
        let before = lookup_unix(37.80, -122.27, day_start + 9 * 3600 + 3599); // 01:59:59 PST
        assert_eq!(before.total_offset_min, -480);
        assert!(!before.dst_active);
        let at = lookup_unix(37.80, -122.27, day_start + 10 * 3600); // 03:00:00 PDT
        assert_eq!(at.total_offset_min, -420);
        assert!(at.dst_active);

        // 2026-11-01 Oakland fall-back: 02:00 PDT == 09:00 UTC
        let fall_day = civil_to_days(2026, 11, 1) * 86_400;
        let before_fb = lookup_unix(37.80, -122.27, fall_day + 8 * 3600 + 3599); // 01:59:59 PDT
        assert_eq!(before_fb.total_offset_min, -420);
        assert!(before_fb.dst_active);
        let at_fb = lookup_unix(37.80, -122.27, fall_day + 9 * 3600); // 01:00:00 PST
        assert_eq!(at_fb.total_offset_min, -480);
        assert!(!at_fb.dst_active);

        // 2026-03-29 Berlin EU spring-forward: 01:00 UTC
        let eu_day = civil_to_days(2026, 3, 29) * 86_400;
        assert_eq!(
            lookup_unix(52.52, 13.40, eu_day + 3599).total_offset_min,
            60
        );
        assert_eq!(
            lookup_unix(52.52, 13.40, eu_day + 3600).total_offset_min,
            120
        );
    }

    #[test]
    fn resolver_clock_and_manual_override() {
        let mut r = GeoTzResolver::new();
        // 2026-07-15 18:30:00 UTC -> Oakland PDT (-07:00) = 11:30:00
        let utc = civil_to_days(2026, 7, 15) * 86_400 + 18 * 3600 + 30 * 60;
        let tz = r.update_fix(37.80, -122.27, utc, 10_000);
        assert_eq!(tz.total_offset_min, -420);
        assert!(tz.dst_active);

        let Some((dt, tz2)) = r.local_datetime(70_000) else {
            return;
        };
        assert_eq!(
            (dt.year, dt.month, dt.day, dt.hour, dt.minute),
            (2026, 7, 15, 11, 31)
        );
        assert_eq!(format_utc_offset(tz2.total_offset_min), *b"-07:00");

        r.set_manual_offset(345);
        assert!(r.is_manual());
        assert_eq!(r.current_tz().total_offset_min, 345);
        assert_eq!(format_utc_offset(345), *b"+05:45");
        r.set_auto(70_000);
        assert!(!r.is_manual());
        assert_eq!(r.current_tz().total_offset_min, -420);
    }
}
