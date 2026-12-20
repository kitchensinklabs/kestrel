// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Zero-heap `#![no_std]` `#![forbid(unsafe_code)]` u-blox M9/M10 UBX streaming parser,
//! RAM-only `UBX-CFG-VALSET` builder, and exponential-backoff watchdog.
//!
//! Security & design invariants:
//! - Treats every incoming UART byte as untrusted input: strict length bounds, 8-bit Fletcher
//!   checksum verification, zero `unsafe`, zero panics, zero unchecked indexing.
//! - GNSS time and position are strictly **advisory** (display/timezone via `kestrel-geotz` and
//!   operator status telemetry). They MUST NEVER feed monotonic `now_ms`, replay windows,
//!   boot epochs, or KA-25 rate-limit timers.
//! - `build_ram_valset_uart1_telemetry()` writes ONLY to the volatile **RAM** layer
//!   (`layers = 0x01`), never BBR or Flash, never alters UART1 baud rate (`38400 8N1` in v1),
//!   and never disables existing NMEA output so co-listening MCUs (e.g. Yokai) stay in sync.

/// Default factory UART1 baud rate matching NEO-M9N SPG 4.04 (`38400 8N1`).
pub const M9N_UART1_DEFAULT_BAUD: u32 = 38_400;

/// High-speed car-mode UART1 baud rate applied strictly to volatile RAM (`115200 8N1`).
pub const M9N_UART1_ROADMAP_BAUD: u32 = 115_200;

/// Default car-mode navigation measurement period in ms (2 Hz = 500 ms; verified against measured UART1 load).
pub const M9N_CAR_MEAS_RATE_MS: u16 = 500;

/// Minimum supported measurement period in ms (5 Hz = 200 ms).
pub const M9N_MIN_MEAS_RATE_MS: u16 = 200;

/// Maximum supported measurement period in ms (1 Hz = 1000 ms).
pub const M9N_MAX_MEAS_RATE_MS: u16 = 1_000;

/// u-blox `CFG-NAVSPG-DYNMODEL` value for Automotive dynamics (`4`).
pub const DYNMODEL_AUTOMOTIVE: u8 = 4;

/// Sentinel value for [`GnssHealth::heading_deg10`] when heading is unavailable or stationary.
pub const HEADING_UNKNOWN: u16 = u16::MAX;

/// Minimum 2D ground speed (mm/s) required before trusting `NAV-PVT` `headMot` (`0.5 m/s` = 1.8 km/h).
pub const HEADING_MIN_SPEED_MMS: i32 = 500;

/// Maximum UBX payload accepted by [`UbxParser`] (`UBX-NAV-PVT` = 92 B, `UBX-MON-RF` <= 100 B).
pub const MAX_UBX_PAYLOAD: usize = 128;

const UBX_SYNC1: u8 = 0xB5;
const UBX_SYNC2: u8 = 0x62;

/// UBX message classes used by Kestrel GNSS telemetry.
pub const UBX_CLASS_NAV: u8 = 0x01;
pub const UBX_CLASS_ACK: u8 = 0x05;
pub const UBX_CLASS_CFG: u8 = 0x06;
pub const UBX_CLASS_MON: u8 = 0x0A;

/// UBX message IDs used by Kestrel GNSS telemetry.
pub const UBX_ID_NAV_STATUS: u8 = 0x03;
pub const UBX_ID_NAV_PVT: u8 = 0x07;
pub const UBX_ID_ACK_NAK: u8 = 0x00;
pub const UBX_ID_ACK_ACK: u8 = 0x01;
pub const UBX_ID_CFG_VALSET: u8 = 0x8A;
pub const UBX_ID_MON_RF: u8 = 0x38;

/// `UBX-CFG-VALSET` layer bitmask: RAM layer ONLY (BBR=0x02 and Flash=0x04 strictly clear).
pub const CFG_VALSET_LAYER_RAM_ONLY: u8 = 0x01;

/// `CFG-UART1-BAUDRATE` (U4, baud rate in bps).
pub const KEY_UART1_BAUDRATE: u32 = 0x4052_0001;
/// `CFG-NAVSPG-DYNMODEL` (E1, `4` = Automotive).
pub const KEY_NAVSPG_DYNMODEL: u32 = 0x2011_0021;
/// `CFG-RATE-MEAS` (U2, nominal time between GNSS measurements in ms).
pub const KEY_RATE_MEAS: u32 = 0x3021_0001;
/// `CFG-RATE-NAV` (U2, ratio of measurements to navigation solutions; `1`).
pub const KEY_RATE_NAV: u32 = 0x3021_0002;
/// `CFG-MSGOUT-UBX_NAV_PVT_UART1` (U1, 1 = output every nav epoch).
pub const KEY_MSGOUT_NAV_PVT_UART1: u32 = 0x2091_0007;
/// `CFG-MSGOUT-UBX_NAV_STATUS_UART1` (U1, divider per nav epoch).
pub const KEY_MSGOUT_NAV_STATUS_UART1: u32 = 0x2091_001B;
/// `CFG-MSGOUT-UBX_MON_RF_UART1` (U1, divider per nav epoch).
pub const KEY_MSGOUT_MON_RF_UART1: u32 = 0x2091_035A;

/// Spoofing detection state reported by `UBX-NAV-STATUS` (`flags2` bits `4:3`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum SpoofState {
    /// Unknown or spoofing detector deactivated.
    #[default]
    Unknown = 0,
    /// No spoofing indicated.
    Ok = 1,
    /// Spoofing indicated.
    Warning = 2,
    /// Multiple spoofing indications.
    Alert = 3,
}

impl SpoofState {
    /// Decode 2-bit `spoofDetState` field.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0x03 {
            1 => Self::Ok,
            2 => Self::Warning,
            3 => Self::Alert,
            _ => Self::Unknown,
        }
    }

    /// Short lowercase ASCII label for CLI/logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unk",
            Self::Ok => "ok",
            Self::Warning => "warn",
            Self::Alert => "alert",
        }
    }

    /// True if spoofing warning or alert is active.
    #[must_use]
    pub const fn is_flagged(self) -> bool {
        matches!(self, Self::Warning | Self::Alert)
    }
}

/// RF jamming state reported by `UBX-MON-RF` (`flags` bits `1:0`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum JammingState {
    /// Unknown or jamming monitor disabled.
    #[default]
    Unknown = 0,
    /// No significant RF jamming detected.
    Ok = 1,
    /// Interference visible, fix still valid.
    Warning = 2,
    /// Critical interference visible, no fix.
    Critical = 3,
}

impl JammingState {
    /// Decode 2-bit `jammingState` field.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0x03 {
            1 => Self::Ok,
            2 => Self::Warning,
            3 => Self::Critical,
            _ => Self::Unknown,
        }
    }

    /// Short lowercase ASCII label for CLI/logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unk",
            Self::Ok => "ok",
            Self::Warning => "warn",
            Self::Critical => "crit",
        }
    }

    /// True if jamming warning or critical state is active.
    #[must_use]
    pub const fn is_flagged(self) -> bool {
        matches!(self, Self::Warning | Self::Critical)
    }
}

/// Compact GNSS health & car-mode telemetry summary carried inside `BenchApp` and `DisplayState`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GnssHealth {
    /// Horizontal accuracy estimate in millimeters (`0` when unknown / NMEA-only).
    pub h_acc_mm: u32,
    /// Active confirmed UART1 baud rate (`115_200` or `38_400`; `0` before UBX lock).
    pub baud_rate: u32,
    /// Cumulative UART RX hardware framing/glitch/overflow errors (saturating).
    pub rx_err: u16,
    /// Cumulative UART RX hardware FIFO overflows (saturating).
    pub rx_ovf: u16,
    /// Cumulative software IRQ RX ring buffer overflows (saturating).
    pub rx_ring_ovf: u16,
    /// Altitude above mean sea level in meters (`0` when `!fix_ok`).
    pub alt_m: i16,
    /// 2D ground speed in cm/s (`0` when `!fix_ok`).
    pub speed_cms: u16,
    /// Heading of motion in tenths of a degree (`0..=3599`; [`HEADING_UNKNOWN`] when stationary or `!fix_ok`).
    pub heading_deg10: u16,
    /// GNSS fix type (`0`=none, `1`=DR, `2`=2D, `3`=3D, `4`=GNSS+DR, `5`=time-only).
    pub fix_type: u8,
    /// `true` only when the latest `NAV-PVT` satisfied full 3D/GNSS+DR + `gnssFixOK` + `invalidLlh==0` + range gating.
    pub fix_ok: bool,
    /// Number of satellites used in the navigation solution.
    pub num_sv: u8,
    /// Spoofing detector state from `UBX-NAV-STATUS`.
    pub spoof_state: SpoofState,
    /// Worst RF jamming state across RF blocks from `UBX-MON-RF`.
    pub jamming_state: JammingState,
    /// Worst CW jamming indicator (`0..=255`) from `UBX-MON-RF`.
    pub jam_ind: u8,
    /// `true` once at least one checksum-valid UBX telemetry frame has been received.
    pub ubx_active: bool,
}

impl Default for GnssHealth {
    fn default() -> Self {
        Self {
            h_acc_mm: 0,
            baud_rate: 0,
            rx_err: 0,
            rx_ovf: 0,
            rx_ring_ovf: 0,
            alt_m: 0,
            speed_cms: 0,
            heading_deg10: HEADING_UNKNOWN,
            fix_type: 0,
            fix_ok: false,
            num_sv: 0,
            spoof_state: SpoofState::Unknown,
            jamming_state: JammingState::Unknown,
            jam_ind: 0,
            ubx_active: false,
        }
    }
}

/// Validated `UBX-NAV-PVT` telemetry payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NavPvt {
    /// Fix type (`0..=5`).
    pub fix_type: u8,
    /// `true` when `fix_type` is 3D (`3`) or GNSS+DR (`4`), `gnssFixOK == 1`, `invalidLlh == 0`,
    /// and lat/lon are in range.
    pub fix_ok: bool,
    /// Satellites used in navigation solution.
    pub num_sv: u8,
    /// Latitude in `1e-7` degrees (`-900_000_000..=900_000_000` when `fix_ok`).
    pub lat_e7: i32,
    /// Longitude in `1e-7` degrees (`-1_800_000_000..=1_800_000_000` when `fix_ok`).
    pub lon_e7: i32,
    /// Height above mean sea level in millimeters (`hMSL`, offset 36).
    pub h_msl_mm: i32,
    /// Horizontal accuracy estimate in millimeters (`hAcc`, offset 40).
    pub h_acc_mm: u32,
    /// 2D ground speed in millimeters per second (`gSpeed`, offset 60).
    pub g_speed_mms: i32,
    /// 2D heading of motion in `1e-5` degrees (`headMot`, offset 64).
    pub head_mot_e5: i32,
    /// Validated advisory UTC Unix timestamp in seconds (`None` if date/time invalid).
    pub unix_secs: Option<i64>,
}

impl NavPvt {
    /// Latitude in decimal degrees.
    #[must_use]
    pub fn lat_deg(&self) -> f64 {
        f64::from(self.lat_e7) / 10_000_000.0
    }

    /// Longitude in decimal degrees.
    #[must_use]
    pub fn lon_deg(&self) -> f64 {
        f64::from(self.lon_e7) / 10_000_000.0
    }

    /// Altitude above mean sea level in whole meters (`0` when `!fix_ok`, clamped to `[-1000, 30000]`).
    #[must_use]
    pub const fn alt_m(&self) -> i16 {
        if !self.fix_ok {
            return 0;
        }
        let m = self.h_msl_mm / 1_000;
        if m < -1_000 {
            -1_000
        } else if m > 30_000 {
            30_000
        } else {
            m as i16
        }
    }

    /// 2D ground speed in centimeters per second (`0` when `!fix_ok` or negative).
    #[must_use]
    pub const fn speed_cms(&self) -> u16 {
        if !self.fix_ok || self.g_speed_mms <= 0 {
            return 0;
        }
        let cms = self.g_speed_mms / 10;
        if cms > u16::MAX as i32 {
            u16::MAX
        } else {
            cms as u16
        }
    }

    /// Heading of motion in tenths of a degree (`0..=3599`), gated on `fix_ok`,
    /// `g_speed_mms >= HEADING_MIN_SPEED_MMS`, and `0 <= head_mot_e5 <= 36_000_000`.
    #[must_use]
    pub const fn heading_deg10(&self) -> Option<u16> {
        if !self.fix_ok
            || self.g_speed_mms < HEADING_MIN_SPEED_MMS
            || self.head_mot_e5 < 0
            || self.head_mot_e5 > 36_000_000
        {
            return None;
        }
        Some(((self.head_mot_e5 / 10_000) % 3_600) as u16)
    }
}

/// Validated `UBX-NAV-STATUS` telemetry payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NavStatus {
    /// Fix type (`gpsFix`).
    pub fix_type: u8,
    /// `gpsFixOk` bit.
    pub fix_ok: bool,
    /// Spoofing detector state (`flags2` bits `4:3`).
    pub spoof_state: SpoofState,
}

/// Validated `UBX-MON-RF` telemetry summary (worst severity across all RF blocks).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MonRf {
    /// Number of RF blocks present in the frame.
    pub blocks: u8,
    /// Worst jamming state across all blocks.
    pub jamming_state: JammingState,
    /// Maximum CW jamming indicator (`0..=255`) across all blocks.
    pub max_jam_ind: u8,
}

/// Parsed UBX frame event emitted by [`UbxParser::push_byte`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UbxEvent {
    /// `UBX-NAV-PVT` (0x01 / 0x07).
    NavPvt(NavPvt),
    /// `UBX-NAV-STATUS` (0x01 / 0x03).
    NavStatus(NavStatus),
    /// `UBX-MON-RF` (0x0A / 0x38).
    MonRf(MonRf),
    /// `UBX-ACK-ACK` for `(class, id)`.
    Ack {
        /// Acknowledged message class.
        cls: u8,
        /// Acknowledged message ID.
        id: u8,
    },
    /// `UBX-ACK-NAK` for `(class, id)`.
    Nak {
        /// Rejected message class.
        cls: u8,
        /// Rejected message ID.
        id: u8,
    },
}

/// Compute 8-bit Fletcher UBX checksum `(ck_a, ck_b)` over `[class, id, len_lo, len_hi, payload...]`.
#[must_use]
pub fn ubx_checksum(body: &[u8]) -> (u8, u8) {
    let mut ck_a = 0u8;
    let mut ck_b = 0u8;
    for &b in body {
        ck_a = ck_a.wrapping_add(b);
        ck_b = ck_b.wrapping_add(ck_a);
    }
    (ck_a, ck_b)
}

/// Build the 27-byte RAM-layer-only `UBX-CFG-VALSET` frame enabling `NAV-PVT` (1 Hz),
/// `NAV-STATUS` (1 Hz), and `MON-RF` (0.2 Hz) on `UART1` without altering baud rate,
/// nav rate, NMEA output, or any non-volatile layer (BBR/Flash strictly untouched).
#[must_use]
pub fn build_ram_valset_uart1_telemetry() -> [u8; 27] {
    // Payload (19 bytes):
    //   version=0 (1 B), layers=0x01 RAM only (1 B), reserved=[0,0] (2 B)
    //   3 x (key_id: u32 LE + U1 val) = 15 B
    let k_pvt = KEY_MSGOUT_NAV_PVT_UART1.to_le_bytes();
    let k_sts = KEY_MSGOUT_NAV_STATUS_UART1.to_le_bytes();
    let k_rf = KEY_MSGOUT_MON_RF_UART1.to_le_bytes();
    let mut frame = [
        UBX_SYNC1,
        UBX_SYNC2,
        UBX_CLASS_CFG,
        UBX_ID_CFG_VALSET,
        19,
        0,
        0x00, // version = 0
        CFG_VALSET_LAYER_RAM_ONLY,
        0x00,
        0x00,
        k_pvt[0],
        k_pvt[1],
        k_pvt[2],
        k_pvt[3],
        1, // NAV-PVT every epoch (1 Hz)
        k_sts[0],
        k_sts[1],
        k_sts[2],
        k_sts[3],
        1, // NAV-STATUS every epoch (1 Hz)
        k_rf[0],
        k_rf[1],
        k_rf[2],
        k_rf[3],
        5, // MON-RF every 5th epoch (0.2 Hz)
        0x00,
        0x00,
    ];
    if let Some(body) = frame.get(2..25) {
        let (ck_a, ck_b) = ubx_checksum(body);
        frame[25] = ck_a;
        frame[26] = ck_b;
    }
    frame
}

/// Build the 20-byte RAM-layer-only `UBX-CFG-VALSET` frame setting `CFG-UART1-BAUDRATE`
/// strictly in volatile RAM (`layers = 0x01`, BBR/Flash strictly untouched).
#[must_use]
pub fn build_ram_valset_uart1_baud(baud: u32) -> [u8; 20] {
    let k_baud = KEY_UART1_BAUDRATE.to_le_bytes();
    let v_baud = baud.to_le_bytes();
    let mut frame = [
        UBX_SYNC1,
        UBX_SYNC2,
        UBX_CLASS_CFG,
        UBX_ID_CFG_VALSET,
        12,
        0,
        0x00, // version = 0
        CFG_VALSET_LAYER_RAM_ONLY,
        0x00,
        0x00,
        k_baud[0],
        k_baud[1],
        k_baud[2],
        k_baud[3],
        v_baud[0],
        v_baud[1],
        v_baud[2],
        v_baud[3],
        0x00,
        0x00,
    ];
    if let Some(body) = frame.get(2..18) {
        let (ck_a, ck_b) = ubx_checksum(body);
        frame[18] = ck_a;
        frame[19] = ck_b;
    }
    frame
}

/// Build the 44-byte RAM-layer-only `UBX-CFG-VALSET` frame configuring car-mode GNSS strictly
/// in volatile RAM (`layers = 0x01`, BBR/Flash strictly untouched):
/// - `CFG-NAVSPG-DYNMODEL = 4` (Automotive)
/// - `CFG-RATE-MEAS = meas_rate_ms.clamp(200, 1000)` (1..=5 Hz)
/// - `CFG-RATE-NAV = 1`
/// - `CFG-MSGOUT-UBX_NAV_PVT_UART1 = 1` (every nav epoch)
/// - `CFG-MSGOUT-UBX_NAV_STATUS_UART1 = hz` (~1 Hz)
/// - `CFG-MSGOUT-UBX_MON_RF_UART1 = hz * 5` (~0.2 Hz, every 5 s)
#[must_use]
pub fn build_ram_valset_car_mode(meas_rate_ms: u16) -> [u8; 44] {
    let clamped_ms = meas_rate_ms.clamp(M9N_MIN_MEAS_RATE_MS, M9N_MAX_MEAS_RATE_MS);
    let hz = ((1_000u16 / clamped_ms).clamp(1, 5)) as u8;
    let status_div = hz;
    let mon_rf_div = hz.saturating_mul(5);

    let k_dyn = KEY_NAVSPG_DYNMODEL.to_le_bytes();
    let k_meas = KEY_RATE_MEAS.to_le_bytes();
    let v_meas = clamped_ms.to_le_bytes();
    let k_nav = KEY_RATE_NAV.to_le_bytes();
    let k_pvt = KEY_MSGOUT_NAV_PVT_UART1.to_le_bytes();
    let k_sts = KEY_MSGOUT_NAV_STATUS_UART1.to_le_bytes();
    let k_rf = KEY_MSGOUT_MON_RF_UART1.to_le_bytes();

    // Payload = 4 + 5 + 6 + 6 + 5 + 5 + 5 = 36 bytes; total frame = 44 bytes.
    let mut frame = [
        UBX_SYNC1,
        UBX_SYNC2,
        UBX_CLASS_CFG,
        UBX_ID_CFG_VALSET,
        36,
        0,
        0x00, // version = 0
        CFG_VALSET_LAYER_RAM_ONLY,
        0x00,
        0x00,
        k_dyn[0],
        k_dyn[1],
        k_dyn[2],
        k_dyn[3],
        DYNMODEL_AUTOMOTIVE,
        k_meas[0],
        k_meas[1],
        k_meas[2],
        k_meas[3],
        v_meas[0],
        v_meas[1],
        k_nav[0],
        k_nav[1],
        k_nav[2],
        k_nav[3],
        1,
        0,
        k_pvt[0],
        k_pvt[1],
        k_pvt[2],
        k_pvt[3],
        1,
        k_sts[0],
        k_sts[1],
        k_sts[2],
        k_sts[3],
        status_div,
        k_rf[0],
        k_rf[1],
        k_rf[2],
        k_rf[3],
        mon_rf_div,
        0x00,
        0x00,
    ];
    if let Some(body) = frame.get(2..42) {
        let (ck_a, ck_b) = ubx_checksum(body);
        frame[42] = ck_a;
        frame[43] = ck_b;
    }
    frame
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ParseState {
    WaitSync1,
    WaitSync2,
    Class,
    Id,
    LenLo,
    LenHi,
    Payload,
    CkA,
    CkB,
}

/// Streaming byte-at-a-time UBX frame parser (`#![no_std]`, zero heap, panic-free).
pub struct UbxParser {
    state: ParseState,
    cls: u8,
    id: u8,
    len_lo: u8,
    payload_len: usize,
    payload_pos: usize,
    ck_a: u8,
    ck_b: u8,
    rx_ck_a: u8,
    buf: [u8; MAX_UBX_PAYLOAD],
    valid_frames: u32,
    bad_checksums: u32,
    oversized_drops: u32,
}

impl Default for UbxParser {
    fn default() -> Self {
        Self::new()
    }
}

impl UbxParser {
    /// Construct a fresh parser.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: ParseState::WaitSync1,
            cls: 0,
            id: 0,
            len_lo: 0,
            payload_len: 0,
            payload_pos: 0,
            ck_a: 0,
            ck_b: 0,
            rx_ck_a: 0,
            buf: [0u8; MAX_UBX_PAYLOAD],
            valid_frames: 0,
            bad_checksums: 0,
            oversized_drops: 0,
        }
    }

    /// Total checksum-valid UBX frames observed.
    #[must_use]
    pub const fn valid_frames(&self) -> u32 {
        self.valid_frames
    }

    /// Total frames dropped due to checksum mismatch.
    #[must_use]
    pub const fn bad_checksums(&self) -> u32 {
        self.bad_checksums
    }

    /// Reset frame parser state (e.g. on UART baud rate switch) while preserving error counters.
    pub fn reset(&mut self) {
        self.state = ParseState::WaitSync1;
        self.payload_len = 0;
        self.payload_pos = 0;
    }

    /// Total frames aborted immediately because declared length exceeded [`MAX_UBX_PAYLOAD`].
    #[must_use]
    pub const fn oversized_drops(&self) -> u32 {
        self.oversized_drops
    }

    fn update_ck(&mut self, b: u8) {
        self.ck_a = self.ck_a.wrapping_add(b);
        self.ck_b = self.ck_b.wrapping_add(self.ck_a);
    }

    /// Feed one untrusted UART byte into the UBX state machine.
    pub fn push_byte(&mut self, b: u8) -> Option<UbxEvent> {
        match self.state {
            ParseState::WaitSync1 => {
                if b == UBX_SYNC1 {
                    self.state = ParseState::WaitSync2;
                }
                None
            }
            ParseState::WaitSync2 => {
                if b == UBX_SYNC2 {
                    self.ck_a = 0;
                    self.ck_b = 0;
                    self.state = ParseState::Class;
                } else if b == UBX_SYNC1 {
                    // Stay in WaitSync2 so `0xB5 0xB5 0x62` syncs cleanly.
                    self.state = ParseState::WaitSync2;
                } else {
                    self.state = ParseState::WaitSync1;
                }
                None
            }
            ParseState::Class => {
                self.cls = b;
                self.update_ck(b);
                self.state = ParseState::Id;
                None
            }
            ParseState::Id => {
                self.id = b;
                self.update_ck(b);
                self.state = ParseState::LenLo;
                None
            }
            ParseState::LenLo => {
                self.len_lo = b;
                self.update_ck(b);
                self.state = ParseState::LenHi;
                None
            }
            ParseState::LenHi => {
                let len = usize::from(u16::from_le_bytes([self.len_lo, b]));
                self.update_ck(b);
                if len > MAX_UBX_PAYLOAD {
                    self.oversized_drops = self.oversized_drops.saturating_add(1);
                    self.state = if b == UBX_SYNC1 {
                        ParseState::WaitSync2
                    } else {
                        ParseState::WaitSync1
                    };
                    return None;
                }
                self.payload_len = len;
                self.payload_pos = 0;
                self.state = if len == 0 {
                    ParseState::CkA
                } else {
                    ParseState::Payload
                };
                None
            }
            ParseState::Payload => {
                if let Some(slot) = self.buf.get_mut(self.payload_pos) {
                    *slot = b;
                    self.update_ck(b);
                    self.payload_pos += 1;
                    if self.payload_pos >= self.payload_len {
                        self.state = ParseState::CkA;
                    }
                } else {
                    // Unreachable given `payload_len <= MAX_UBX_PAYLOAD`, fail-closed anyway.
                    self.state = ParseState::WaitSync1;
                }
                None
            }
            ParseState::CkA => {
                self.rx_ck_a = b;
                self.state = ParseState::CkB;
                None
            }
            ParseState::CkB => {
                let ok = self.rx_ck_a == self.ck_a && b == self.ck_b;
                self.state = ParseState::WaitSync1;
                if !ok {
                    self.bad_checksums = self.bad_checksums.saturating_add(1);
                    if b == UBX_SYNC1 {
                        self.state = ParseState::WaitSync2;
                    }
                    return None;
                }
                self.valid_frames = self.valid_frames.saturating_add(1);
                let payload = self.buf.get(..self.payload_len)?;
                decode_ubx_payload(self.cls, self.id, payload)
            }
        }
    }
}

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let s = buf.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([*s.first()?, *s.get(1)?]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let s = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([
        *s.first()?,
        *s.get(1)?,
        *s.get(2)?,
        *s.get(3)?,
    ]))
}

fn read_i32_le(buf: &[u8], off: usize) -> Option<i32> {
    Some(i32::from_le_bytes(read_u32_le(buf, off)?.to_le_bytes()))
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

fn civil_utc_to_unix(year: u16, month: u8, day: u8, hour: u8, min: u8, sec: u8) -> Option<i64> {
    if !(2020..=2199).contains(&year)
        || !(1..=12).contains(&month)
        || hour > 23
        || min > 59
        || sec > 60
    {
        return None;
    }
    let y = i64::from(year);
    let is_leap = (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
    let max_day = match month {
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
    if day < 1 || day > max_day {
        return None;
    }
    let days = days_from_civil(y, u32::from(month), u32::from(day));
    if days < 0 {
        return None;
    }
    let secs = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3_600)?
        .checked_add(i64::from(min) * 60)?
        .checked_add(i64::from(sec))?;
    Some(secs)
}

fn decode_ubx_payload(cls: u8, id: u8, payload: &[u8]) -> Option<UbxEvent> {
    match (cls, id) {
        (UBX_CLASS_NAV, UBX_ID_NAV_PVT) => decode_nav_pvt(payload).map(UbxEvent::NavPvt),
        (UBX_CLASS_NAV, UBX_ID_NAV_STATUS) => decode_nav_status(payload).map(UbxEvent::NavStatus),
        (UBX_CLASS_MON, UBX_ID_MON_RF) => decode_mon_rf(payload).map(UbxEvent::MonRf),
        (UBX_CLASS_ACK, UBX_ID_ACK_ACK) if payload.len() == 2 => Some(UbxEvent::Ack {
            cls: *payload.first()?,
            id: *payload.get(1)?,
        }),
        (UBX_CLASS_ACK, UBX_ID_ACK_NAK) if payload.len() == 2 => Some(UbxEvent::Nak {
            cls: *payload.first()?,
            id: *payload.get(1)?,
        }),
        _ => None,
    }
}

fn decode_nav_pvt(p: &[u8]) -> Option<NavPvt> {
    if p.len() != 92 {
        return None;
    }
    let year = read_u16_le(p, 4)?;
    let month = *p.get(6)?;
    let day = *p.get(7)?;
    let hour = *p.get(8)?;
    let min = *p.get(9)?;
    let sec = *p.get(10)?;
    let valid = *p.get(11)?;
    let fix_type = *p.get(20)?;
    let flags = *p.get(21)?;
    let num_sv = *p.get(23)?;
    let lon_e7 = read_i32_le(p, 24)?;
    let lat_e7 = read_i32_le(p, 28)?;
    let h_msl_mm = read_i32_le(p, 36)?;
    let h_acc_mm = read_u32_le(p, 40)?;
    let g_speed_mms = read_i32_le(p, 60)?;
    let head_mot_e5 = read_i32_le(p, 64)?;
    let flags3 = read_u16_le(p, 78)?;

    // Require validDate (0x01), validTime (0x02), AND fullyResolved (0x04) before trusting UTC.
    let valid_date_time = (valid & 0x07) == 0x07;
    let unix_secs = if valid_date_time {
        civil_utc_to_unix(year, month, day, hour, min, sec)
    } else {
        None
    };

    let gnss_fix_ok = (flags & 0x01) != 0;
    let invalid_llh = (flags3 & 0x01) != 0;
    let coords_in_range = (-900_000_000..=900_000_000).contains(&lat_e7)
        && (-1_800_000_000..=1_800_000_000).contains(&lon_e7);
    // Require 3D (3) or GNSS+DR (4); reject no-fix (0), DR-only (1), 2D (2), and time-only (5).
    let fix_ok = matches!(fix_type, 3 | 4) && gnss_fix_ok && !invalid_llh && coords_in_range;

    Some(NavPvt {
        fix_type,
        fix_ok,
        num_sv,
        lat_e7,
        lon_e7,
        h_msl_mm,
        h_acc_mm,
        g_speed_mms,
        head_mot_e5,
        unix_secs,
    })
}

fn decode_nav_status(p: &[u8]) -> Option<NavStatus> {
    if p.len() != 16 {
        return None;
    }
    let fix_type = *p.get(4)?;
    let flags = *p.get(5)?;
    let flags2 = *p.get(7)?;
    Some(NavStatus {
        fix_type,
        fix_ok: (flags & 0x01) != 0,
        spoof_state: SpoofState::from_bits(flags2 >> 3),
    })
}

fn decode_mon_rf(p: &[u8]) -> Option<MonRf> {
    if p.len() < 4 {
        return None;
    }
    let version = *p.first()?;
    let n_blocks = *p.get(1)?;
    if version != 0 || n_blocks == 0 {
        return None;
    }
    let expected_len = 4usize.checked_add(24usize.checked_mul(usize::from(n_blocks))?)?;
    if p.len() != expected_len {
        return None;
    }
    let mut worst_jam = JammingState::Unknown;
    let mut max_jam_ind = 0u8;
    for idx in 0..usize::from(n_blocks) {
        let base = 4 + idx * 24;
        let flags = *p.get(base + 1)?;
        let jam_ind = *p.get(base + 16)?;
        let st = JammingState::from_bits(flags & 0x03);
        if st > worst_jam {
            worst_jam = st;
        }
        if jam_ind > max_jam_ind {
            max_jam_ind = jam_ind;
        }
    }
    Some(MonRf {
        blocks: n_blocks,
        jamming_state: worst_jam,
        max_jam_ind,
    })
}

/// Action returned by [`UbxConfigWatchdog::poll`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WatchdogAction {
    /// No action needed (either UBX heartbeat is healthy or retry backoff has not elapsed).
    None,
    /// Transmit the RAM-only `UBX-CFG-VALSET` frame on UART1.
    SendConfig,
    /// Transmit `UBX-CFG-VALSET` AND emit a one-shot log that the M9N is not responding.
    SendConfigAndLogAbsent,
}

/// Exponential-backoff watchdog for RAM-only UBX configuration and brownout recovery.
///
/// - Sends initial RAM config on boot.
/// - While `NAV-PVT` arrives within `HEARTBEAT_TIMEOUT_MS` (10 s), sends nothing.
/// - If `NAV-PVT` stops (M9N power cycle / brownout) or M9N is absent/unplugged, retries with
///   exponential backoff `5 s -> 10 s -> 20 s -> 40 s -> 80 s -> 160 s -> 300 s` (capped),
///   requesting an absent log at most ONCE until `NAV-PVT` is seen again.
#[derive(Clone, Copy, Debug)]
pub struct UbxConfigWatchdog {
    last_nav_pvt_ms: Option<u64>,
    last_apply_ms: Option<u64>,
    retry_count: u8,
    absent_logged: bool,
}

impl Default for UbxConfigWatchdog {
    fn default() -> Self {
        Self::new()
    }
}

impl UbxConfigWatchdog {
    /// Silence window after the last `NAV-PVT` before assuming M9N reset/brownout (10 s).
    pub const HEARTBEAT_TIMEOUT_MS: u64 = 10_000;
    /// Initial retry backoff after an unanswered `VALSET` (5 s).
    pub const INITIAL_BACKOFF_MS: u64 = 5_000;
    /// Maximum retry backoff cap (5 min).
    pub const MAX_BACKOFF_MS: u64 = 300_000;

    /// Construct a fresh watchdog (will trigger immediate boot apply on first `poll`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            last_nav_pvt_ms: None,
            last_apply_ms: None,
            retry_count: 0,
            absent_logged: false,
        }
    }

    /// Current backoff delay (ms) before the next retry attempt.
    #[must_use]
    pub const fn current_backoff_ms(&self) -> u64 {
        if self.retry_count == 0 {
            return 0;
        }
        let shift = self.retry_count.saturating_sub(1);
        if shift >= 6 {
            Self::MAX_BACKOFF_MS
        } else {
            let d = Self::INITIAL_BACKOFF_MS << shift;
            if d > Self::MAX_BACKOFF_MS {
                Self::MAX_BACKOFF_MS
            } else {
                d
            }
        }
    }

    /// Record receipt of a checksum-valid `UBX-NAV-PVT` frame at monotonic `now_ms`.
    pub fn on_nav_pvt(&mut self, now_ms: u64) {
        self.last_nav_pvt_ms = Some(now_ms);
        self.last_apply_ms = None;
        self.retry_count = 0;
        self.absent_logged = false;
    }

    /// Poll watchdog at monotonic `now_ms`.
    #[must_use]
    pub fn poll(&mut self, now_ms: u64) -> WatchdogAction {
        if let Some(last_rx) = self.last_nav_pvt_ms {
            if now_ms.saturating_sub(last_rx) < Self::HEARTBEAT_TIMEOUT_MS {
                return WatchdogAction::None;
            }
        }
        let due = match self.last_apply_ms {
            None => true,
            Some(last_tx) => now_ms.saturating_sub(last_tx) >= self.current_backoff_ms(),
        };
        if !due {
            return WatchdogAction::None;
        }
        self.last_apply_ms = Some(now_ms);
        self.retry_count = self.retry_count.saturating_add(1);
        if self.retry_count >= 2 && !self.absent_logged {
            self.absent_logged = true;
            WatchdogAction::SendConfigAndLogAbsent
        } else {
            WatchdogAction::SendConfig
        }
    }
}

/// Snapshot of [`UbxRxRing`] counters and occupancy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RxRingStats {
    /// Bytes currently buffered in the ring.
    pub len: usize,
    /// Cumulative UART hardware errors (framing/parity/glitch/FIFO overflow), saturating.
    pub hw_err: u16,
    /// Cumulative UART hardware FIFO overflows, saturating.
    pub hw_ovf: u16,
    /// Cumulative bytes dropped because the software IRQ ring was full, saturating.
    pub ring_ovf: u16,
    /// Total bytes accepted into the ring (monotonic).
    pub total_bytes: u64,
}

/// Zero-heap, `#![forbid(unsafe_code)]` byte ring buffer for interrupt-driven UART1 GNSS RX.
///
/// Sized statically (`UbxRxRing<2048>` on ESP32-S3) to hold more than a full 4-constellation
/// outdoor NMEA+UBX epoch burst without dropping bytes during OLED I2C / LoRa SPI / flash stalls.
pub struct UbxRxRing<const N: usize> {
    buf: [u8; N],
    head: usize,
    tail: usize,
    len: usize,
    hw_err: u16,
    hw_ovf: u16,
    ring_ovf: u16,
    total_bytes: u64,
}

impl<const N: usize> Default for UbxRxRing<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> UbxRxRing<N> {
    /// Construct an empty ring buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buf: [0u8; N],
            head: 0,
            tail: 0,
            len: 0,
            hw_err: 0,
            hw_ovf: 0,
            ring_ovf: 0,
            total_bytes: 0,
        }
    }

    /// Push bytes from the UART ISR. Returns number of bytes stored; any excess bytes
    /// are dropped and counted in `ring_ovf` (saturating).
    pub fn push_slice(&mut self, data: &[u8]) -> usize {
        if N == 0 {
            self.ring_ovf = self
                .ring_ovf
                .saturating_add(u16::try_from(data.len()).unwrap_or(u16::MAX));
            return 0;
        }
        let mut pushed = 0usize;
        for &b in data {
            if self.len >= N {
                self.ring_ovf = self.ring_ovf.saturating_add(1);
                continue;
            }
            if let Some(slot) = self.buf.get_mut(self.head) {
                *slot = b;
                self.head += 1;
                if self.head >= N {
                    self.head = 0;
                }
                self.len += 1;
                self.total_bytes = self.total_bytes.saturating_add(1);
                pushed += 1;
            }
        }
        pushed
    }

    /// Pop up to `out.len()` buffered bytes in FIFO order. Returns bytes copied.
    pub fn pop_slice(&mut self, out: &mut [u8]) -> usize {
        if N == 0 || self.len == 0 || out.is_empty() {
            return 0;
        }
        let mut popped = 0usize;
        for dst in out.iter_mut() {
            if self.len == 0 {
                break;
            }
            if let Some(&b) = self.buf.get(self.tail) {
                *dst = b;
                self.tail += 1;
                if self.tail >= N {
                    self.tail = 0;
                }
                self.len -= 1;
                popped += 1;
            } else {
                break;
            }
        }
        popped
    }

    /// Record a hardware UART RX error (`is_fifo_ovf == true` also increments `hw_ovf`).
    pub fn record_hw_error(&mut self, is_fifo_ovf: bool) {
        self.hw_err = self.hw_err.saturating_add(1);
        if is_fifo_ovf {
            self.hw_ovf = self.hw_ovf.saturating_add(1);
        }
    }

    /// Discard buffered bytes (e.g. on baud rate switch) while preserving cumulative error counters.
    pub fn clear_data(&mut self) {
        self.head = 0;
        self.tail = 0;
        self.len = 0;
    }

    /// Return current occupancy and cumulative counters.
    #[must_use]
    pub const fn stats(&self) -> RxRingStats {
        RxRingStats {
            len: self.len,
            hw_err: self.hw_err,
            hw_ovf: self.hw_ovf,
            ring_ovf: self.ring_ovf,
            total_bytes: self.total_bytes,
        }
    }
}

/// RAM-only `CFG-VALSET` command requested by [`UbxAutobaudWatchdog`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AutobaudCmd {
    /// Switch NEO-M9N `UART1` to `115_200` baud in volatile RAM only (sent at `38_400`).
    SwitchToHighBaud,
    /// Revert NEO-M9N `UART1` back to `38_400` baud in volatile RAM only (sent at `115_200`)
    /// so an unconfirmed high-baud link never leaves the receiver stranded at `115_200`.
    RevertToDefaultBaud,
    /// Enable car-mode (`DYNMODEL=4`, measured nav rate, `NAV-PVT`/`NAV-STATUS`/`MON-RF`) in RAM only.
    CarModeTelemetry,
    /// Fallback 38,400 safe 1 Hz car-mode (`DYNMODEL=4`, 1 Hz `NAV-PVT`/`NAV-STATUS`, 0.2 Hz `MON-RF`) in RAM only.
    FallbackDefaultTelemetry,
}

/// Hardware action requested by [`UbxAutobaudWatchdog::poll`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AutobaudAction {
    /// No UART reconfiguration or transmission required on this tick.
    None,
    /// Reconfigure local UART1 to `baud`, discard stale RX ring bytes, reset UBX parser,
    /// and transmit `cmd` (if `Some`).
    SetBaudAndSend {
        /// Target local UART1 baud rate (`115_200` or `38_400`).
        baud: u32,
        /// Optional RAM-only `CFG-VALSET` command to transmit after switching local baud.
        cmd: Option<AutobaudCmd>,
    },
    /// Emit one-shot absent warning log when entering exponential backoff.
    LogAbsent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AutobaudState {
    Init,
    ProbeHigh { deadline_ms: u64 },
    WaitBaudTx { deadline_ms: u64 },
    ConfirmHigh { deadline_ms: u64 },
    WaitRevertTx { deadline_ms: u64 },
    FallbackDefault { deadline_ms: u64 },
    Locked { baud: u32, last_nav_pvt_ms: u64 },
    Backoff { next_attempt_ms: u64 },
}

/// Deterministic RAM-only autobaud (`115200 -> 38400 -> 115200` confirmed via fresh `NAV-PVT`)
/// with clean `38400` fallback, brownout recovery, and exponential backoff (`5 s -> 300 s`).
///
/// Tolerates a lost `UBX-ACK-ACK` on `CFG-UART1-BAUDRATE`: high-baud operation is confirmed
/// strictly by receiving a fresh checksum-valid `UBX-NAV-PVT` AFTER switching local UART1 to
/// `115_200`. If unconfirmed, falls back cleanly to `38_400`.
#[derive(Clone, Copy, Debug)]
pub struct UbxAutobaudWatchdog {
    state: AutobaudState,
    retry_count: u8,
    absent_logged: bool,
}

impl Default for UbxAutobaudWatchdog {
    fn default() -> Self {
        Self::new()
    }
}

impl UbxAutobaudWatchdog {
    /// Window to detect an M9N already running at `115_200` (e.g. after ESP32-S3 soft-reboot).
    pub const PROBE_HIGH_TIMEOUT_MS: u64 = 2_000;
    /// Delay after writing the 20-byte `CFG-UART1-BAUDRATE=115200` frame at `38_400` (5.2 ms wire time).
    pub const BAUD_SETTLE_MS: u64 = 30;
    /// Window to confirm a fresh checksum-valid `NAV-PVT` at `115_200` after switching baud.
    pub const CONFIRM_HIGH_TIMEOUT_MS: u64 = 2_500;
    /// Window to confirm a fresh checksum-valid `NAV-PVT` at fallback `38_400`.
    pub const FALLBACK_CONFIRM_MS: u64 = 2_500;
    /// Silence window while locked before assuming M9N power-cycle/brownout (10 s).
    pub const HEARTBEAT_TIMEOUT_MS: u64 = 10_000;
    /// Initial retry backoff after an unanswered probe cycle (5 s).
    pub const INITIAL_BACKOFF_MS: u64 = 5_000;
    /// Maximum retry backoff cap (5 min).
    pub const MAX_BACKOFF_MS: u64 = 300_000;

    /// Construct a fresh autobaud controller.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AutobaudState::Init,
            retry_count: 0,
            absent_logged: false,
        }
    }

    /// Currently confirmed baud rate (`Some(115_200)` or `Some(38_400)`) if locked, else `None`.
    #[must_use]
    pub const fn locked_baud(&self) -> Option<u32> {
        match self.state {
            AutobaudState::Locked { baud, .. } => Some(baud),
            _ => None,
        }
    }

    /// Current exponential backoff delay (ms) for `retry_count`.
    #[must_use]
    pub const fn current_backoff_ms(&self) -> u64 {
        if self.retry_count == 0 {
            return 0;
        }
        let shift = self.retry_count.saturating_sub(1);
        if shift >= 6 {
            Self::MAX_BACKOFF_MS
        } else {
            let d = Self::INITIAL_BACKOFF_MS << shift;
            if d > Self::MAX_BACKOFF_MS {
                Self::MAX_BACKOFF_MS
            } else {
                d
            }
        }
    }

    /// Record receipt of a fresh checksum-valid `UBX-NAV-PVT` frame at monotonic `now_ms`.
    /// Returns `Some(baud)` on a new lock transition (useful for one-shot lock logging).
    pub fn on_nav_pvt(&mut self, now_ms: u64) -> Option<u32> {
        match self.state {
            AutobaudState::ProbeHigh { .. } | AutobaudState::ConfirmHigh { .. } => {
                self.state = AutobaudState::Locked {
                    baud: M9N_UART1_ROADMAP_BAUD,
                    last_nav_pvt_ms: now_ms,
                };
                self.retry_count = 0;
                self.absent_logged = false;
                Some(M9N_UART1_ROADMAP_BAUD)
            }
            AutobaudState::FallbackDefault { .. } => {
                self.state = AutobaudState::Locked {
                    baud: M9N_UART1_DEFAULT_BAUD,
                    last_nav_pvt_ms: now_ms,
                };
                self.retry_count = 0;
                self.absent_logged = false;
                Some(M9N_UART1_DEFAULT_BAUD)
            }
            AutobaudState::Locked { baud, .. } => {
                self.state = AutobaudState::Locked {
                    baud,
                    last_nav_pvt_ms: now_ms,
                };
                None
            }
            AutobaudState::Backoff { .. } => {
                // M9N came back while parked at 38400: trigger immediate upgrade probe on next poll.
                self.state = AutobaudState::Init;
                self.retry_count = 0;
                self.absent_logged = false;
                None
            }
            AutobaudState::Init
            | AutobaudState::WaitBaudTx { .. }
            | AutobaudState::WaitRevertTx { .. } => None,
        }
    }

    /// Poll the autobaud state machine at monotonic `now_ms`.
    #[must_use]
    pub fn poll(&mut self, now_ms: u64) -> AutobaudAction {
        match self.state {
            AutobaudState::Init => {
                self.state = AutobaudState::ProbeHigh {
                    deadline_ms: now_ms.saturating_add(Self::PROBE_HIGH_TIMEOUT_MS),
                };
                AutobaudAction::SetBaudAndSend {
                    baud: M9N_UART1_ROADMAP_BAUD,
                    cmd: Some(AutobaudCmd::CarModeTelemetry),
                }
            }
            AutobaudState::ProbeHigh { deadline_ms } => {
                if now_ms < deadline_ms {
                    return AutobaudAction::None;
                }
                self.state = AutobaudState::WaitBaudTx {
                    deadline_ms: now_ms.saturating_add(Self::BAUD_SETTLE_MS),
                };
                AutobaudAction::SetBaudAndSend {
                    baud: M9N_UART1_DEFAULT_BAUD,
                    cmd: Some(AutobaudCmd::SwitchToHighBaud),
                }
            }
            AutobaudState::WaitBaudTx { deadline_ms } => {
                if now_ms < deadline_ms {
                    return AutobaudAction::None;
                }
                self.state = AutobaudState::ConfirmHigh {
                    deadline_ms: now_ms.saturating_add(Self::CONFIRM_HIGH_TIMEOUT_MS),
                };
                AutobaudAction::SetBaudAndSend {
                    baud: M9N_UART1_ROADMAP_BAUD,
                    cmd: Some(AutobaudCmd::CarModeTelemetry),
                }
            }
            AutobaudState::ConfirmHigh { deadline_ms } => {
                if now_ms < deadline_ms {
                    return AutobaudAction::None;
                }
                // High-baud confirmation failed (no fresh NAV-PVT): actively command the M9N back
                // to 38,400 at 115,200 first so it is never left stranded at an unusable baud rate.
                self.state = AutobaudState::WaitRevertTx {
                    deadline_ms: now_ms.saturating_add(Self::BAUD_SETTLE_MS),
                };
                AutobaudAction::SetBaudAndSend {
                    baud: M9N_UART1_ROADMAP_BAUD,
                    cmd: Some(AutobaudCmd::RevertToDefaultBaud),
                }
            }
            AutobaudState::WaitRevertTx { deadline_ms } => {
                if now_ms < deadline_ms {
                    return AutobaudAction::None;
                }
                self.state = AutobaudState::FallbackDefault {
                    deadline_ms: now_ms.saturating_add(Self::FALLBACK_CONFIRM_MS),
                };
                AutobaudAction::SetBaudAndSend {
                    baud: M9N_UART1_DEFAULT_BAUD,
                    cmd: Some(AutobaudCmd::FallbackDefaultTelemetry),
                }
            }
            AutobaudState::FallbackDefault { deadline_ms } => {
                if now_ms < deadline_ms {
                    return AutobaudAction::None;
                }
                self.retry_count = self.retry_count.saturating_add(1);
                let delay = self.current_backoff_ms();
                self.state = AutobaudState::Backoff {
                    next_attempt_ms: now_ms.saturating_add(delay),
                };
                if !self.absent_logged {
                    self.absent_logged = true;
                    AutobaudAction::LogAbsent
                } else {
                    AutobaudAction::None
                }
            }
            AutobaudState::Backoff { next_attempt_ms } => {
                if now_ms < next_attempt_ms {
                    return AutobaudAction::None;
                }
                self.state = AutobaudState::ProbeHigh {
                    deadline_ms: now_ms.saturating_add(Self::PROBE_HIGH_TIMEOUT_MS),
                };
                AutobaudAction::SetBaudAndSend {
                    baud: M9N_UART1_ROADMAP_BAUD,
                    cmd: Some(AutobaudCmd::CarModeTelemetry),
                }
            }
            AutobaudState::Locked {
                last_nav_pvt_ms, ..
            } => {
                if now_ms.saturating_sub(last_nav_pvt_ms) < Self::HEARTBEAT_TIMEOUT_MS {
                    return AutobaudAction::None;
                }
                // M9N went silent (brownout / power cycle): re-enter probe & re-apply RAM config.
                self.state = AutobaudState::ProbeHigh {
                    deadline_ms: now_ms.saturating_add(Self::PROBE_HIGH_TIMEOUT_MS),
                };
                AutobaudAction::SetBaudAndSend {
                    baud: M9N_UART1_ROADMAP_BAUD,
                    cmd: Some(AutobaudCmd::CarModeTelemetry),
                }
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]
mod tests {
    use super::*;

    fn make_frame(cls: u8, id: u8, payload: &[u8]) -> [u8; 140] {
        let mut out = [0u8; 140];
        out[0] = UBX_SYNC1;
        out[1] = UBX_SYNC2;
        out[2] = cls;
        out[3] = id;
        let len_le = (payload.len() as u16).to_le_bytes();
        out[4] = len_le[0];
        out[5] = len_le[1];
        for (i, &b) in payload.iter().enumerate() {
            out[6 + i] = b;
        }
        let (ck_a, ck_b) = ubx_checksum(&out[2..6 + payload.len()]);
        out[6 + payload.len()] = ck_a;
        out[7 + payload.len()] = ck_b;
        out
    }

    fn sample_nav_pvt_payload() -> [u8; 92] {
        let mut p = [0u8; 92];
        // 2026-12-20 07:30:00 UTC -> Unix 1_797_751_800
        p[4..6].copy_from_slice(&2026u16.to_le_bytes());
        p[6] = 12;
        p[7] = 20;
        p[8] = 7;
        p[9] = 30;
        p[10] = 0;
        p[11] = 0x07; // validDate | validTime | fullyResolved
        p[20] = 3; // 3D fix
        p[21] = 0x01; // gnssFixOK
        p[23] = 14; // numSV
        p[24..28].copy_from_slice(&(-1224194000i32).to_le_bytes()); // -122.4194 deg
        p[28..32].copy_from_slice(&(377749000i32).to_le_bytes()); // +37.7749 deg
        p[40..44].copy_from_slice(&1850u32.to_le_bytes()); // hAcc = 1.85 m
        p[78..80].copy_from_slice(&0u16.to_le_bytes()); // flags3: invalidLlh = 0
        p
    }

    #[test]
    fn ram_valset_is_strictly_ram_only_and_valid_checksum() {
        let f = build_ram_valset_uart1_telemetry();
        assert_eq!(f[0], UBX_SYNC1);
        assert_eq!(f[1], UBX_SYNC2);
        assert_eq!(f[2], UBX_CLASS_CFG);
        assert_eq!(f[3], UBX_ID_CFG_VALSET);
        assert_eq!(u16::from_le_bytes([f[4], f[5]]), 19);
        assert_eq!(f[6], 0x00, "version must be 0");
        assert_eq!(f[7], 0x01, "RAM layer ONLY");
        assert_eq!(f[7] & 0x06, 0x00, "BBR and Flash bits must be clear");
        let (ck_a, ck_b) = ubx_checksum(&f[2..25]);
        assert_eq!((f[25], f[26]), (ck_a, ck_b));
        // Verify exact keys and values (no baud or NMEA changes).
        assert_eq!(
            u32::from_le_bytes([f[10], f[11], f[12], f[13]]),
            KEY_MSGOUT_NAV_PVT_UART1
        );
        assert_eq!(f[14], 1);
        assert_eq!(
            u32::from_le_bytes([f[15], f[16], f[17], f[18]]),
            KEY_MSGOUT_NAV_STATUS_UART1
        );
        assert_eq!(f[19], 1);
        assert_eq!(
            u32::from_le_bytes([f[20], f[21], f[22], f[23]]),
            KEY_MSGOUT_MON_RF_UART1
        );
        assert_eq!(f[24], 5);
    }

    #[test]
    fn nav_pvt_valid_3d_fix_and_utc_conversion() {
        let pay = sample_nav_pvt_payload();
        let frame = make_frame(UBX_CLASS_NAV, UBX_ID_NAV_PVT, &pay);
        let mut parser = UbxParser::new();
        let mut evt = None;
        for &b in &frame[..6 + 92 + 2] {
            if let Some(e) = parser.push_byte(b) {
                evt = Some(e);
            }
        }
        assert_eq!(parser.valid_frames(), 1);
        assert_eq!(parser.bad_checksums(), 0);
        let Some(UbxEvent::NavPvt(pvt)) = evt else {
            panic!("expected NavPvt");
        };
        assert_eq!(pvt.fix_type, 3);
        assert!(pvt.fix_ok);
        assert_eq!(pvt.num_sv, 14);
        assert_eq!(pvt.lat_e7, 377_749_000);
        assert_eq!(pvt.lon_e7, -1_224_194_000);
        assert_eq!(pvt.h_acc_mm, 1850);
        assert_eq!(pvt.unix_secs, Some(1_797_751_800));
        assert!((pvt.lat_deg() - 37.7749).abs() < 1e-6);
        assert!((pvt.lon_deg() - (-122.4194)).abs() < 1e-6);
    }

    #[test]
    fn nav_pvt_rejects_invalid_llh_nofix_and_corrupted_checksum() {
        // invalidLlh flag set
        let mut pay = sample_nav_pvt_payload();
        pay[78] = 0x01;
        let frame = make_frame(UBX_CLASS_NAV, UBX_ID_NAV_PVT, &pay);
        let mut parser = UbxParser::new();
        let mut evt = None;
        for &b in &frame[..100] {
            if let Some(e) = parser.push_byte(b) {
                evt = Some(e);
            }
        }
        assert!(matches!(evt, Some(UbxEvent::NavPvt(p)) if !p.fix_ok));

        // gnssFixOK clear
        let mut pay2 = sample_nav_pvt_payload();
        pay2[21] = 0x00;
        let f2 = make_frame(UBX_CLASS_NAV, UBX_ID_NAV_PVT, &pay2);
        let mut evt2 = None;
        for &b in &f2[..100] {
            if let Some(e) = parser.push_byte(b) {
                evt2 = Some(e);
            }
        }
        assert!(matches!(evt2, Some(UbxEvent::NavPvt(p)) if !p.fix_ok));

        // Out-of-range latitude
        let mut pay3 = sample_nav_pvt_payload();
        pay3[28..32].copy_from_slice(&(900_000_001i32).to_le_bytes());
        let f3 = make_frame(UBX_CLASS_NAV, UBX_ID_NAV_PVT, &pay3);
        let mut evt3 = None;
        for &b in &f3[..100] {
            if let Some(e) = parser.push_byte(b) {
                evt3 = Some(e);
            }
        }
        assert!(matches!(evt3, Some(UbxEvent::NavPvt(p)) if !p.fix_ok));

        // Invalid date (2025-02-29 non-leap) -> unix_secs None
        let mut pay4 = sample_nav_pvt_payload();
        pay4[4..6].copy_from_slice(&2025u16.to_le_bytes());
        pay4[6] = 2;
        pay4[7] = 29;
        let f4 = make_frame(UBX_CLASS_NAV, UBX_ID_NAV_PVT, &pay4);
        let mut evt4 = None;
        for &b in &f4[..100] {
            if let Some(e) = parser.push_byte(b) {
                evt4 = Some(e);
            }
        }
        assert!(matches!(evt4, Some(UbxEvent::NavPvt(p)) if p.unix_secs.is_none()));

        // Bit-flip checksum rejection
        let mut f_bad = make_frame(UBX_CLASS_NAV, UBX_ID_NAV_PVT, &sample_nav_pvt_payload());
        f_bad[50] ^= 0x01;
        let mut bad_evt = None;
        for &b in &f_bad[..100] {
            if let Some(e) = parser.push_byte(b) {
                bad_evt = Some(e);
            }
        }
        assert!(bad_evt.is_none());
        assert_eq!(parser.bad_checksums(), 1);
    }

    #[test]
    fn nav_status_spoofing_and_mon_rf_jamming_multi_block() {
        // NAV-STATUS with spoofDetState = 2 (Warning: bits 4:3 = 0b10 -> 0x10)
        let mut st = [0u8; 16];
        st[4] = 3;
        st[5] = 0x01;
        st[7] = 0x10; // spoofDetState = 2 (Warning)
        let f_st = make_frame(UBX_CLASS_NAV, UBX_ID_NAV_STATUS, &st);
        let mut parser = UbxParser::new();
        let mut got_st = None;
        for &b in &f_st[..6 + 16 + 2] {
            if let Some(e) = parser.push_byte(b) {
                got_st = Some(e);
            }
        }
        assert_eq!(
            got_st,
            Some(UbxEvent::NavStatus(NavStatus {
                fix_type: 3,
                fix_ok: true,
                spoof_state: SpoofState::Warning,
            }))
        );

        // MON-RF with 2 RF blocks: block 0 = Ok (jamInd=12), block 1 = Critical (jamInd=210)
        let mut rf = [0u8; 4 + 48];
        rf[0] = 0; // version 0
        rf[1] = 2; // 2 blocks
        rf[4 + 1] = 1; // block 0 Ok
        rf[4 + 16] = 12;
        rf[4 + 24 + 1] = 3; // block 1 Critical
        rf[4 + 24 + 16] = 210;
        let f_rf = make_frame(UBX_CLASS_MON, UBX_ID_MON_RF, &rf);
        let mut got_rf = None;
        for &b in &f_rf[..6 + 52 + 2] {
            if let Some(e) = parser.push_byte(b) {
                got_rf = Some(e);
            }
        }
        assert_eq!(
            got_rf,
            Some(UbxEvent::MonRf(MonRf {
                blocks: 2,
                jamming_state: JammingState::Critical,
                max_jam_ind: 210,
            }))
        );
    }

    #[test]
    fn interleaved_nmea_oversized_resync_and_double_sync1() {
        let mut parser = UbxParser::new();
        // Feed NMEA noise + false sync with huge length 0xFFFF + repeated 0xB5 + valid ACK
        let nmea = b"$GNRMC,073000.00,A,3746.494,N,12225.164,W,0.0,,201226,,,A*7F\r\n";
        for &b in nmea {
            assert!(parser.push_byte(b).is_none());
        }
        // Oversized length (len = 0xFFFF) must abort immediately.
        for &b in &[UBX_SYNC1, UBX_SYNC2, 0x01, 0x07, 0xFF, 0xFF] {
            assert!(parser.push_byte(b).is_none());
        }
        assert_eq!(parser.oversized_drops(), 1);

        // Repeated 0xB5 before valid ACK-ACK for CFG-VALSET
        assert!(parser.push_byte(UBX_SYNC1).is_none());
        let ack = make_frame(
            UBX_CLASS_ACK,
            UBX_ID_ACK_ACK,
            &[UBX_CLASS_CFG, UBX_ID_CFG_VALSET],
        );
        let mut got = None;
        for &b in &ack[..10] {
            if let Some(e) = parser.push_byte(b) {
                got = Some(e);
            }
        }
        assert_eq!(
            got,
            Some(UbxEvent::Ack {
                cls: UBX_CLASS_CFG,
                id: UBX_ID_CFG_VALSET
            })
        );
    }

    #[test]
    fn watchdog_exponential_backoff_logs_absent_once_and_recovers_on_brownout() {
        let mut wd = UbxConfigWatchdog::new();
        // Boot: immediate apply
        assert_eq!(wd.poll(0), WatchdogAction::SendConfig);
        // Before 5s: silent
        assert_eq!(wd.poll(4_999), WatchdogAction::None);
        // At 5s: retry 2 -> logs absent ONCE
        assert_eq!(wd.poll(5_000), WatchdogAction::SendConfigAndLogAbsent);
        // Before +10s (15s): silent
        assert_eq!(wd.poll(14_999), WatchdogAction::None);
        // At 15s: retry 3 -> plain SendConfig (never re-logs absent)
        assert_eq!(wd.poll(15_000), WatchdogAction::SendConfig);
        // Expected exponential schedule: +20s=35s, +40s=75s, +80s=155s, +160s=315s, +300s cap=615s
        assert_eq!(wd.poll(34_999), WatchdogAction::None);
        assert_eq!(wd.poll(35_000), WatchdogAction::SendConfig);
        assert_eq!(wd.poll(74_999), WatchdogAction::None);
        assert_eq!(wd.poll(75_000), WatchdogAction::SendConfig);
        assert_eq!(wd.poll(154_999), WatchdogAction::None);
        assert_eq!(wd.poll(155_000), WatchdogAction::SendConfig);
        assert_eq!(wd.poll(314_999), WatchdogAction::None);
        assert_eq!(wd.poll(315_000), WatchdogAction::SendConfig);
        assert_eq!(wd.poll(614_999), WatchdogAction::None);
        assert_eq!(wd.poll(615_000), WatchdogAction::SendConfig);
        assert_eq!(wd.poll(914_999), WatchdogAction::None);
        assert_eq!(wd.poll(915_000), WatchdogAction::SendConfig);

        // M9N comes online: NAV-PVT resets backoff and silences retries while fresh
        wd.on_nav_pvt(920_000);
        assert_eq!(wd.poll(925_000), WatchdogAction::None);
        assert_eq!(wd.poll(929_999), WatchdogAction::None);

        // Simulate M9N brownout (10s silence since last NAV-PVT): immediately re-applies!
        assert_eq!(wd.poll(930_000), WatchdogAction::SendConfig);
        // And if still dead 5s later, backs off and logs absent once again.
        assert_eq!(wd.poll(934_999), WatchdogAction::None);
        assert_eq!(wd.poll(935_000), WatchdogAction::SendConfigAndLogAbsent);
    }

    #[test]
    fn mutation_boundaries_lengths_coords_dates_checksum_and_flags() {
        // 1. Parser len == 0, len == MAX_UBX_PAYLOAD (128 accepted), len == 129 (oversized).
        let mut p = UbxParser::new();
        let f0 = make_frame(UBX_CLASS_ACK, 0x99, &[]);
        for &b in &f0[..8] {
            let _ = p.push_byte(b);
        }
        assert_eq!(p.valid_frames(), 1);
        assert_eq!(p.oversized_drops(), 0);

        let big_ok = [0u8; MAX_UBX_PAYLOAD];
        let f128 = make_frame(0x01, 0x99, &big_ok);
        for &b in &f128[..6 + MAX_UBX_PAYLOAD + 2] {
            let _ = p.push_byte(b);
        }
        assert_eq!(p.valid_frames(), 2);
        assert_eq!(p.oversized_drops(), 0);

        for &b in &[UBX_SYNC1, UBX_SYNC2, 0x01, 0x07, 129, 0] {
            let _ = p.push_byte(b);
        }
        assert_eq!(p.oversized_drops(), 1);

        // 2. CK_A only bad vs CK_B only bad both rejected; ACK-NAK decoded.
        let mut nak = make_frame(
            UBX_CLASS_ACK,
            UBX_ID_ACK_NAK,
            &[UBX_CLASS_CFG, UBX_ID_CFG_VALSET],
        );
        let mut got_nak = None;
        for &b in &nak[..10] {
            if let Some(e) = p.push_byte(b) {
                got_nak = Some(e);
            }
        }
        assert_eq!(
            got_nak,
            Some(UbxEvent::Nak {
                cls: UBX_CLASS_CFG,
                id: UBX_ID_CFG_VALSET
            })
        );
        nak[8] ^= 0x01; // bad CK_A only
        for &b in &nak[..10] {
            assert!(p.push_byte(b).is_none());
        }
        nak[8] ^= 0x01;
        nak[9] ^= 0x01; // bad CK_B only
        for &b in &nak[..10] {
            assert!(p.push_byte(b).is_none());
        }
        assert_eq!(p.bad_checksums(), 2);

        // 3. NAV-PVT exact boundaries: len 91/93, valid bitmask 0x01/0x02/0x03/0x07,
        //    fixType 0/1/2/3/4/5, lat/lon endpoints, and civil UTC boundaries.
        assert!(decode_nav_pvt(&[0u8; 91]).is_none());
        assert!(decode_nav_pvt(&[0u8; 93]).is_none());
        let mut base = sample_nav_pvt_payload();
        for incomplete_valid in [0x00u8, 0x01, 0x02, 0x03, 0x05, 0x06] {
            base[11] = incomplete_valid;
            assert!(decode_nav_pvt(&base).unwrap().unix_secs.is_none());
        }
        base[11] = 0x07; // validDate | validTime | fullyResolved
        assert!(decode_nav_pvt(&base).unwrap().unix_secs.is_some());
        for (ft, expected_ok) in [
            (0u8, false),
            (1, false),
            (2, false),
            (3, true),
            (4, true),
            (5, false),
        ] {
            base[20] = ft;
            assert_eq!(decode_nav_pvt(&base).unwrap().fix_ok, expected_ok);
        }

        for (lat, lon, ok) in [
            (-900_000_000i32, -1_800_000_000i32, true),
            (900_000_000, 1_800_000_000, true),
            (-900_000_001, 0, false),
            (0, -1_800_000_001, false),
            (0, 1_800_000_001, false),
        ] {
            let mut q = sample_nav_pvt_payload();
            q[28..32].copy_from_slice(&lat.to_le_bytes());
            q[24..28].copy_from_slice(&lon.to_le_bytes());
            assert_eq!(decode_nav_pvt(&q).unwrap().fix_ok, ok);
        }

        assert!(civil_utc_to_unix(2019, 12, 31, 23, 59, 59).is_none());
        assert!(civil_utc_to_unix(2020, 1, 1, 0, 0, 0).is_some());
        assert!(civil_utc_to_unix(2024, 2, 29, 12, 0, 0).is_some());
        assert!(civil_utc_to_unix(2100, 2, 29, 12, 0, 0).is_none());
        assert!(civil_utc_to_unix(2199, 12, 31, 23, 59, 60).is_some());
        assert!(civil_utc_to_unix(2199, 12, 31, 23, 59, 61).is_none());
        assert!(civil_utc_to_unix(2200, 1, 1, 0, 0, 0).is_none());
        assert!(civil_utc_to_unix(2026, 4, 31, 0, 0, 0).is_none());
        assert!(civil_utc_to_unix(2026, 0, 1, 0, 0, 0).is_none());
        assert!(civil_utc_to_unix(2026, 13, 1, 0, 0, 0).is_none());
        assert!(civil_utc_to_unix(2026, 1, 0, 0, 0, 0).is_none());
        assert!(civil_utc_to_unix(2026, 1, 1, 24, 0, 0).is_none());
        assert!(civil_utc_to_unix(2026, 1, 1, 0, 60, 0).is_none());

        // 4. NAV-STATUS lengths & spoofDetState shift (bits 4:3) + all 4 variants.
        assert!(decode_nav_status(&[0u8; 15]).is_none());
        assert!(decode_nav_status(&[0u8; 17]).is_none());
        for (flags2, expected, flagged) in [
            (0x07, SpoofState::Unknown, false),
            (0x08, SpoofState::Ok, false),
            (0x10, SpoofState::Warning, true),
            (0x18, SpoofState::Alert, true),
        ] {
            let mut st = [0u8; 16];
            st[7] = flags2;
            let dec = decode_nav_status(&st).unwrap();
            assert_eq!(dec.spoof_state, expected);
            assert_eq!(dec.spoof_state.is_flagged(), flagged);
        }

        // 5. MON-RF version/nBlocks/len guards (including U14 exact length: 27 B and 29 B rejected)
        //    & reverse-order worst jamming selection.
        assert!(decode_mon_rf(&[0u8; 3]).is_none());
        assert!(decode_mon_rf(&[0, 0, 0, 0]).is_none());
        let mut mon_short = [0u8; 27];
        mon_short[1] = 1;
        assert!(decode_mon_rf(&mon_short).is_none());
        let mut mon_trailing = [0u8; 29];
        mon_trailing[1] = 1;
        assert!(decode_mon_rf(&mon_trailing).is_none());
        let mut bad_ver = [0u8; 28];
        bad_ver[0] = 1;
        bad_ver[1] = 1;
        assert!(decode_mon_rf(&bad_ver).is_none());
        let mut rf_rev = [0u8; 4 + 48];
        rf_rev[1] = 2;
        rf_rev[4 + 1] = 3; // block 0 Critical
        rf_rev[4 + 16] = 200;
        rf_rev[4 + 24 + 1] = 1; // block 1 Ok
        rf_rev[4 + 24 + 16] = 5;
        let dec_rf = decode_mon_rf(&rf_rev).unwrap();
        assert_eq!(dec_rf.jamming_state, JammingState::Critical);
        assert_eq!(dec_rf.max_jam_ind, 200);
        assert!(dec_rf.jamming_state.is_flagged());
        assert!(!JammingState::Ok.is_flagged());
        assert!(!JammingState::Unknown.is_flagged());
        assert!(JammingState::Warning.is_flagged());

        // 6. U04: Oversized frame with len_hi == 0xB5 immediately followed by 0x62 valid frame resyncs.
        let mut p_u04 = UbxParser::new();
        let ack_ok = make_frame(
            UBX_CLASS_ACK,
            UBX_ID_ACK_ACK,
            &[UBX_CLASS_CFG, UBX_ID_CFG_VALSET],
        );
        for &b in &[UBX_SYNC1, UBX_SYNC2, 0x01, 0x07, 0x00, UBX_SYNC1] {
            assert!(p_u04.push_byte(b).is_none());
        }
        assert_eq!(p_u04.oversized_drops(), 1);
        let mut got_u04 = None;
        for &b in &ack_ok[1..10] {
            if let Some(e) = p_u04.push_byte(b) {
                got_u04 = Some(e);
            }
        }
        assert_eq!(
            got_u04,
            Some(UbxEvent::Ack {
                cls: UBX_CLASS_CFG,
                id: UBX_ID_CFG_VALSET
            })
        );

        // 7. U07: Bad-checksum frame whose ck_b == 0xB5 immediately followed by 0x62 valid frame resyncs.
        let mut p_u07 = UbxParser::new();
        let mut bad_b5 = make_frame(
            UBX_CLASS_ACK,
            UBX_ID_ACK_ACK,
            &[UBX_CLASS_CFG, UBX_ID_CFG_VALSET],
        );
        bad_b5[8] ^= 0xFF; // guarantee checksum mismatch
        bad_b5[9] = UBX_SYNC1; // ck_b IS 0xB5 (start of next frame)
        for &b in &bad_b5[..10] {
            assert!(p_u07.push_byte(b).is_none());
        }
        assert_eq!(p_u07.bad_checksums(), 1);
        let mut got_u07 = None;
        for &b in &ack_ok[1..10] {
            if let Some(e) = p_u07.push_byte(b) {
                got_u07 = Some(e);
            }
        }
        assert_eq!(
            got_u07,
            Some(UbxEvent::Ack {
                cls: UBX_CLASS_CFG,
                id: UBX_ID_CFG_VALSET
            })
        );
    }

    #[test]
    fn ram_valset_baud_and_car_mode_builders_are_strictly_ram_only() {
        let fb = build_ram_valset_uart1_baud(M9N_UART1_ROADMAP_BAUD);
        assert_eq!(fb.len(), 20);
        assert_eq!(fb[0], UBX_SYNC1);
        assert_eq!(fb[1], UBX_SYNC2);
        assert_eq!(fb[2], UBX_CLASS_CFG);
        assert_eq!(fb[3], UBX_ID_CFG_VALSET);
        assert_eq!(u16::from_le_bytes([fb[4], fb[5]]), 12);
        assert_eq!(fb[6], 0x00);
        assert_eq!(fb[7], CFG_VALSET_LAYER_RAM_ONLY);
        assert_eq!(fb[7] & 0x06, 0x00, "BBR and Flash layer bits must be clear");
        assert_eq!(
            u32::from_le_bytes([fb[10], fb[11], fb[12], fb[13]]),
            KEY_UART1_BAUDRATE
        );
        assert_eq!(
            u32::from_le_bytes([fb[14], fb[15], fb[16], fb[17]]),
            115_200
        );
        let (cka, ckb) = ubx_checksum(&fb[2..18]);
        assert_eq!((fb[18], fb[19]), (cka, ckb));

        // Car-mode VALSET across 1 Hz, 2 Hz, 5 Hz + out-of-bounds clamping.
        for (req_ms, exp_ms, exp_sts, exp_rf) in [
            (100u16, 200u16, 5u8, 25u8), // clamped to 200 ms (5 Hz)
            (200, 200, 5, 25),
            (250, 250, 4, 20),
            (500, 500, 2, 10),
            (1_000, 1_000, 1, 5),
            (5_000, 1_000, 1, 5), // clamped to 1000 ms (1 Hz)
        ] {
            let fc = build_ram_valset_car_mode(req_ms);
            assert_eq!(fc.len(), 44);
            assert_eq!(u16::from_le_bytes([fc[4], fc[5]]), 36);
            assert_eq!(fc[7], 0x01, "RAM-only layer bit must equal literal 0x01");
            assert_eq!(fc[7], CFG_VALSET_LAYER_RAM_ONLY);
            assert_eq!(fc[7] & 0x06, 0x00, "BBR and Flash layer bits must be clear");
            assert_eq!(
                u32::from_le_bytes([fc[10], fc[11], fc[12], fc[13]]),
                KEY_NAVSPG_DYNMODEL
            );
            assert_eq!(DYNMODEL_AUTOMOTIVE, 4, "u-blox Automotive dynModel is 4");
            assert_eq!(fc[14], 4, "CFG-NAVSPG-DYNMODEL wire byte must be literal 4");
            assert_eq!(
                u32::from_le_bytes([fc[15], fc[16], fc[17], fc[18]]),
                KEY_RATE_MEAS
            );
            assert_eq!(u16::from_le_bytes([fc[19], fc[20]]), exp_ms);
            assert_eq!(
                u32::from_le_bytes([fc[21], fc[22], fc[23], fc[24]]),
                KEY_RATE_NAV
            );
            assert_eq!(u16::from_le_bytes([fc[25], fc[26]]), 1);
            assert_eq!(fc[31], 1); // NAV-PVT every epoch
            assert_eq!(fc[36], exp_sts);
            assert_eq!(fc[41], exp_rf);
            let (ca, cb) = ubx_checksum(&fc[2..42]);
            assert_eq!((fc[42], fc[43]), (ca, cb));
        }
    }

    #[test]
    fn nav_pvt_car_telemetry_offsets_clamping_and_gating() {
        assert_eq!(GnssHealth::default().heading_deg10, HEADING_UNKNOWN);

        let mut p = sample_nav_pvt_payload();
        p[36..40].copy_from_slice(&42_700i32.to_le_bytes()); // hMSL = 42.7 m -> 42 m
        p[60..64].copy_from_slice(&13_450i32.to_le_bytes()); // gSpeed = 13.45 m/s -> 1345 cm/s
        p[64..68].copy_from_slice(&27_450_000i32.to_le_bytes()); // headMot = 274.5 deg -> 2745
        let pvt = decode_nav_pvt(&p).unwrap();
        assert!(pvt.fix_ok);
        assert_eq!(pvt.h_msl_mm, 42_700);
        assert_eq!(pvt.g_speed_mms, 13_450);
        assert_eq!(pvt.head_mot_e5, 27_450_000);
        assert_eq!(pvt.alt_m(), 42);
        assert_eq!(pvt.speed_cms(), 1345);
        assert_eq!(pvt.heading_deg10(), Some(2745));

        // Stationary speed (< 500 mm/s) masks heading to None; exact 500 mm/s unlocks heading.
        p[60..64].copy_from_slice(&499i32.to_le_bytes());
        assert_eq!(decode_nav_pvt(&p).unwrap().heading_deg10(), None);
        p[60..64].copy_from_slice(&500i32.to_le_bytes());
        assert_eq!(decode_nav_pvt(&p).unwrap().heading_deg10(), Some(2745));

        // 360.00000 deg wraps to 0; negative or > 360 deg rejected.
        p[64..68].copy_from_slice(&36_000_000i32.to_le_bytes());
        assert_eq!(decode_nav_pvt(&p).unwrap().heading_deg10(), Some(0));
        p[64..68].copy_from_slice(&(-1i32).to_le_bytes());
        assert_eq!(decode_nav_pvt(&p).unwrap().heading_deg10(), None);
        p[64..68].copy_from_slice(&36_000_001i32.to_le_bytes());
        assert_eq!(decode_nav_pvt(&p).unwrap().heading_deg10(), None);

        // Altitude clamping (tight 1 m outside boundaries + extreme values) and negative speed clamping.
        p[36..40].copy_from_slice(&(-1_000_000i32).to_le_bytes());
        assert_eq!(decode_nav_pvt(&p).unwrap().alt_m(), -1_000);
        p[36..40].copy_from_slice(&(-1_001_000i32).to_le_bytes());
        assert_eq!(decode_nav_pvt(&p).unwrap().alt_m(), -1_000);
        p[36..40].copy_from_slice(&(-5_000_000i32).to_le_bytes());
        assert_eq!(decode_nav_pvt(&p).unwrap().alt_m(), -1_000);
        p[36..40].copy_from_slice(&30_000_000i32.to_le_bytes());
        assert_eq!(decode_nav_pvt(&p).unwrap().alt_m(), 30_000);
        p[36..40].copy_from_slice(&30_001_000i32.to_le_bytes());
        assert_eq!(decode_nav_pvt(&p).unwrap().alt_m(), 30_000);
        p[36..40].copy_from_slice(&50_000_000i32.to_le_bytes());
        assert_eq!(decode_nav_pvt(&p).unwrap().alt_m(), 30_000);
        p[60..64].copy_from_slice(&(-100i32).to_le_bytes());
        assert_eq!(decode_nav_pvt(&p).unwrap().speed_cms(), 0);

        // Unaccepted fix masks alt/speed/heading to 0/0/None.
        p[20] = 2; // 2D only -> fix_ok = false
        p[36..40].copy_from_slice(&42_700i32.to_le_bytes());
        p[60..64].copy_from_slice(&13_450i32.to_le_bytes());
        p[64..68].copy_from_slice(&9_000_000i32.to_le_bytes());
        let bad = decode_nav_pvt(&p).unwrap();
        assert!(!bad.fix_ok);
        assert_eq!(bad.alt_m(), 0);
        assert_eq!(bad.speed_cms(), 0);
        assert_eq!(bad.heading_deg10(), None);
    }

    #[test]
    fn rx_ring_fifo_wraparound_overflow_and_error_persistence() {
        let mut r: UbxRxRing<8> = UbxRxRing::new();
        assert_eq!(r.push_slice(&[1, 2, 3, 4, 5]), 5);
        assert_eq!(r.stats().len, 5);
        assert_eq!(r.stats().ring_ovf, 0);

        let mut out = [0u8; 3];
        assert_eq!(r.pop_slice(&mut out), 3);
        assert_eq!(out, [1, 2, 3]);
        assert_eq!(r.stats().len, 2);

        // Wrap around the 8-byte ring and overflow by 2 bytes.
        assert_eq!(r.push_slice(&[6, 7, 8, 9, 10, 11, 12, 13]), 6);
        assert_eq!(r.stats().len, 8);
        assert_eq!(r.stats().ring_ovf, 2);
        assert_eq!(r.stats().total_bytes, 11);

        let mut all = [0u8; 10];
        assert_eq!(r.pop_slice(&mut all), 8);
        assert_eq!(&all[..8], &[4, 5, 6, 7, 8, 9, 10, 11]);
        assert_eq!(r.stats().len, 0);

        // Hardware error accounting & clear_data preserves cumulative counters.
        r.record_hw_error(false);
        r.record_hw_error(true);
        assert_eq!(r.push_slice(&[0xAA, 0xBB]), 2);
        r.clear_data();
        let st = r.stats();
        assert_eq!(st.len, 0);
        assert_eq!(st.hw_err, 2);
        assert_eq!(st.hw_ovf, 1);
        assert_eq!(st.ring_ovf, 2);
        assert_eq!(st.total_bytes, 13);
    }

    #[test]
    fn autobaud_watchdog_covers_warm_cold_fallback_brownout_and_backoff() {
        // 1. Warm reboot: M9N already at 115200 -> locks immediately during ProbeHigh.
        let mut warm = UbxAutobaudWatchdog::new();
        assert_eq!(warm.locked_baud(), None);
        assert_eq!(
            warm.poll(0),
            AutobaudAction::SetBaudAndSend {
                baud: M9N_UART1_ROADMAP_BAUD,
                cmd: Some(AutobaudCmd::CarModeTelemetry),
            }
        );
        assert_eq!(warm.poll(500), AutobaudAction::None);
        assert_eq!(warm.on_nav_pvt(600), Some(M9N_UART1_ROADMAP_BAUD));
        assert_eq!(warm.locked_baud(), Some(M9N_UART1_ROADMAP_BAUD));
        assert_eq!(warm.on_nav_pvt(1_100), None); // steady state returns None

        // 2. Cold start (M9N at 38400, lost ACK on baud switch) -> confirmed strictly by fresh NAV-PVT at 115200.
        let mut cold = UbxAutobaudWatchdog::new();
        assert_eq!(
            cold.poll(100),
            AutobaudAction::SetBaudAndSend {
                baud: 115_200,
                cmd: Some(AutobaudCmd::CarModeTelemetry),
            }
        );
        assert_eq!(cold.poll(2_099), AutobaudAction::None);
        assert_eq!(
            cold.poll(2_100),
            AutobaudAction::SetBaudAndSend {
                baud: 38_400,
                cmd: Some(AutobaudCmd::SwitchToHighBaud),
            }
        );
        // Stale NAV-PVT during 30 ms baud TX settle MUST NOT lock prematurely.
        assert_eq!(cold.on_nav_pvt(2_110), None);
        assert_eq!(cold.locked_baud(), None);
        assert_eq!(cold.poll(2_129), AutobaudAction::None);
        assert_eq!(
            cold.poll(2_130),
            AutobaudAction::SetBaudAndSend {
                baud: 115_200,
                cmd: Some(AutobaudCmd::CarModeTelemetry),
            }
        );
        assert_eq!(cold.on_nav_pvt(2_600), Some(115_200));
        assert_eq!(cold.locked_baud(), Some(115_200));

        // 3. Mid-run M9N brownout (10 s silence) -> re-enters ProbeHigh and recovers.
        assert_eq!(cold.poll(12_599), AutobaudAction::None);
        assert_eq!(
            cold.poll(12_600),
            AutobaudAction::SetBaudAndSend {
                baud: 115_200,
                cmd: Some(AutobaudCmd::CarModeTelemetry),
            }
        );
        assert_eq!(cold.locked_baud(), None);

        // 4. Clean 38400 fallback when ConfirmHigh sees no NAV-PVT at 115200:
        //    actively reverts M9N to 38400 at 115200 first, settles 30 ms, then confirms at 38400.
        let mut fb = UbxAutobaudWatchdog::new();
        let _ = fb.poll(0); // ProbeHigh (0..2000)
        let _ = fb.poll(2_000); // WaitBaudTx (2000..2030)
        let _ = fb.poll(2_030); // ConfirmHigh (2030..4530)
        assert_eq!(fb.poll(4_529), AutobaudAction::None);
        assert_eq!(
            fb.poll(4_530),
            AutobaudAction::SetBaudAndSend {
                baud: 115_200,
                cmd: Some(AutobaudCmd::RevertToDefaultBaud),
            }
        );
        assert_eq!(fb.on_nav_pvt(4_540), None); // ignored during WaitRevertTx
        assert_eq!(fb.poll(4_559), AutobaudAction::None);
        assert_eq!(
            fb.poll(4_560),
            AutobaudAction::SetBaudAndSend {
                baud: 38_400,
                cmd: Some(AutobaudCmd::FallbackDefaultTelemetry),
            }
        );
        assert_eq!(fb.on_nav_pvt(5_100), Some(38_400));
        assert_eq!(fb.locked_baud(), Some(38_400));

        // 5. Unplugged/silent M9N -> logs absent once, exponential backoff 5s->10s->...->300s cap.
        let mut absent = UbxAutobaudWatchdog::new();
        let mut t = 0u64;
        let expected_backoffs = [
            5_000u64, 10_000, 20_000, 40_000, 80_000, 160_000, 300_000, 300_000,
        ];
        for (cycle, &exp_bo) in expected_backoffs.iter().enumerate() {
            assert_eq!(
                absent.poll(t),
                AutobaudAction::SetBaudAndSend {
                    baud: 115_200,
                    cmd: Some(AutobaudCmd::CarModeTelemetry),
                }
            );
            t += UbxAutobaudWatchdog::PROBE_HIGH_TIMEOUT_MS;
            assert_eq!(
                absent.poll(t),
                AutobaudAction::SetBaudAndSend {
                    baud: 38_400,
                    cmd: Some(AutobaudCmd::SwitchToHighBaud),
                }
            );
            t += UbxAutobaudWatchdog::BAUD_SETTLE_MS;
            assert_eq!(
                absent.poll(t),
                AutobaudAction::SetBaudAndSend {
                    baud: 115_200,
                    cmd: Some(AutobaudCmd::CarModeTelemetry),
                }
            );
            t += UbxAutobaudWatchdog::CONFIRM_HIGH_TIMEOUT_MS;
            assert_eq!(
                absent.poll(t),
                AutobaudAction::SetBaudAndSend {
                    baud: 115_200,
                    cmd: Some(AutobaudCmd::RevertToDefaultBaud),
                }
            );
            t += UbxAutobaudWatchdog::BAUD_SETTLE_MS;
            assert_eq!(
                absent.poll(t),
                AutobaudAction::SetBaudAndSend {
                    baud: 38_400,
                    cmd: Some(AutobaudCmd::FallbackDefaultTelemetry),
                }
            );
            t += UbxAutobaudWatchdog::FALLBACK_CONFIRM_MS;
            let end_act = absent.poll(t);
            if cycle == 0 {
                assert_eq!(end_act, AutobaudAction::LogAbsent);
            } else {
                assert_eq!(end_act, AutobaudAction::None);
            }
            assert_eq!(absent.current_backoff_ms(), exp_bo);
            assert_eq!(absent.poll(t + exp_bo - 1), AutobaudAction::None);
            t += exp_bo;
        }
        // Re-plug during backoff triggers immediate upgrade probe on next poll.
        assert_eq!(absent.on_nav_pvt(t - 10), None);
        assert_eq!(
            absent.poll(t - 10),
            AutobaudAction::SetBaudAndSend {
                baud: 115_200,
                cmd: Some(AutobaudCmd::CarModeTelemetry),
            }
        );
    }
}
