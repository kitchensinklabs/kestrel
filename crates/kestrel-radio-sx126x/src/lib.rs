// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Clean-slate `#![no_std]` Semtech SX1261 / SX1262 LoRa packet radio driver.
//!
//! Implemented strictly from the Semtech SX1261/SX1262 Datasheet (Rev. 2.1)
//! with zero heap allocation and `#![forbid(unsafe_code)]`. Implements
//! [`kestrel_hal::PacketRadio`] for direct integration with `kestrel-node`.

#![no_std]
#![forbid(unsafe_code)]

use kestrel_hal::{LoRaConfig, PacketRadio, RadioError, RxMeta};

/// Maximum LoRa PHY payload length in bytes (SX126x hardware FIFO limit).
pub const MAX_LORA_PAYLOAD: usize = 255;

/// Internal SPI scratch buffer size (`ReadBuffer` header 3 bytes + 255 payload).
const SPI_BUF_LEN: usize = 260;

/// SX126x XTAL reference frequency in Hz (32 MHz per Semtech DS §13.4.1).
const XTAL_FREQ_HZ: u64 = 32_000_000;

// --- Semtech SX1261/SX1262 Command Opcodes (Datasheet Rev. 2.1 §13) ---
const CMD_SET_STANDBY: u8 = 0x80;
const CMD_SET_TX: u8 = 0x83;
const CMD_SET_RX: u8 = 0x82;
const CMD_SET_CAD: u8 = 0xC5;
const CMD_SET_CAD_PARAMS: u8 = 0x88;
const CMD_CALIBRATE: u8 = 0x89;
const CMD_SET_PACKET_TYPE: u8 = 0x8A;
const CMD_SET_MODULATION_PARAMS: u8 = 0x8B;
const CMD_SET_PACKET_PARAMS: u8 = 0x8C;
const CMD_SET_TX_PARAMS: u8 = 0x8E;
const CMD_SET_BUFFER_BASE_ADDR: u8 = 0x8F;
const CMD_SET_PA_CONFIG: u8 = 0x95;
const CMD_SET_REGULATOR_MODE: u8 = 0x96;
const CMD_SET_DIO3_TCXO_CTRL: u8 = 0x97;
const CMD_CALIBRATE_IMAGE: u8 = 0x98;
const CMD_SET_DIO2_RF_SWITCH: u8 = 0x9D;
const CMD_SET_RF_FREQUENCY: u8 = 0x86;
const CMD_SET_DIO_IRQ_PARAMS: u8 = 0x08;
const CMD_GET_IRQ_STATUS: u8 = 0x12;
const CMD_CLEAR_IRQ_STATUS: u8 = 0x02;
const CMD_GET_RX_BUFFER_STATUS: u8 = 0x13;
const CMD_GET_PACKET_STATUS: u8 = 0x14;
const CMD_GET_RSSI_INST: u8 = 0x15;
const CMD_GET_DEVICE_ERRORS: u8 = 0x17;
const CMD_CLEAR_DEVICE_ERRORS: u8 = 0x07;
const CMD_GET_STATUS: u8 = 0xC0;
const CMD_WRITE_REGISTER: u8 = 0x0D;
const CMD_READ_REGISTER: u8 = 0x1D;
const CMD_WRITE_BUFFER: u8 = 0x0E;
const CMD_READ_BUFFER: u8 = 0x1E;

// --- Semtech SX1261/SX1262 Register Addresses (Datasheet Rev. 2.1 §12 & §15) ---
const REG_VERSION_STRING: u16 = 0x0320;
const REG_IQ_POLARITY: u16 = 0x0736;
const REG_LORA_SYNC_WORD_MSB: u16 = 0x0740;
const REG_TX_MODULATION: u16 = 0x0889;
const REG_RX_GAIN: u16 = 0x08AC;
const REG_TX_CLAMP_CONFIG: u16 = 0x08D8;
const REG_OCP_CONFIG: u16 = 0x08E7;

// --- IRQ Bitmasks (Datasheet Rev. 2.1 Table 13-29) ---
/// Transmission completed IRQ flag.
pub const IRQ_TX_DONE: u16 = 1 << 0;
/// Packet reception completed IRQ flag.
pub const IRQ_RX_DONE: u16 = 1 << 1;
/// LoRa preamble detected IRQ flag.
pub const IRQ_PREAMBLE_DETECTED: u16 = 1 << 2;
/// LoRa valid header received IRQ flag.
pub const IRQ_HEADER_VALID: u16 = 1 << 4;
/// LoRa header error IRQ flag.
pub const IRQ_HEADER_ERR: u16 = 1 << 5;
/// Payload CRC error IRQ flag.
pub const IRQ_CRC_ERR: u16 = 1 << 6;
/// Channel Activity Detection completed IRQ flag.
pub const IRQ_CAD_DONE: u16 = 1 << 7;
/// Channel Activity Detected IRQ flag.
pub const IRQ_CAD_DETECTED: u16 = 1 << 8;
/// TX or RX timeout IRQ flag.
pub const IRQ_TIMEOUT: u16 = 1 << 9;
/// All IRQ bits mask.
pub const IRQ_ALL: u16 = 0x03FF;

const STANDBY_RC: u8 = 0x00;
const STANDBY_XOSC: u8 = 0x01;
const PACKET_TYPE_LORA: u8 = 0x01;
const REGULATOR_LDO: u8 = 0x00;
const REGULATOR_DCDC: u8 = 0x01;
const PA_RAMP_200US: u8 = 0x04;
const OCP_140MA: u8 = 0x38;
const OCP_60MA: u8 = 0x18;
/// Boosted RX gain register value (`+3 dB` sensitivity, DS §9.6 Table 9-3).
const RX_GAIN_BOOSTED: u8 = 0x96;

/// Continuous-RX watchdog sampling interval in milliseconds.
const WATCHDOG_SAMPLE_INTERVAL_MS: u64 = 5;
/// Readings per noise-floor evaluation block (`30 * 5 ms = 150 ms`).
const WATCHDOG_BLOCK_SAMPLES: u16 = 30;
/// Floor rise threshold in half-dB units (`16` = `+8.0 dB` above quietest steady baseline).
const WATCHDOG_RISE_HALF_DB: i16 = 16;
/// Maximum within-block RSSI spread in half-dB units (`8` = `4.0 dB`) to count as a steady floor.
const WATCHDOG_STEADY_SPREAD_HALF_DB: i16 = 8;
/// Consecutive elevated steady blocks before cycling `SetStandby -> SetRx` (`2 * 150 ms = 300 ms`).
const WATCHDOG_HIGH_BLOCKS_TRIGGER: u8 = 2;
/// Maximum consecutive elevated-floor restarts without ever returning to the old baseline before
/// accepting the elevated floor as genuine ambient RF noise (prevents infinite 300 ms restart loops
/// when ambient ISM noise rises above an earlier quiet-room minimum).
const WATCHDOG_MAX_CONSECUTIVE_FLOOR_RESTARTS: u8 = 2;

/// Reason the SX126x continuous-RX watchdog cycled `SetStandby -> SetRx`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RxWatchdogRestart {
    /// Instantaneous RSSI floor remained >= 8 dB above quiet baseline for ~300 ms (AGC/LNA lockup).
    ElevatedFloor,
    /// Preamble/header remained active past maximum possible frame airtime with no terminal IRQ.
    PreambleStall,
}

/// Diagnostic counters for the SX126x continuous-RX deafness watchdog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RxWatchdogStats {
    /// Quietest steady noise floor observed on this tuning in half-dB units (e.g., `-184` = `-92.0 dBm`),
    /// or `None` before the first steady block completes.
    pub baseline_half_db: Option<i16>,
    /// Most recent instantaneous RSSI sample in half-dB units (`GetRssiInst`).
    pub last_inst_rssi_half_db: Option<i16>,
    /// Total restarts triggered by elevated steady RSSI floor.
    pub restarts_floor: u32,
    /// Total restarts triggered by a stalled preamble/header without RX completion.
    pub restarts_preamble: u32,
    /// Cumulative milliseconds spent with an elevated steady floor.
    pub deaf_ms: u32,
}

#[derive(Debug, Clone, Copy)]
struct RxWatchdogState {
    baseline_half_db: Option<i16>,
    last_inst_rssi_half_db: Option<i16>,
    block_sum: i32,
    block_lo: i16,
    block_hi: i16,
    block_n: u16,
    last_sample_ms: Option<u64>,
    high_blocks: u8,
    consecutive_floor_restarts: u8,
    preamble_since_ms: Option<u64>,
    restarts_floor: u32,
    restarts_preamble: u32,
    deaf_ms: u32,
}

impl RxWatchdogState {
    const fn new() -> Self {
        Self {
            baseline_half_db: None,
            last_inst_rssi_half_db: None,
            block_sum: 0,
            block_lo: i16::MAX,
            block_hi: i16::MIN,
            block_n: 0,
            last_sample_ms: None,
            high_blocks: 0,
            consecutive_floor_restarts: 0,
            preamble_since_ms: None,
            restarts_floor: 0,
            restarts_preamble: 0,
            deaf_ms: 0,
        }
    }

    fn reset_block(&mut self) {
        self.block_sum = 0;
        self.block_lo = i16::MAX;
        self.block_hi = i16::MIN;
        self.block_n = 0;
    }

    fn reset_transient(&mut self) {
        self.reset_block();
        self.high_blocks = 0;
        self.preamble_since_ms = None;
    }

    fn reset_tuning(&mut self) {
        self.baseline_half_db = None;
        self.last_sample_ms = None;
        self.consecutive_floor_restarts = 0;
        self.reset_transient();
    }
}

/// Expected 6-byte ASCII prefix at register `0x0320` for SX1261/SX1262 silicon.
pub const SX126X_VERSION_PREFIX: [u8; 6] = *b"SX1261";

/// SX126x chip variant selecting PA configuration and power bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sx126xVariant {
    /// Semtech SX1262 high-power transceiver (`-9..=+22 dBm`).
    Sx1262,
    /// Semtech SX1261 low-power transceiver (`-17..=+14 dBm`).
    Sx1261,
}

/// DIO3-regulated TCXO supply voltage (Datasheet Rev. 2.1 Table 13-35).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TcxoVoltage {
    /// 1.6 V on DIO3.
    V1_6 = 0x00,
    /// 1.7 V on DIO3.
    V1_7 = 0x01,
    /// 1.8 V on DIO3 (standard on HPD16A / LilyGO SX1262 modules).
    V1_8 = 0x02,
    /// 2.2 V on DIO3.
    V2_2 = 0x03,
    /// 2.4 V on DIO3.
    V2_4 = 0x04,
    /// 2.7 V on DIO3.
    V2_7 = 0x05,
    /// 3.0 V on DIO3.
    V3_0 = 0x06,
    /// 3.3 V on DIO3.
    V3_3 = 0x07,
}

/// Board-specific SX126x hardware wiring parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sx126xHardwareConfig {
    /// Transceiver silicon variant (`Sx1262` or `Sx1261`).
    pub variant: Sx126xVariant,
    /// Optional DIO3-powered TCXO voltage (`None` if external crystal is used).
    pub tcxo_voltage: Option<TcxoVoltage>,
    /// TCXO startup delay in milliseconds (default `5 ms`).
    pub tcxo_delay_ms: u16,
    /// Enable internal DC-DC buck regulator (`true` recommended when inductor fitted).
    pub use_dcdc: bool,
    /// Route DIO2 as automatic TX/RX RF switch control.
    pub dio2_rf_switch: bool,
    /// Perform single-slot LoRa CAD listen-before-talk before transmitting.
    pub cad_before_tx: bool,
    /// Maximum TX completion wait in milliseconds.
    pub tx_timeout_ms: u32,
}

impl Default for Sx126xHardwareConfig {
    fn default() -> Self {
        Self {
            variant: Sx126xVariant::Sx1262,
            tcxo_voltage: Some(TcxoVoltage::V1_8),
            tcxo_delay_ms: 5,
            use_dcdc: true,
            dio2_rf_switch: true,
            cad_before_tx: false,
            tx_timeout_ms: 8_000,
        }
    }
}

/// Low-level hardware bus abstraction for Semtech SX1261/SX1262.
///
/// Works identically for direct-GPIO boards and I2C GPIO-expander boards
/// (where `RST` or `DIO1` are routed through an expander such as an XL9535).
pub trait Sx126xBus {
    /// Assert NSS/CS low, perform full-duplex in-place SPI transfer of `buf`,
    /// then deassert NSS/CS high.
    fn spi_transfer_in_place(&mut self, buf: &mut [u8]) -> Result<(), RadioError>;

    /// Drive the SX126x `NRESET` pin low (`low == true`) or high (`low == false`).
    fn set_reset_low(&mut self, low: bool) -> Result<(), RadioError>;

    /// Read the SX126x `BUSY` status pin (`true` when radio is busy).
    fn is_busy(&mut self) -> Result<bool, RadioError>;

    /// Read the SX126x `DIO1` interrupt pin (`true` when an enabled IRQ is asserted).
    fn is_dio1_high(&mut self) -> Result<bool, RadioError>;

    /// Blocking delay in milliseconds.
    fn delay_ms(&mut self, ms: u32);

    /// Optional external RF antenna switch control (`tx == true` for TX, `false` for RX).
    /// Boards using SX1262 internal `DIO2` auto-switch leave this as a no-op.
    fn set_rf_switch(&mut self, _tx: bool) {}
}

/// Clean-slate Semtech SX1261/SX1262 LoRa packet radio driver.
pub struct Sx126xRadio<B: Sx126xBus> {
    bus: B,
    hw: Sx126xHardwareConfig,
    lora: Option<LoRaConfig>,
    tx_count: u32,
    rx_count: u32,
    rx_crc_errors: u32,
    pending_rx_airtime_ms: u32,
    watchdog: RxWatchdogState,
}

impl<B: Sx126xBus> Sx126xRadio<B> {
    /// Construct a new uninitialized SX126x driver instance.
    pub fn new(bus: B, hw: Sx126xHardwareConfig) -> Self {
        Self {
            bus,
            hw,
            lora: None,
            tx_count: 0,
            rx_count: 0,
            rx_crc_errors: 0,
            pending_rx_airtime_ms: 0,
            watchdog: RxWatchdogState::new(),
        }
    }

    /// Borrow the underlying bus implementation.
    pub fn bus(&self) -> &B {
        &self.bus
    }

    /// Mutably borrow the underlying bus implementation.
    pub fn bus_mut(&mut self) -> &mut B {
        &mut self.bus
    }

    /// Consume the driver and return the underlying bus implementation.
    pub fn into_bus(self) -> B {
        self.bus
    }

    /// Total frames successfully transmitted since construction.
    pub fn tx_count(&self) -> u32 {
        self.tx_count
    }

    /// Total valid frames received since construction.
    pub fn rx_count(&self) -> u32 {
        self.rx_count
    }

    /// Total received frames dropped due to PHY CRC or header error.
    pub fn rx_crc_errors(&self) -> u32 {
        self.rx_crc_errors
    }

    /// Drain accumulated LoRa PHY RX airtime (ms) since the previous call (`RFC-0004 §3.2`).
    ///
    /// Includes valid `RxDone` frames (even if later rejected by the driver for length or FIFO
    /// read errors), `HeaderValid | CrcErr` frames, and `HeaderErr` header-floor airtime;
    /// strictly excludes local TX.
    pub fn take_rx_airtime_ms(&mut self) -> u32 {
        let ms = self.pending_rx_airtime_ms;
        self.pending_rx_airtime_ms = 0;
        ms
    }

    /// Snapshot of continuous-RX watchdog telemetry and restart counters.
    pub fn rx_watchdog_stats(&self) -> RxWatchdogStats {
        RxWatchdogStats {
            baseline_half_db: self.watchdog.baseline_half_db,
            last_inst_rssi_half_db: self.watchdog.last_inst_rssi_half_db,
            restarts_floor: self.watchdog.restarts_floor,
            restarts_preamble: self.watchdog.restarts_preamble,
            deaf_ms: self.watchdog.deaf_ms,
        }
    }

    /// Read instantaneous RX RSSI (`GetRssiInst`, opcode `0x15`) in half-dB units
    /// (`-184` = `-92.0 dBm`, per Semtech DS §13.5.4).
    pub fn get_rssi_inst_half_db(&mut self) -> Result<i16, RadioError> {
        let mut buf = [CMD_GET_RSSI_INST, 0x00, 0x00];
        self.transfer(&mut buf)?;
        Ok(-i16::from(buf[2]))
    }

    /// Restart continuous LoRa RX through `SetStandby -> SetRx` to clear SX1262 AGC/LNA
    /// deafness lockups where re-issuing `SetRx` alone leaves the frontend stuck.
    pub fn restart_rx_via_standby(&mut self) -> Result<(), RadioError> {
        self.clear_irq_status(IRQ_ALL)?;
        self.set_standby_ready()?;
        self.enter_continuous_rx()?;
        self.watchdog.reset_transient();
        Ok(())
    }

    /// Returns `true` iff the SX126x currently reports an in-progress or undrained LoRa RX frame
    /// (`IRQ_PREAMBLE_DETECTED | IRQ_HEADER_VALID | IRQ_RX_DONE` without `IRQ_CRC_ERR |
    /// IRQ_HEADER_ERR`), allowing channel schedulers (e.g. off-home rendezvous listen-scan) to
    /// defer retuning until the packet completes. Fails safe (`false`) on SPI error.
    pub fn is_rx_active(&mut self) -> bool {
        let Ok(irq) = self.get_irq_status() else {
            return false;
        };
        let errored = (irq & (IRQ_CRC_ERR | IRQ_HEADER_ERR)) != 0;
        !errored && (irq & (IRQ_RX_DONE | IRQ_PREAMBLE_DETECTED | IRQ_HEADER_VALID)) != 0
    }

    /// Poll the SX126x continuous-RX deafness watchdog (`now_ms` monotonic clock).
    ///
    /// Detects two live-band SX1262 failure modes and recovers cleanly via
    /// [`Self::restart_rx_via_standby`]:
    /// 1. Stalled preamble/header (`IRQ_PREAMBLE_DETECTED | IRQ_HEADER_VALID` active longer
    ///    than [`max_frame_airtime_ms`] with no terminal RX/CRC/header-error IRQ).
    /// 2. AGC/LNA floor lockup (instantaneous RSSI steady within `4 dB` at `>= +8 dB` above
    ///    the quietest steady baseline on this tuning for ~300 ms with no frame arriving).
    pub fn poll_rx_watchdog(
        &mut self,
        now_ms: u64,
    ) -> Result<Option<RxWatchdogRestart>, RadioError> {
        let Some(cfg) = self.lora else {
            return Ok(None);
        };
        // Avoid probing mid-IRQ when a terminal event is ready for try_receive().
        if self.bus.is_dio1_high()? {
            return Ok(None);
        }

        let irq = self.get_irq_status()?;
        let terminal = (irq & (IRQ_RX_DONE | IRQ_CRC_ERR | IRQ_HEADER_ERR)) != 0;
        let in_frame = !terminal && (irq & (IRQ_PREAMBLE_DETECTED | IRQ_HEADER_VALID)) != 0;

        if in_frame {
            let start = *self.watchdog.preamble_since_ms.get_or_insert(now_ms);
            if now_ms.saturating_sub(start) > u64::from(max_frame_airtime_ms(&cfg)) {
                // RFC-0004 §3.2: if a valid explicit PHY header was decoded before the stall,
                // credit the header floor before clearing IRQ_ALL; bare preamble-only stalls
                // stay uncredited because IRQ_PREAMBLE_DETECTED can latch on noise (KC-57).
                if (irq & IRQ_HEADER_VALID) != 0 {
                    self.pending_rx_airtime_ms = self
                        .pending_rx_airtime_ms
                        .saturating_add(lora_header_floor_airtime_ms(&cfg));
                }
                self.watchdog.restarts_preamble = self.watchdog.restarts_preamble.saturating_add(1);
                self.restart_rx_via_standby()?;
                return Ok(Some(RxWatchdogRestart::PreambleStall));
            }
        } else {
            self.watchdog.preamble_since_ms = None;
        }

        if let Some(last) = self.watchdog.last_sample_ms {
            if now_ms.saturating_sub(last) < WATCHDOG_SAMPLE_INTERVAL_MS {
                return Ok(None);
            }
        }
        self.watchdog.last_sample_ms = Some(now_ms);

        let rssi_half_db = self.get_rssi_inst_half_db()?;
        self.watchdog.last_inst_rssi_half_db = Some(rssi_half_db);
        if in_frame {
            // Active frame energy is not the noise floor.
            self.watchdog.reset_block();
            return Ok(None);
        }

        self.watchdog.block_sum = self
            .watchdog
            .block_sum
            .saturating_add(i32::from(rssi_half_db));
        if rssi_half_db < self.watchdog.block_lo {
            self.watchdog.block_lo = rssi_half_db;
        }
        if rssi_half_db > self.watchdog.block_hi {
            self.watchdog.block_hi = rssi_half_db;
        }
        self.watchdog.block_n = self.watchdog.block_n.saturating_add(1);
        if self.watchdog.block_n < WATCHDOG_BLOCK_SAMPLES {
            return Ok(None);
        }

        let avg_half_db = (self.watchdog.block_sum / i32::from(self.watchdog.block_n)) as i16;
        let spread_half_db = self
            .watchdog
            .block_hi
            .saturating_sub(self.watchdog.block_lo);
        self.watchdog.reset_block();

        if spread_half_db > WATCHDOG_STEADY_SPREAD_HALF_DB {
            self.watchdog.high_blocks = 0;
            return Ok(None);
        }

        let baseline = match self.watchdog.baseline_half_db {
            Some(prev) if prev <= avg_half_db => prev,
            _ => {
                self.watchdog.baseline_half_db = Some(avg_half_db);
                avg_half_db
            }
        };

        if avg_half_db < baseline.saturating_add(WATCHDOG_RISE_HALF_DB) {
            self.watchdog.high_blocks = 0;
            self.watchdog.consecutive_floor_restarts = 0;
            return Ok(None);
        }

        let block_ms = u32::from(WATCHDOG_BLOCK_SAMPLES) * (WATCHDOG_SAMPLE_INTERVAL_MS as u32);
        self.watchdog.deaf_ms = self.watchdog.deaf_ms.saturating_add(block_ms);
        self.watchdog.high_blocks = self.watchdog.high_blocks.saturating_add(1);
        if self.watchdog.high_blocks < WATCHDOG_HIGH_BLOCKS_TRIGGER {
            return Ok(None);
        }

        if self.watchdog.consecutive_floor_restarts >= WATCHDOG_MAX_CONSECUTIVE_FLOOR_RESTARTS {
            // Multiple SetStandby -> SetRx cycles did not lower the RSSI floor, so the shift is
            // real ambient RF noise rather than an SX126x AGC lockup: re-baseline cleanly.
            self.watchdog.baseline_half_db = Some(avg_half_db);
            self.watchdog.high_blocks = 0;
            self.watchdog.consecutive_floor_restarts = 0;
            return Ok(None);
        }

        self.watchdog.consecutive_floor_restarts =
            self.watchdog.consecutive_floor_restarts.saturating_add(1);
        self.watchdog.restarts_floor = self.watchdog.restarts_floor.saturating_add(1);
        self.restart_rx_via_standby()?;
        Ok(Some(RxWatchdogRestart::ElevatedFloor))
    }

    /// Read the 6-byte ASCII silicon version string from register `0x0320`.
    pub fn read_silicon_version(&mut self) -> Result<[u8; 6], RadioError> {
        let mut out = [0u8; 6];
        self.read_register(REG_VERSION_STRING, &mut out)?;
        Ok(out)
    }

    /// Read back the 16-bit LoRa sync word from registers `0x0740..=0x0741`.
    pub fn read_sync_word(&mut self) -> Result<u16, RadioError> {
        let mut out = [0u8; 2];
        self.read_register(REG_LORA_SYNC_WORD_MSB, &mut out)?;
        Ok(u16::from_be_bytes(out))
    }

    /// Read the SX126x status byte (`GetStatus`, opcode `0xC0`).
    pub fn chip_status(&mut self) -> Result<u8, RadioError> {
        let mut buf = [CMD_GET_STATUS, 0x00];
        self.transfer(&mut buf)?;
        Ok(buf[1])
    }

    /// Read the 16-bit SX126x device error bitmask (`GetDeviceErrors`, `0x17`).
    pub fn device_errors(&mut self) -> Result<u16, RadioError> {
        let mut buf = [CMD_GET_DEVICE_ERRORS, 0x00, 0x00, 0x00];
        self.transfer(&mut buf)?;
        Ok(u16::from_be_bytes([buf[2], buf[3]]))
    }

    /// Clear latched device error flags (`ClearDeviceErrors`, `0x07`).
    pub fn clear_device_errors(&mut self) -> Result<(), RadioError> {
        let mut buf = [CMD_CLEAR_DEVICE_ERRORS, 0x00, 0x00];
        self.transfer(&mut buf)
    }

    /// Perform hardware reset via `NRESET` pin and wait for `BUSY` low.
    pub fn hardware_reset(&mut self) -> Result<(), RadioError> {
        self.bus.set_reset_low(true)?;
        self.bus.delay_ms(5);
        self.bus.set_reset_low(false)?;
        self.bus.delay_ms(15);
        self.wait_while_busy()
    }

    /// Wait until `BUSY` deasserts, returning `HardwareFault` on timeout.
    fn wait_while_busy(&mut self) -> Result<(), RadioError> {
        // Fast spin for normal sub-millisecond SPI commands.
        for _ in 0..1_000u32 {
            if !self.bus.is_busy()? {
                return Ok(());
            }
        }
        // Wall-clock bounded fallback (up to 500 ms) for TCXO startup and calibration.
        for _ in 0..500u32 {
            if !self.bus.is_busy()? {
                return Ok(());
            }
            self.bus.delay_ms(1);
        }
        Err(RadioError::HardwareFault)
    }

    /// Execute a busy-guarded SPI command transfer.
    fn transfer(&mut self, buf: &mut [u8]) -> Result<(), RadioError> {
        self.wait_while_busy()?;
        self.bus.spi_transfer_in_place(buf)?;
        self.wait_while_busy()
    }

    fn write_register(&mut self, addr: u16, data: &[u8]) -> Result<(), RadioError> {
        let total = 3usize.saturating_add(data.len());
        if total > SPI_BUF_LEN {
            return Err(RadioError::FrameTooLarge);
        }
        let mut buf = [0u8; SPI_BUF_LEN];
        let [hi, lo] = addr.to_be_bytes();
        buf[0] = CMD_WRITE_REGISTER;
        buf[1] = hi;
        buf[2] = lo;
        if let Some(dst) = buf.get_mut(3..total) {
            dst.copy_from_slice(data);
        } else {
            return Err(RadioError::FrameTooLarge);
        }
        if let Some(slice) = buf.get_mut(..total) {
            self.transfer(slice)
        } else {
            Err(RadioError::FrameTooLarge)
        }
    }

    fn read_register(&mut self, addr: u16, out: &mut [u8]) -> Result<(), RadioError> {
        let total = 4usize.saturating_add(out.len());
        if total > SPI_BUF_LEN {
            return Err(RadioError::FrameTooLarge);
        }
        let mut buf = [0u8; SPI_BUF_LEN];
        let [hi, lo] = addr.to_be_bytes();
        buf[0] = CMD_READ_REGISTER;
        buf[1] = hi;
        buf[2] = lo;
        buf[3] = 0x00;
        if let Some(slice) = buf.get_mut(..total) {
            self.transfer(slice)?;
        } else {
            return Err(RadioError::FrameTooLarge);
        }
        if let Some(src) = buf.get(4..total) {
            out.copy_from_slice(src);
            Ok(())
        } else {
            Err(RadioError::FrameTooLarge)
        }
    }

    fn set_standby_rc(&mut self) -> Result<(), RadioError> {
        let mut buf = [CMD_SET_STANDBY, STANDBY_RC];
        self.transfer(&mut buf)
    }

    fn set_standby_ready(&mut self) -> Result<(), RadioError> {
        let mode = if self.hw.tcxo_voltage.is_some() {
            STANDBY_XOSC
        } else {
            STANDBY_RC
        };
        let mut buf = [CMD_SET_STANDBY, mode];
        self.transfer(&mut buf)
    }

    fn set_packet_params(&mut self, preamble_syms: u16, payload_len: u8) -> Result<(), RadioError> {
        let [pre_hi, pre_lo] = preamble_syms.to_be_bytes();
        // Explicit header (0x00), CRC ON (0x01), Standard IQ (0x00)
        let mut buf = [
            CMD_SET_PACKET_PARAMS,
            pre_hi,
            pre_lo,
            0x00,
            payload_len,
            0x01,
            0x00,
        ];
        self.transfer(&mut buf)
    }

    fn set_dio_irq_params(&mut self, irq_mask: u16, dio1_mask: u16) -> Result<(), RadioError> {
        let [im_hi, im_lo] = irq_mask.to_be_bytes();
        let [d1_hi, d1_lo] = dio1_mask.to_be_bytes();
        let mut buf = [
            CMD_SET_DIO_IRQ_PARAMS,
            im_hi,
            im_lo,
            d1_hi,
            d1_lo,
            0x00,
            0x00,
            0x00,
            0x00,
        ];
        self.transfer(&mut buf)
    }

    fn get_irq_status(&mut self) -> Result<u16, RadioError> {
        let mut buf = [CMD_GET_IRQ_STATUS, 0x00, 0x00, 0x00];
        self.transfer(&mut buf)?;
        Ok(u16::from_be_bytes([buf[2], buf[3]]))
    }

    fn clear_irq_status(&mut self, mask: u16) -> Result<(), RadioError> {
        let [hi, lo] = mask.to_be_bytes();
        let mut buf = [CMD_CLEAR_IRQ_STATUS, hi, lo];
        self.transfer(&mut buf)
    }

    /// Enter continuous LoRa receive mode (`SetRx(0xFFFFFF)`).
    pub fn enter_continuous_rx(&mut self) -> Result<(), RadioError> {
        let preamble = self.lora.map_or(16, |c| c.preamble_syms);
        self.set_packet_params(preamble, MAX_LORA_PAYLOAD as u8)?;
        self.clear_irq_status(IRQ_ALL)?;
        self.bus.set_rf_switch(false);
        let mut buf = [CMD_SET_RX, 0xFF, 0xFF, 0xFF];
        self.transfer(&mut buf)
    }

    fn configure_pa_and_power(&mut self, tx_power_dbm: i8) -> Result<(), RadioError> {
        let (pa_cmd, clamped_pwr, ocp_val) = match self.hw.variant {
            Sx126xVariant::Sx1262 => (
                [CMD_SET_PA_CONFIG, 0x04, 0x07, 0x00, 0x01],
                tx_power_dbm.clamp(-9, 22),
                OCP_140MA,
            ),
            Sx126xVariant::Sx1261 => (
                [CMD_SET_PA_CONFIG, 0x04, 0x00, 0x01, 0x01],
                tx_power_dbm.clamp(-17, 14),
                OCP_60MA,
            ),
        };
        let mut pa_buf = pa_cmd;
        self.transfer(&mut pa_buf)?;
        self.write_register(REG_OCP_CONFIG, &[ocp_val])?;

        // Semtech DS §15.2: TX Clamp Config errata for SX1262 antenna mismatch resilience.
        if self.hw.variant == Sx126xVariant::Sx1262 {
            let mut clamp = [0u8; 1];
            self.read_register(REG_TX_CLAMP_CONFIG, &mut clamp)?;
            clamp[0] |= 0x1E;
            self.write_register(REG_TX_CLAMP_CONFIG, &clamp)?;
        }

        let mut tx_params = [CMD_SET_TX_PARAMS, clamped_pwr as u8, PA_RAMP_200US];
        self.transfer(&mut tx_params)
    }

    /// Run a single LoRa Channel Activity Detection check.
    /// Returns `Ok(true)` if RF activity was detected (channel busy).
    pub fn check_channel_busy_cad(&mut self) -> Result<bool, RadioError> {
        // KC-17 / KC-57: Never abort a decoded valid-header reception or wipe an unread `RX_DONE`
        // packet by pulling the radio into Standby for CAD. Do NOT trigger on bare
        // `IRQ_PREAMBLE_DETECTED` alone — a latched or foreign-sync preamble must still run CAD
        // so it cannot permanently starve TX (`KC-57`).
        let pre_irq = self.get_irq_status()?;
        if (pre_irq & (IRQ_RX_DONE | IRQ_HEADER_VALID)) != 0 {
            return Ok(true);
        }
        let sf = self.lora.map_or(9, |c| c.spreading_factor);
        let (det_peak, det_min) = cad_thresholds_for_sf(sf);
        self.set_standby_rc()?;
        // 4 CAD symbols (0x02), exit mode CAD_ONLY (0x00), timeout 0
        let mut cad_params = [
            CMD_SET_CAD_PARAMS,
            0x02,
            det_peak,
            det_min,
            0x00,
            0x00,
            0x00,
            0x00,
        ];
        self.transfer(&mut cad_params)?;
        self.clear_irq_status(IRQ_CAD_DONE | IRQ_CAD_DETECTED)?;
        let mut set_cad = [CMD_SET_CAD];
        self.transfer(&mut set_cad)?;

        for _ in 0..500u32 {
            let irq = self.get_irq_status()?;
            if (irq & IRQ_CAD_DONE) != 0 {
                self.clear_irq_status(IRQ_CAD_DONE | IRQ_CAD_DETECTED)?;
                return Ok((irq & IRQ_CAD_DETECTED) != 0);
            }
            self.bus.delay_ms(1);
        }
        Err(RadioError::HardwareFault)
    }
}

impl<B: Sx126xBus> PacketRadio for Sx126xRadio<B> {
    fn configure(&mut self, cfg: &LoRaConfig) -> Result<(), RadioError> {
        let bw_code = encode_bandwidth_khz(cfg.bandwidth_khz)?;
        let cr_code = encode_coding_rate(cfg.coding_rate_denom)?;
        if !(5..=12).contains(&cfg.spreading_factor) {
            return Err(RadioError::HardwareFault);
        }

        self.hardware_reset()?;
        self.set_standby_rc()?;

        // Verify SX126x silicon responds over SPI before configuring RF path.
        let version = self.read_silicon_version()?;
        if version != SX126X_VERSION_PREFIX {
            return Err(RadioError::HardwareFault);
        }

        // Power regulator selection (DC-DC or LDO).
        let reg_mode = if self.hw.use_dcdc {
            REGULATOR_DCDC
        } else {
            REGULATOR_LDO
        };
        let mut reg_cmd = [CMD_SET_REGULATOR_MODE, reg_mode];
        self.transfer(&mut reg_cmd)?;

        // Configure DIO2 as automatic RF switch control before calibration.
        if self.hw.dio2_rf_switch {
            let mut rf_sw = [CMD_SET_DIO2_RF_SWITCH, 0x01];
            self.transfer(&mut rf_sw)?;
        }

        // Configure DIO3 TCXO supply if equipped, then run full calibration.
        if let Some(tcxo_v) = self.hw.tcxo_voltage {
            // Timeout in units of 15.625 us => ms * 64 ticks.
            let ticks: u32 = u32::from(self.hw.tcxo_delay_ms).saturating_mul(64);
            let mut tcxo_cmd = [
                CMD_SET_DIO3_TCXO_CTRL,
                tcxo_v as u8,
                ((ticks >> 16) & 0xFF) as u8,
                ((ticks >> 8) & 0xFF) as u8,
                (ticks & 0xFF) as u8,
            ];
            self.transfer(&mut tcxo_cmd)?;
            self.bus
                .delay_ms(u32::from(self.hw.tcxo_delay_ms).saturating_add(5));
        }

        // Clear any startup XOSC_START_ERR before calibrating PLL & Image.
        self.clear_device_errors()?;

        // Calibrate all blocks (RC64k, RC13M, PLL, ADC pulse, ADC bulk N/P, Image).
        let mut cal_cmd = [CMD_CALIBRATE, 0x7F];
        self.transfer(&mut cal_cmd)?;
        self.bus.delay_ms(20);
        self.wait_while_busy()?;

        // Warm up and hold STDBY_XOSC when using a DIO3 TCXO so PLL locks cleanly.
        if self.hw.tcxo_voltage.is_some() {
            self.set_standby_ready()?;
            self.bus.delay_ms(10);
        }

        // Select LoRa packet engine BEFORE image calibration and frequency programming.
        let mut pkt_type = [CMD_SET_PACKET_TYPE, PACKET_TYPE_LORA];
        self.transfer(&mut pkt_type)?;

        // Band-specific image calibration (DS §13.1.13).
        let (img_f1, img_f2) = image_cal_band_edges(cfg.frequency_hz);
        let mut img_cmd = [CMD_CALIBRATE_IMAGE, img_f1, img_f2];
        self.transfer(&mut img_cmd)?;
        self.bus.delay_ms(10);
        self.wait_while_busy()?;

        self.clear_device_errors()?;

        // Program RF carrier frequency (DS §13.4.1).
        let rf_freq = frequency_hz_to_reg(cfg.frequency_hz);
        let [f0, f1, f2, f3] = rf_freq.to_be_bytes();
        let mut freq_cmd = [CMD_SET_RF_FREQUENCY, f0, f1, f2, f3];
        self.transfer(&mut freq_cmd)?;

        // PA configuration, OCP limit, and TX power (DS §13.1.14, §13.4.4, §15.2).
        self.configure_pa_and_power(cfg.tx_power_dbm)?;

        // Buffer base addresses: TX=0, RX=0 (half-duplex full 255-byte frames).
        let mut buf_addr = [CMD_SET_BUFFER_BASE_ADDR, 0x00, 0x00];
        self.transfer(&mut buf_addr)?;

        // Modulation parameters (SF, BW, CR, LDRO).
        let ldro = u8::from(should_enable_ldro(cfg.spreading_factor, cfg.bandwidth_khz));
        let mut mod_params = [
            CMD_SET_MODULATION_PARAMS,
            cfg.spreading_factor,
            bw_code,
            cr_code,
            ldro,
        ];
        self.transfer(&mut mod_params)?;

        // Semtech DS §15.1: 500 kHz BW modulation quality errata.
        let mut tx_mod = [0u8; 1];
        self.read_register(REG_TX_MODULATION, &mut tx_mod)?;
        if bw_code == 0x06 {
            tx_mod[0] &= !0x04;
        } else {
            tx_mod[0] |= 0x04;
        }
        self.write_register(REG_TX_MODULATION, &tx_mod)?;

        // Semtech DS §15.4: Standard IQ polarity bit 2 = 1.
        let mut iq_pol = [0u8; 1];
        self.read_register(REG_IQ_POLARITY, &mut iq_pol)?;
        iq_pol[0] |= 0x04;
        self.write_register(REG_IQ_POLARITY, &iq_pol)?;

        // Program 16-bit LoRa sync word (`0x5464` for Kestrel v1).
        let sync_bytes = cfg.sync_word_16.to_be_bytes();
        self.write_register(REG_LORA_SYNC_WORD_MSB, &sync_bytes)?;

        // Semtech DS §9.6 Table 9-3: Boosted RX gain (`0x96`, +3 dB sensitivity, retained across standby).
        self.write_register(REG_RX_GAIN, &[RX_GAIN_BOOSTED])?;

        // Route terminal IRQs to DIO1; keep PREAMBLE_DETECTED and HEADER_VALID in GetIrqStatus
        // so poll_rx_watchdog() can detect stalled preambles without spurious DIO1 wakeups.
        let dio1_irqs = IRQ_TX_DONE
            | IRQ_RX_DONE
            | IRQ_CRC_ERR
            | IRQ_HEADER_ERR
            | IRQ_TIMEOUT
            | IRQ_CAD_DONE
            | IRQ_CAD_DETECTED;
        let irq_mask = dio1_irqs | IRQ_PREAMBLE_DETECTED | IRQ_HEADER_VALID;
        self.set_dio_irq_params(irq_mask, dio1_irqs)?;

        if self.lora.is_some_and(|prev| !same_rf_channel(&prev, cfg)) {
            self.pending_rx_airtime_ms = 0;
        }
        self.lora = Some(*cfg);
        self.watchdog.reset_tuning();
        self.enter_continuous_rx()
    }

    fn transmit(&mut self, frame: &[u8]) -> Result<(), RadioError> {
        let cfg = self.lora.ok_or(RadioError::HardwareFault)?;
        if frame.is_empty() || frame.len() > MAX_LORA_PAYLOAD {
            return Err(RadioError::FrameTooLarge);
        }

        if self.hw.cad_before_tx {
            // KC-17 / KC-57: If a valid header or unread RX_DONE frame is already active,
            // return ChannelBusy immediately WITHOUT calling `SetStandby` or `SetRx` so the
            // in-progress reception is undisturbed. Bare `IRQ_PREAMBLE_DETECTED` alone still
            // runs CAD so a latched/foreign preamble cannot starve TX (`KC-57`).
            let pre_irq = self.get_irq_status()?;
            if (pre_irq & (IRQ_RX_DONE | IRQ_HEADER_VALID)) != 0 {
                return Err(RadioError::ChannelBusy);
            }
            if self.check_channel_busy_cad()? {
                let _ = self.enter_continuous_rx();
                return Err(RadioError::ChannelBusy);
            }
        }

        self.set_standby_ready()?;
        self.set_packet_params(cfg.preamble_syms, frame.len() as u8)?;

        // Write payload into TX FIFO at offset 0.
        let total = 2usize.saturating_add(frame.len());
        let mut spi_buf = [0u8; SPI_BUF_LEN];
        spi_buf[0] = CMD_WRITE_BUFFER;
        spi_buf[1] = 0x00;
        if let Some(dst) = spi_buf.get_mut(2..total) {
            dst.copy_from_slice(frame);
        } else {
            return Err(RadioError::FrameTooLarge);
        }
        if let Some(slice) = spi_buf.get_mut(..total) {
            self.transfer(slice)?;
        } else {
            return Err(RadioError::FrameTooLarge);
        }

        self.clear_irq_status(IRQ_ALL)?;
        self.bus.set_rf_switch(true);

        // Security/Reliability (KST-22): ensure RF switch is ALWAYS returned to RX and continuous
        // RX is restored even if an SPI or DIO1 error occurs mid-TX.
        let tx_res = (|| -> Result<bool, RadioError> {
            // Launch TX with hardware timeout (ticks = ms * 64, capped at 24-bit max).
            let ticks = self.hw.tx_timeout_ms.saturating_mul(64).min(0x00FF_FFFF);
            let mut tx_cmd = [
                CMD_SET_TX,
                ((ticks >> 16) & 0xFF) as u8,
                ((ticks >> 8) & 0xFF) as u8,
                (ticks & 0xFF) as u8,
            ];
            self.transfer(&mut tx_cmd)?;

            // Poll until TxDone or Timeout.
            let mut tx_ok = false;
            let max_polls = self.hw.tx_timeout_ms.max(100);
            for _ in 0..max_polls {
                if self.bus.is_dio1_high()? {
                    let irq = self.get_irq_status()?;
                    self.clear_irq_status(irq)?;
                    if (irq & IRQ_TX_DONE) != 0 {
                        tx_ok = true;
                        break;
                    }
                    if (irq & IRQ_TIMEOUT) != 0 {
                        break;
                    }
                }
                self.bus.delay_ms(1);
            }
            Ok(tx_ok)
        })();

        // Always drop TX RF switch and restore continuous RX regardless of TX outcome or SPI error.
        self.bus.set_rf_switch(false);
        let rx_restore = self.enter_continuous_rx();
        self.watchdog.reset_transient();

        let tx_ok = tx_res?;
        rx_restore?;

        if tx_ok {
            self.tx_count = self.tx_count.saturating_add(1);
            Ok(())
        } else {
            Err(RadioError::HardwareFault)
        }
    }

    fn try_receive(&mut self, buf: &mut [u8]) -> Result<Option<(usize, RxMeta)>, RadioError> {
        let Some(cfg) = self.lora else {
            return Err(RadioError::HardwareFault);
        };
        if !self.bus.is_dio1_high()? {
            return Ok(None);
        }

        let irq = self.get_irq_status()?;
        self.clear_irq_status(irq)?;
        self.watchdog.reset_transient();

        // Single RFC-0004 §3.2 PHY RX occupancy choke point: account every completed or aborted
        // LoRa reception immediately after clearing the IRQ so malformed-header floods, CRC
        // collisions, and driver-rejected RxDone frames cannot hide channel congestion.
        if (irq & IRQ_HEADER_ERR) != 0 {
            // Header CRC failed: GetRxBufferStatus may hold stale length from a prior packet.
            // Credit only the PHY header floor (preamble + sync + 8 explicit-header symbols).
            self.pending_rx_airtime_ms = self
                .pending_rx_airtime_ms
                .saturating_add(lora_header_floor_airtime_ms(&cfg));
            self.rx_crc_errors = self.rx_crc_errors.saturating_add(1);
            return Ok(None);
        }

        if (irq & IRQ_CRC_ERR) != 0 {
            let airtime_ms = if (irq & IRQ_HEADER_VALID) != 0 {
                let mut status_cmd = [CMD_GET_RX_BUFFER_STATUS, 0x00, 0x00, 0x00];
                match self.transfer(&mut status_cmd) {
                    Ok(()) => {
                        let payload_len = usize::from(status_cmd[2]);
                        if (1..=MAX_LORA_PAYLOAD).contains(&payload_len) {
                            lora_frame_airtime_ms(&cfg, payload_len)
                        } else {
                            lora_header_floor_airtime_ms(&cfg)
                        }
                    }
                    Err(e) => {
                        self.pending_rx_airtime_ms = self
                            .pending_rx_airtime_ms
                            .saturating_add(lora_header_floor_airtime_ms(&cfg));
                        self.rx_crc_errors = self.rx_crc_errors.saturating_add(1);
                        return Err(e);
                    }
                }
            } else {
                lora_header_floor_airtime_ms(&cfg)
            };
            self.pending_rx_airtime_ms = self.pending_rx_airtime_ms.saturating_add(airtime_ms);
            self.rx_crc_errors = self.rx_crc_errors.saturating_add(1);
            return Ok(None);
        }

        if (irq & IRQ_RX_DONE) == 0 {
            return Ok(None);
        }

        // Query RX buffer length and start offset (DS §13.5.2).
        let mut status_cmd = [CMD_GET_RX_BUFFER_STATUS, 0x00, 0x00, 0x00];
        if let Err(e) = self.transfer(&mut status_cmd) {
            self.pending_rx_airtime_ms = self
                .pending_rx_airtime_ms
                .saturating_add(lora_header_floor_airtime_ms(&cfg));
            return Err(e);
        }
        let payload_len = usize::from(status_cmd[2]);
        let start_offset = status_cmd[3];

        let airtime_ms = if (1..=MAX_LORA_PAYLOAD).contains(&payload_len) {
            lora_frame_airtime_ms(&cfg, payload_len)
        } else {
            lora_header_floor_airtime_ms(&cfg)
        };
        // Latch RX airtime BEFORE length/buf-capacity rejection or FIFO read so driver-rejected
        // RxDone frames (`payload_len == 0`, `> MAX_LORA_PAYLOAD`, `> buf.len()`, or SPI read
        // failure) are still accounted per RFC-0004 §3.2.
        self.pending_rx_airtime_ms = self.pending_rx_airtime_ms.saturating_add(airtime_ms);

        if payload_len == 0 || payload_len > MAX_LORA_PAYLOAD || payload_len > buf.len() {
            return Err(RadioError::FrameTooLarge);
        }

        // Read payload bytes from RX FIFO (DS §13.2.4).
        let total = 3usize.saturating_add(payload_len);
        let mut spi_buf = [0u8; SPI_BUF_LEN];
        spi_buf[0] = CMD_READ_BUFFER;
        spi_buf[1] = start_offset;
        spi_buf[2] = 0x00;
        if let Some(slice) = spi_buf.get_mut(..total) {
            self.transfer(slice)?;
        } else {
            return Err(RadioError::FrameTooLarge);
        }
        if let (Some(src), Some(dst)) = (spi_buf.get(3..total), buf.get_mut(..payload_len)) {
            dst.copy_from_slice(src);
        } else {
            return Err(RadioError::FrameTooLarge);
        }

        // Read packet RSSI and SNR (DS §13.5.3).
        let mut pkt_status = [CMD_GET_PACKET_STATUS, 0x00, 0x00, 0x00, 0x00];
        self.transfer(&mut pkt_status)?;
        let rssi_dbm = -i16::from(pkt_status[2]) / 2;
        let snr_db = f32::from(pkt_status[3] as i8) / 4.0;

        self.rx_count = self.rx_count.saturating_add(1);
        Ok(Some((payload_len, RxMeta { rssi_dbm, snr_db })))
    }
}

/// Convert carrier frequency in Hz to 32-bit SX126x `RfFreq` register value
/// (`RfFreq = round(freq_hz * 2^25 / 32_000_000)` per Semtech DS §13.4.1).
#[must_use]
pub const fn frequency_hz_to_reg(freq_hz: u32) -> u32 {
    let num = ((freq_hz as u64) << 25) + (XTAL_FREQ_HZ / 2);
    (num / XTAL_FREQ_HZ) as u32
}

/// Compute SX126x `CalibrateImage` band edge bytes (Semtech DS Table 13-36).
#[must_use]
pub const fn image_cal_band_edges(freq_hz: u32) -> (u8, u8) {
    if freq_hz >= 900_000_000 {
        (0xE1, 0xE9) // 902 - 928 MHz
    } else if freq_hz >= 850_000_000 {
        (0xD7, 0xDB) // 863 - 870 MHz
    } else if freq_hz >= 770_000_000 {
        (0xC1, 0xC5) // 779 - 787 MHz
    } else if freq_hz >= 460_000_000 {
        (0x75, 0x81) // 470 - 510 MHz
    } else {
        (0x6B, 0x6F) // 430 - 440 MHz
    }
}

/// Compute conservative maximum LoRa airtime (ms) for a 255-byte explicit-header
/// CRC-enabled frame on `cfg` (Semtech DS §6.1.4 × 1.25 + 100 ms margin).
#[must_use]
pub fn max_frame_airtime_ms(cfg: &LoRaConfig) -> u32 {
    let bw_hz = (cfg.bandwidth_khz * 1_000.0) as u64;
    if bw_hz == 0 || cfg.spreading_factor < 5 || cfg.spreading_factor > 12 {
        return 2_000;
    }
    let sf = u32::from(cfg.spreading_factor);
    let cr = u32::from(cfg.coding_rate_denom.clamp(5, 8));
    let symbol_us = (1_000_000u64 << sf) / bw_hz;
    let de = if symbol_us >= 16_380 { 2u32 } else { 0u32 };
    let num = 8u32 * 255 + 28 + 16 - 4 * sf;
    let den = 4u32 * sf.saturating_sub(de).max(1);
    let payload_syms = 8u32 + num.div_ceil(den).saturating_mul(cr);
    let total_syms = u64::from(cfg.preamble_syms) + 5 + u64::from(payload_syms);
    let us = total_syms.saturating_mul(symbol_us);
    let ms = (us.saturating_mul(5) / 4_000).saturating_add(100);
    u32::try_from(ms).unwrap_or(u32::MAX)
}

/// Determine whether LoRa Low Data Rate Optimization must be enabled
/// (`T_sym >= 16.38 ms`, Semtech DS §6.1.1.4).
///
/// Must stay identical to `kestrel_core::routing::lora_should_enable_ldro` (verified by cross-check test).
#[must_use]
pub fn should_enable_ldro(spreading_factor: u8, bandwidth_khz: f32) -> bool {
    if !bandwidth_khz.is_finite() || bandwidth_khz <= 0.0 || !(5..=12).contains(&spreading_factor) {
        return false;
    }
    let sym_ms = f32::from(1u16 << u32::from(spreading_factor)) / bandwidth_khz;
    sym_ms >= 16.38
}

/// Return `true` when two `LoRaConfig` values select the same RF channel and PHY timing.
#[inline]
fn same_rf_channel(a: &LoRaConfig, b: &LoRaConfig) -> bool {
    a.frequency_hz == b.frequency_hz
        && (a.bandwidth_khz - b.bandwidth_khz).abs() <= 0.01
        && a.spreading_factor == b.spreading_factor
        && a.coding_rate_denom == b.coding_rate_denom
        && a.sync_word_16 == b.sync_word_16
        && a.preamble_syms == b.preamble_syms
}

/// Compute explicit-header LoRa PHY header floor airtime (ms): preamble + `4.25` sync
/// symbols + `8` explicit-header symbols (`RFC-0004 §3.2`).
///
/// Must stay identical to `kestrel_core::routing::lora_header_floor_airtime_ms`.
#[must_use]
pub fn lora_header_floor_airtime_ms(cfg: &LoRaConfig) -> u32 {
    if !(5..=12).contains(&cfg.spreading_factor)
        || !cfg.bandwidth_khz.is_finite()
        || cfg.bandwidth_khz <= 0.0
    {
        return 0;
    }
    let t_sym_ms = (1u32 << cfg.spreading_factor) as f32 / cfg.bandwidth_khz;
    let total_syms = f32::from(cfg.preamble_syms) + 4.25 + 8.0;
    let ms = total_syms * t_sym_ms;
    (ms + 0.5) as u32
}

/// Compute Semtech AN1200.13 explicit-header + CRC LoRa airtime (ms) for `cfg`.
///
/// Must stay identical to `kestrel_core::routing::lora_airtime_ms`.
#[must_use]
pub fn lora_frame_airtime_ms(cfg: &LoRaConfig, payload_bytes: usize) -> u32 {
    if payload_bytes > MAX_LORA_PAYLOAD
        || !(5..=12).contains(&cfg.spreading_factor)
        || !cfg.bandwidth_khz.is_finite()
        || cfg.bandwidth_khz <= 0.0
        || cfg.coding_rate_denom < 5
    {
        return lora_header_floor_airtime_ms(cfg);
    }
    let t_sym_ms = (1u32 << cfg.spreading_factor) as f32 / cfg.bandwidth_khz;
    let de: i32 = i32::from(should_enable_ldro(cfg.spreading_factor, cfg.bandwidth_khz));
    let num = 8 * (payload_bytes as i32) - 4 * i32::from(cfg.spreading_factor) + 28 + 16;
    let denom = 4 * (i32::from(cfg.spreading_factor) - 2 * de);
    if denom <= 0 {
        return lora_header_floor_airtime_ms(cfg);
    }
    let payload_syms = if num <= 0 {
        8
    } else {
        8 + ((num + denom - 1) / denom) * i32::from(cfg.coding_rate_denom)
    };
    let total_syms = f32::from(cfg.preamble_syms) + 4.25 + (payload_syms as f32);
    let ms = total_syms * t_sym_ms;
    (ms + 0.5) as u32
}

fn encode_bandwidth_khz(bw_khz: f32) -> Result<u8, RadioError> {
    if (bw_khz - 7.8).abs() < 0.2 {
        Ok(0x00)
    } else if (bw_khz - 10.4).abs() < 0.2 {
        Ok(0x08)
    } else if (bw_khz - 15.6).abs() < 0.2 {
        Ok(0x01)
    } else if (bw_khz - 20.8).abs() < 0.2 {
        Ok(0x09)
    } else if (bw_khz - 31.25).abs() < 0.3 {
        Ok(0x02)
    } else if (bw_khz - 41.7).abs() < 0.3 {
        Ok(0x0A)
    } else if (bw_khz - 62.5).abs() < 0.5 {
        Ok(0x03)
    } else if (bw_khz - 125.0).abs() < 1.0 {
        Ok(0x04)
    } else if (bw_khz - 250.0).abs() < 1.0 {
        Ok(0x05)
    } else if (bw_khz - 500.0).abs() < 1.0 {
        Ok(0x06)
    } else {
        Err(RadioError::HardwareFault)
    }
}

const fn encode_coding_rate(cr_denom: u8) -> Result<u8, RadioError> {
    match cr_denom {
        5 => Ok(0x01),
        6 => Ok(0x02),
        7 => Ok(0x03),
        8 => Ok(0x04),
        _ => Err(RadioError::HardwareFault),
    }
}

const fn cad_thresholds_for_sf(sf: u8) -> (u8, u8) {
    // Semtech AN1200.48 recommended CAD detection thresholds for 4 symbols.
    match sf {
        5..=7 => (22, 10),
        8 => (23, 10),
        9 => (24, 10),
        10 => (25, 10),
        11 => (26, 10),
        _ => (28, 10),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    extern crate std;
    use std::vec::Vec;

    use super::*;

    struct MockSx1262Bus {
        tx_log: Vec<Vec<u8>>,
        reset_events: Vec<bool>,
        version: [u8; 6],
        irq_status: u16,
        dio1_high: bool,
        rx_payload: Vec<u8>,
        rx_rssi_raw: u8,
        rx_snr_raw: u8,
        rssi_inst_raw: u8,
        auto_tx_done: bool,
        fail_opcode: Option<u8>,
    }

    impl MockSx1262Bus {
        fn new() -> Self {
            Self {
                tx_log: Vec::new(),
                reset_events: Vec::new(),
                version: *b"SX1261",
                irq_status: 0,
                dio1_high: false,
                rx_payload: Vec::new(),
                rx_rssi_raw: 160,   // -80 dBm
                rx_snr_raw: 28,     // +7.0 dB
                rssi_inst_raw: 184, // -92 dBm quiet floor
                auto_tx_done: true,
                fail_opcode: None,
            }
        }
    }

    impl Sx126xBus for MockSx1262Bus {
        fn spi_transfer_in_place(&mut self, buf: &mut [u8]) -> Result<(), RadioError> {
            self.tx_log.push(buf.to_vec());
            match buf.first().copied().unwrap_or(0) {
                CMD_READ_REGISTER => {
                    let addr = u16::from_be_bytes([buf[1], buf[2]]);
                    if addr == REG_VERSION_STRING && buf.len() == 10 {
                        buf[4..10].copy_from_slice(&self.version);
                    } else if buf.len() == 5 {
                        buf[4] = 0x00;
                    }
                }
                CMD_SET_TX => {
                    if self.auto_tx_done {
                        self.irq_status = IRQ_TX_DONE;
                        self.dio1_high = true;
                    }
                }
                CMD_SET_CAD => {
                    self.irq_status |= IRQ_CAD_DONE;
                    self.dio1_high = true;
                }
                CMD_GET_IRQ_STATUS => {
                    let [hi, lo] = self.irq_status.to_be_bytes();
                    buf[2] = hi;
                    buf[3] = lo;
                }
                CMD_CLEAR_IRQ_STATUS => {
                    let mask = u16::from_be_bytes([buf[1], buf[2]]);
                    self.irq_status &= !mask;
                    if self.irq_status == 0 {
                        self.dio1_high = false;
                    }
                }
                CMD_GET_RX_BUFFER_STATUS => {
                    if self.fail_opcode == Some(CMD_GET_RX_BUFFER_STATUS) {
                        return Err(RadioError::HardwareFault);
                    }
                    buf[2] = self.rx_payload.len() as u8;
                    buf[3] = 0x20;
                }
                CMD_READ_BUFFER => {
                    if self.fail_opcode == Some(CMD_READ_BUFFER) {
                        return Err(RadioError::HardwareFault);
                    }
                    let n = self.rx_payload.len();
                    buf[3..3 + n].copy_from_slice(&self.rx_payload);
                }
                CMD_GET_PACKET_STATUS => {
                    buf[2] = self.rx_rssi_raw;
                    buf[3] = self.rx_snr_raw;
                    buf[4] = self.rx_rssi_raw;
                }
                CMD_GET_RSSI_INST => {
                    buf[2] = self.rssi_inst_raw;
                }
                CMD_GET_STATUS => {
                    buf[1] = 0x22; // STDBY_RC + data available
                }
                _ => {}
            }
            Ok(())
        }

        fn set_reset_low(&mut self, low: bool) -> Result<(), RadioError> {
            self.reset_events.push(low);
            Ok(())
        }

        fn is_busy(&mut self) -> Result<bool, RadioError> {
            Ok(false)
        }

        fn is_dio1_high(&mut self) -> Result<bool, RadioError> {
            Ok(self.dio1_high)
        }

        fn delay_ms(&mut self, _ms: u32) {}
    }

    fn kestrel_us915_cfg() -> LoRaConfig {
        LoRaConfig {
            frequency_hz: 917_250_000,
            bandwidth_khz: 250.0,
            spreading_factor: 9,
            coding_rate_denom: 5,
            sync_word_16: 0x5464,
            preamble_syms: 16,
            tx_power_dbm: 10,
        }
    }

    #[test]
    fn frequency_and_ldro_calculations_match_datasheet() {
        // 915.0 MHz: 915_000_000 * 2^25 / 32_000_000 = 959_447_040 = 0x3930_0000
        assert_eq!(frequency_hz_to_reg(915_000_000), 0x3930_0000);
        // 902.750 MHz (Kestrel US915 ch 0 lower grid edge): 902_750_000 * 2^25 / 32_000_000 = 0x386C_0000
        assert_eq!(frequency_hz_to_reg(902_750_000), 0x386C_0000);
        // 917.250 MHz (Kestrel US915 default ch 29): 917_250_000 * 2^25 / 32_000_000 = 961_806_336 = 0x3954_0000
        assert_eq!(frequency_hz_to_reg(917_250_000), 0x3954_0000);
        // 927.250 MHz (Kestrel US915 ch 49 upper grid edge): 927_250_000 * 2^25 / 32_000_000 = 0x39F4_0000
        assert_eq!(frequency_hz_to_reg(927_250_000), 0x39F4_0000);
        assert_eq!(image_cal_band_edges(902_750_000), (0xE1, 0xE9));
        assert_eq!(image_cal_band_edges(917_250_000), (0xE1, 0xE9));
        assert_eq!(image_cal_band_edges(927_250_000), (0xE1, 0xE9));
        assert_eq!(image_cal_band_edges(869_525_000), (0xD7, 0xDB));
        assert_eq!(image_cal_band_edges(868_100_000), (0xD7, 0xDB));
        assert!(!should_enable_ldro(9, 250.0));
        assert!(!should_enable_ldro(11, 250.0));
        assert!(should_enable_ldro(11, 125.0));
        assert!(should_enable_ldro(12, 250.0));
    }

    #[test]
    fn configure_programs_kestrel_sync_word_and_errata() {
        let mut radio = Sx126xRadio::new(MockSx1262Bus::new(), Sx126xHardwareConfig::default());
        radio.configure(&kestrel_us915_cfg()).unwrap();

        let log = &radio.bus().tx_log;
        // Hardware reset toggled low then high
        assert_eq!(radio.bus().reset_events, std::vec![true, false]);
        // Kestrel sync word 0x5464 written to 0x0740
        assert!(log
            .iter()
            .any(|c| c.as_slice() == [CMD_WRITE_REGISTER, 0x07, 0x40, 0x54, 0x64]));
        // Frequency 917.250 MHz -> 0x39540000
        assert!(log
            .iter()
            .any(|c| c.as_slice() == [CMD_SET_RF_FREQUENCY, 0x39, 0x54, 0x00, 0x00]));
        // SX1262 PA config + 140mA OCP + TxClamp errata
        assert!(log
            .iter()
            .any(|c| c.as_slice() == [CMD_SET_PA_CONFIG, 0x04, 0x07, 0x00, 0x01]));
        assert!(log
            .iter()
            .any(|c| c.as_slice() == [CMD_WRITE_REGISTER, 0x08, 0xE7, OCP_140MA]));
        assert!(log
            .iter()
            .any(|c| c.as_slice() == [CMD_WRITE_REGISTER, 0x08, 0xD8, 0x1E]));
        // Boosted RX gain (0x08AC = 0x96)
        assert!(log
            .iter()
            .any(|c| c.as_slice() == [CMD_WRITE_REGISTER, 0x08, 0xAC, RX_GAIN_BOOSTED]));
        // Ends in continuous RX
        assert_eq!(
            log.last().unwrap().as_slice(),
            [CMD_SET_RX, 0xFF, 0xFF, 0xFF]
        );
    }

    #[test]
    fn configure_fails_closed_on_bad_silicon_id() {
        let mut bus = MockSx1262Bus::new();
        bus.version = *b"FFFFFF";
        let mut radio = Sx126xRadio::new(bus, Sx126xHardwareConfig::default());
        assert_eq!(
            radio.configure(&kestrel_us915_cfg()),
            Err(RadioError::HardwareFault)
        );
    }

    #[test]
    fn transmit_and_receive_round_trip() {
        let mut radio = Sx126xRadio::new(MockSx1262Bus::new(), Sx126xHardwareConfig::default());
        radio.configure(&kestrel_us915_cfg()).unwrap();

        let frame = [0x4B, 0x53, 0x01, 0x02, 0x03, 0x04];
        radio.transmit(&frame).unwrap();
        assert_eq!(radio.tx_count(), 1);
        // After TX, radio must be back in continuous RX
        assert_eq!(
            radio.bus().tx_log.last().unwrap().as_slice(),
            [CMD_SET_RX, 0xFF, 0xFF, 0xFF]
        );

        // Simulate incoming frame
        radio.bus_mut().rx_payload = frame.to_vec();
        radio.bus_mut().irq_status = IRQ_RX_DONE;
        radio.bus_mut().dio1_high = true;

        let mut rx_buf = [0u8; 255];
        let (len, meta) = radio.try_receive(&mut rx_buf).unwrap().unwrap();
        assert_eq!(len, frame.len());
        assert_eq!(&rx_buf[..len], &frame);
        assert_eq!(meta.rssi_dbm, -80);
        assert!((meta.snr_db - 7.0).abs() < 0.01);
        assert_eq!(radio.rx_count(), 1);

        // Simulate CRC error frame -> silently dropped and counted
        radio.bus_mut().irq_status = IRQ_RX_DONE | IRQ_CRC_ERR;
        radio.bus_mut().dio1_high = true;
        assert_eq!(radio.try_receive(&mut rx_buf).unwrap(), None);
        assert_eq!(radio.rx_crc_errors(), 1);
    }

    #[test]
    fn rx_watchdog_recovers_from_elevated_floor_via_standby_and_ignores_noisy_bursts() {
        let mut radio = Sx126xRadio::new(MockSx1262Bus::new(), Sx126xHardwareConfig::default());
        radio.configure(&kestrel_us915_cfg()).unwrap();

        // 1. Establish quiet steady baseline at -92.0 dBm (raw 184) over 30 samples (150 ms).
        let mut now_ms = 1_000u64;
        for _ in 0..WATCHDOG_BLOCK_SAMPLES {
            assert_eq!(radio.poll_rx_watchdog(now_ms).unwrap(), None);
            now_ms += WATCHDOG_SAMPLE_INTERVAL_MS;
        }
        assert_eq!(radio.rx_watchdog_stats().baseline_half_db, Some(-184));
        assert_eq!(radio.rx_watchdog_stats().restarts_floor, 0);

        // 2. Fluctuating traffic burst (alternating -92 dBm and -72 dBm, spread 20 dB > 4 dB)
        // must NOT trigger a floor restart.
        for i in 0..(WATCHDOG_BLOCK_SAMPLES * 2) {
            radio.bus_mut().rssi_inst_raw = if i % 2 == 0 { 184 } else { 144 };
            assert_eq!(radio.poll_rx_watchdog(now_ms).unwrap(), None);
            now_ms += WATCHDOG_SAMPLE_INTERVAL_MS;
        }
        assert_eq!(radio.rx_watchdog_stats().restarts_floor, 0);

        // 3. Simulate SX1262 AGC/LNA lockup: steady -77.0 dBm (raw 154, +15 dB above baseline).
        radio.bus_mut().rssi_inst_raw = 154;
        radio.bus_mut().tx_log.clear();
        let mut triggered = None;
        for _ in 0..(WATCHDOG_BLOCK_SAMPLES * 2) {
            if let Some(reason) = radio.poll_rx_watchdog(now_ms).unwrap() {
                triggered = Some(reason);
                break;
            }
            now_ms += WATCHDOG_SAMPLE_INTERVAL_MS;
        }
        assert_eq!(triggered, Some(RxWatchdogRestart::ElevatedFloor));
        assert_eq!(radio.rx_watchdog_stats().restarts_floor, 1);
        assert!(radio.rx_watchdog_stats().deaf_ms >= 300);

        // Verify SetStandby was issued BEFORE SetRx(continuous) to genuinely reset the LNA/AGC!
        let log = &radio.bus().tx_log;
        let standby_pos = log
            .iter()
            .rposition(|c| c.first().copied() == Some(CMD_SET_STANDBY));
        let rx_pos = log
            .iter()
            .rposition(|c| c.as_slice() == [CMD_SET_RX, 0xFF, 0xFF, 0xFF]);
        assert!(standby_pos.is_some() && rx_pos.is_some() && standby_pos < rx_pos);
    }

    #[test]
    fn rx_watchdog_rebaselines_if_floor_stays_high_after_restarts() {
        let cfg = kestrel_us915_cfg();
        let mut radio = Sx126xRadio::new(MockSx1262Bus::new(), Sx126xHardwareConfig::default());
        radio.configure(&cfg).unwrap();

        let mut now_ms = 1_000u64;
        // 1. Quiet baseline at -104.0 dBm (raw 208).
        radio.bus_mut().rssi_inst_raw = 208;
        for _ in 0..WATCHDOG_BLOCK_SAMPLES {
            assert_eq!(radio.poll_rx_watchdog(now_ms).unwrap(), None);
            now_ms += WATCHDOG_SAMPLE_INTERVAL_MS;
        }
        assert_eq!(radio.rx_watchdog_stats().baseline_half_db, Some(-208));

        // 2. Persistent ambient RF floor rise to -90.0 dBm (raw 180) that does NOT drop after
        // SetStandby -> SetRx: watchdog should try twice then adapt baseline instead of looping.
        radio.bus_mut().rssi_inst_raw = 180;
        let mut restarts = 0u32;
        for _ in 0..(WATCHDOG_BLOCK_SAMPLES * 10) {
            if radio.poll_rx_watchdog(now_ms).unwrap() == Some(RxWatchdogRestart::ElevatedFloor) {
                restarts += 1;
            }
            now_ms += WATCHDOG_SAMPLE_INTERVAL_MS;
        }
        assert_eq!(restarts, u32::from(WATCHDOG_MAX_CONSECUTIVE_FLOOR_RESTARTS));
        assert_eq!(radio.rx_watchdog_stats().baseline_half_db, Some(-180));
    }

    #[test]
    fn rx_watchdog_recovers_from_stalled_preamble_via_standby() {
        let cfg = kestrel_us915_cfg();
        let mut radio = Sx126xRadio::new(MockSx1262Bus::new(), Sx126xHardwareConfig::default());
        radio.configure(&cfg).unwrap();

        let max_air = u64::from(max_frame_airtime_ms(&cfg));
        assert!(max_air > 400 && max_air < 5_000);

        // Latch PREAMBLE_DETECTED without RX_DONE/CRC_ERR (DIO1 stays low).
        radio.bus_mut().irq_status = IRQ_PREAMBLE_DETECTED;
        radio.bus_mut().dio1_high = false;
        assert_eq!(radio.poll_rx_watchdog(10_000).unwrap(), None);
        assert_eq!(radio.poll_rx_watchdog(10_000 + max_air).unwrap(), None);

        radio.bus_mut().tx_log.clear();
        assert_eq!(
            radio.poll_rx_watchdog(10_000 + max_air + 1).unwrap(),
            Some(RxWatchdogRestart::PreambleStall)
        );
        assert_eq!(radio.rx_watchdog_stats().restarts_preamble, 1);
        assert!(radio
            .bus()
            .tx_log
            .iter()
            .any(|c| c.first().copied() == Some(CMD_SET_STANDBY)));
        assert_eq!(
            radio.bus().tx_log.last().unwrap().as_slice(),
            [CMD_SET_RX, 0xFF, 0xFF, 0xFF]
        );
    }

    #[test]
    fn kc57_bare_preamble_irq_does_not_starve_tx_while_valid_header_preserves_rx() {
        let cfg = kestrel_us915_cfg();
        let hw = Sx126xHardwareConfig {
            cad_before_tx: true,
            ..Default::default()
        };
        let mut radio = Sx126xRadio::new(MockSx1262Bus::new(), hw);
        radio.configure(&cfg).unwrap();

        // 1. Valid header or unread RX_DONE MUST still return ChannelBusy without SetStandby (`KC-17`).
        radio.bus_mut().tx_log.clear();
        radio.bus_mut().irq_status = IRQ_HEADER_VALID;
        assert_eq!(radio.transmit(b"hello"), Err(RadioError::ChannelBusy));
        assert!(
            !radio
                .bus()
                .tx_log
                .iter()
                .any(|c| c.first().copied() == Some(CMD_SET_STANDBY)),
            "KC-17: IRQ_HEADER_VALID must not disturb RX with SetStandby"
        );

        // 2. Bare latched IRQ_PREAMBLE_DETECTED alone MUST NOT starve TX without running CAD (`KC-57`).
        radio.bus_mut().tx_log.clear();
        radio.bus_mut().irq_status = IRQ_PREAMBLE_DETECTED | IRQ_CAD_DONE | IRQ_TX_DONE;
        assert_eq!(radio.transmit(b"hello"), Ok(()));
        assert!(
            radio
                .bus()
                .tx_log
                .iter()
                .any(|c| c.first().copied() == Some(CMD_SET_CAD)),
            "KC-57: bare IRQ_PREAMBLE_DETECTED must run CAD instead of starving TX"
        );
    }

    #[test]
    fn rfc0004_rx_airtime_choke_point_accounts_valid_crc_err_header_err_and_rejected_rxdone() {
        let cfg = LoRaConfig {
            frequency_hz: 869_525_000,
            bandwidth_khz: 250.0,
            spreading_factor: 11,
            coding_rate_denom: 5,
            sync_word_16: 0x5464,
            preamble_syms: 16,
            tx_power_dbm: 14,
        };
        let floor_ms = lora_header_floor_airtime_ms(&cfg);
        assert_eq!(floor_ms, 231, "SF11/BW250/16-sym header floor is 231 ms");
        let frame60_ms = lora_frame_airtime_ms(&cfg, 60);
        let frame120_ms = lora_frame_airtime_ms(&cfg, 120);
        assert!(frame120_ms > frame60_ms && frame60_ms > floor_ms);

        let mut radio = Sx126xRadio::new(MockSx1262Bus::new(), Sx126xHardwareConfig::default());
        radio.configure(&cfg).unwrap();
        let mut rx_buf = [0u8; 255];

        // 1. Own TX MUST NOT credit RX occupancy airtime.
        radio.transmit(&[0xAA; 60]).unwrap();
        assert_eq!(radio.take_rx_airtime_ms(), 0, "own TX must be excluded");

        // 2. Valid RX_DONE credits exact frame airtime.
        radio.bus_mut().rx_payload = std::vec![0x11; 60];
        radio.bus_mut().irq_status = IRQ_HEADER_VALID | IRQ_RX_DONE;
        radio.bus_mut().dio1_high = true;
        assert!(radio.try_receive(&mut rx_buf).unwrap().is_some());
        assert_eq!(radio.take_rx_airtime_ms(), frame60_ms);
        assert_eq!(radio.take_rx_airtime_ms(), 0, "drain clears accumulator");

        // 3. HeaderValid | CrcErr (no HeaderErr) reads GetRxBufferStatus and credits frame airtime.
        radio.bus_mut().rx_payload = std::vec![0x22; 120];
        radio.bus_mut().irq_status = IRQ_HEADER_VALID | IRQ_CRC_ERR;
        radio.bus_mut().dio1_high = true;
        radio.bus_mut().tx_log.clear();
        assert_eq!(radio.try_receive(&mut rx_buf).unwrap(), None);
        assert!(
            radio
                .bus()
                .tx_log
                .iter()
                .any(|c| c.first().copied() == Some(CMD_GET_RX_BUFFER_STATUS)),
            "HeaderValid | CrcErr must query GetRxBufferStatus for header-decoded length"
        );
        assert_eq!(radio.take_rx_airtime_ms(), frame120_ms);

        // 4. HEADER_ERR flood MUST credit header floor WITHOUT reading stale FIFO length!
        radio.bus_mut().rx_payload = std::vec![0xFF; 255]; // stale large buffer
        radio.bus_mut().tx_log.clear();
        for _ in 0..5 {
            radio.bus_mut().irq_status = IRQ_HEADER_ERR;
            radio.bus_mut().dio1_high = true;
            assert_eq!(radio.try_receive(&mut rx_buf).unwrap(), None);
        }
        assert!(
            !radio
                .bus()
                .tx_log
                .iter()
                .any(|c| c.first().copied() == Some(CMD_GET_RX_BUFFER_STATUS)),
            "IRQ_HEADER_ERR must NOT read stale GetRxBufferStatus"
        );
        assert_eq!(radio.take_rx_airtime_ms(), floor_ms * 5);

        // 5. HEADER_ERR | CRC_ERR together also fails closed to header floor (no stale length read).
        radio.bus_mut().tx_log.clear();
        radio.bus_mut().irq_status = IRQ_HEADER_ERR | IRQ_CRC_ERR | IRQ_HEADER_VALID;
        radio.bus_mut().dio1_high = true;
        assert_eq!(radio.try_receive(&mut rx_buf).unwrap(), None);
        assert!(!radio
            .bus()
            .tx_log
            .iter()
            .any(|c| c.first().copied() == Some(CMD_GET_RX_BUFFER_STATUS)));
        assert_eq!(radio.take_rx_airtime_ms(), floor_ms);

        // 6. Bare CRC_ERR without HeaderValid credits header floor (no stale length read).
        radio.bus_mut().tx_log.clear();
        radio.bus_mut().irq_status = IRQ_CRC_ERR;
        radio.bus_mut().dio1_high = true;
        assert_eq!(radio.try_receive(&mut rx_buf).unwrap(), None);
        assert!(!radio
            .bus()
            .tx_log
            .iter()
            .any(|c| c.first().copied() == Some(CMD_GET_RX_BUFFER_STATUS)));
        assert_eq!(radio.take_rx_airtime_ms(), floor_ms);
    }

    #[test]
    fn rfc0004_rx_airtime_accounts_rejected_rxdone_and_resets_only_on_channel_change() {
        let cfg = LoRaConfig {
            frequency_hz: 869_525_000,
            bandwidth_khz: 250.0,
            spreading_factor: 11,
            coding_rate_denom: 5,
            sync_word_16: 0x5464,
            preamble_syms: 16,
            tx_power_dbm: 14,
        };
        let floor_ms = lora_header_floor_airtime_ms(&cfg);
        let frame60_ms = lora_frame_airtime_ms(&cfg, 60);
        let mut radio = Sx126xRadio::new(MockSx1262Bus::new(), Sx126xHardwareConfig::default());
        radio.configure(&cfg).unwrap();
        let mut rx_buf = [0u8; 255];

        // 7. Driver-rejected RX_DONE: payload_len == 0 still credits header floor.
        radio.bus_mut().rx_payload.clear();
        radio.bus_mut().irq_status = IRQ_HEADER_VALID | IRQ_RX_DONE;
        radio.bus_mut().dio1_high = true;
        assert_eq!(
            radio.try_receive(&mut rx_buf),
            Err(RadioError::FrameTooLarge)
        );
        assert_eq!(radio.take_rx_airtime_ms(), floor_ms);

        // 8. Driver-rejected RX_DONE: payload_len > buf.len() still credits full frame airtime.
        radio.bus_mut().rx_payload = std::vec![0x33; 60];
        radio.bus_mut().irq_status = IRQ_HEADER_VALID | IRQ_RX_DONE;
        radio.bus_mut().dio1_high = true;
        let mut tiny_buf = [0u8; 16];
        assert_eq!(
            radio.try_receive(&mut tiny_buf),
            Err(RadioError::FrameTooLarge)
        );
        assert_eq!(radio.take_rx_airtime_ms(), frame60_ms);

        // 9. Driver-rejected RX_DONE: FIFO read SPI failure still credits full frame airtime.
        radio.bus_mut().rx_payload = std::vec![0x44; 60];
        radio.bus_mut().fail_opcode = Some(CMD_READ_BUFFER);
        radio.bus_mut().irq_status = IRQ_HEADER_VALID | IRQ_RX_DONE;
        radio.bus_mut().dio1_high = true;
        assert_eq!(
            radio.try_receive(&mut rx_buf),
            Err(RadioError::HardwareFault)
        );
        assert_eq!(radio.take_rx_airtime_ms(), frame60_ms);

        // 9b. Driver-rejected RX_DONE & HeaderValid|CrcErr: GetRxBufferStatus SPI failure credits floor.
        radio.bus_mut().fail_opcode = Some(CMD_GET_RX_BUFFER_STATUS);
        radio.bus_mut().irq_status = IRQ_HEADER_VALID | IRQ_RX_DONE;
        radio.bus_mut().dio1_high = true;
        assert_eq!(
            radio.try_receive(&mut rx_buf),
            Err(RadioError::HardwareFault)
        );
        assert_eq!(
            radio.take_rx_airtime_ms(),
            floor_ms,
            "GetRxBufferStatus SPI failure on RX_DONE must still credit header floor"
        );
        radio.bus_mut().irq_status = IRQ_HEADER_VALID | IRQ_CRC_ERR;
        radio.bus_mut().dio1_high = true;
        assert_eq!(
            radio.try_receive(&mut rx_buf),
            Err(RadioError::HardwareFault)
        );
        assert_eq!(
            radio.take_rx_airtime_ms(),
            floor_ms,
            "GetRxBufferStatus SPI failure on HeaderValid|CrcErr must still credit header floor"
        );
        radio.bus_mut().fail_opcode = None;

        // 10. Channel change resets undrained pending airtime; same-channel TX power change keeps it.
        radio.bus_mut().rx_payload = std::vec![0x55; 60];
        radio.bus_mut().irq_status = IRQ_HEADER_VALID | IRQ_RX_DONE;
        radio.bus_mut().dio1_high = true;
        assert!(radio.try_receive(&mut rx_buf).unwrap().is_some());
        let mut pwr_cfg = cfg;
        pwr_cfg.tx_power_dbm = 10;
        radio.configure(&pwr_cfg).unwrap();
        assert_eq!(
            radio.take_rx_airtime_ms(),
            frame60_ms,
            "same-channel tx power update must preserve pending RX airtime"
        );
        radio.bus_mut().irq_status = IRQ_HEADER_VALID | IRQ_RX_DONE;
        radio.bus_mut().dio1_high = true;
        assert!(radio.try_receive(&mut rx_buf).unwrap().is_some());
        let mut other_ch = cfg;
        other_ch.frequency_hz = 917_250_000;
        radio.configure(&other_ch).unwrap();
        assert_eq!(
            radio.take_rx_airtime_ms(),
            0,
            "RF channel change must clear undrained pending RX airtime"
        );
    }

    #[test]
    fn rfc0004_watchdog_header_valid_stall_credits_floor_and_bare_preamble_credits_zero() {
        let cfg = LoRaConfig {
            frequency_hz: 869_525_000,
            bandwidth_khz: 250.0,
            spreading_factor: 11,
            coding_rate_denom: 5,
            sync_word_16: 0x5464,
            preamble_syms: 16,
            tx_power_dbm: 14,
        };
        let floor_ms = lora_header_floor_airtime_ms(&cfg);
        let max_air = u64::from(max_frame_airtime_ms(&cfg));
        let mut radio = Sx126xRadio::new(MockSx1262Bus::new(), Sx126xHardwareConfig::default());
        radio.configure(&cfg).unwrap();

        // Stall with IRQ_HEADER_VALID set: header really occupied the air -> credit header floor.
        radio.bus_mut().dio1_high = false;
        radio.bus_mut().irq_status = IRQ_PREAMBLE_DETECTED | IRQ_HEADER_VALID;
        assert_eq!(radio.poll_rx_watchdog(10_000).unwrap(), None);
        assert_eq!(
            radio.poll_rx_watchdog(10_000 + max_air + 1).unwrap(),
            Some(RxWatchdogRestart::PreambleStall)
        );
        assert_eq!(
            radio.take_rx_airtime_ms(),
            floor_ms,
            "watchdog stall with IRQ_HEADER_VALID must credit header floor"
        );

        // Bare IRQ_PREAMBLE_DETECTED stall without IRQ_HEADER_VALID: uncredited (KC-57).
        radio.bus_mut().irq_status = IRQ_PREAMBLE_DETECTED;
        assert_eq!(radio.poll_rx_watchdog(50_000).unwrap(), None);
        assert_eq!(
            radio.poll_rx_watchdog(50_000 + max_air + 1).unwrap(),
            Some(RxWatchdogRestart::PreambleStall)
        );
        assert_eq!(
            radio.take_rx_airtime_ms(),
            0,
            "bare IRQ_PREAMBLE_DETECTED stall must not credit occupancy (KC-57)"
        );
    }
}
