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
const REG_TX_CLAMP_CONFIG: u16 = 0x08D8;
const REG_OCP_CONFIG: u16 = 0x08E7;

// --- IRQ Bitmasks (Datasheet Rev. 2.1 Table 13-29) ---
/// Transmission completed IRQ flag.
pub const IRQ_TX_DONE: u16 = 1 << 0;
/// Packet reception completed IRQ flag.
pub const IRQ_RX_DONE: u16 = 1 << 1;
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
}

/// Clean-slate Semtech SX1261/SX1262 LoRa packet radio driver.
pub struct Sx126xRadio<B: Sx126xBus> {
    bus: B,
    hw: Sx126xHardwareConfig,
    lora: Option<LoRaConfig>,
    tx_count: u32,
    rx_count: u32,
    rx_crc_errors: u32,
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
        self.clear_irq_status(IRQ_ALL)?;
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

        // Route TX_DONE, RX_DONE, CRC_ERR, HEADER_ERR, TIMEOUT, CAD to DIO1.
        let active_irqs = IRQ_TX_DONE
            | IRQ_RX_DONE
            | IRQ_CRC_ERR
            | IRQ_HEADER_ERR
            | IRQ_TIMEOUT
            | IRQ_CAD_DONE
            | IRQ_CAD_DETECTED;
        self.set_dio_irq_params(active_irqs, active_irqs)?;

        self.lora = Some(*cfg);
        self.enter_continuous_rx()
    }

    fn transmit(&mut self, frame: &[u8]) -> Result<(), RadioError> {
        let cfg = self.lora.ok_or(RadioError::HardwareFault)?;
        if frame.is_empty() || frame.len() > MAX_LORA_PAYLOAD {
            return Err(RadioError::FrameTooLarge);
        }

        if self.hw.cad_before_tx && self.check_channel_busy_cad()? {
            let _ = self.enter_continuous_rx();
            return Err(RadioError::ChannelBusy);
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

        // Always restore continuous RX regardless of TX outcome.
        self.enter_continuous_rx()?;

        if tx_ok {
            self.tx_count = self.tx_count.saturating_add(1);
            Ok(())
        } else {
            Err(RadioError::HardwareFault)
        }
    }

    fn try_receive(&mut self, buf: &mut [u8]) -> Result<Option<(usize, RxMeta)>, RadioError> {
        if self.lora.is_none() {
            return Err(RadioError::HardwareFault);
        }
        if !self.bus.is_dio1_high()? {
            return Ok(None);
        }

        let irq = self.get_irq_status()?;
        self.clear_irq_status(irq)?;

        if (irq & (IRQ_CRC_ERR | IRQ_HEADER_ERR)) != 0 {
            self.rx_crc_errors = self.rx_crc_errors.saturating_add(1);
            return Ok(None);
        }

        if (irq & IRQ_RX_DONE) == 0 {
            return Ok(None);
        }

        // Query RX buffer length and start offset (DS §13.5.2).
        let mut status_cmd = [CMD_GET_RX_BUFFER_STATUS, 0x00, 0x00, 0x00];
        self.transfer(&mut status_cmd)?;
        let payload_len = usize::from(status_cmd[2]);
        let start_offset = status_cmd[3];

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

/// Determine whether LoRa Low Data Rate Optimization must be enabled
/// (`T_sym >= 16.38 ms`, Semtech DS §6.1.1.4).
#[must_use]
pub fn should_enable_ldro(spreading_factor: u8, bandwidth_khz: f32) -> bool {
    if bandwidth_khz <= 0.0 || spreading_factor > 12 {
        return false;
    }
    let sym_ms = f32::from(1u16 << u32::from(spreading_factor)) / bandwidth_khz;
    sym_ms >= 16.38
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
        auto_tx_done: bool,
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
                rx_rssi_raw: 160, // -80 dBm
                rx_snr_raw: 28,   // +7.0 dB
                auto_tx_done: true,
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
                    buf[2] = self.rx_payload.len() as u8;
                    buf[3] = 0x20;
                }
                CMD_READ_BUFFER => {
                    let n = self.rx_payload.len();
                    buf[3..3 + n].copy_from_slice(&self.rx_payload);
                }
                CMD_GET_PACKET_STATUS => {
                    buf[2] = self.rx_rssi_raw;
                    buf[3] = self.rx_snr_raw;
                    buf[4] = self.rx_rssi_raw;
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
            frequency_hz: 906_875_000,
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
        // 906.875 MHz: 906_875_000 * 2^25 / 32_000_000 = 950_927_360 = 0x38AE_0000
        assert_eq!(frequency_hz_to_reg(906_875_000), 0x38AE_0000);
        assert_eq!(image_cal_band_edges(906_875_000), (0xE1, 0xE9));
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
        // Frequency 906.875 MHz -> 0x38AE0000
        assert!(log
            .iter()
            .any(|c| c.as_slice() == [CMD_SET_RF_FREQUENCY, 0x38, 0xAE, 0x00, 0x00]));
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
}
