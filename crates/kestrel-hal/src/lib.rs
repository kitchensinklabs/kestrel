// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Hardware abstraction traits and silicon board profiles enforcing RFC-0005
//! fail-closed invariants across ESP32-S3, ESP32-P4, ARM Cortex-M, and Linux.

#![no_std]
#![forbid(unsafe_code)]

/// Platform cryptographic entropy error (hardware TRNG fault or unready).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RngError;

/// Fail-closed hardware TRNG / OS CSPRNG trait (`RFC-0005 §1.1`).
pub trait CryptoRng {
    /// Fill `dest` with cryptographically secure random bytes.
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError>;
}

/// Monotonic millisecond clock (never wraps backwards within a delta window).
pub trait MonotonicClock {
    /// Current monotonic uptime in milliseconds.
    fn now_ms(&self) -> u64;
}

/// Storage error for persisted epochs, peer keys, and replay state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageError {
    /// Requested key/record does not exist.
    NotFound,
    /// Authentication tag or integrity check failed (must fail closed).
    Corrupt,
    /// Persistent medium I/O or capacity error.
    Io,
}

/// Authenticated persistent key-value store trait (`RFC-0005 §4`).
pub trait SecureStorage {
    /// Read and authenticate record `key` into `out`, returning bytes written.
    fn read(&self, key: &str, out: &mut [u8]) -> Result<usize, StorageError>;
    /// Atomically authenticate and persist `value` under `key`.
    fn write(&mut self, key: &str, value: &[u8]) -> Result<(), StorageError>;
}

/// LoRa PHY radio configuration (`RFC-0002 §1.1`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LoRaConfig {
    /// Center frequency in Hz (e.g., `906_875_000`).
    pub frequency_hz: u32,
    /// Bandwidth in kHz (`125.0`, `250.0`, `500.0`).
    pub bandwidth_khz: f32,
    /// Spreading factor (`5..=12`).
    pub spreading_factor: u8,
    /// Coding rate denominator (`5..=8` for 4/5..4/8).
    pub coding_rate_denom: u8,
    /// SX126x 16-bit sync word (`0x5464` for Kestrel v1).
    pub sync_word_16: u16,
    /// Preamble length in symbols (`16` sub-GHz, `12` 2.4 GHz).
    pub preamble_syms: u16,
    /// Configured TX output power in dBm.
    pub tx_power_dbm: i8,
}

/// Radio RX signal metadata.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RxMeta {
    /// Received signal strength indicator in dBm.
    pub rssi_dbm: i16,
    /// Signal-to-noise ratio in dB.
    pub snr_db: f32,
}

/// Radio driver error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RadioError {
    /// Channel busy during listen-before-talk / CAD.
    ChannelBusy,
    /// Frame exceeds PHY MTU (`255` bytes for LoRa).
    FrameTooLarge,
    /// Hardware SPI / busy / timeout fault.
    HardwareFault,
}

/// Board-agnostic packet radio driver trait.
pub trait PacketRadio {
    /// Configure modem parameters.
    fn configure(&mut self, cfg: &LoRaConfig) -> Result<(), RadioError>;
    /// Transmit a raw wire frame.
    fn transmit(&mut self, frame: &[u8]) -> Result<(), RadioError>;
    /// Non-blocking receive into `buf`, returning `(len, RxMeta)` if a frame arrived.
    fn try_receive(&mut self, buf: &mut [u8]) -> Result<Option<(usize, RxMeta)>, RadioError>;
}

/// A/B atomic OTA flash staging trait (`RFC-0005 §6`).
pub trait OtaFlash {
    /// Erase inactive OTA partition prior to staging a verified manifest's image.
    fn begin_staging(&mut self, image_size: u32) -> Result<(), StorageError>;
    /// Write sequential firmware chunk into the inactive OTA partition.
    fn write_chunk(&mut self, offset: u32, data: &[u8]) -> Result<(), StorageError>;
    /// Mark staged image for trial boot (auto-rolls back unless confirmed within 60s).
    fn commit_trial_boot(&mut self) -> Result<(), StorageError>;
    /// Confirm running trial image as permanently healthy.
    fn confirm_running_image(&mut self) -> Result<(), StorageError>;
}

/// Target silicon & hardware security capability profile (`RFC-0005 §1.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoardProfile {
    /// Unique 32-bit target board identifier bound into signed OTA manifests.
    pub board_id: u32,
    /// Human-readable target family name.
    pub name: &'static str,
    /// Whether silicon provides hardware Secure Boot + Flash/OTP key isolation.
    pub has_hw_root_of_trust: bool,
    /// Recommended KDF for software lockdown (`true` = Argon2id, `false` = PBKDF2-100k).
    pub supports_argon2id: bool,
}

/// ESP32-S3 (Xtensa LX7, Secure Boot v2 + XTS-AES-256 Flash Encryption).
pub const BOARD_ESP32_S3: BoardProfile = BoardProfile {
    board_id: 0x3203_0001,
    name: "esp32-s3",
    has_hw_root_of_trust: true,
    supports_argon2id: true,
};

/// ESP32-P4 (RISC-V, Secure Boot v2 + Flash Encryption + eFuse HMAC KEK).
pub const BOARD_ESP32_P4: BoardProfile = BoardProfile {
    board_id: 0x3204_0001,
    name: "esp32-p4",
    has_hw_root_of_trust: true,
    supports_argon2id: true,
};

/// Nordic nRF54L (ARM Cortex-M33, TrustZone-M + CRACEN TRNG + KMU).
pub const BOARD_NRF54L: BoardProfile = BoardProfile {
    board_id: 0x5400_0001,
    name: "nrf54l",
    has_hw_root_of_trust: true,
    supports_argon2id: true,
};

/// Nordic nRF52840 (ARM Cortex-M4F, CC310 TRNG; software KENC lockdown).
pub const BOARD_NRF52840: BoardProfile = BoardProfile {
    board_id: 0x5284_0001,
    name: "nrf52840",
    has_hw_root_of_trust: false,
    supports_argon2id: false,
};

/// STMicroelectronics STM32WL (ARM Cortex-M4 + integrated sub-GHz radio, RDP2).
pub const BOARD_STM32WL: BoardProfile = BoardProfile {
    board_id: 0x3211_0001,
    name: "stm32wl",
    has_hw_root_of_trust: true,
    supports_argon2id: false,
};

/// Raspberry Pi RP2350 (ARM Cortex-M33 / Hazard3, ROM Secure Boot + OTP).
pub const BOARD_RP2350: BoardProfile = BoardProfile {
    board_id: 0x2350_0001,
    name: "rp2350",
    has_hw_root_of_trust: true,
    supports_argon2id: true,
};

/// Linux / POSIX gateway or simulator target.
pub const BOARD_LINUX_POSIX: BoardProfile = BoardProfile {
    board_id: 0x0001_0001,
    name: "linux-posix",
    has_hw_root_of_trust: false,
    supports_argon2id: true,
};
