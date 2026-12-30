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

/// Physical flash durability state of ordinary writes (non-wipe commits).
///
/// Synchronous storage backends (ESP32 NOR flash, nRF52840 pre-MPSL boot NVMC, desktop file
/// storage, and in-memory test stores) commit and verify physical storage before `write()`
/// returns and report [`Self::Clean`] immediately. Asynchronous/mirrored backends (such as
/// nRF52840 MPSL runtime mirror) return [`Self::Pending`] while any dirty slot is queued or
/// the background flush task is in flight, [`Self::Clean`] strictly once physical flash matches
/// the mirror with no latched flush fault, and [`Self::Faulted`] if a background physical flush
/// or read-back verify failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteDurabilityState {
    /// All committed ordinary writes are durably programmed and verified on physical flash.
    Clean,
    /// One or more writes are still buffered in a RAM mirror or flushing asynchronously.
    Pending,
    /// A background physical flush/verify faulted; mirror writes are not durable.
    Faulted,
}

/// Authenticated persistent key-value store trait (`RFC-0005 §4`).
pub trait SecureStorage {
    /// Read and authenticate record `key` into `out`, returning bytes written.
    fn read(&self, key: &str, out: &mut [u8]) -> Result<usize, StorageError>;
    /// Atomically authenticate and persist `value` under `key`.
    fn write(&mut self, key: &str, value: &[u8]) -> Result<(), StorageError>;
    /// Query physical durability state of ordinary writes (non-wipe commits).
    /// Synchronous backends default to [`WriteDurabilityState::Clean`].
    fn write_durability_state(&self) -> WriteDurabilityState {
        WriteDurabilityState::Clean
    }
}

impl<T: SecureStorage + ?Sized> SecureStorage for &mut T {
    fn read(&self, key: &str, out: &mut [u8]) -> Result<usize, StorageError> {
        (**self).read(key, out)
    }

    fn write(&mut self, key: &str, value: &[u8]) -> Result<(), StorageError> {
        (**self).write(key, value)
    }

    fn write_durability_state(&self) -> WriteDurabilityState {
        (**self).write_durability_state()
    }
}

/// LoRa PHY radio configuration (`RFC-0002 §1.1`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LoRaConfig {
    /// Center frequency in Hz (e.g., `917_250_000`).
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

/// Physical or logical transport family (`RFC-0006 §2.1`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    /// Sub-GHz / 2.4 GHz LoRa PHY (`255 B` MTU, duty-cycle tracked).
    LoRa = 0,
    /// Encrypted Kestrel-over-BLE piconet GATT link (`512 B` MTU, zero LoRa airtime).
    BlePiconet = 1,
    /// Wired USB-CDC / UART serial link (`512 B` MTU).
    UsbSerial = 2,
    /// CA-pinned TLS over TCP/IP link (`512 B` MTU).
    TcpTls = 3,
    /// Untrusted wireless co-processor link (e.g., ESP32-P4 <-> ESP32-C6 HCI/SDIO).
    CoProcessorHci = 4,
}

/// Unique local interface handle (`0` = primary LoRa radio, `1..=7` = auxiliary links).
pub type TransportId = u8;

/// Primary LoRa radio `TransportId`.
pub const TRANSPORT_ID_LORA: TransportId = 0;

/// Primary BLE piconet `TransportId`.
pub const TRANSPORT_ID_BLE_PICONET: TransportId = 1;

/// Per-frame receive metadata across heterogeneous transports (`RFC-0006 §2.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkRxMeta {
    /// Local transport interface that delivered this frame.
    pub transport_id: TransportId,
    /// Transport family discriminant.
    pub kind: TransportKind,
    /// Optional peer handle hint (e.g., BLE connection slot or `0` if unknown).
    pub peer_handle_hint: u16,
    /// Received signal strength in dBm (`0` for wired links).
    pub rssi_dbm: i16,
    /// Signal-to-noise ratio in tenths of dB (`0` for non-LoRa links).
    pub snr_tenths: i16,
}

/// Multi-transport link error (`RFC-0006 §2.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkError {
    /// Underlying radio or link medium is busy.
    Busy,
    /// Frame exceeds this transport's `max_frame_len()`.
    FrameTooLarge,
    /// Target peer is not currently connected on this transport.
    PeerDisconnected,
    /// Underlying hardware, HCI, or I/O fault.
    IoFault,
}

/// Transport-agnostic Kestrel wire-frame link trait (`RFC-0006 §2.2`).
pub trait LinkTransport {
    /// Local interface handle (`0` = primary LoRa).
    fn transport_id(&self) -> TransportId;
    /// Physical/logical transport family.
    fn kind(&self) -> TransportKind;
    /// Maximum Kestrel wire frame byte length accepted on this link (`255` LoRa, `512` BLE/serial).
    fn max_frame_len(&self) -> usize;
    /// Whether transmissions on this transport count against regional RF duty-cycle budgets.
    fn consumes_rf_duty_cycle(&self) -> bool;
    /// Non-blocking receive of one complete Kestrel wire frame.
    fn try_recv(&mut self, out: &mut [u8]) -> Result<Option<(usize, LinkRxMeta)>, LinkError>;
    /// Transmit one complete Kestrel wire frame, optionally targeting a specific peer handle.
    fn send(&mut self, peer_hint: Option<u16>, frame: &[u8]) -> Result<(), LinkError>;
}

/// Zero-overhead adapter exposing any `PacketRadio` as a `LinkTransport` (`LoRa`, `255 B` MTU).
pub struct LoRaLinkAdapter<R: PacketRadio> {
    radio: R,
    transport_id: TransportId,
}

impl<R: PacketRadio> LoRaLinkAdapter<R> {
    /// Wrap `radio` as a `LinkTransport` with `transport_id` (typically `TRANSPORT_ID_LORA`).
    #[must_use]
    pub const fn new(radio: R, transport_id: TransportId) -> Self {
        Self {
            radio,
            transport_id,
        }
    }

    /// Borrow the underlying `PacketRadio`.
    #[must_use]
    pub const fn radio(&self) -> &R {
        &self.radio
    }

    /// Mutably borrow the underlying `PacketRadio`.
    pub fn radio_mut(&mut self) -> &mut R {
        &mut self.radio
    }
}

impl<R: PacketRadio> LinkTransport for LoRaLinkAdapter<R> {
    fn transport_id(&self) -> TransportId {
        self.transport_id
    }

    fn kind(&self) -> TransportKind {
        TransportKind::LoRa
    }

    fn max_frame_len(&self) -> usize {
        255
    }

    fn consumes_rf_duty_cycle(&self) -> bool {
        true
    }

    fn try_recv(&mut self, out: &mut [u8]) -> Result<Option<(usize, LinkRxMeta)>, LinkError> {
        match self.radio.try_receive(out) {
            Ok(Some((len, rx))) => Ok(Some((
                len,
                LinkRxMeta {
                    transport_id: self.transport_id,
                    kind: TransportKind::LoRa,
                    peer_handle_hint: 0,
                    rssi_dbm: rx.rssi_dbm,
                    snr_tenths: (rx.snr_db * 10.0) as i16,
                },
            ))),
            Ok(None) => Ok(None),
            Err(RadioError::ChannelBusy) => Err(LinkError::Busy),
            Err(RadioError::FrameTooLarge) => Err(LinkError::FrameTooLarge),
            Err(RadioError::HardwareFault) => Err(LinkError::IoFault),
        }
    }

    fn send(&mut self, _peer_hint: Option<u16>, frame: &[u8]) -> Result<(), LinkError> {
        if frame.len() > 255 {
            return Err(LinkError::FrameTooLarge);
        }
        self.radio.transmit(frame).map_err(|e| match e {
            RadioError::ChannelBusy => LinkError::Busy,
            RadioError::FrameTooLarge => LinkError::FrameTooLarge,
            RadioError::HardwareFault => LinkError::IoFault,
        })
    }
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

/// ESP32-S3 (Xtensa LX7; silicon supports Secure Boot v2 + XTS-AES-256 Flash Encryption, not provisioned/enabled by this repo — R02).
pub const BOARD_ESP32_S3: BoardProfile = BoardProfile {
    board_id: 0x3203_0001,
    name: "esp32-s3",
    has_hw_root_of_trust: true,
    supports_argon2id: true,
};

/// ESP32-P4 (RISC-V; silicon supports Secure Boot v2 + Flash Encryption + eFuse HMAC KEK, not provisioned/enabled by this repo — R02).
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
