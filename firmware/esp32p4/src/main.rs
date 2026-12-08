// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Kestrel v1 bare-metal `#![no_std]` firmware for **LilyGO T-Display-P4 V1**
//! (ESP32-P4 RISC-V + XL9535 I2C GPIO expander + Semtech SX1262 LoRa).
//!
//! Hardware pin mapping verified against official `Xinyuan-LilyGO/lilygo_device_driver`
//! (`src/device/t_display_p4/v1/config.h` and `driver.cpp`):
//! - I2C0 (`XL9535` @ `0x20`): `SDA=GPIO7`, `SCL=GPIO8`
//!   - `IO0` (`PowerEn3v3`, active-LOW `0` = ON — must stay enabled!)
//!   - `IO1` (`SKY13453 VCTL`, `1` = internal antenna, safe default)
//!   - `IO10` (`UsbPhyPowerEn`, `1` = ON)
//!   - `IO16` (`SX1262 NRESET`, output)
//!   - `IO17` (`SX1262 DIO1`, input)
//! - SPI2 (`SX1262`): `SCK=GPIO2`, `MOSI=GPIO3`, `MISO=GPIO4`, `CS=GPIO24`, `BUSY=GPIO6`
//! - Console UART0 (CH343 USB-UART): `TX=GPIO37`, `RX=GPIO38` @ 115200 8N1

#![no_std]
#![no_main]

use core::sync::atomic::{AtomicU32, Ordering};

use esp_backtrace as _;
use esp_hal::{
    gpio::{Input, InputConfig, Level, Output, OutputConfig, Pull},
    i2c::master::{Config as I2cConfig, I2c},
    rng::Rng,
    spi::{
        master::{Config as SpiConfig, Spi},
        Mode as SpiMode,
    },
    time::Rate,
    uart::{Config as UartConfig, Uart},
    Blocking,
};
use esp_storage::FlashStorage;

static UPTIME_MS: AtomicU32 = AtomicU32::new(0);

/// Real wall-clock millisecond delay backed by ESP32-P4 Mask ROM `ets_delay_us`.
fn rom_delay_ms(ms: u32) {
    for _ in 0..ms {
        esp_rom_sys::rom::ets_delay_us(1_000);
        UPTIME_MS.fetch_add(1, Ordering::Relaxed);
    }
}
use kestrel_bench_app::storage::{KencFlashStorage, RawFlash, SECTOR_SIZE};
use kestrel_bench_app::{BenchApp, NoopDisplay, SerialConsole, StatusLed};
use kestrel_core::routing::NodeRole;
use kestrel_hal::{CryptoRng, MonotonicClock, RadioError, RngError, StorageError};
use kestrel_radio_sx126x::{Sx126xBus, Sx126xHardwareConfig, Sx126xVariant, TcxoVoltage};

const KENC_SLOT_A_OFFSET: u32 = 0x9000;
const KENC_SLOT_B_OFFSET: u32 = 0xA000;
const KENC_DEK_OFFSET: u32 = 0xB000;

struct EspRawFlash<'d>(FlashStorage<'d>);

impl RawFlash for EspRawFlash<'_> {
    fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), StorageError> {
        self.0.read(offset, buf).map_err(|_| StorageError::Io)
    }

    fn erase_sector(&mut self, offset: u32) -> Result<(), StorageError> {
        self.0
            .erase(offset, offset.saturating_add(SECTOR_SIZE as u32))
            .map_err(|_| StorageError::Io)
    }

    fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), StorageError> {
        self.0.write(offset, data).map_err(|_| StorageError::Io)
    }
}

esp_bootloader_esp_idf::esp_app_desc!();

const XL9535_ADDR: u8 = 0x20;
const XL9535_REG_INPUT_0: u8 = 0x00;
const XL9535_REG_INPUT_1: u8 = 0x01;
const XL9535_REG_OUTPUT_0: u8 = 0x02;
const XL9535_REG_OUTPUT_1: u8 = 0x03;
const XL9535_REG_CONFIG_0: u8 = 0x06;

struct Xl9535<'d> {
    i2c: I2c<'d, Blocking>,
    out_p0: u8,
    out_p1: u8,
}

impl<'d> Xl9535<'d> {
    fn init(mut i2c: I2c<'d, Blocking>) -> Result<Self, RadioError> {
        // Pre-load safe output states before configuring output direction:
        // Port 0: IO0(PowerEn3v3)=0 (ON), IO1(SKY13453)=1 (internal antenna), IO5(EthRst)=0
        let out_p0: u8 = (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 6) | (1 << 7);
        // Port 1: IO10(UsbPhy)=1, IO14(C6En)=0, IO15(SdPowerEn)=1 (off), IO16(RadioRst)=1 (released)
        let out_p1: u8 = (1 << 0) | (1 << 5) | (1 << 6);

        // Direction (0 = output, 1 = input):
        // Port 0 outputs: IO0, IO1, IO5
        let cfg_p0: u8 = !((1 << 0) | (1 << 1) | (1 << 5));
        // Port 1 outputs: IO10 (bit 0), IO14 (bit 4), IO15 (bit 5), IO16 (bit 6); IO17 (bit 7) = input (DIO1)
        let cfg_p1: u8 = !((1 << 0) | (1 << 4) | (1 << 5) | (1 << 6));

        i2c.write(XL9535_ADDR, &[XL9535_REG_OUTPUT_0, out_p0, out_p1])
            .map_err(|_| RadioError::HardwareFault)?;
        i2c.write(XL9535_ADDR, &[XL9535_REG_CONFIG_0, cfg_p0, cfg_p1])
            .map_err(|_| RadioError::HardwareFault)?;

        Ok(Self {
            i2c,
            out_p0,
            out_p1,
        })
    }

    fn set_radio_reset_low(&mut self, low: bool) -> Result<(), RadioError> {
        // IO16 = Port 1 bit 6
        if low {
            self.out_p1 &= !(1 << 6);
        } else {
            self.out_p1 |= 1 << 6;
        }
        self.i2c
            .write(XL9535_ADDR, &[XL9535_REG_OUTPUT_1, self.out_p1])
            .map_err(|_| RadioError::HardwareFault)
    }

    fn read_radio_dio1(&mut self) -> Result<bool, RadioError> {
        // IO17 = Port 1 bit 7
        let mut val = [0u8; 1];
        self.i2c
            .write_read(XL9535_ADDR, &[XL9535_REG_INPUT_1], &mut val)
            .map_err(|_| RadioError::HardwareFault)?;
        let _ = XL9535_REG_INPUT_0;
        let _ = self.out_p0;
        Ok((val[0] & (1 << 7)) != 0)
    }
}

struct TDisplayP4Sx1262Bus<'d> {
    spi: Spi<'d, Blocking>,
    cs: Output<'d>,
    busy: Input<'d>,
    xl9535: Xl9535<'d>,
}

impl Sx126xBus for TDisplayP4Sx1262Bus<'_> {
    fn spi_transfer_in_place(&mut self, buf: &mut [u8]) -> Result<(), RadioError> {
        self.cs.set_low();
        let res = self.spi.transfer(buf);
        self.cs.set_high();
        res.map_err(|_| RadioError::HardwareFault)
    }

    fn set_reset_low(&mut self, low: bool) -> Result<(), RadioError> {
        self.xl9535.set_radio_reset_low(low)
    }

    fn is_busy(&mut self) -> Result<bool, RadioError> {
        Ok(self.busy.is_high())
    }

    fn is_dio1_high(&mut self) -> Result<bool, RadioError> {
        self.xl9535.read_radio_dio1()
    }

    fn delay_ms(&mut self, ms: u32) {
        rom_delay_ms(ms);
    }
}

struct EspUartConsole<'d> {
    uart: Uart<'d, Blocking>,
}

impl SerialConsole for EspUartConsole<'_> {
    fn write_str(&mut self, s: &str) {
        let mut rem = s.as_bytes();
        while !rem.is_empty() {
            match self.uart.write(rem) {
                Ok(n) if n > 0 => rem = &rem[n..],
                _ => {
                    let _ = self.uart.flush();
                }
            }
        }
        let _ = self.uart.flush();
    }

    fn try_read_byte(&mut self) -> Option<u8> {
        if self.uart.read_ready() {
            let mut b = [0u8; 1];
            if self.uart.read(&mut b).ok() == Some(1) {
                return Some(b[0]);
            }
        }
        None
    }
}

struct EspHwRng {
    rng: Rng,
}

impl CryptoRng for EspHwRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.rng.read(dest);
        Ok(())
    }
}

struct EspClock;

impl MonotonicClock for EspClock {
    fn now_ms(&self) -> u64 {
        u64::from(UPTIME_MS.load(Ordering::Relaxed))
    }
}

#[esp_hal::main]
fn main() -> ! {
    let peripherals = esp_hal::init(esp_hal::Config::default());
    let clock = EspClock;
    let rng = EspHwRng { rng: Rng::new() };

    let uart = Uart::new(
        peripherals.UART0,
        UartConfig::default().with_baudrate(115_200),
    )
    .expect("UART0 init")
    .with_tx(peripherals.GPIO37)
    .with_rx(peripherals.GPIO38);
    let mut console = EspUartConsole { uart };
    console.write_str("\r\n[KESTREL] Starting LilyGO T-Display-P4 V1 (ESP32-P4 RISC-V)...\r\n");

    let i2c = I2c::new(
        peripherals.I2C0,
        I2cConfig::default().with_frequency(Rate::from_khz(100)),
    )
    .expect("I2C0 init")
    .with_sda(peripherals.GPIO7)
    .with_scl(peripherals.GPIO8);

    let xl9535 = match Xl9535::init(i2c) {
        Ok(x) => x,
        Err(_) => {
            console.write_str("[KESTREL ERROR] XL9535 init failed on I2C0 (0x20)\r\n");
            loop {
                rom_delay_ms(1000);
            }
        }
    };
    // Allow 3.3V peripheral rail to stabilize after XL9535 IO0 asserted low.
    rom_delay_ms(50);

    let spi = Spi::new(
        peripherals.SPI2,
        SpiConfig::default()
            .with_frequency(Rate::from_mhz(1))
            .with_mode(SpiMode::_0),
    )
    .expect("SPI2 init")
    .with_sck(peripherals.GPIO2)
    .with_mosi(peripherals.GPIO3)
    .with_miso(peripherals.GPIO4);

    let cs = Output::new(peripherals.GPIO24, Level::High, OutputConfig::default());
    let busy = Input::new(
        peripherals.GPIO6,
        InputConfig::default().with_pull(Pull::None),
    );

    // Keep PT4103 backlight off until display is initialized (avoid blinking blank screen).
    let _bl = Output::new(peripherals.GPIO51, Level::Low, OutputConfig::default());
    struct NoopLed;
    impl StatusLed for NoopLed {
        fn set(&mut self, _on: bool) {}
    }
    let led = NoopLed;

    let bus = TDisplayP4Sx1262Bus {
        spi,
        cs,
        busy,
        xl9535,
    };

    let chosen_hw = Sx126xHardwareConfig {
        variant: Sx126xVariant::Sx1262,
        tcxo_voltage: Some(TcxoVoltage::V1_6),
        tcxo_delay_ms: 5,
        use_dcdc: true,
        dio2_rf_switch: true,
        cad_before_tx: false,
        tx_timeout_ms: 8_000,
    };

    let flash = EspRawFlash(FlashStorage::new(peripherals.FLASH));
    let storage = KencFlashStorage::open(
        flash,
        EspHwRng { rng: Rng::new() },
        KENC_SLOT_A_OFFSET,
        KENC_SLOT_B_OFFSET,
        KENC_DEK_OFFSET,
    )
    .expect("KENC flash open");

    let mut app = BenchApp::init_persistent(
        "t-display-p4",
        NodeRole::Client,
        bus,
        chosen_hw,
        console,
        rng,
        clock,
        led,
        NoopDisplay,
        storage,
    );

    loop {
        app.poll();
        rom_delay_ms(2);
    }
}
