// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Kestrel v1 bare-metal `#![no_std]` firmware for ESP32-S3 SX1262 boards:
//! - `--features tdeck`: **LilyGO T-Deck** (`POWERON=10`, shared SPI2 `SCK=40, MISO=38, MOSI=41`,
//!   SX1262 `CS=9, RST=17, DIO1=45, BUSY=13`, ST7789V 320x240 TFT `CS=12, DC=11, BL=42`, `SD_CS=39`)
//! - `--features t3s3`: **LilyGO TLora T3-S3 V1.x** (SPI2 `SCK=5, MISO=3, MOSI=6`,
//!   SX1262 `CS=7, RST=8, DIO1=33, BUSY=34`, SSD1306 128x64 OLED I2C0 `SDA=18, SCL=17`,
//!   onboard green status LED `GPIO37`, `SD_CS=13`)

#![no_std]
#![no_main]

mod display;

use core::cell::RefCell;

use esp_backtrace as _;
use esp_hal::{
    delay::Delay,
    gpio::{Input, InputConfig, Level, Output, OutputConfig, Pull},
    rng::Rng,
    spi::{
        master::{Config as SpiConfig, Spi},
        Mode as SpiMode,
    },
    time::{Instant, Rate},
    usb::usb_serial_jtag::UsbSerialJtag,
    Blocking,
};
use esp_storage::FlashStorage;
use kestrel_bench_app::storage::{KencFlashStorage, RawFlash, SECTOR_SIZE};
use kestrel_bench_app::{BenchApp, SerialConsole, StatusLed};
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

struct SharedSpiSx1262Bus<'a, 'd> {
    spi: &'a RefCell<Spi<'d, Blocking>>,
    cs: Output<'d>,
    rst: Output<'d>,
    busy: Input<'d>,
    dio1: Input<'d>,
    delay: Delay,
}

impl Sx126xBus for SharedSpiSx1262Bus<'_, '_> {
    fn spi_transfer_in_place(&mut self, buf: &mut [u8]) -> Result<(), RadioError> {
        let mut spi = self.spi.borrow_mut();
        self.cs.set_low();
        let res = spi.transfer(buf);
        self.cs.set_high();
        res.map_err(|_| RadioError::HardwareFault)
    }

    fn set_reset_low(&mut self, low: bool) -> Result<(), RadioError> {
        if low {
            self.rst.set_low();
        } else {
            self.rst.set_high();
        }
        Ok(())
    }

    fn is_busy(&mut self) -> Result<bool, RadioError> {
        Ok(self.busy.is_high())
    }

    fn is_dio1_high(&mut self) -> Result<bool, RadioError> {
        Ok(self.dio1.is_high())
    }

    fn delay_ms(&mut self, ms: u32) {
        self.delay.delay_millis(ms);
    }
}

struct UsbJtagConsole<'d> {
    usb: UsbSerialJtag<'d, Blocking>,
}

impl SerialConsole for UsbJtagConsole<'_> {
    fn write_str(&mut self, s: &str) {
        // Non-blocking bounded write so ESP32-S3 NEVER stalls on battery power or after a cold
        // power cycle when no USB host terminal is draining the 64-byte USB-Serial/JTAG TX FIFO.
        for &b in s.as_bytes() {
            let mut spins = 0u32;
            loop {
                match self.usb.write_byte_nb(b) {
                    Ok(()) => break,
                    Err(_) => {
                        spins += 1;
                        if spins > 4_000 {
                            return;
                        }
                    }
                }
            }
        }
        let _ = self.usb.flush_tx_nb();
    }

    fn try_read_byte(&mut self) -> Option<u8> {
        self.usb.read_byte().ok()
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

#[cfg(feature = "t3s3")]
struct GpioLed<'d> {
    pin: Output<'d>,
}

#[cfg(feature = "t3s3")]
impl StatusLed for GpioLed<'_> {
    fn set(&mut self, on: bool) {
        if on {
            self.pin.set_high();
        } else {
            self.pin.set_low();
        }
    }
}

#[cfg(all(feature = "tdeck", not(feature = "t3s3")))]
struct NoopLed;

#[cfg(all(feature = "tdeck", not(feature = "t3s3")))]
impl StatusLed for NoopLed {
    fn set(&mut self, _on: bool) {}
}

struct EspClock {
    start: Instant,
}

impl MonotonicClock for EspClock {
    fn now_ms(&self) -> u64 {
        self.start.elapsed().as_millis()
    }
}

#[esp_hal::main]
fn main() -> ! {
    let peripherals = esp_hal::init(esp_hal::Config::default());
    let delay = Delay::new();
    let clock = EspClock {
        start: Instant::now(),
    };
    let rng = EspHwRng { rng: Rng::new() };
    let mut console = UsbJtagConsole {
        usb: UsbSerialJtag::new(peripherals.USB_DEVICE),
    };

    delay.delay_millis(250);

    let hw_cfg = Sx126xHardwareConfig {
        variant: Sx126xVariant::Sx1262,
        tcxo_voltage: Some(TcxoVoltage::V1_8),
        tcxo_delay_ms: 5,
        use_dcdc: true,
        dio2_rf_switch: true,
        cad_before_tx: false,
        tx_timeout_ms: 8_000,
    };

    #[cfg(feature = "t3s3")]
    {
        use esp_hal::i2c::master::{Config as I2cConfig, I2c};
        console
            .write_str("\r\n[KESTREL] Starting LilyGO T3-S3 V1.x (ESP32-S3 Xtensa + OLED)...\r\n");
        let _sd_cs = Output::new(peripherals.GPIO13, Level::High, OutputConfig::default());
        let led = GpioLed {
            pin: Output::new(peripherals.GPIO37, Level::Low, OutputConfig::default()),
        };

        let i2c = I2c::new(
            peripherals.I2C0,
            I2cConfig::default().with_frequency(Rate::from_khz(400)),
        )
        .expect("I2C0 init")
        .with_sda(peripherals.GPIO18)
        .with_scl(peripherals.GPIO17);
        let oled = display::oled::Ssd1306Oled::init(i2c);

        let spi = RefCell::new(
            Spi::new(
                peripherals.SPI2,
                SpiConfig::default()
                    .with_frequency(Rate::from_mhz(4))
                    .with_mode(SpiMode::_0),
            )
            .expect("SPI2 init")
            .with_sck(peripherals.GPIO5)
            .with_miso(peripherals.GPIO3)
            .with_mosi(peripherals.GPIO6),
        );

        let cs = Output::new(peripherals.GPIO7, Level::High, OutputConfig::default());
        let rst = Output::new(peripherals.GPIO8, Level::High, OutputConfig::default());
        let busy = Input::new(
            peripherals.GPIO34,
            InputConfig::default().with_pull(Pull::None),
        );
        let dio1 = Input::new(
            peripherals.GPIO33,
            InputConfig::default().with_pull(Pull::None),
        );

        let bus = SharedSpiSx1262Bus {
            spi: &spi,
            cs,
            rst,
            busy,
            dio1,
            delay,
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
            "t3-s3",
            NodeRole::Client,
            bus,
            hw_cfg,
            console,
            rng,
            clock,
            led,
            oled,
            storage,
        );

        loop {
            app.poll();
            delay.delay_millis(2);
        }
    }

    #[cfg(all(feature = "tdeck", not(feature = "t3s3")))]
    {
        use esp_hal::i2c::master::{Config as I2cConfig, I2c};
        console.write_str(
            "\r\n[KESTREL] Starting LilyGO T-Deck (ESP32-S3 Xtensa + ST7789 TFT + KB)...\r\n",
        );
        // CRITICAL: BOARD_POWERON (GPIO10) must be HIGH to power SX1262, TFT & I2C keyboard!
        let _pwr = Output::new(peripherals.GPIO10, Level::High, OutputConfig::default());
        let _sd_cs = Output::new(peripherals.GPIO39, Level::High, OutputConfig::default());
        let tft_cs = Output::new(peripherals.GPIO12, Level::High, OutputConfig::default());
        let tft_dc = Output::new(peripherals.GPIO11, Level::Low, OutputConfig::default());
        let tft_bl = Output::new(peripherals.GPIO42, Level::Low, OutputConfig::default());
        let radio_cs = Output::new(peripherals.GPIO9, Level::High, OutputConfig::default());
        let trackball_click = Input::new(
            peripherals.GPIO0,
            InputConfig::default().with_pull(Pull::Up),
        );
        let tb_left = Input::new(
            peripherals.GPIO1,
            InputConfig::default().with_pull(Pull::Up),
        );
        let tb_right = Input::new(
            peripherals.GPIO2,
            InputConfig::default().with_pull(Pull::Up),
        );
        let tb_up = Input::new(
            peripherals.GPIO3,
            InputConfig::default().with_pull(Pull::Up),
        );
        let tb_down = Input::new(
            peripherals.GPIO15,
            InputConfig::default().with_pull(Pull::Up),
        );
        delay.delay_millis(120);

        // I2C0 for T-Deck physical keyboard coprocessor (`0x55`, SDA=GPIO18, SCL=GPIO8)
        let mut kb_i2c = I2c::new(
            peripherals.I2C0,
            I2cConfig::default().with_frequency(Rate::from_khz(100)),
        )
        .expect("I2C0 init")
        .with_sda(peripherals.GPIO18)
        .with_scl(peripherals.GPIO8);

        // Shared SPI2 @ 8 MHz (valid for both SX1262 <= 16 MHz and ST7789V <= 40 MHz)
        let spi = RefCell::new(
            Spi::new(
                peripherals.SPI2,
                SpiConfig::default()
                    .with_frequency(Rate::from_mhz(8))
                    .with_mode(SpiMode::_0),
            )
            .expect("SPI2 init")
            .with_sck(peripherals.GPIO40)
            .with_miso(peripherals.GPIO38)
            .with_mosi(peripherals.GPIO41),
        );

        let tft = display::tft::St7789Tft::init(&spi, tft_cs, tft_dc, tft_bl, &delay);

        let rst = Output::new(peripherals.GPIO17, Level::High, OutputConfig::default());
        let busy = Input::new(
            peripherals.GPIO13,
            InputConfig::default().with_pull(Pull::None),
        );
        let dio1 = Input::new(
            peripherals.GPIO45,
            InputConfig::default().with_pull(Pull::None),
        );

        let bus = SharedSpiSx1262Bus {
            spi: &spi,
            cs: radio_cs,
            rst,
            busy,
            dio1,
            delay,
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
            "t-deck",
            NodeRole::RouterBackbone,
            bus,
            hw_cfg,
            console,
            rng,
            clock,
            NoopLed,
            tft,
            storage,
        );

        const TDECK_KB_ADDR: u8 = 0x55;
        let mut compose_buf = [0u8; 32];
        let mut compose_len: usize = 0;
        let mut last_kb_poll = Instant::now();
        let mut tb_was_low = false;
        let mut last_tb_press = Instant::now();
        let mut tb_nav_prev = (
            tb_left.is_low(),
            tb_right.is_low(),
            tb_up.is_low(),
            tb_down.is_low(),
        );
        let mut last_tb_nav = Instant::now();
        let mut tdeck_page: u8 = 0;

        loop {
            app.poll();

            // Poll T-Deck I2C keyboard (`0x55`) every 35 ms (after coprocessor boot grace)
            if last_kb_poll.elapsed().as_millis() >= 35 {
                last_kb_poll = Instant::now();
                let mut key = [0u8; 1];
                if kb_i2c.read(TDECK_KB_ADDR, &mut key).is_ok() {
                    let ch = key[0];
                    match ch {
                        0x00 => {}
                        0x08 | 0x7F => {
                            if compose_len > 0 {
                                compose_len -= 1;
                                app.set_compose_text(compose_buf.get(..compose_len).unwrap_or(&[]));
                            }
                        }
                        0x0D | 0x0A => {
                            if compose_len > 0 {
                                if let Ok(msg) = core::str::from_utf8(
                                    compose_buf.get(..compose_len).unwrap_or(&[]),
                                ) {
                                    app.send_composed_message(msg);
                                }
                                compose_len = 0;
                                app.set_compose_text(&[]);
                            } else if app.selected_peer().is_some() {
                                app.initiate_selected_dm();
                            } else {
                                app.trigger_beacon();
                            }
                        }
                        0x20..=0x7E => {
                            if let Some(dst) = compose_buf.get_mut(compose_len) {
                                *dst = ch;
                                compose_len += 1;
                                app.set_compose_text(compose_buf.get(..compose_len).unwrap_or(&[]));
                            }
                        }
                        _ => {}
                    }
                }
            }

            // Trackball center click (GPIO0 active-LOW): pair selected peer on PEERS page, else beacon
            let tb_low = trackball_click.is_low();
            if tb_low && !tb_was_low && last_tb_press.elapsed().as_millis() >= 350 {
                last_tb_press = Instant::now();
                if app.ui_page() == 2 && app.selected_peer().is_some() {
                    app.initiate_selected_dm();
                } else {
                    app.trigger_beacon();
                }
            }
            tb_was_low = tb_low;

            // Trackball roll: Left/Right cycles pages (DASH / CHAT / PEERS); Up/Down cycles DM target peer
            let nav_now = (
                tb_left.is_low(),
                tb_right.is_low(),
                tb_up.is_low(),
                tb_down.is_low(),
            );
            if nav_now != tb_nav_prev && last_tb_nav.elapsed().as_millis() >= 280 {
                if nav_now.1 != tb_nav_prev.1 {
                    tdeck_page = (tdeck_page + 1) % 3;
                    app.set_ui_page(tdeck_page);
                    last_tb_nav = Instant::now();
                } else if nav_now.0 != tb_nav_prev.0 {
                    tdeck_page = (tdeck_page + 2) % 3;
                    app.set_ui_page(tdeck_page);
                    last_tb_nav = Instant::now();
                } else if nav_now.2 != tb_nav_prev.2 || nav_now.3 != tb_nav_prev.3 {
                    app.cycle_target_peer();
                    last_tb_nav = Instant::now();
                }
            }
            tb_nav_prev = nav_now;

            delay.delay_millis(2);
        }
    }
}
