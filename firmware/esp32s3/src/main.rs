// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Kestrel v1 bare-metal `#![no_std]` firmware for ESP32-S3 SX1262 boards:
//! - `--features tdeck`: **LilyGO T-Deck** (`POWERON=10`, shared SPI2 `SCK=40, MISO=38, MOSI=41`,
//!   SX1262 `CS=9, RST=17, DIO1=45, BUSY=13`, ST7789V 320x240 TFT `CS=12, DC=11, BL=42`, `SD_CS=39`)
//! - `--features t3s3`: **LilyGO TLora T3-S3 V1.x** (SPI2 `SCK=5, MISO=3, MOSI=6`,
//!   SX1262 `CS=7, RST=8, DIO1=33, BUSY=34`, SSD1306 128x64 OLED I2C0 `SDA=18, SCL=17`,
//!   onboard green status LED `GPIO37`, `SD_CS=13`)
//! - `--features xiao-s3`: **Seeed Studio XIAO ESP32-S3 + Expansion Board + Wio-SX1262**
//!   (SPI2 `SCK=7, MISO=8, MOSI=9`, SX1262 `CS=41, RST=42, DIO1=39, BUSY=40, RF_SW=38`,
//!   SSD1306 128x64 OLED I2C0 `SDA=5, SCL=6`, user button `GPIO2`, active-low LED `GPIO21`)
//! - `--features t5s3-pro`: **LilyGO T5-S3 4.7" E-Paper Pro** (PCA9535 `0x20` on I2C0
//!   `SDA=39, SCL=40` enabling `LORA_EN` `IO0_0`, shared SPI2 `SCK=14, MISO=21, MOSI=13`,
//!   SX1262 `CS=46, RST=1, DIO1=10, BUSY=47`, `SD_CS=12`, `BOOT=0`)
//! - `--features station-g2`: **B&Q Consulting Station G2** (SPI2 `SCK=12, MOSI=13, MISO=14`,
//!   SX1262 `CS=11, RST=21, BUSY=47, DIO1=48` driving external 35 dBm P1dB PA + ultra-low-NF LNA
//!   via DIO2, 1.3" SH1107 128x64 OLED on I2C0 `SDA=5, SCL=6` @ `0x3C`, user button `GPIO38`)
//! - `--features heltec-paper`: **Heltec Wireless Paper v1.1** (UART0 CP2102 `TX=43, RX=44`,
//!   `Vext=45` active-LOW, SPI2 SX1262 `SCK=9, MOSI=10, MISO=11, CS=8, RST=12, BUSY=13, DIO1=14`,
//!   SPI3 `LCMEN2R13EFC1`/JD79656 250×122 E-Paper `SCK=3, MOSI=2, CS=4, DC=5, RST=6, BUSY=7`,
//!   LED `GPIO18`, PRG button `GPIO0`)
//! - `--features tdongle-s3`: **LilyGO T-Dongle-S3** (USB-A BLE 5.0 `KS-BLE-1` Piconet Dongle
//!   with 0.96" 160x80 ST7735S IPS TFT on SPI2 `SCK=5, MOSI=3, CS=4, DC=2, RST=1, BL=38 active-low`,
//!   APA102 RGB LED `DIN=40, CLK=39`, `BOOT/User=0`, KENC flash, USB-JTAG Console + Companion CLI)

#![no_std]
#![no_main]

mod ble_piconet;
mod display;
#[cfg(feature = "heltec-paper")]
mod epd213;
#[cfg(feature = "t5s3-pro")]
mod epd47;
#[cfg(any(feature = "station-g2", feature = "t3s3"))]
mod gps;

#[cfg(not(feature = "tdongle-s3"))]
use core::cell::RefCell;

use embassy_futures::join::join;
use embassy_time::{Duration, Timer};
use esp_alloc as _;
use esp_backtrace as _;
#[cfg(feature = "heltec-paper")]
use esp_hal::uart::{Config as UartConfig, Uart};
#[cfg(not(feature = "heltec-paper"))]
use esp_hal::usb::usb_serial_jtag::UsbSerialJtag;
use esp_hal::{
    clock::CpuClock,
    delay::Delay,
    gpio::{Input, InputConfig, Level, Output, OutputConfig, Pull},
    rng::{Trng, TrngSource},
    spi::{
        master::{Config as SpiConfig, Spi},
        Mode as SpiMode,
    },
    time::{Instant, Rate},
    timer::timg::TimerGroup,
    Blocking,
};
use esp_radio::ble::controller::BleConnector;
use esp_storage::FlashStorage;
use kestrel_bench_app::storage::{RawFlash, ResilientFlashStorage, SECTOR_SIZE};
#[cfg(feature = "station-g2")]
use kestrel_bench_app::BoardRfPower;
use kestrel_bench_app::{BenchApp, SerialConsole, StatusLed};
#[cfg(any(
    feature = "t3s3",
    feature = "station-g2",
    all(feature = "tdongle-s3", feature = "ble-peripheral")
))]
use kestrel_core::piconet::ROLE_FLAG_GATEWAY;
#[cfg(not(any(feature = "t3s3", feature = "station-g2")))]
use kestrel_core::piconet::ROLE_FLAG_HANDHELD;
#[cfg(not(any(
    feature = "t3s3",
    feature = "xiao-s3",
    feature = "heltec-paper",
    all(feature = "tdongle-s3", not(feature = "ble-peripheral"))
)))]
use kestrel_core::piconet::ROLE_FLAG_ROUTER;
use kestrel_core::piconet::{PiconetInfoRecord, KS_BLE_PROTO_VERSION};
use kestrel_core::routing::NodeRole;
use kestrel_core::wire::LORA_MAX_FRAME_LEN;
use kestrel_hal::{CryptoRng, MonotonicClock, RadioError, RngError, StorageError};
use kestrel_radio_sx126x::{Sx126xBus, Sx126xHardwareConfig, Sx126xVariant, TcxoVoltage};
use static_cell::StaticCell;

use crate::ble_piconet::{BleFramePkt, BleLinkEvent, BLE_EVENT_QUEUE, BLE_RX_QUEUE, BLE_TX_QUEUE};

const KENC_SLOT_A_OFFSET: u32 = 0x9000;
const KENC_SLOT_B_OFFSET: u32 = 0xB000;
const KENC_DEK_OFFSET: u32 = 0xD000;

const WIPE_INCOMPLETE_MAGIC: [u32; 2] = [0x4B53_5749, 0xA5C3_961E]; // "KSWI" + guard word

#[esp_hal::ram(unstable(rtc_fast, persistent))]
static mut WIPE_INCOMPLETE_TOKEN: [u32; 2] = [0, 0];

/// Check whether `WIPE_INCOMPLETE` is armed in RTC-fast RAM.
///
/// Sticky across resets: when armed, leaves `WIPE_INCOMPLETE_MAGIC` intact so `RESET`, watchdog,
/// crash, or console `reboot` stays in `WIPE INCOMPLETE` until an on-device 5 s recovery hold
/// succeeds and calls [`clear_wipe_incomplete_flag`].
fn is_wipe_incomplete_flag_set() -> bool {
    unsafe {
        let ptr = core::ptr::addr_of_mut!(WIPE_INCOMPLETE_TOKEN);
        let cur = core::ptr::read_volatile(ptr);
        if cur == WIPE_INCOMPLETE_MAGIC {
            true
        } else {
            core::ptr::write_volatile(ptr, [0, 0]);
            false
        }
    }
}

fn mark_wipe_incomplete_flag() {
    unsafe {
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!(WIPE_INCOMPLETE_TOKEN),
            WIPE_INCOMPLETE_MAGIC,
        );
    }
}

fn clear_wipe_incomplete_flag() {
    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!(WIPE_INCOMPLETE_TOKEN), [0, 0]);
    }
}

struct EspRawFlash<'d>(FlashStorage<'d>);

impl RawFlash for EspRawFlash<'_> {
    fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), StorageError> {
        self.0.read(offset, buf).map_err(|_| StorageError::Io)
    }

    fn erase_sector(&mut self, offset: u32) -> Result<(), StorageError> {
        #[cfg(feature = "t5s3-pro")]
        let _epd_guard = epd47::EpdFlashGuard::try_acquire().ok_or(StorageError::Io)?;
        self.0
            .erase(offset, offset.saturating_add(SECTOR_SIZE as u32))
            .map_err(|_| StorageError::Io)
    }

    fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), StorageError> {
        #[cfg(feature = "t5s3-pro")]
        let _epd_guard = epd47::EpdFlashGuard::try_acquire().ok_or(StorageError::Io)?;
        self.0.write(offset, data).map_err(|_| StorageError::Io)
    }
}

esp_bootloader_esp_idf::esp_app_desc!();

#[cfg(not(feature = "tdongle-s3"))]
struct SharedSpiSx1262Bus<'a, 'd> {
    spi: &'a RefCell<Spi<'d, Blocking>>,
    cs: Output<'d>,
    rst: Output<'d>,
    busy: Input<'d>,
    dio1: Input<'d>,
    rf_sw: Option<Output<'d>>,
    delay: Delay,
}

#[cfg(not(feature = "tdongle-s3"))]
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

    fn set_rf_switch(&mut self, tx: bool) {
        if let Some(pin) = self.rf_sw.as_mut() {
            // Wio-SX1262 RF switch (GPIO38): HIGH enables RX path, LOW for TX path.
            if tx {
                pin.set_low();
            } else {
                pin.set_high();
            }
        }
    }
}

#[cfg(feature = "tdongle-s3")]
struct NullSx126xBus {
    delay: Delay,
}

#[cfg(feature = "tdongle-s3")]
impl Sx126xBus for NullSx126xBus {
    fn spi_transfer_in_place(&mut self, _buf: &mut [u8]) -> Result<(), RadioError> {
        Err(RadioError::HardwareFault)
    }

    fn set_reset_low(&mut self, _low: bool) -> Result<(), RadioError> {
        Ok(())
    }

    fn is_busy(&mut self) -> Result<bool, RadioError> {
        Ok(false)
    }

    fn is_dio1_high(&mut self) -> Result<bool, RadioError> {
        Ok(false)
    }

    fn delay_ms(&mut self, ms: u32) {
        self.delay.delay_millis(ms);
    }
}

#[cfg(not(feature = "heltec-paper"))]
struct UsbJtagConsole<'d> {
    usb: UsbSerialJtag<'d, Blocking>,
}

#[cfg(not(feature = "heltec-paper"))]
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
                        if spins > 120_000 {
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

#[cfg(feature = "heltec-paper")]
struct UartTxRing<const N: usize> {
    buf: [u8; N],
    head: usize,
    len: usize,
}

#[cfg(feature = "heltec-paper")]
impl<const N: usize> UartTxRing<N> {
    const fn new() -> Self {
        Self {
            buf: [0u8; N],
            head: 0,
            len: 0,
        }
    }

    fn push_bytes(&mut self, data: &[u8]) {
        for &b in data {
            if self.len == N {
                // Drop oldest byte rather than ever stalling the 2 ms radio loop.
                self.head = (self.head + 1) % N;
                self.len -= 1;
            }
            let tail = (self.head + self.len) % N;
            if let Some(dst) = self.buf.get_mut(tail) {
                *dst = b;
                self.len += 1;
            }
        }
    }

    fn pop_chunk(&mut self, out: &mut [u8]) -> usize {
        let mut n = 0usize;
        while n < out.len() && self.len > 0 {
            if let (Some(&b), Some(dst)) = (self.buf.get(self.head), out.get_mut(n)) {
                *dst = b;
                self.head = (self.head + 1) % N;
                self.len -= 1;
                n += 1;
            } else {
                break;
            }
        }
        n
    }
}

#[cfg(feature = "heltec-paper")]
static UART0_TX_RING: embassy_sync::blocking_mutex::Mutex<
    embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex,
    RefCell<UartTxRing<4096>>,
> = embassy_sync::blocking_mutex::Mutex::new(RefCell::new(UartTxRing::new()));

#[cfg(feature = "heltec-paper")]
static UART0_TX_SIG: embassy_sync::signal::Signal<
    embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex,
    (),
> = embassy_sync::signal::Signal::new();

#[cfg(feature = "heltec-paper")]
static UART0_RX_CH: embassy_sync::channel::Channel<
    embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex,
    u8,
    512,
> = embassy_sync::channel::Channel::new();

#[cfg(feature = "heltec-paper")]
struct Uart0Console;

#[cfg(feature = "heltec-paper")]
impl SerialConsole for Uart0Console {
    fn write_str(&mut self, s: &str) {
        if s.is_empty() {
            return;
        }
        UART0_TX_RING.lock(|ring| ring.borrow_mut().push_bytes(s.as_bytes()));
        UART0_TX_SIG.signal(());
    }

    fn try_read_byte(&mut self) -> Option<u8> {
        UART0_RX_CH.try_receive().ok()
    }
}

struct EspHwRng {
    rng: Trng,
}

impl CryptoRng for EspHwRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.rng.read(dest);
        Ok(())
    }
}

#[cfg(any(feature = "t3s3", feature = "heltec-paper"))]
struct GpioLed<'d> {
    pin: Output<'d>,
}

#[cfg(any(feature = "t3s3", feature = "heltec-paper"))]
impl StatusLed for GpioLed<'_> {
    fn set(&mut self, on: bool) {
        if on {
            self.pin.set_high();
        } else {
            self.pin.set_low();
        }
    }
}

#[cfg(feature = "xiao-s3")]
struct ActiveLowLed<'d> {
    pin: Output<'d>,
}

#[cfg(feature = "xiao-s3")]
impl StatusLed for ActiveLowLed<'_> {
    fn set(&mut self, on: bool) {
        if on {
            self.pin.set_low();
        } else {
            self.pin.set_high();
        }
    }
}

#[cfg(feature = "tdongle-s3")]
struct Apa102Led<'d> {
    din: Output<'d>,
    clk: Output<'d>,
}

#[cfg(feature = "tdongle-s3")]
impl<'d> Apa102Led<'d> {
    fn write_byte(&mut self, b: u8) {
        for bit in (0..8).rev() {
            if ((b >> bit) & 1) != 0 {
                self.din.set_high();
            } else {
                self.din.set_low();
            }
            self.clk.set_high();
            self.clk.set_low();
        }
    }

    fn set_rgb(&mut self, r: u8, g: u8, b: u8, brightness: u8) {
        // APA102 frame: 4x 0x00 start, [0xE0|brightness(0..31), B, G, R], 4x 0xFF end.
        for _ in 0..4 {
            self.write_byte(0x00);
        }
        self.write_byte(0xE0 | (brightness & 0x1F));
        self.write_byte(b);
        self.write_byte(g);
        self.write_byte(r);
        for _ in 0..4 {
            self.write_byte(0xFF);
        }
    }

    /// Convert hue (`0..360`), saturation (`0..=255`), value (`0..=255`) to `(r, g, b)`.
    fn hsv_to_rgb(hue_deg: u16, sat: u8, val: u8) -> (u8, u8, u8) {
        let h = hue_deg % 360;
        let region = (h / 60) as u8;
        let rem = ((h % 60) as u32 * 255) / 60;
        let v = u32::from(val);
        let s = u32::from(sat);
        let p = (v * (255 - s)) / 255;
        let q = (v * (255 - (s * rem) / 255)) / 255;
        let t = (v * (255 - (s * (255 - rem)) / 255)) / 255;
        match region {
            0 => (v as u8, t as u8, p as u8),
            1 => (q as u8, v as u8, p as u8),
            2 => (p as u8, v as u8, t as u8),
            3 => (p as u8, q as u8, v as u8),
            4 => (t as u8, p as u8, v as u8),
            _ => (v as u8, p as u8, q as u8),
        }
    }
}

#[cfg(not(any(feature = "t3s3", feature = "xiao-s3", feature = "heltec-paper")))]
struct NoopLed;

#[cfg(not(any(feature = "t3s3", feature = "xiao-s3", feature = "heltec-paper")))]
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

static EXECUTOR: StaticCell<esp_rtos::embassy::Executor> = StaticCell::new();

#[cfg(feature = "t3s3")]
struct BoardPeripherals {
    usb_device: esp_hal::peripherals::USB_DEVICE<'static>,
    bt: esp_hal::peripherals::BT<'static>,
    flash: esp_hal::peripherals::FLASH<'static>,
    spi2: esp_hal::peripherals::SPI2<'static>,
    i2c0: esp_hal::peripherals::I2C0<'static>,
    uart1: esp_hal::peripherals::UART1<'static>,
    gpio0: esp_hal::peripherals::GPIO0<'static>,
    gpio3: esp_hal::peripherals::GPIO3<'static>,
    gpio5: esp_hal::peripherals::GPIO5<'static>,
    gpio6: esp_hal::peripherals::GPIO6<'static>,
    gpio7: esp_hal::peripherals::GPIO7<'static>,
    gpio8: esp_hal::peripherals::GPIO8<'static>,
    gpio10: esp_hal::peripherals::GPIO10<'static>,
    gpio13: esp_hal::peripherals::GPIO13<'static>,
    gpio17: esp_hal::peripherals::GPIO17<'static>,
    gpio18: esp_hal::peripherals::GPIO18<'static>,
    gpio21: esp_hal::peripherals::GPIO21<'static>,
    gpio33: esp_hal::peripherals::GPIO33<'static>,
    gpio34: esp_hal::peripherals::GPIO34<'static>,
    gpio37: esp_hal::peripherals::GPIO37<'static>,
}

#[cfg(feature = "xiao-s3")]
struct BoardPeripherals {
    usb_device: esp_hal::peripherals::USB_DEVICE<'static>,
    bt: esp_hal::peripherals::BT<'static>,
    flash: esp_hal::peripherals::FLASH<'static>,
    spi2: esp_hal::peripherals::SPI2<'static>,
    i2c0: esp_hal::peripherals::I2C0<'static>,
    gpio2: esp_hal::peripherals::GPIO2<'static>,
    gpio5: esp_hal::peripherals::GPIO5<'static>,
    gpio6: esp_hal::peripherals::GPIO6<'static>,
    gpio7: esp_hal::peripherals::GPIO7<'static>,
    gpio8: esp_hal::peripherals::GPIO8<'static>,
    gpio9: esp_hal::peripherals::GPIO9<'static>,
    gpio21: esp_hal::peripherals::GPIO21<'static>,
    gpio38: esp_hal::peripherals::GPIO38<'static>,
    gpio39: esp_hal::peripherals::GPIO39<'static>,
    gpio40: esp_hal::peripherals::GPIO40<'static>,
    gpio41: esp_hal::peripherals::GPIO41<'static>,
    gpio42: esp_hal::peripherals::GPIO42<'static>,
}

#[cfg(feature = "t5s3-pro")]
struct BoardPeripherals {
    cpu_ctrl: esp_hal::peripherals::CPU_CTRL<'static>,
    usb_device: esp_hal::peripherals::USB_DEVICE<'static>,
    bt: esp_hal::peripherals::BT<'static>,
    flash: esp_hal::peripherals::FLASH<'static>,
    spi2: esp_hal::peripherals::SPI2<'static>,
    i2c0: esp_hal::peripherals::I2C0<'static>,
    lcd_cam: esp_hal::peripherals::LCD_CAM<'static>,
    dma_ch0: esp_hal::peripherals::DMA_CH0<'static>,
    gpio0: esp_hal::peripherals::GPIO0<'static>,
    gpio1: esp_hal::peripherals::GPIO1<'static>,
    gpio4: esp_hal::peripherals::GPIO4<'static>,
    gpio5: esp_hal::peripherals::GPIO5<'static>,
    gpio6: esp_hal::peripherals::GPIO6<'static>,
    gpio7: esp_hal::peripherals::GPIO7<'static>,
    gpio8: esp_hal::peripherals::GPIO8<'static>,
    gpio10: esp_hal::peripherals::GPIO10<'static>,
    gpio11: esp_hal::peripherals::GPIO11<'static>,
    gpio12: esp_hal::peripherals::GPIO12<'static>,
    gpio13: esp_hal::peripherals::GPIO13<'static>,
    gpio14: esp_hal::peripherals::GPIO14<'static>,
    gpio15: esp_hal::peripherals::GPIO15<'static>,
    gpio16: esp_hal::peripherals::GPIO16<'static>,
    gpio17: esp_hal::peripherals::GPIO17<'static>,
    gpio18: esp_hal::peripherals::GPIO18<'static>,
    gpio21: esp_hal::peripherals::GPIO21<'static>,
    gpio39: esp_hal::peripherals::GPIO39<'static>,
    gpio40: esp_hal::peripherals::GPIO40<'static>,
    gpio41: esp_hal::peripherals::GPIO41<'static>,
    gpio42: esp_hal::peripherals::GPIO42<'static>,
    gpio45: esp_hal::peripherals::GPIO45<'static>,
    gpio46: esp_hal::peripherals::GPIO46<'static>,
    gpio47: esp_hal::peripherals::GPIO47<'static>,
    gpio48: esp_hal::peripherals::GPIO48<'static>,
}

#[cfg(feature = "station-g2")]
struct BoardPeripherals {
    usb_device: esp_hal::peripherals::USB_DEVICE<'static>,
    bt: esp_hal::peripherals::BT<'static>,
    flash: esp_hal::peripherals::FLASH<'static>,
    spi2: esp_hal::peripherals::SPI2<'static>,
    i2c0: esp_hal::peripherals::I2C0<'static>,
    uart1: esp_hal::peripherals::UART1<'static>,
    gpio5: esp_hal::peripherals::GPIO5<'static>,
    gpio6: esp_hal::peripherals::GPIO6<'static>,
    gpio7: esp_hal::peripherals::GPIO7<'static>,
    gpio11: esp_hal::peripherals::GPIO11<'static>,
    gpio12: esp_hal::peripherals::GPIO12<'static>,
    gpio13: esp_hal::peripherals::GPIO13<'static>,
    gpio14: esp_hal::peripherals::GPIO14<'static>,
    gpio15: esp_hal::peripherals::GPIO15<'static>,
    gpio21: esp_hal::peripherals::GPIO21<'static>,
    gpio38: esp_hal::peripherals::GPIO38<'static>,
    gpio47: esp_hal::peripherals::GPIO47<'static>,
    gpio48: esp_hal::peripherals::GPIO48<'static>,
}

#[cfg(feature = "heltec-paper")]
struct BoardPeripherals {
    uart0: esp_hal::peripherals::UART0<'static>,
    bt: esp_hal::peripherals::BT<'static>,
    flash: esp_hal::peripherals::FLASH<'static>,
    spi2: esp_hal::peripherals::SPI2<'static>,
    spi3: esp_hal::peripherals::SPI3<'static>,
    gpio0: esp_hal::peripherals::GPIO0<'static>,
    gpio2: esp_hal::peripherals::GPIO2<'static>,
    gpio3: esp_hal::peripherals::GPIO3<'static>,
    gpio4: esp_hal::peripherals::GPIO4<'static>,
    gpio5: esp_hal::peripherals::GPIO5<'static>,
    gpio6: esp_hal::peripherals::GPIO6<'static>,
    gpio7: esp_hal::peripherals::GPIO7<'static>,
    gpio8: esp_hal::peripherals::GPIO8<'static>,
    gpio9: esp_hal::peripherals::GPIO9<'static>,
    gpio10: esp_hal::peripherals::GPIO10<'static>,
    gpio11: esp_hal::peripherals::GPIO11<'static>,
    gpio12: esp_hal::peripherals::GPIO12<'static>,
    gpio13: esp_hal::peripherals::GPIO13<'static>,
    gpio14: esp_hal::peripherals::GPIO14<'static>,
    gpio18: esp_hal::peripherals::GPIO18<'static>,
    gpio43: esp_hal::peripherals::GPIO43<'static>,
    gpio44: esp_hal::peripherals::GPIO44<'static>,
    gpio45: esp_hal::peripherals::GPIO45<'static>,
}

#[cfg(feature = "tdongle-s3")]
struct BoardPeripherals {
    usb_device: esp_hal::peripherals::USB_DEVICE<'static>,
    bt: esp_hal::peripherals::BT<'static>,
    flash: esp_hal::peripherals::FLASH<'static>,
    spi2: esp_hal::peripherals::SPI2<'static>,
    gpio0: esp_hal::peripherals::GPIO0<'static>,
    gpio1: esp_hal::peripherals::GPIO1<'static>,
    gpio2: esp_hal::peripherals::GPIO2<'static>,
    gpio3: esp_hal::peripherals::GPIO3<'static>,
    gpio4: esp_hal::peripherals::GPIO4<'static>,
    gpio5: esp_hal::peripherals::GPIO5<'static>,
    gpio38: esp_hal::peripherals::GPIO38<'static>,
    gpio39: esp_hal::peripherals::GPIO39<'static>,
    gpio40: esp_hal::peripherals::GPIO40<'static>,
}

#[cfg(all(
    feature = "tdeck",
    not(any(
        feature = "t3s3",
        feature = "xiao-s3",
        feature = "t5s3-pro",
        feature = "station-g2",
        feature = "heltec-paper",
        feature = "tdongle-s3"
    ))
))]
struct BoardPeripherals {
    usb_device: esp_hal::peripherals::USB_DEVICE<'static>,
    bt: esp_hal::peripherals::BT<'static>,
    flash: esp_hal::peripherals::FLASH<'static>,
    spi2: esp_hal::peripherals::SPI2<'static>,
    i2c0: esp_hal::peripherals::I2C0<'static>,
    gpio0: esp_hal::peripherals::GPIO0<'static>,
    gpio1: esp_hal::peripherals::GPIO1<'static>,
    gpio2: esp_hal::peripherals::GPIO2<'static>,
    gpio3: esp_hal::peripherals::GPIO3<'static>,
    gpio8: esp_hal::peripherals::GPIO8<'static>,
    gpio9: esp_hal::peripherals::GPIO9<'static>,
    gpio10: esp_hal::peripherals::GPIO10<'static>,
    gpio11: esp_hal::peripherals::GPIO11<'static>,
    gpio12: esp_hal::peripherals::GPIO12<'static>,
    gpio13: esp_hal::peripherals::GPIO13<'static>,
    gpio15: esp_hal::peripherals::GPIO15<'static>,
    gpio16: esp_hal::peripherals::GPIO16<'static>,
    gpio17: esp_hal::peripherals::GPIO17<'static>,
    gpio18: esp_hal::peripherals::GPIO18<'static>,
    gpio38: esp_hal::peripherals::GPIO38<'static>,
    gpio39: esp_hal::peripherals::GPIO39<'static>,
    gpio40: esp_hal::peripherals::GPIO40<'static>,
    gpio41: esp_hal::peripherals::GPIO41<'static>,
    gpio42: esp_hal::peripherals::GPIO42<'static>,
    gpio45: esp_hal::peripherals::GPIO45<'static>,
}

const STACK_PAINT_WORD: u32 = 0xA5A5_A5A5;

/// Compute the lowest safe 4-byte-aligned CPU0 stack paint address strictly past BOTH
/// `_stack_end_cpu0` and esp-hal's `__stack_chk_guard` symbol (`M1-PAINT-GUARD`, zero magic offset).
#[inline]
fn cpu0_stack_paint_low() -> usize {
    extern "C" {
        static _stack_end_cpu0: u32;
        static __stack_chk_guard: u32;
    }
    let stack_end = core::ptr::addr_of!(_stack_end_cpu0) as usize;
    let past_guard = (core::ptr::addr_of!(__stack_chk_guard) as usize).saturating_add(4);
    (stack_end.max(past_guard) + 3) & !3
}

/// Paint unused CPU0 stack RAM (`max(_stack_end_cpu0, &__stack_chk_guard + 4) .. sp - 512`) with
/// `0xA5A5A5A5` at early boot so `read_stack_hwm()` reports measured stack high-water mark (`M1`).
#[inline(never)]
fn paint_cpu0_stack() {
    let anchor: u32 = 0;
    let sp = (&anchor as *const u32) as usize;
    let low = cpu0_stack_paint_low();
    let high = sp.saturating_sub(512) & !3;
    if high <= low {
        return;
    }
    let mut p = low as *mut u32;
    while (p as usize) < high {
        unsafe {
            core::ptr::write_volatile(p, STACK_PAINT_WORD);
            p = p.add(1);
        }
    }
}

/// Return `(stack_avail_bytes, stack_used_hwm_bytes)` from the painted CPU0 stack region (`M1`).
#[inline(never)]
fn read_stack_hwm() -> (usize, usize) {
    extern "C" {
        static _stack_start_cpu0: u32;
    }
    let low = cpu0_stack_paint_low();
    let high = (core::ptr::addr_of!(_stack_start_cpu0) as usize) & !3;
    if high <= low {
        return (0, 0);
    }
    let avail = high - low;
    let mut p = low as *const u32;
    while (p as usize) < high {
        let w = unsafe { core::ptr::read_volatile(p) };
        if w != STACK_PAINT_WORD {
            break;
        }
        p = unsafe { p.add(1) };
    }
    let untouched = (p as usize).saturating_sub(low);
    (avail, avail.saturating_sub(untouched))
}

#[embassy_executor::task]
async fn diag_hwm_task() {
    Timer::after(Duration::from_secs(5)).await;
    loop {
        let (avail, used) = read_stack_hwm();
        let pct = used.saturating_mul(100) / avail.max(1);
        let t0 = Instant::now();
        let hs = esp_alloc::HEAP.stats();
        let stats_us = t0.elapsed().as_micros();
        let free = hs.size.saturating_sub(hs.current_usage);
        #[cfg(feature = "heltec-paper")]
        {
            use core::fmt::Write as _;
            // 256 B comfortably fits both formatted telemetry lines + trailing CRLF without truncation.
            let mut line = heapless::String::<256>::new();
            let _ = writeln!(
                line,
                "[KESTREL STACK_HWM] avail={} used={} pct={}\r\n[KESTREL HEAP_STATS] size={} used={} free={} max_used={} total_alloc={} total_freed={} stats_us={}",
                avail,
                used,
                pct,
                hs.size,
                hs.current_usage,
                free,
                hs.max_usage,
                hs.total_allocated,
                hs.total_freed,
                stats_us
            );
            UART0_TX_RING.lock(|ring| ring.borrow_mut().push_bytes(line.as_bytes()));
            UART0_TX_SIG.signal(());
        }
        #[cfg(not(feature = "heltec-paper"))]
        {
            esp_println::println!(
                "[KESTREL STACK_HWM] avail={} used={} pct={}",
                avail,
                used,
                pct
            );
            esp_println::println!(
                "[KESTREL HEAP_STATS] size={} used={} free={} max_used={} total_alloc={} total_freed={} stats_us={}",
                hs.size,
                hs.current_usage,
                free,
                hs.max_usage,
                hs.total_allocated,
                hs.total_freed,
                stats_us
            );
        }
        Timer::after(Duration::from_secs(60)).await;
    }
}

#[esp_hal::main]
fn main() -> ! {
    paint_cpu0_stack();
    let peripherals = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));
    // Security (KST-04): enable SAR ADC hardware TRNG entropy source BEFORE any key/DEK generation.
    // `_trng_source` remains alive for the entire `'static` lifetime of `main() -> !`.
    let _trng_source = TrngSource::new(peripherals.RNG, peripherals.ADC1);
    // Bench `[KESTREL HEAP_STATS]` peaks at `max_used = 35,724..35,872 B` across ESP32-S3 targets
    // (and `t5s3-pro` e-paper framebuffers live in static `.bss`, not heap). A 56 KiB heap leaves
    // ~37.4% free headroom (>= 25% RFC-0001 M2 bar) while reclaiming 8 KiB of internal DRAM so
    // `t5s3-pro` (prod + bench-dev) stays comfortably above the 80 KiB stack-region floor with Open/SOS.
    esp_alloc::heap_allocator!(size: 56 * 1024);

    let timg0 = TimerGroup::new(peripherals.TIMG0);
    esp_rtos::start(timg0.timer0, peripherals.FROM_CPU_INTR0);

    #[cfg(feature = "t3s3")]
    let hw = BoardPeripherals {
        usb_device: peripherals.USB_DEVICE,
        bt: peripherals.BT,
        flash: peripherals.FLASH,
        spi2: peripherals.SPI2,
        i2c0: peripherals.I2C0,
        uart1: peripherals.UART1,
        gpio0: peripherals.GPIO0,
        gpio3: peripherals.GPIO3,
        gpio5: peripherals.GPIO5,
        gpio6: peripherals.GPIO6,
        gpio7: peripherals.GPIO7,
        gpio8: peripherals.GPIO8,
        gpio10: peripherals.GPIO10,
        gpio13: peripherals.GPIO13,
        gpio17: peripherals.GPIO17,
        gpio18: peripherals.GPIO18,
        gpio21: peripherals.GPIO21,
        gpio33: peripherals.GPIO33,
        gpio34: peripherals.GPIO34,
        gpio37: peripherals.GPIO37,
    };

    #[cfg(feature = "xiao-s3")]
    let hw = BoardPeripherals {
        usb_device: peripherals.USB_DEVICE,
        bt: peripherals.BT,
        flash: peripherals.FLASH,
        spi2: peripherals.SPI2,
        i2c0: peripherals.I2C0,
        gpio2: peripherals.GPIO2,
        gpio5: peripherals.GPIO5,
        gpio6: peripherals.GPIO6,
        gpio7: peripherals.GPIO7,
        gpio8: peripherals.GPIO8,
        gpio9: peripherals.GPIO9,
        gpio21: peripherals.GPIO21,
        gpio38: peripherals.GPIO38,
        gpio39: peripherals.GPIO39,
        gpio40: peripherals.GPIO40,
        gpio41: peripherals.GPIO41,
        gpio42: peripherals.GPIO42,
    };

    #[cfg(feature = "t5s3-pro")]
    let hw = BoardPeripherals {
        cpu_ctrl: peripherals.CPU_CTRL,
        usb_device: peripherals.USB_DEVICE,
        bt: peripherals.BT,
        flash: peripherals.FLASH,
        spi2: peripherals.SPI2,
        i2c0: peripherals.I2C0,
        lcd_cam: peripherals.LCD_CAM,
        dma_ch0: peripherals.DMA_CH0,
        gpio0: peripherals.GPIO0,
        gpio1: peripherals.GPIO1,
        gpio4: peripherals.GPIO4,
        gpio5: peripherals.GPIO5,
        gpio6: peripherals.GPIO6,
        gpio7: peripherals.GPIO7,
        gpio8: peripherals.GPIO8,
        gpio10: peripherals.GPIO10,
        gpio11: peripherals.GPIO11,
        gpio12: peripherals.GPIO12,
        gpio13: peripherals.GPIO13,
        gpio14: peripherals.GPIO14,
        gpio15: peripherals.GPIO15,
        gpio16: peripherals.GPIO16,
        gpio17: peripherals.GPIO17,
        gpio18: peripherals.GPIO18,
        gpio21: peripherals.GPIO21,
        gpio39: peripherals.GPIO39,
        gpio40: peripherals.GPIO40,
        gpio41: peripherals.GPIO41,
        gpio42: peripherals.GPIO42,
        gpio45: peripherals.GPIO45,
        gpio46: peripherals.GPIO46,
        gpio47: peripherals.GPIO47,
        gpio48: peripherals.GPIO48,
    };

    #[cfg(feature = "station-g2")]
    let hw = BoardPeripherals {
        usb_device: peripherals.USB_DEVICE,
        bt: peripherals.BT,
        flash: peripherals.FLASH,
        spi2: peripherals.SPI2,
        i2c0: peripherals.I2C0,
        uart1: peripherals.UART1,
        gpio5: peripherals.GPIO5,
        gpio6: peripherals.GPIO6,
        gpio7: peripherals.GPIO7,
        gpio11: peripherals.GPIO11,
        gpio12: peripherals.GPIO12,
        gpio13: peripherals.GPIO13,
        gpio14: peripherals.GPIO14,
        gpio15: peripherals.GPIO15,
        gpio21: peripherals.GPIO21,
        gpio38: peripherals.GPIO38,
        gpio47: peripherals.GPIO47,
        gpio48: peripherals.GPIO48,
    };

    #[cfg(feature = "heltec-paper")]
    let hw = BoardPeripherals {
        uart0: peripherals.UART0,
        bt: peripherals.BT,
        flash: peripherals.FLASH,
        spi2: peripherals.SPI2,
        spi3: peripherals.SPI3,
        gpio0: peripherals.GPIO0,
        gpio2: peripherals.GPIO2,
        gpio3: peripherals.GPIO3,
        gpio4: peripherals.GPIO4,
        gpio5: peripherals.GPIO5,
        gpio6: peripherals.GPIO6,
        gpio7: peripherals.GPIO7,
        gpio8: peripherals.GPIO8,
        gpio9: peripherals.GPIO9,
        gpio10: peripherals.GPIO10,
        gpio11: peripherals.GPIO11,
        gpio12: peripherals.GPIO12,
        gpio13: peripherals.GPIO13,
        gpio14: peripherals.GPIO14,
        gpio18: peripherals.GPIO18,
        gpio43: peripherals.GPIO43,
        gpio44: peripherals.GPIO44,
        gpio45: peripherals.GPIO45,
    };

    #[cfg(feature = "tdongle-s3")]
    let hw = BoardPeripherals {
        usb_device: peripherals.USB_DEVICE,
        bt: peripherals.BT,
        flash: peripherals.FLASH,
        spi2: peripherals.SPI2,
        gpio0: peripherals.GPIO0,
        gpio1: peripherals.GPIO1,
        gpio2: peripherals.GPIO2,
        gpio3: peripherals.GPIO3,
        gpio4: peripherals.GPIO4,
        gpio5: peripherals.GPIO5,
        gpio38: peripherals.GPIO38,
        gpio39: peripherals.GPIO39,
        gpio40: peripherals.GPIO40,
    };

    #[cfg(all(
        feature = "tdeck",
        not(any(
            feature = "t3s3",
            feature = "xiao-s3",
            feature = "t5s3-pro",
            feature = "station-g2",
            feature = "heltec-paper",
            feature = "tdongle-s3"
        ))
    ))]
    let hw = BoardPeripherals {
        usb_device: peripherals.USB_DEVICE,
        bt: peripherals.BT,
        flash: peripherals.FLASH,
        spi2: peripherals.SPI2,
        i2c0: peripherals.I2C0,
        gpio0: peripherals.GPIO0,
        gpio1: peripherals.GPIO1,
        gpio2: peripherals.GPIO2,
        gpio3: peripherals.GPIO3,
        gpio8: peripherals.GPIO8,
        gpio9: peripherals.GPIO9,
        gpio10: peripherals.GPIO10,
        gpio11: peripherals.GPIO11,
        gpio12: peripherals.GPIO12,
        gpio13: peripherals.GPIO13,
        gpio15: peripherals.GPIO15,
        gpio16: peripherals.GPIO16,
        gpio17: peripherals.GPIO17,
        gpio18: peripherals.GPIO18,
        gpio38: peripherals.GPIO38,
        gpio39: peripherals.GPIO39,
        gpio40: peripherals.GPIO40,
        gpio41: peripherals.GPIO41,
        gpio42: peripherals.GPIO42,
        gpio45: peripherals.GPIO45,
    };

    let executor = EXECUTOR.init(esp_rtos::embassy::Executor::new());
    executor.run(|spawner| {
        #[allow(clippy::expect_used)] // Boot-time main task spawn: fail-fast.
        let main_tok = kestrel_main(hw).expect("spawn kestrel_main");
        spawner.spawn(main_tok);
        if let Ok(tok) = diag_hwm_task() {
            spawner.spawn(tok);
        }
    })
}

#[cfg(feature = "t3s3")]
mod gnss_irq {
    use core::cell::RefCell;
    use embassy_sync::blocking_mutex::CriticalSectionMutex;
    use esp_hal::uart::{
        ClockSource, Config as UartConfig, RxConfig, RxError, Uart, UartInterrupt,
    };
    use kestrel_bench_app::ubx::{RxRingStats, UbxRxRing};

    /// Static 2,048-byte IRQ RX ring buffer (>1.35x worst-case 4-constellation outdoor epoch burst).
    const GNSS_RX_RING_CAP: usize = 2048;

    static UART1: CriticalSectionMutex<RefCell<Option<Uart<'static, esp_hal::Blocking>>>> =
        CriticalSectionMutex::new(RefCell::new(None));
    static CURRENT_BAUD: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    static RX_RING: CriticalSectionMutex<RefCell<UbxRxRing<GNSS_RX_RING_CAP>>> =
        CriticalSectionMutex::new(RefCell::new(UbxRxRing::new()));

    pub fn rx_config(baud: u32) -> UartConfig {
        UartConfig::default()
            .with_clock_source(ClockSource::Xtal)
            .with_baudrate(baud)
            .with_rx(
                RxConfig::default()
                    .with_fifo_full_threshold(64)
                    .with_timeout(4),
            )
    }

    pub fn install(mut uart: Uart<'static, esp_hal::Blocking>, initial_baud: u32) {
        CURRENT_BAUD.store(initial_baud, core::sync::atomic::Ordering::Relaxed);
        uart.set_interrupt_handler(gnss_uart1_isr);
        UART1.lock(|slot| {
            uart.listen(UartInterrupt::RxFifoFull | UartInterrupt::RxTimeout);
            *slot.borrow_mut() = Some(uart);
        });
    }

    pub fn set_baud_if_changed(baud: u32) -> bool {
        if CURRENT_BAUD.load(core::sync::atomic::Ordering::Relaxed) == baud {
            return false;
        }
        UART1.lock(|u_slot| {
            RX_RING.lock(|r_slot| {
                if let Some(uart) = u_slot.borrow_mut().as_mut() {
                    let mut junk = [0u8; 64];
                    for _ in 0..3 {
                        if !uart.read_ready() {
                            break;
                        }
                        if uart.read_buffered(&mut junk).is_err() {
                            break;
                        }
                    }
                    let _ = uart.apply_config(&rx_config(baud));
                    let pending = uart.interrupts();
                    uart.clear_interrupts(pending);
                    uart.listen(UartInterrupt::RxFifoFull | UartInterrupt::RxTimeout);
                    r_slot.borrow_mut().clear_data();
                    CURRENT_BAUD.store(baud, core::sync::atomic::Ordering::Relaxed);
                }
            });
        });
        true
    }

    pub fn write_frame(bytes: &[u8]) -> usize {
        UART1.lock(|u_slot| {
            if let Some(uart) = u_slot.borrow_mut().as_mut() {
                uart.write(bytes).unwrap_or(0)
            } else {
                0
            }
        })
    }

    pub fn drain_into(out: &mut [u8]) -> (usize, RxRingStats) {
        RX_RING.lock(|r_slot| {
            let mut ring = r_slot.borrow_mut();
            let n = ring.pop_slice(out);
            (n, ring.stats())
        })
    }

    #[esp_hal::handler]
    fn gnss_uart1_isr() {
        UART1.lock(|u_slot| {
            let mut u_ref = u_slot.borrow_mut();
            let Some(uart) = u_ref.as_mut() else {
                return;
            };
            let mut tmp = [0u8; 64];
            RX_RING.lock(|r_slot| {
                let mut ring = r_slot.borrow_mut();
                for _ in 0..4 {
                    if !uart.read_ready() {
                        if let Err(err) = uart.check_for_rx_errors() {
                            ring.record_hw_error(matches!(err, RxError::FifoOverflowed));
                        }
                        break;
                    }
                    match uart.read_buffered(&mut tmp) {
                        Ok(0) => break,
                        Ok(n) => {
                            if let Some(slice) = tmp.get(..n) {
                                let _ = ring.push_slice(slice);
                            }
                        }
                        Err(err) => {
                            ring.record_hw_error(matches!(err, RxError::FifoOverflowed));
                        }
                    }
                }
            });
            let pending = uart.interrupts();
            uart.clear_interrupts(pending);
        });
    }
}

#[cfg(feature = "t3s3")]
fn log_gnss_lock(app: &mut impl FnMut(&str), baud: u32) {
    let mut line = heapless::String::<96>::new();
    let _ = core::fmt::write(
        &mut line,
        format_args!("[KESTREL GNSS] UBX locked on UART1 (GPIO21/10 @ {baud} bps, RAM-only)"),
    );
    app(line.as_str());
}

#[embassy_executor::task]
async fn kestrel_main(hw: BoardPeripherals) {
    let delay = Delay::new();
    let clock = EspClock {
        start: Instant::now(),
    };
    #[allow(clippy::expect_used)] // Boot-time hardware TRNG init: fail-fast if RNG unavailable.
    let rng = EspHwRng {
        rng: Trng::try_new().expect("hardware TRNG"),
    };
    #[cfg(not(feature = "heltec-paper"))]
    let mut console = UsbJtagConsole {
        usb: UsbSerialJtag::new(hw.usb_device),
    };
    #[cfg(feature = "heltec-paper")]
    #[allow(clippy::expect_used)] // Boot-time UART0 hardware init: fail-fast.
    let (mut uart0_rx, mut uart0_tx) =
        Uart::new(hw.uart0, UartConfig::default().with_baudrate(115_200))
            .expect("UART0 init")
            .with_tx(hw.gpio43)
            .with_rx(hw.gpio44)
            .into_async()
            .split();
    #[cfg(feature = "heltec-paper")]
    let mut console = Uart0Console;

    delay.delay_millis(250);

    let hw_cfg = Sx126xHardwareConfig {
        variant: Sx126xVariant::Sx1262,
        tcxo_voltage: Some(TcxoVoltage::V1_8),
        tcxo_delay_ms: 5,
        use_dcdc: true,
        dio2_rf_switch: true,
        cad_before_tx: true,
        tx_timeout_ms: 8_000,
    };
    let boot_wipe_incomplete = is_wipe_incomplete_flag_set();

    #[cfg(feature = "t3s3")]
    {
        use esp_hal::i2c::master::{Config as I2cConfig, I2c};
        use esp_hal::uart::Uart;
        use kestrel_bench_app::ubx::{
            build_ram_valset_car_mode, build_ram_valset_uart1_baud, AutobaudAction, AutobaudCmd,
            UbxAutobaudWatchdog, UbxEvent, UbxParser, HEADING_UNKNOWN, M9N_CAR_MEAS_RATE_MS,
            M9N_MAX_MEAS_RATE_MS, M9N_UART1_DEFAULT_BAUD, M9N_UART1_ROADMAP_BAUD,
        };
        use kestrel_bench_app::GnssHealth;
        console.write_str(
            "\r\n[KESTREL] Starting LilyGO T3-S3 V1.x (ESP32-S3 Xtensa + OLED + GNSS)...\r\n",
        );
        let _sd_cs = Output::new(hw.gpio13, Level::High, OutputConfig::default());
        let boot_btn = Input::new(hw.gpio0, InputConfig::default().with_pull(Pull::Up));
        let led = GpioLed {
            pin: Output::new(hw.gpio37, Level::Low, OutputConfig::default()),
        };

        // Optional external u-blox NEO-M9N GNSS receiver on UART1 (RX=GPIO21, TX=GPIO10).
        // Interrupt-driven 2,048 B RX ring buffer + RAM-only autobaud (115200 -> 38400 fallback).
        #[allow(clippy::expect_used)] // Boot-time UART1 GNSS hardware init: fail-fast.
        let gps_uart = Uart::new(hw.uart1, gnss_irq::rx_config(M9N_UART1_ROADMAP_BAUD))
            .expect("UART1 GNSS init")
            .with_rx(hw.gpio21)
            .with_tx(hw.gpio10);
        gnss_irq::install(gps_uart, M9N_UART1_ROADMAP_BAUD);

        #[allow(clippy::expect_used)] // Boot-time I2C0 hardware init: fail-fast.
        let i2c = I2c::new(
            hw.i2c0,
            I2cConfig::default().with_frequency(Rate::from_khz(400)),
        )
        .expect("I2C0 init")
        .with_sda(hw.gpio18)
        .with_scl(hw.gpio17);
        let oled = display::oled::Ssd1306Oled::init(i2c);

        #[allow(clippy::expect_used)] // Boot-time SPI2 hardware init: fail-fast.
        let spi = RefCell::new(
            Spi::new(
                hw.spi2,
                SpiConfig::default()
                    .with_frequency(Rate::from_mhz(4))
                    .with_mode(SpiMode::_0),
            )
            .expect("SPI2 init")
            .with_sck(hw.gpio5)
            .with_miso(hw.gpio3)
            .with_mosi(hw.gpio6),
        );

        let cs = Output::new(hw.gpio7, Level::High, OutputConfig::default());
        let rst = Output::new(hw.gpio8, Level::High, OutputConfig::default());
        let busy = Input::new(hw.gpio34, InputConfig::default().with_pull(Pull::None));
        let dio1 = Input::new(hw.gpio33, InputConfig::default().with_pull(Pull::None));

        let bus = SharedSpiSx1262Bus {
            spi: &spi,
            cs,
            rst,
            busy,
            dio1,
            rf_sw: None,
            delay,
        };

        let flash = EspRawFlash(FlashStorage::new(hw.flash));
        #[allow(clippy::expect_used)] // Boot-time hardware TRNG init: fail-fast.
        let mut storage = ResilientFlashStorage::new_unopened(
            flash,
            EspHwRng {
                rng: Trng::try_new().expect("hardware TRNG"),
            },
            KENC_SLOT_A_OFFSET,
            KENC_SLOT_B_OFFSET,
            KENC_DEK_OFFSET,
        );
        if !boot_wipe_incomplete {
            storage.open_in_place();
        }

        let mut app = BenchApp::new_persistent_staged(
            "t3-s3",
            NodeRole::Client,
            bus,
            hw_cfg,
            console,
            rng,
            clock,
            led,
            oled,
            &mut storage,
        );
        app.finish_persistent_boot();
        if boot_wipe_incomplete {
            app.latch_boot_wipe_incomplete();
        }
        #[cfg(feature = "ble-peripheral")]
        app.set_ble_hub_mode(true);

        let local_info = PiconetInfoRecord {
            proto_ver: KS_BLE_PROTO_VERSION,
            node_id: app.node_id(),
            role_flags: ROLE_FLAG_GATEWAY,
            gw_family_mask: 0,
            max_frame_len: LORA_MAX_FRAME_LEN as u16,
        };
        #[allow(clippy::expect_used)] // Boot-time BLE controller init: fail-fast.
        let bt_connector =
            BleConnector::new(hw.bt, Default::default()).expect("BLE connector init");

        let ble_fut = ble_piconet::run_ble_piconet(bt_connector, local_info, !app.is_fault_mode());
        let app_fut = async {
            let mut ble_tx_buf = [0u8; kestrel_core::piconet::BLE_AUTH_MAX_FRAME_LEN];
            let mut btn_down_since: Option<Instant> = None;
            let mut btn_pair_arm_sas: Option<u32> = None;
            let mut btn_confirm_arm_seq: Option<u32> = None;
            let mut page: u8 = 0;
            let mut nmea = gps::NmeaParser::new();
            let mut ubx = UbxParser::new();
            let mut ubx_wd = UbxAutobaudWatchdog::new();
            let valset_baud_frame = build_ram_valset_uart1_baud(M9N_UART1_ROADMAP_BAUD);
            let valset_revert_frame = build_ram_valset_uart1_baud(M9N_UART1_DEFAULT_BAUD);
            let valset_car_frame = build_ram_valset_car_mode(M9N_CAR_MEAS_RATE_MS);
            let valset_fallback_frame = build_ram_valset_car_mode(M9N_MAX_MEAS_RATE_MS);
            let mut gnss_health = GnssHealth::default();
            let mut gps_uart_buf = [0u8; 128];
            let gnss_boot = Instant::now();
            let mut last_gps_apply = Instant::now();
            let mut last_ubx_fix_at: Option<Instant> = None;
            let mut has_gps_fix = false;
            let mut gps_nmea_logged = false;
            let mut gps_ubx_logged = false;
            loop {
                while let Ok(evt) = BLE_EVENT_QUEUE.try_receive() {
                    match evt {
                        BleLinkEvent::Connected(slot, info, rssi) => {
                            app.set_ble_peer_connected(slot, info, rssi);
                        }
                        BleLinkEvent::ConnectedDeferred(slot, info, rssi) => {
                            app.set_ble_peer_connected_deferred(slot, info, rssi);
                        }
                        BleLinkEvent::Subscribed(slot) => {
                            app.set_ble_slot_subscribed(slot);
                        }
                        BleLinkEvent::Disconnected(slot) => {
                            app.set_ble_peer_disconnected(slot);
                        }
                    }
                }
                while let Ok(pkt) = BLE_RX_QUEUE.try_receive() {
                    if let Some(frame) = pkt.buf.get(..pkt.len) {
                        app.on_ble_rx_frame(pkt.slot, frame, pkt.rssi);
                    }
                }
                app.set_ble_uplink_connected(ble_piconet::is_uplink_connected());
                app.poll();
                if let Some(reason) = app.reboot_requested_reason() {
                    if reason == kestrel_bench_app::RebootReason::FaultRecovery {
                        mark_wipe_incomplete_flag();
                    } else {
                        clear_wipe_incomplete_flag();
                    }
                    Timer::after(Duration::from_millis(50)).await;
                    esp_hal::system::software_reset();
                }
                if let Some((en, target_id)) = app.take_ble_uplink_request() {
                    ble_piconet::configure_uplink(en, target_id);
                }
                while let Some(slot) = app.take_ble_disconnect_request() {
                    ble_piconet::request_disconnect(slot);
                }
                while !BLE_TX_QUEUE.is_full() {
                    let Some((len, origin, target)) = app.pop_ble_tx_frame_routed(&mut ble_tx_buf)
                    else {
                        break;
                    };
                    let mut pkt = BleFramePkt {
                        slot: origin.unwrap_or(ble_piconet::BLE_SLOT_ALL),
                        target_slot: target.unwrap_or(ble_piconet::BLE_SLOT_ALL),
                        buf: [0u8; kestrel_core::piconet::BLE_AUTH_MAX_FRAME_LEN],
                        len,
                        rssi: 0,
                    };
                    if let (Some(src), Some(dst)) = (ble_tx_buf.get(..len), pkt.buf.get_mut(..len))
                    {
                        dst.copy_from_slice(src);
                        let _ = BLE_TX_QUEUE.try_send(pkt);
                    }
                }
                // RAM-only autobaud (115200 -> 38400 fallback) & brownout recovery watchdog.
                let gnss_now_ms = gnss_boot.elapsed().as_millis();
                match ubx_wd.poll(gnss_now_ms) {
                    AutobaudAction::None => {}
                    AutobaudAction::SetBaudAndSend { baud, cmd } => {
                        let frame: Option<&[u8]> = match cmd {
                            None => None,
                            Some(AutobaudCmd::SwitchToHighBaud) => Some(&valset_baud_frame),
                            Some(AutobaudCmd::RevertToDefaultBaud) => Some(&valset_revert_frame),
                            Some(AutobaudCmd::CarModeTelemetry) => Some(&valset_car_frame),
                            Some(AutobaudCmd::FallbackDefaultTelemetry) => {
                                Some(&valset_fallback_frame)
                            }
                        };
                        ubx.reset();
                        nmea = gps::NmeaParser::new();
                        if gnss_irq::set_baud_if_changed(baud) {
                            Timer::after(Duration::from_millis(5)).await;
                        }
                        if let Some(bytes) = frame {
                            let _ = gnss_irq::write_frame(bytes);
                        }
                    }
                    AutobaudAction::LogAbsent => {
                        app.log_line(
                            "[KESTREL GNSS] NEO-M9N UBX not responding on UART1; backing off",
                        );
                    }
                }

                // Drain static 2,048 B interrupt-driven RX ring buffer (up to 512 B/tick).
                for _ in 0..4 {
                    let (n, ring_st) = gnss_irq::drain_into(&mut gps_uart_buf);
                    if ring_st.hw_err != gnss_health.rx_err
                        || ring_st.hw_ovf != gnss_health.rx_ovf
                        || ring_st.ring_ovf != gnss_health.rx_ring_ovf
                    {
                        gnss_health.rx_err = ring_st.hw_err;
                        gnss_health.rx_ovf = ring_st.hw_ovf;
                        gnss_health.rx_ring_ovf = ring_st.ring_ovf;
                        app.update_gnss_health(gnss_health);
                    }
                    if n == 0 {
                        break;
                    }
                    for &b in gps_uart_buf.get(..n).unwrap_or(&[]) {
                        if let Some(evt) = ubx.push_byte(b) {
                            match evt {
                                UbxEvent::NavPvt(pvt) => {
                                    let locked_now =
                                        ubx_wd.on_nav_pvt(gnss_boot.elapsed().as_millis());
                                    if let Some(locked_baud) = locked_now {
                                        log_gnss_lock(&mut |s| app.log_line(s), locked_baud);
                                    }
                                    gnss_health.ubx_active = true;
                                    gnss_health.baud_rate = ubx_wd.locked_baud().unwrap_or(0);
                                    gnss_health.fix_type = pvt.fix_type;
                                    gnss_health.fix_ok = pvt.fix_ok;
                                    gnss_health.num_sv = pvt.num_sv;
                                    gnss_health.h_acc_mm = pvt.h_acc_mm;
                                    gnss_health.alt_m = pvt.alt_m();
                                    gnss_health.speed_cms = pvt.speed_cms();
                                    gnss_health.heading_deg10 =
                                        pvt.heading_deg10().unwrap_or(HEADING_UNKNOWN);
                                    app.update_gnss_health(gnss_health);
                                    if pvt.fix_ok {
                                        last_ubx_fix_at = Some(Instant::now());
                                        if !has_gps_fix
                                            || last_gps_apply.elapsed().as_millis() >= 1_000
                                        {
                                            app.set_gps_location_and_utc(
                                                pvt.lat_deg(),
                                                pvt.lon_deg(),
                                                pvt.unix_secs,
                                            );
                                            has_gps_fix = true;
                                            last_gps_apply = Instant::now();
                                        }
                                    }
                                }
                                UbxEvent::NavStatus(st) => {
                                    gnss_health.ubx_active = true;
                                    gnss_health.spoof_state = st.spoof_state;
                                    app.update_gnss_health(gnss_health);
                                }
                                UbxEvent::MonRf(rf) => {
                                    gnss_health.ubx_active = true;
                                    gnss_health.jamming_state = rf.jamming_state;
                                    gnss_health.jam_ind = rf.max_jam_ind;
                                    app.update_gnss_health(gnss_health);
                                }
                                UbxEvent::Ack { .. } | UbxEvent::Nak { .. } => {}
                            }
                        }
                        if let Some(fix) = nmea.push_byte(b) {
                            let ubx_fresh =
                                last_ubx_fix_at.is_some_and(|t| t.elapsed().as_millis() < 15_000);
                            if !ubx_fresh
                                && (!has_gps_fix || last_gps_apply.elapsed().as_millis() >= 30_000)
                            {
                                app.set_gps_location_and_utc(
                                    fix.lat_deg,
                                    fix.lon_deg,
                                    Some(fix.unix_secs as i64),
                                );
                                has_gps_fix = true;
                                last_gps_apply = Instant::now();
                            }
                        }
                    }
                    if !gps_ubx_logged && ubx.valid_frames() > 0 {
                        gps_ubx_logged = true;
                        app.log_line("[KESTREL GNSS] UBX detected on UART1 (GPIO21/10)");
                    }
                    if !gps_nmea_logged && nmea.valid_sentences() > 0 {
                        gps_nmea_logged = true;
                        app.log_line("[KESTREL GPS] NMEA detected on UART1 (GPIO21/10)");
                    }
                }

                // T3-S3 BOOT/USER button (GPIO0 active-low): physical companion pairing approval
                // (`KA-30`), 5s fault wipe (`KA-56`), long=beacon, short=OLED page cycle.
                if boot_btn.is_low() {
                    if btn_down_since.is_none() {
                        btn_down_since = Some(Instant::now());
                        btn_pair_arm_sas = app.pairing_sas_armed_on_press();
                        btn_confirm_arm_seq = app.pending_confirm_armed_on_press();
                    }
                } else if let Some(t0) = btn_down_since.take() {
                    let held = t0.elapsed().as_millis();
                    let armed_sas = btn_pair_arm_sas.take();
                    let armed_confirm = btn_confirm_arm_seq.take();
                    app.clear_pairing_hold_arm();
                    if held >= 5_000 && app.is_fault_mode() {
                        let _ = app.trigger_factory_reset_recovery();
                    } else if held >= 400 && app.has_pending_companion_pairing() {
                        // KA-30 / Step 2.3: only approve if press began AFTER SAS finished drawing.
                        let _ = app.confirm_companion_pairing_if_armed(armed_sas, false);
                    } else if held >= 35 && app.has_pending_companion_pairing() {
                        if armed_sas.is_some() {
                            let _ = app.reject_companion_pairing();
                        }
                    } else if held >= 400 && app.has_pending_confirm() {
                        // S-2: only confirm if press began AFTER this prompt appeared (95 s grace).
                        let _ = app.confirm_pending_action_if_armed(armed_confirm);
                    } else if held >= 35 && app.has_pending_confirm() {
                        let _ = app.reject_pending_action_if_armed(armed_confirm);
                    } else if held >= 3_000 {
                        let _ = app.open_enroll_window();
                    } else if held >= 35 && app.cancel_enroll_window() {
                        // Short tap during ENROLL OPEN cancels the enroll window cleanly.
                    } else if held >= 600 {
                        app.trigger_beacon();
                    } else if held >= 35 {
                        page = (page + 1) % 3;
                        app.set_ui_page(page);
                    }
                    app.clear_pending_confirm_hold_arm();
                }
                Timer::after(Duration::from_millis(2)).await;
            }
        };
        join(ble_fut, app_fut).await;
    }

    #[cfg(all(
        feature = "tdeck",
        not(any(
            feature = "t3s3",
            feature = "xiao-s3",
            feature = "t5s3-pro",
            feature = "station-g2",
            feature = "heltec-paper",
            feature = "tdongle-s3"
        ))
    ))]
    {
        use esp_hal::i2c::master::{Config as I2cConfig, I2c};
        console.write_str(
            "\r\n[KESTREL] Starting LilyGO T-Deck (ESP32-S3 Xtensa + ST7789 TFT + KB)...\r\n",
        );
        // CRITICAL: BOARD_POWERON (GPIO10) must be HIGH to power SX1262, TFT & I2C keyboard!
        let _pwr = Output::new(hw.gpio10, Level::High, OutputConfig::default());
        let _sd_cs = Output::new(hw.gpio39, Level::High, OutputConfig::default());
        let tft_cs = Output::new(hw.gpio12, Level::High, OutputConfig::default());
        let tft_dc = Output::new(hw.gpio11, Level::Low, OutputConfig::default());
        let tft_bl = Output::new(hw.gpio42, Level::Low, OutputConfig::default());
        let radio_cs = Output::new(hw.gpio9, Level::High, OutputConfig::default());
        let trackball_click = Input::new(hw.gpio0, InputConfig::default().with_pull(Pull::Up));
        let tb_left = Input::new(hw.gpio1, InputConfig::default().with_pull(Pull::Up));
        let tb_right = Input::new(hw.gpio2, InputConfig::default().with_pull(Pull::Up));
        let tb_up = Input::new(hw.gpio3, InputConfig::default().with_pull(Pull::Up));
        let tb_down = Input::new(hw.gpio15, InputConfig::default().with_pull(Pull::Up));
        // GT911 capacitive touch interrupt pin (`GPIO16`, floating input on T-Deck)
        let _touch_int = Input::new(hw.gpio16, InputConfig::default().with_pull(Pull::None));
        delay.delay_millis(120);

        // I2C0 for T-Deck physical keyboard (`0x55`) + GT911 touchscreen (`0x5D` or `0x14`)
        #[allow(clippy::expect_used)] // Boot-time I2C0 hardware init: fail-fast.
        let mut kb_i2c = I2c::new(
            hw.i2c0,
            I2cConfig::default().with_frequency(Rate::from_khz(100)),
        )
        .expect("I2C0 init")
        .with_sda(hw.gpio18)
        .with_scl(hw.gpio8);

        // Probe Goodix GT911 capacitive touch controller on shared I2C0 (auto-detect 0x5D or 0x14)
        let mut gt911_addr: Option<u8> = None;
        for &cand in &[0x5Du8, 0x14u8] {
            let mut pid = [0u8; 4];
            if kb_i2c.write_read(cand, &[0x81, 0x40], &mut pid).is_ok()
                && (pid[0] == b'9' || pid.iter().any(|&b| b != 0 && b != 0xFF))
            {
                // Clear any pending boot status flag (`0x814E = 0`)
                let _ = kb_i2c.write(cand, &[0x81, 0x4E, 0x00]);
                gt911_addr = Some(cand);
                break;
            }
        }
        match gt911_addr {
            Some(0x5D) => {
                console.write_str("[KESTREL TDECK TOUCH] GT911 detected at I2C 0x5D\r\n");
            }
            Some(0x14) => {
                console.write_str("[KESTREL TDECK TOUCH] GT911 detected at I2C 0x14\r\n");
            }
            _ => {
                console.write_str("[KESTREL TDECK TOUCH] GT911 not detected on I2C0\r\n");
            }
        }

        // Shared SPI2 @ 8 MHz (valid for both SX1262 <= 16 MHz and ST7789V <= 40 MHz)
        #[allow(clippy::expect_used)] // Boot-time SPI2 hardware init: fail-fast.
        let spi = RefCell::new(
            Spi::new(
                hw.spi2,
                SpiConfig::default()
                    .with_frequency(Rate::from_mhz(8))
                    .with_mode(SpiMode::_0),
            )
            .expect("SPI2 init")
            .with_sck(hw.gpio40)
            .with_miso(hw.gpio38)
            .with_mosi(hw.gpio41),
        );

        let tft = display::tft::St7789Tft::init(&spi, tft_cs, tft_dc, tft_bl, &delay);

        let rst = Output::new(hw.gpio17, Level::High, OutputConfig::default());
        let busy = Input::new(hw.gpio13, InputConfig::default().with_pull(Pull::None));
        let dio1 = Input::new(hw.gpio45, InputConfig::default().with_pull(Pull::None));

        let bus = SharedSpiSx1262Bus {
            spi: &spi,
            cs: radio_cs,
            rst,
            busy,
            dio1,
            rf_sw: None,
            delay,
        };

        let flash = EspRawFlash(FlashStorage::new(hw.flash));
        #[allow(clippy::expect_used)] // Boot-time hardware TRNG init: fail-fast.
        let mut storage = ResilientFlashStorage::new_unopened(
            flash,
            EspHwRng {
                rng: Trng::try_new().expect("hardware TRNG"),
            },
            KENC_SLOT_A_OFFSET,
            KENC_SLOT_B_OFFSET,
            KENC_DEK_OFFSET,
        );
        if !boot_wipe_incomplete {
            storage.open_in_place();
        }

        let mut app = BenchApp::new_persistent_staged(
            "t-deck",
            NodeRole::Client,
            bus,
            hw_cfg,
            console,
            rng,
            clock,
            NoopLed,
            tft,
            &mut storage,
        );
        app.finish_persistent_boot();
        if boot_wipe_incomplete {
            app.latch_boot_wipe_incomplete();
        }
        #[cfg(feature = "ble-peripheral")]
        app.set_ble_hub_mode(true);

        let local_info = PiconetInfoRecord {
            proto_ver: KS_BLE_PROTO_VERSION,
            node_id: app.node_id(),
            role_flags: ROLE_FLAG_HANDHELD | ROLE_FLAG_ROUTER,
            gw_family_mask: 0,
            max_frame_len: LORA_MAX_FRAME_LEN as u16,
        };
        #[allow(clippy::expect_used)] // Boot-time BLE controller init: fail-fast.
        let bt_connector =
            BleConnector::new(hw.bt, Default::default()).expect("BLE connector init");

        const TDECK_KB_ADDR: u8 = 0x55;
        let mut compose_buf = [0u8; 64];
        let mut compose_len: usize = 0;
        let mut last_kb_poll = Instant::now();
        let mut last_touch_poll = Instant::now();
        // B5-F1 & modal touch isolation: pure state machine owns GT911 debounced release,
        // per-tick 2 s `PORT` hold timing, release-inside-tile >= 80 ms taps, and modal lockout.
        let mut touch_sm = kestrel_bench_app::tdeck_input::TDeckTouchMachine::new();
        let mut tb_click_debouncer = kestrel_bench_app::tdeck_input::TDeckClickDebouncer::new();
        let mut tb_press_page: u8 = 0;
        let mut tb_recent_roll = false;
        let mut tb_pair_arm_sas: Option<u32> = None;
        let mut tb_confirm_arm_seq: Option<u32> = None;
        let mut tb_pressed_under_modal = false;
        let mut last_tb_press = Instant::now();
        let mut tb_roll_filter = kestrel_bench_app::tdeck_input::TDeckRollFilter::new(
            kestrel_bench_app::tdeck_input::TDeckRollPins {
                left: tb_left.is_low(),
                right: tb_right.is_low(),
                up: tb_up.is_low(),
                down: tb_down.is_low(),
            },
        );
        let mut tdeck_page: u8 = 0;

        let ble_fut = ble_piconet::run_ble_piconet(bt_connector, local_info, !app.is_fault_mode());
        let app_fut = async {
            let mut ble_tx_buf = [0u8; kestrel_core::piconet::BLE_AUTH_MAX_FRAME_LEN];
            loop {
                while let Ok(evt) = BLE_EVENT_QUEUE.try_receive() {
                    match evt {
                        BleLinkEvent::Connected(slot, info, rssi) => {
                            app.set_ble_peer_connected(slot, info, rssi);
                        }
                        BleLinkEvent::ConnectedDeferred(slot, info, rssi) => {
                            app.set_ble_peer_connected_deferred(slot, info, rssi);
                        }
                        BleLinkEvent::Subscribed(slot) => {
                            app.set_ble_slot_subscribed(slot);
                        }
                        BleLinkEvent::Disconnected(slot) => {
                            app.set_ble_peer_disconnected(slot);
                        }
                    }
                }
                while let Ok(pkt) = BLE_RX_QUEUE.try_receive() {
                    if let Some(frame) = pkt.buf.get(..pkt.len) {
                        app.on_ble_rx_frame(pkt.slot, frame, pkt.rssi);
                    }
                }
                app.poll();
                if let Some(reason) = app.reboot_requested_reason() {
                    if reason == kestrel_bench_app::RebootReason::FaultRecovery {
                        mark_wipe_incomplete_flag();
                    } else {
                        clear_wipe_incomplete_flag();
                    }
                    Timer::after(Duration::from_millis(50)).await;
                    esp_hal::system::software_reset();
                }
                while let Some(slot) = app.take_ble_disconnect_request() {
                    ble_piconet::request_disconnect(slot);
                }
                while !BLE_TX_QUEUE.is_full() {
                    let Some((len, origin, target)) = app.pop_ble_tx_frame_routed(&mut ble_tx_buf)
                    else {
                        break;
                    };
                    let mut pkt = BleFramePkt {
                        slot: origin.unwrap_or(ble_piconet::BLE_SLOT_ALL),
                        target_slot: target.unwrap_or(ble_piconet::BLE_SLOT_ALL),
                        buf: [0u8; kestrel_core::piconet::BLE_AUTH_MAX_FRAME_LEN],
                        len,
                        rssi: 0,
                    };
                    if let (Some(src), Some(dst)) = (ble_tx_buf.get(..len), pkt.buf.get_mut(..len))
                    {
                        dst.copy_from_slice(src);
                        let _ = BLE_TX_QUEUE.try_send(pkt);
                    }
                }

                // Poll T-Deck I2C keyboard (`0x55`) every 10 ms and ALWAYS drain up to 8 queued
                // keystrokes per tick (even under an active focus modal so buffered `Enter` keys
                // cannot flush out and trigger `SEND` when the modal closes).
                if last_kb_poll.elapsed().as_millis() >= 10 {
                    last_kb_poll = Instant::now();
                    let modal_active = app.active_ui_modal().is_modal();
                    let mut compose_dirty = false;
                    for _ in 0..8 {
                        let mut key = [0u8; 1];
                        if kb_i2c.read(TDECK_KB_ADDR, &mut key).is_err() {
                            break;
                        }
                        let ch = key[0];
                        if ch == 0x00 {
                            break;
                        }
                        match kestrel_bench_app::tdeck_input::filter_tdeck_key(ch, modal_active) {
                            None => {}
                            Some(kestrel_bench_app::tdeck_input::TDeckKeyEvent::Backspace) => {
                                if compose_len > 0 {
                                    compose_len -= 1;
                                    compose_dirty = true;
                                }
                            }
                            Some(kestrel_bench_app::tdeck_input::TDeckKeyEvent::Enter) => {
                                compose_dirty = false;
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
                                break;
                            }
                            Some(kestrel_bench_app::tdeck_input::TDeckKeyEvent::Printable(c)) => {
                                if let Some(dst) = compose_buf.get_mut(compose_len) {
                                    *dst = c;
                                    compose_len += 1;
                                    compose_dirty = true;
                                }
                            }
                        }
                    }
                    if compose_dirty {
                        app.set_compose_text(compose_buf.get(..compose_len).unwrap_or(&[]));
                    }
                }

                // Poll Goodix GT911 capacitive touchscreen (`0x5D`/`0x14`) on shared I2C0 every 20 ms
                if let Some(t_addr) = gt911_addr {
                    if last_touch_poll.elapsed().as_millis() >= 20 {
                        last_touch_poll = Instant::now();
                        let now_ms = last_touch_poll.duration_since_epoch().as_millis();
                        let modal_active = app.active_ui_modal().is_modal();
                        let lock_allowed = !modal_active
                            && !app.is_fault_mode()
                            && !app.has_pending_companion_pairing()
                            && !app.has_pending_confirm();
                        let mut st = [0u8; 1];
                        let touch_out = if kb_i2c.write_read(t_addr, &[0x81, 0x4E], &mut st).is_ok()
                        {
                            let status = st[0];
                            if (status & 0x80) != 0 {
                                let count = status & 0x0F;
                                let mut pt = [0u8; 8];
                                let got_pt = count > 0
                                    && count <= 5
                                    && kb_i2c.write_read(t_addr, &[0x81, 0x4F], &mut pt).is_ok();
                                // CRITICAL: Always clear GT911 buffer-ready flag (`0x814E = 0`)
                                let _ = kb_i2c.write(t_addr, &[0x81, 0x4E, 0x00]);
                                if got_pt {
                                    let raw_x = u16::from_le_bytes([pt[1], pt[2]]);
                                    let raw_y = u16::from_le_bytes([pt[3], pt[4]]);
                                    let (tx, ty) =
                                        kestrel_bench_app::tdeck_input::map_gt911_landscape(
                                            raw_x, raw_y,
                                        );
                                    touch_sm.on_gt911_point(
                                        tx,
                                        ty,
                                        now_ms,
                                        app.ui_page(),
                                        modal_active,
                                        lock_allowed,
                                    )
                                } else {
                                    touch_sm.on_gt911_lift(now_ms, app.ui_page(), modal_active)
                                }
                            } else {
                                touch_sm.on_poll_tick(
                                    now_ms,
                                    app.ui_page(),
                                    modal_active,
                                    lock_allowed,
                                )
                            }
                        } else {
                            touch_sm.on_poll_tick(now_ms, app.ui_page(), modal_active, lock_allowed)
                        };

                        match touch_out {
                            kestrel_bench_app::tdeck_input::TDeckTouchOutput::None => {}
                            kestrel_bench_app::tdeck_input::TDeckTouchOutput::TriggerCompanionLockToggle => {
                                let next = !app.is_companion_locked();
                                let _ = app.set_companion_locked(next, true);
                            }
                            kestrel_bench_app::tdeck_input::TDeckTouchOutput::Tap(action) => {
                                match action {
                                    display::tft::TouchAction::SelectPage(page) => {
                                        tdeck_page = page;
                                        app.set_ui_page(page);
                                    }
                                    display::tft::TouchAction::BlePill => {
                                        tdeck_page = if app.ui_page() == 3 { 2 } else { 3 };
                                        app.set_ui_page(tdeck_page);
                                    }
                                    display::tft::TouchAction::TriggerBeacon => {
                                        app.trigger_beacon();
                                    }
                                    display::tft::TouchAction::CycleChatFilter => {
                                        app.cycle_chat_filter();
                                    }
                                    display::tft::TouchAction::SelectPeer(idx) => {
                                        app.select_peer_by_index(Some(idx));
                                    }
                                    display::tft::TouchAction::PeerSummaryTap => {
                                        if app.selected_peer().is_some() {
                                            app.initiate_selected_dm();
                                        } else {
                                            app.select_peer_by_index(None);
                                        }
                                    }
                                    display::tft::TouchAction::ToggleBridgeMaster => {
                                        app.toggle_gw_bridge();
                                    }
                                    display::tft::TouchAction::ToggleTheme => {
                                        app.toggle_ui_theme();
                                    }
                                    display::tft::TouchAction::ToggleCompanionLock => {}
                                    display::tft::TouchAction::CycleTarget => {
                                        app.cycle_target_peer();
                                    }
                                    display::tft::TouchAction::SendOrAction => {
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
                                }
                            }
                        }
                    }
                }

                // Trackball center click (GPIO0 active-LOW): 5s fault wipe (`KA-56`), physical
                // companion pairing/action confirm (`KA-30`), or contextual primary action when
                // no focus modal is active.
                let tb_now_ms = Instant::now().duration_since_epoch().as_millis();
                match tb_click_debouncer.poll(trackball_click.is_low(), tb_now_ms) {
                    kestrel_bench_app::tdeck_input::TDeckClickEvent::Idle => {}
                    kestrel_bench_app::tdeck_input::TDeckClickEvent::Pressed => {
                        let modal_now = app.active_ui_modal().is_modal();
                        tb_press_page = app.ui_page();
                        tb_recent_roll = tb_roll_filter.click_guard_active(tb_now_ms);
                        tb_pair_arm_sas = app.pairing_sas_armed_on_press();
                        tb_confirm_arm_seq = app.pending_confirm_armed_on_press();
                        tb_pressed_under_modal = modal_now;
                    }
                    kestrel_bench_app::tdeck_input::TDeckClickEvent::Holding => {
                        tb_pressed_under_modal |= app.active_ui_modal().is_modal();
                    }
                    kestrel_bench_app::tdeck_input::TDeckClickEvent::Released {
                        held_ms: held,
                        max_low_run_ms,
                        total_low_ms,
                    } => {
                        let armed_sas = tb_pair_arm_sas.take();
                        let armed_confirm = tb_confirm_arm_seq.take();
                        let pressed_under_modal = core::mem::take(&mut tb_pressed_under_modal);
                        let recent_roll = core::mem::take(&mut tb_recent_roll);
                        app.clear_pairing_hold_arm();
                        let click_ctx = kestrel_bench_app::tdeck_input::TDeckClickContext {
                            ui_page: app.ui_page(),
                            press_page: tb_press_page,
                            max_low_run_ms,
                            total_low_ms,
                            modal_active: app.active_ui_modal().is_modal(),
                            pressed_under_modal,
                            recent_roll,
                            fault_mode: app.is_fault_mode(),
                            pending_pairing: app.has_pending_companion_pairing(),
                            pending_confirm: app.has_pending_confirm(),
                            enroll_open: app.is_enroll_window_open_now(),
                            since_last_press_ms: last_tb_press.elapsed().as_millis(),
                        };
                        match kestrel_bench_app::tdeck_input::classify_tdeck_click_release(
                            held, click_ctx,
                        ) {
                            kestrel_bench_app::tdeck_input::TDeckClickAction::None => {}
                            kestrel_bench_app::tdeck_input::TDeckClickAction::FactoryResetWipe => {
                                let _ = app.trigger_factory_reset_recovery();
                                last_tb_press = Instant::now();
                            }
                            kestrel_bench_app::tdeck_input::TDeckClickAction::ConfirmPairing => {
                                let _ = app.confirm_companion_pairing_if_armed(armed_sas, false);
                                last_tb_press = Instant::now();
                            }
                            kestrel_bench_app::tdeck_input::TDeckClickAction::RejectPairing => {
                                if armed_sas.is_some() {
                                    let _ = app.reject_companion_pairing();
                                }
                                last_tb_press = Instant::now();
                            }
                            kestrel_bench_app::tdeck_input::TDeckClickAction::ConfirmPendingAction => {
                                let _ = app.confirm_pending_action_if_armed(armed_confirm);
                                last_tb_press = Instant::now();
                            }
                            kestrel_bench_app::tdeck_input::TDeckClickAction::RejectPendingAction => {
                                let _ = app.reject_pending_action_if_armed(armed_confirm);
                                last_tb_press = Instant::now();
                            }
                            kestrel_bench_app::tdeck_input::TDeckClickAction::CancelEnrollWindow => {
                                let _ = app.cancel_enroll_window();
                                last_tb_press = Instant::now();
                            }
                            kestrel_bench_app::tdeck_input::TDeckClickAction::OpenEnrollWindow => {
                                let _ = app.open_enroll_window();
                                last_tb_press = Instant::now();
                            }
                            kestrel_bench_app::tdeck_input::TDeckClickAction::DashboardClick(page) => {
                                last_tb_press = Instant::now();
                                match page {
                                    2 if app.selected_peer().is_some() => app.initiate_selected_dm(),
                                    3 => app.toggle_gw_bridge(),
                                    4 => app.toggle_ui_theme(),
                                    _ => app.trigger_beacon(),
                                }
                            }
                        }
                        app.clear_pending_confirm_hold_arm();
                    }
                }

                // Trackball roll: press-filtered (`TDeckRollFilter`) — locked out under any active
                // modal, while `GPIO0` is held (debounced), and for 350 ms after click release;
                // requires 4 same-direction Hall edges (2 full pulses) + 60 ms pre-click settle;
                // never flips GW bridge or theme on vertical micro-rolls.
                let nav_now = kestrel_bench_app::tdeck_input::TDeckRollPins {
                    left: tb_left.is_low(),
                    right: tb_right.is_low(),
                    up: tb_up.is_low(),
                    down: tb_down.is_low(),
                };
                match tb_roll_filter.poll(
                    nav_now,
                    tb_now_ms,
                    app.ui_page(),
                    app.active_ui_modal().is_modal(),
                    tb_click_debouncer.is_held(),
                ) {
                    kestrel_bench_app::tdeck_input::TDeckRollAction::None => {}
                    kestrel_bench_app::tdeck_input::TDeckRollAction::NextPage => {
                        tdeck_page = (app.ui_page() + 1) % 5;
                        app.set_ui_page(tdeck_page);
                    }
                    kestrel_bench_app::tdeck_input::TDeckRollAction::PrevPage => {
                        tdeck_page = (app.ui_page() + 4) % 5;
                        app.set_ui_page(tdeck_page);
                    }
                    kestrel_bench_app::tdeck_input::TDeckRollAction::CycleChatFilter => {
                        app.cycle_chat_filter();
                    }
                    kestrel_bench_app::tdeck_input::TDeckRollAction::CycleTargetPeer => {
                        app.cycle_target_peer();
                    }
                }

                Timer::after(Duration::from_millis(2)).await;
            }
        };
        join(ble_fut, app_fut).await;
    }

    #[cfg(feature = "xiao-s3")]
    {
        use esp_hal::i2c::master::{Config as I2cConfig, I2c};
        console.write_str(
            "\r\n[KESTREL] Starting Seeed XIAO ESP32-S3 + Expansion Board + Wio-SX1262...\r\n",
        );
        let led = ActiveLowLed {
            pin: Output::new(hw.gpio21, Level::High, OutputConfig::default()),
        };
        let user_btn = Input::new(hw.gpio2, InputConfig::default().with_pull(Pull::Up));

        #[allow(clippy::expect_used)] // Boot-time I2C0 hardware init: fail-fast.
        let i2c = I2c::new(
            hw.i2c0,
            I2cConfig::default().with_frequency(Rate::from_khz(400)),
        )
        .expect("I2C0 init")
        .with_sda(hw.gpio5)
        .with_scl(hw.gpio6);
        let oled = display::oled::Ssd1306Oled::init(i2c);

        #[allow(clippy::expect_used)] // Boot-time SPI2 hardware init: fail-fast.
        let spi = RefCell::new(
            Spi::new(
                hw.spi2,
                SpiConfig::default()
                    .with_frequency(Rate::from_mhz(4))
                    .with_mode(SpiMode::_0),
            )
            .expect("SPI2 init")
            .with_sck(hw.gpio7)
            .with_miso(hw.gpio8)
            .with_mosi(hw.gpio9),
        );

        let cs = Output::new(hw.gpio41, Level::High, OutputConfig::default());
        let rst = Output::new(hw.gpio42, Level::High, OutputConfig::default());
        let busy = Input::new(hw.gpio40, InputConfig::default().with_pull(Pull::None));
        let dio1 = Input::new(hw.gpio39, InputConfig::default().with_pull(Pull::None));
        let rf_sw = Output::new(hw.gpio38, Level::High, OutputConfig::default());

        let bus = SharedSpiSx1262Bus {
            spi: &spi,
            cs,
            rst,
            busy,
            dio1,
            rf_sw: Some(rf_sw),
            delay,
        };

        let flash = EspRawFlash(FlashStorage::new(hw.flash));
        #[allow(clippy::expect_used)] // Boot-time hardware TRNG init: fail-fast.
        let mut storage = ResilientFlashStorage::new_unopened(
            flash,
            EspHwRng {
                rng: Trng::try_new().expect("hardware TRNG"),
            },
            KENC_SLOT_A_OFFSET,
            KENC_SLOT_B_OFFSET,
            KENC_DEK_OFFSET,
        );
        if !boot_wipe_incomplete {
            storage.open_in_place();
        }

        let mut app = BenchApp::new_persistent_staged(
            "xiao-s3",
            NodeRole::Client,
            bus,
            hw_cfg,
            console,
            rng,
            clock,
            led,
            oled,
            &mut storage,
        );
        app.finish_persistent_boot();
        if boot_wipe_incomplete {
            app.latch_boot_wipe_incomplete();
        }
        #[cfg(feature = "ble-peripheral")]
        app.set_ble_hub_mode(true);

        let local_info = PiconetInfoRecord {
            proto_ver: KS_BLE_PROTO_VERSION,
            node_id: app.node_id(),
            role_flags: ROLE_FLAG_HANDHELD,
            gw_family_mask: 0,
            max_frame_len: LORA_MAX_FRAME_LEN as u16,
        };
        #[allow(clippy::expect_used)] // Boot-time BLE controller init: fail-fast.
        let bt_connector =
            BleConnector::new(hw.bt, Default::default()).expect("BLE connector init");

        let ble_fut = ble_piconet::run_ble_piconet(bt_connector, local_info, !app.is_fault_mode());
        let app_fut = async {
            let mut ble_tx_buf = [0u8; kestrel_core::piconet::BLE_AUTH_MAX_FRAME_LEN];
            let mut btn_down_since: Option<Instant> = None;
            let mut btn_pair_arm_sas: Option<u32> = None;
            let mut btn_confirm_arm_seq: Option<u32> = None;
            let mut page: u8 = 0;
            loop {
                while let Ok(evt) = BLE_EVENT_QUEUE.try_receive() {
                    match evt {
                        BleLinkEvent::Connected(slot, info, rssi) => {
                            app.set_ble_peer_connected(slot, info, rssi);
                        }
                        BleLinkEvent::ConnectedDeferred(slot, info, rssi) => {
                            app.set_ble_peer_connected_deferred(slot, info, rssi);
                        }
                        BleLinkEvent::Subscribed(slot) => {
                            app.set_ble_slot_subscribed(slot);
                        }
                        BleLinkEvent::Disconnected(slot) => {
                            app.set_ble_peer_disconnected(slot);
                        }
                    }
                }
                while let Ok(pkt) = BLE_RX_QUEUE.try_receive() {
                    if let Some(frame) = pkt.buf.get(..pkt.len) {
                        app.on_ble_rx_frame(pkt.slot, frame, pkt.rssi);
                    }
                }
                app.poll();
                if let Some(reason) = app.reboot_requested_reason() {
                    if reason == kestrel_bench_app::RebootReason::FaultRecovery {
                        mark_wipe_incomplete_flag();
                    } else {
                        clear_wipe_incomplete_flag();
                    }
                    Timer::after(Duration::from_millis(50)).await;
                    esp_hal::system::software_reset();
                }
                while let Some(slot) = app.take_ble_disconnect_request() {
                    ble_piconet::request_disconnect(slot);
                }
                while !BLE_TX_QUEUE.is_full() {
                    let Some((len, origin, target)) = app.pop_ble_tx_frame_routed(&mut ble_tx_buf)
                    else {
                        break;
                    };
                    let mut pkt = BleFramePkt {
                        slot: origin.unwrap_or(ble_piconet::BLE_SLOT_ALL),
                        target_slot: target.unwrap_or(ble_piconet::BLE_SLOT_ALL),
                        buf: [0u8; kestrel_core::piconet::BLE_AUTH_MAX_FRAME_LEN],
                        len,
                        rssi: 0,
                    };
                    if let (Some(src), Some(dst)) = (ble_tx_buf.get(..len), pkt.buf.get_mut(..len))
                    {
                        dst.copy_from_slice(src);
                        let _ = BLE_TX_QUEUE.try_send(pkt);
                    }
                }

                // XIAO Expansion Board user button (D1/GPIO2 active-low): 5s fault wipe (`KA-56`),
                // pairing approval (`KA-30`), long=beacon, short=page.
                if user_btn.is_low() {
                    if btn_down_since.is_none() {
                        btn_down_since = Some(Instant::now());
                        btn_pair_arm_sas = app.pairing_sas_armed_on_press();
                        btn_confirm_arm_seq = app.pending_confirm_armed_on_press();
                    }
                } else if let Some(t0) = btn_down_since.take() {
                    let held = t0.elapsed().as_millis();
                    let armed_sas = btn_pair_arm_sas.take();
                    let armed_confirm = btn_confirm_arm_seq.take();
                    app.clear_pairing_hold_arm();
                    if held >= 5_000 && app.is_fault_mode() {
                        let _ = app.trigger_factory_reset_recovery();
                    } else if held >= 400 && app.has_pending_companion_pairing() {
                        // KA-30 / Step 2.3: only approve if press began AFTER SAS finished drawing.
                        let _ = app.confirm_companion_pairing_if_armed(armed_sas, false);
                    } else if held >= 35 && app.has_pending_companion_pairing() {
                        if armed_sas.is_some() {
                            let _ = app.reject_companion_pairing();
                        }
                    } else if held >= 400 && app.has_pending_confirm() {
                        let _ = app.confirm_pending_action_if_armed(armed_confirm);
                    } else if held >= 35 && app.has_pending_confirm() {
                        let _ = app.reject_pending_action_if_armed(armed_confirm);
                    } else if held >= 3_000 {
                        let _ = app.open_enroll_window();
                    } else if held >= 35 && app.cancel_enroll_window() {
                        // Short tap during ENROLL OPEN cancels the enroll window cleanly.
                    } else if held >= 600 {
                        app.trigger_beacon();
                    } else if held >= 35 {
                        page = (page + 1) % 5;
                        app.set_ui_page(page);
                    }
                    app.clear_pending_confirm_hold_arm();
                }

                Timer::after(Duration::from_millis(2)).await;
            }
        };
        join(ble_fut, app_fut).await;
    }

    #[cfg(feature = "t5s3-pro")]
    {
        use esp_hal::dma_tx_buffer;
        use esp_hal::i2c::master::{Config as I2cConfig, I2c};
        use esp_hal::lcd_cam::{
            lcd::i8080::{Config as I8080Config, I8080},
            LcdCam,
        };
        use kestrel_bench_app::UiTheme;
        console.write_str(
            "\r\n[KESTREL] Starting LilyGO T5-S3 4.7\" E-Paper Pro (ESP32-S3 + SX1262 + ED047TC1 + PCA9535)...\r\n",
        );

        // Keep frontlight boost driver off cleanly and deselect shared SD card CS.
        let _bl_en = Output::new(hw.gpio11, Level::Low, OutputConfig::default());
        let _sd_cs = Output::new(hw.gpio12, Level::High, OutputConfig::default());
        let boot_btn = Input::new(hw.gpio0, InputConfig::default().with_pull(Pull::Up));

        // PCA9535PW @ 0x20 + TPS65185 @ 0x68 on I2C0 (SDA=39, SCL=40).
        // Ed047Hardware::init enables IO0_0 (`LORA_EN`) for SX1262 & probes TPS65185 cleanly.
        #[allow(clippy::expect_used)] // Boot-time I2C0 hardware init: fail-fast.
        let i2c = I2c::new(
            hw.i2c0,
            I2cConfig::default().with_frequency(Rate::from_khz(100)),
        )
        .expect("I2C0 init")
        .with_sda(hw.gpio39)
        .with_scl(hw.gpio40);

        let lcd_cam = LcdCam::new(hw.lcd_cam);
        let i8080_cfg = I8080Config::default()
            .with_frequency(Rate::from_mhz(10))
            .with_cd_idle_edge(true)
            .with_cd_cmd_edge(false)
            .with_cd_dummy_edge(true)
            .with_cd_data_edge(true);
        #[allow(clippy::expect_used)] // Boot-time I8080 EPD bus init: fail-fast.
        let i8080 = I8080::new(lcd_cam.lcd, hw.dma_ch0, i8080_cfg)
            .expect("I8080 init")
            .with_wrx(hw.gpio4) // EP_CKH
            .with_dc(hw.gpio41) // EP_STH (LOW on byte 0, HIGH on bytes 1..239)
            .with_data0(hw.gpio5)
            .with_data1(hw.gpio6)
            .with_data2(hw.gpio7)
            .with_data3(hw.gpio15)
            .with_data4(hw.gpio16)
            .with_data5(hw.gpio17)
            .with_data6(hw.gpio18)
            .with_data7(hw.gpio8);
        #[allow(clippy::expect_used)] // Boot-time EPD DMA buffer allocation: fail-fast.
        let dma_buf = dma_tx_buffer!(epd47::EPD_LINE_DATA_BYTES).expect("EPD DMA buf");
        let (epd_hw, tps_rev) = epd47::Ed047Hardware::init(
            i2c,
            i8080,
            dma_buf,
            Output::new(hw.gpio42, Level::Low, OutputConfig::default()), // EP_LEH
            Output::new(hw.gpio45, Level::High, OutputConfig::default()), // EP_STV
            Output::new(hw.gpio48, Level::Low, OutputConfig::default()), // EP_CKV
            delay,
        );
        delay.delay_millis(60);

        #[allow(clippy::expect_used)] // Boot-time SPI2 hardware init: fail-fast.
        let spi = RefCell::new(
            Spi::new(
                hw.spi2,
                SpiConfig::default()
                    .with_frequency(Rate::from_mhz(4))
                    .with_mode(SpiMode::_0),
            )
            .expect("SPI2 init")
            .with_sck(hw.gpio14)
            .with_miso(hw.gpio21)
            .with_mosi(hw.gpio13),
        );

        let cs = Output::new(hw.gpio46, Level::High, OutputConfig::default());
        let rst = Output::new(hw.gpio1, Level::High, OutputConfig::default());
        let busy = Input::new(hw.gpio47, InputConfig::default().with_pull(Pull::None));
        let dio1 = Input::new(hw.gpio10, InputConfig::default().with_pull(Pull::None));

        let bus = SharedSpiSx1262Bus {
            spi: &spi,
            cs,
            rst,
            busy,
            dio1,
            rf_sw: None,
            delay,
        };

        // Open KENC flash storage while Core 1 is still parked, using `multicore_auto_park()`
        // paired with `epd47::EpdFlashGuard` for all subsequent runtime KENC commits.
        let flash = EspRawFlash(FlashStorage::new(hw.flash).multicore_auto_park());
        #[allow(clippy::expect_used)] // Boot-time hardware TRNG init: fail-fast.
        let mut storage = ResilientFlashStorage::new_unopened(
            flash,
            EspHwRng {
                rng: Trng::try_new().expect("hardware TRNG"),
            },
            KENC_SLOT_A_OFFSET,
            KENC_SLOT_B_OFFSET,
            KENC_DEK_OFFSET,
        );
        if !boot_wipe_incomplete {
            storage.open_in_place();
        }

        // Move ED047TC1 hardware permanently onto ESP32-S3 Core 1 so boot splash and every live
        // refresh run completely off Core 0 (zero blocking of LoRa, BLE, or USB-JTAG).
        let epd = epd47::Ed047Epaper::spawn_core1(hw.cpu_ctrl, epd_hw, tps_rev);

        let mut app = BenchApp::new_persistent_staged(
            "t5s3-pro",
            NodeRole::Client,
            bus,
            hw_cfg,
            console,
            rng,
            clock,
            NoopLed,
            epd,
            &mut storage,
        );
        app.set_default_ui_theme(UiTheme::Light);
        app.finish_persistent_boot();
        if boot_wipe_incomplete {
            app.latch_boot_wipe_incomplete();
        }

        let local_info = PiconetInfoRecord {
            proto_ver: KS_BLE_PROTO_VERSION,
            node_id: app.node_id(),
            role_flags: ROLE_FLAG_HANDHELD | ROLE_FLAG_ROUTER,
            gw_family_mask: 0,
            max_frame_len: LORA_MAX_FRAME_LEN as u16,
        };
        #[allow(clippy::expect_used)] // Boot-time BLE controller init: fail-fast.
        let bt_connector =
            BleConnector::new(hw.bt, Default::default()).expect("BLE connector init");

        let ble_fut = ble_piconet::run_ble_piconet(bt_connector, local_info, !app.is_fault_mode());
        let app_fut = async {
            let mut ble_tx_buf = [0u8; kestrel_core::piconet::BLE_AUTH_MAX_FRAME_LEN];
            let mut boot_down_since: Option<Instant> = None;
            let mut boot_pair_arm_sas: Option<u32> = None;
            let mut boot_confirm_arm_seq: Option<u32> = None;
            let mut page: u8 = 0;
            loop {
                while let Ok(evt) = BLE_EVENT_QUEUE.try_receive() {
                    match evt {
                        BleLinkEvent::Connected(slot, info, rssi) => {
                            app.set_ble_peer_connected(slot, info, rssi);
                        }
                        BleLinkEvent::ConnectedDeferred(slot, info, rssi) => {
                            app.set_ble_peer_connected_deferred(slot, info, rssi);
                        }
                        BleLinkEvent::Subscribed(slot) => {
                            app.set_ble_slot_subscribed(slot);
                        }
                        BleLinkEvent::Disconnected(slot) => {
                            app.set_ble_peer_disconnected(slot);
                        }
                    }
                }
                while let Ok(pkt) = BLE_RX_QUEUE.try_receive() {
                    if let Some(frame) = pkt.buf.get(..pkt.len) {
                        app.on_ble_rx_frame(pkt.slot, frame, pkt.rssi);
                    }
                }
                app.poll();
                if let Some(reason) = app.reboot_requested_reason() {
                    if reason == kestrel_bench_app::RebootReason::FaultRecovery {
                        mark_wipe_incomplete_flag();
                    } else {
                        clear_wipe_incomplete_flag();
                    }
                    Timer::after(Duration::from_millis(50)).await;
                    esp_hal::system::software_reset();
                }
                while let Some(slot) = app.take_ble_disconnect_request() {
                    ble_piconet::request_disconnect(slot);
                }
                while !BLE_TX_QUEUE.is_full() {
                    let Some((len, origin, target)) = app.pop_ble_tx_frame_routed(&mut ble_tx_buf)
                    else {
                        break;
                    };
                    let mut pkt = BleFramePkt {
                        slot: origin.unwrap_or(ble_piconet::BLE_SLOT_ALL),
                        target_slot: target.unwrap_or(ble_piconet::BLE_SLOT_ALL),
                        buf: [0u8; kestrel_core::piconet::BLE_AUTH_MAX_FRAME_LEN],
                        len,
                        rssi: 0,
                    };
                    if let (Some(src), Some(dst)) = (ble_tx_buf.get(..len), pkt.buf.get_mut(..len))
                    {
                        dst.copy_from_slice(src);
                        let _ = BLE_TX_QUEUE.try_send(pkt);
                    }
                }
                if boot_btn.is_low() {
                    if boot_down_since.is_none() {
                        boot_down_since = Some(Instant::now());
                        boot_pair_arm_sas = app.pairing_sas_armed_on_press();
                        boot_confirm_arm_seq = app.pending_confirm_armed_on_press();
                    }
                } else if let Some(t0) = boot_down_since.take() {
                    let held = t0.elapsed().as_millis();
                    let armed_sas = boot_pair_arm_sas.take();
                    let armed_confirm = boot_confirm_arm_seq.take();
                    app.clear_pairing_hold_arm();
                    if held >= 5_000 && app.is_fault_mode() {
                        let _ = app.trigger_factory_reset_recovery();
                    } else if held >= 400 && app.has_pending_companion_pairing() {
                        // KA-30 / Step 2.3: only approve if press began AFTER SAS finished drawing.
                        let _ = app.confirm_companion_pairing_if_armed(armed_sas, false);
                    } else if held >= 35 && app.has_pending_companion_pairing() {
                        if armed_sas.is_some() {
                            let _ = app.reject_companion_pairing();
                        }
                    } else if held >= 400 && app.has_pending_confirm() {
                        let _ = app.confirm_pending_action_if_armed(armed_confirm);
                    } else if held >= 35 && app.has_pending_confirm() {
                        let _ = app.reject_pending_action_if_armed(armed_confirm);
                    } else if held >= 3_000 {
                        let _ = app.open_enroll_window();
                    } else if held >= 35 && app.cancel_enroll_window() {
                        // Short tap during ENROLL OPEN cancels the enroll window cleanly.
                    } else if held >= 600 {
                        app.trigger_beacon();
                    } else if held >= 35 {
                        page = (page + 1) % 5;
                        app.set_ui_page(page);
                    }
                    app.clear_pending_confirm_hold_arm();
                }
                Timer::after(Duration::from_millis(2)).await;
            }
        };
        join(ble_fut, app_fut).await;
    }

    #[cfg(feature = "station-g2")]
    {
        use core::fmt::Write as _;
        use esp_hal::i2c::master::{Config as I2cConfig, I2c};
        use esp_hal::uart::{Config as UartConfig, Uart};
        console.write_str(
            "\r\n[KESTREL] Starting B&Q Consulting Station G2 (ESP32-S3 + SX1262 + PA/LNA + SH1107 + GPS)...\r\n",
        );

        let user_btn = Input::new(hw.gpio38, InputConfig::default().with_pull(Pull::Up));

        // Optional external GNSS receiver on Station G2 GPS connector (UART1: RX=GPIO7, TX=GPIO15 @ 9600).
        #[allow(clippy::expect_used)] // Boot-time UART1 GPS hardware init: fail-fast.
        let mut gps_uart = Uart::new(hw.uart1, UartConfig::default().with_baudrate(9_600))
            .expect("UART1 GPS init")
            .with_rx(hw.gpio7)
            .with_tx(hw.gpio15);

        #[allow(clippy::expect_used)] // Boot-time I2C0 hardware init: fail-fast.
        let i2c = I2c::new(
            hw.i2c0,
            I2cConfig::default().with_frequency(Rate::from_khz(400)),
        )
        .expect("I2C0 init")
        .with_sda(hw.gpio5)
        .with_scl(hw.gpio6);
        let oled = display::oled::Ssd1306Oled::init_sh1107(i2c);
        {
            let mut msg = heapless::String::<96>::new();
            let _ = writeln!(
                msg,
                "[KESTREL STATION-G2] SH1107 OLED present={} status=0x{:02x}",
                oled.is_present(),
                oled.status_byte()
            );
            console.write_str(msg.as_str());
        }

        #[allow(clippy::expect_used)] // Boot-time SPI2 hardware init: fail-fast.
        let spi = RefCell::new(
            Spi::new(
                hw.spi2,
                SpiConfig::default()
                    .with_frequency(Rate::from_mhz(4))
                    .with_mode(SpiMode::_0),
            )
            .expect("SPI2 init")
            .with_sck(hw.gpio12)
            .with_mosi(hw.gpio13)
            .with_miso(hw.gpio14),
        );

        let cs = Output::new(hw.gpio11, Level::High, OutputConfig::default());
        let rst = Output::new(hw.gpio21, Level::High, OutputConfig::default());
        let busy = Input::new(hw.gpio47, InputConfig::default().with_pull(Pull::None));
        let dio1 = Input::new(hw.gpio48, InputConfig::default().with_pull(Pull::None));

        let bus = SharedSpiSx1262Bus {
            spi: &spi,
            cs,
            rst,
            busy,
            dio1,
            rf_sw: None,
            delay,
        };

        let flash = EspRawFlash(FlashStorage::new(hw.flash));
        #[allow(clippy::expect_used)] // Boot-time hardware TRNG init: fail-fast.
        let mut storage = ResilientFlashStorage::new_unopened(
            flash,
            EspHwRng {
                rng: Trng::try_new().expect("hardware TRNG"),
            },
            KENC_SLOT_A_OFFSET,
            KENC_SLOT_B_OFFSET,
            KENC_DEK_OFFSET,
        );
        if !boot_wipe_incomplete {
            storage.open_in_place();
        }

        // External high-power PA (+18.5 dB stated gain, 35 dBm P1dB, hardware max SX1262 drive = 19 dBm):
        // pass `BoardRfPower::STATION_G2` so the radio starts directly at +2 dBm chip drive
        // (~20.5 dBm connector output) avoiding 5 V USB brown-outs; choosing operating power is
        // the operator's responsibility via `txpwr` (no regulatory cap, hardware PA limit only, `KA-55`).
        let mut app = BenchApp::new_persistent_staged_with_rf_power(
            "station-g2",
            NodeRole::RouterBackbone,
            bus,
            hw_cfg,
            BoardRfPower::STATION_G2,
            console,
            rng,
            clock,
            NoopLed,
            oled,
            &mut storage,
        );
        app.finish_persistent_boot();
        if boot_wipe_incomplete {
            app.latch_boot_wipe_incomplete();
        }
        #[cfg(feature = "ble-peripheral")]
        app.set_ble_hub_mode(true);

        let local_info = PiconetInfoRecord {
            proto_ver: KS_BLE_PROTO_VERSION,
            node_id: app.node_id(),
            role_flags: ROLE_FLAG_ROUTER | ROLE_FLAG_GATEWAY,
            gw_family_mask: 0,
            max_frame_len: LORA_MAX_FRAME_LEN as u16,
        };
        #[allow(clippy::expect_used)] // Boot-time BLE controller init: fail-fast.
        let bt_connector =
            BleConnector::new(hw.bt, Default::default()).expect("BLE connector init");

        let ble_fut = ble_piconet::run_ble_piconet(bt_connector, local_info, !app.is_fault_mode());
        let app_fut = async {
            let mut ble_tx_buf = [0u8; kestrel_core::piconet::BLE_AUTH_MAX_FRAME_LEN];
            let mut btn_down_since: Option<Instant> = None;
            let mut btn_pair_arm_sas: Option<u32> = None;
            let mut btn_confirm_arm_seq: Option<u32> = None;
            let mut page: u8 = 0;
            let mut nmea = gps::NmeaParser::new();
            let mut gps_uart_buf = [0u8; 64];
            let mut last_gps_apply = Instant::now();
            let mut has_gps_fix = false;
            let mut gps_nmea_logged = false;
            loop {
                while let Ok(evt) = BLE_EVENT_QUEUE.try_receive() {
                    match evt {
                        BleLinkEvent::Connected(slot, info, rssi) => {
                            app.set_ble_peer_connected(slot, info, rssi);
                        }
                        BleLinkEvent::ConnectedDeferred(slot, info, rssi) => {
                            app.set_ble_peer_connected_deferred(slot, info, rssi);
                        }
                        BleLinkEvent::Subscribed(slot) => {
                            app.set_ble_slot_subscribed(slot);
                        }
                        BleLinkEvent::Disconnected(slot) => {
                            app.set_ble_peer_disconnected(slot);
                        }
                    }
                }
                while let Ok(pkt) = BLE_RX_QUEUE.try_receive() {
                    if let Some(frame) = pkt.buf.get(..pkt.len) {
                        app.on_ble_rx_frame(pkt.slot, frame, pkt.rssi);
                    }
                }
                app.poll();
                if let Some(reason) = app.reboot_requested_reason() {
                    if reason == kestrel_bench_app::RebootReason::FaultRecovery {
                        mark_wipe_incomplete_flag();
                    } else {
                        clear_wipe_incomplete_flag();
                    }
                    Timer::after(Duration::from_millis(50)).await;
                    esp_hal::system::software_reset();
                }
                while let Some(slot) = app.take_ble_disconnect_request() {
                    ble_piconet::request_disconnect(slot);
                }
                while !BLE_TX_QUEUE.is_full() {
                    let Some((len, origin, target)) = app.pop_ble_tx_frame_routed(&mut ble_tx_buf)
                    else {
                        break;
                    };
                    let mut pkt = BleFramePkt {
                        slot: origin.unwrap_or(ble_piconet::BLE_SLOT_ALL),
                        target_slot: target.unwrap_or(ble_piconet::BLE_SLOT_ALL),
                        buf: [0u8; kestrel_core::piconet::BLE_AUTH_MAX_FRAME_LEN],
                        len,
                        rssi: 0,
                    };
                    if let (Some(src), Some(dst)) = (ble_tx_buf.get(..len), pkt.buf.get_mut(..len))
                    {
                        dst.copy_from_slice(src);
                        let _ = BLE_TX_QUEUE.try_send(pkt);
                    }
                }

                // Drain external GNSS UART1 (Waveshare Air530 / ATGM336H on GPIO7/15 @ 9600)
                // and feed valid `$xxRMC` fixes into `kestrel-geotz` for offline timezone + clock.
                if gps_uart.read_ready() {
                    if let Ok(n) = gps_uart.read_buffered(&mut gps_uart_buf) {
                        for &b in gps_uart_buf.get(..n).unwrap_or(&[]) {
                            if let Some(fix) = nmea.push_byte(b) {
                                if !has_gps_fix || last_gps_apply.elapsed().as_millis() >= 30_000 {
                                    app.set_gps_location_and_utc(
                                        fix.lat_deg,
                                        fix.lon_deg,
                                        Some(fix.unix_secs as i64),
                                    );
                                    has_gps_fix = true;
                                    last_gps_apply = Instant::now();
                                }
                            }
                        }
                        if !gps_nmea_logged && nmea.valid_sentences() > 0 {
                            gps_nmea_logged = true;
                            app.log_line("[KESTREL GPS] NMEA detected on UART1 (GPIO7/15 @ 9600)");
                        }
                    }
                }

                // Station G2 user button (GPIO38 active-low): 5s fault wipe (`KA-56`), physical
                // companion pairing approval (`KA-30`), long press (>= 600 ms) transmits a signed
                // beacon, short press cycles OLED pages.
                if user_btn.is_low() {
                    if btn_down_since.is_none() {
                        btn_down_since = Some(Instant::now());
                        btn_pair_arm_sas = app.pairing_sas_armed_on_press();
                        btn_confirm_arm_seq = app.pending_confirm_armed_on_press();
                    }
                } else if let Some(t0) = btn_down_since.take() {
                    let held = t0.elapsed().as_millis();
                    let armed_sas = btn_pair_arm_sas.take();
                    let armed_confirm = btn_confirm_arm_seq.take();
                    app.clear_pairing_hold_arm();
                    if held >= 5_000 && app.is_fault_mode() {
                        let _ = app.trigger_factory_reset_recovery();
                    } else if held >= 400 && app.has_pending_companion_pairing() {
                        // KA-30 / Step 2.3: only approve if press began AFTER SAS finished drawing.
                        let _ = app.confirm_companion_pairing_if_armed(armed_sas, false);
                    } else if held >= 35 && app.has_pending_companion_pairing() {
                        if armed_sas.is_some() {
                            let _ = app.reject_companion_pairing();
                        }
                    } else if held >= 400 && app.has_pending_confirm() {
                        let _ = app.confirm_pending_action_if_armed(armed_confirm);
                    } else if held >= 35 && app.has_pending_confirm() {
                        let _ = app.reject_pending_action_if_armed(armed_confirm);
                    } else if held >= 3_000 {
                        let _ = app.open_enroll_window();
                    } else if held >= 35 && app.cancel_enroll_window() {
                        // Short tap during ENROLL OPEN cancels the enroll window cleanly.
                    } else if held >= 600 {
                        app.trigger_beacon();
                    } else if held >= 35 {
                        page = (page + 1) % 3;
                        app.set_ui_page(page);
                    }
                    app.clear_pending_confirm_hold_arm();
                }

                Timer::after(Duration::from_millis(2)).await;
            }
        };
        join(ble_fut, app_fut).await;
    }

    #[cfg(feature = "heltec-paper")]
    {
        use kestrel_bench_app::UiTheme;
        console.write_str(
            "\r\n[KESTREL] Starting Heltec Wireless Paper v1.1 (ESP32-S3 + SX1262 + JD79656 250x122)...\r\n",
        );

        let prg_btn = Input::new(hw.gpio0, InputConfig::default().with_pull(Pull::Up));
        let led = GpioLed {
            pin: Output::new(hw.gpio18, Level::Low, OutputConfig::default()),
        };

        // Power Vext (GPIO45 active-LOW) ON and let the rail stabilize BEFORE configuring SPI3
        // and panel GPIO outputs so no HIGH signal back-powers the unpowered panel through ESD diodes.
        let vext = Output::new(hw.gpio45, Level::Low, OutputConfig::default());
        delay.delay_millis(100);

        // Dedicated SPI3 for LCMEN2R13EFC1 (Fitipower JD79656) 2.13" E-Paper.
        // BUSY (GPIO7) is active-LOW on V1.1 JD79656 (`HIGH` = idle); `Pull::Down` ensures a
        // V1.2 (SSD1680 active-HIGH BUSY) or disconnected panel fails closed cleanly.
        #[allow(clippy::expect_used)] // Boot-time SPI3 EPD hardware init: fail-fast.
        let epd_spi = Spi::new(
            hw.spi3,
            SpiConfig::default()
                .with_frequency(Rate::from_mhz(4))
                .with_mode(SpiMode::_0),
        )
        .expect("SPI3 EPD init")
        .with_sck(hw.gpio3)
        .with_mosi(hw.gpio2);
        let epd_cs = Output::new(hw.gpio4, Level::High, OutputConfig::default());
        let epd_dc = Output::new(hw.gpio5, Level::Low, OutputConfig::default());
        let epd_rst = Output::new(hw.gpio6, Level::High, OutputConfig::default());
        let epd_busy = Input::new(hw.gpio7, InputConfig::default().with_pull(Pull::None));
        let epd =
            epd213::Jd79656Epaper::init(epd_spi, epd_cs, epd_dc, epd_rst, epd_busy, vext, delay);
        {
            use core::fmt::Write as _;
            let (pd, pu, s1, s2, busy_now) = epd.probe_telemetry();
            let mut epd_log: heapless::String<160> = heapless::String::new();
            let _ = write!(
                epd_log,
                "[KESTREL EPD] panel={} detected={} probe_pd={} probe_pu={} init_ms={}/{} busy={}\r\n",
                epd.panel_kind().as_str(),
                epd.is_panel_present(),
                pd as u8,
                pu as u8,
                s1,
                s2,
                busy_now
            );
            console.write_str(epd_log.as_str());
        }

        // Dedicated SPI2 for SX1262 (SCK=9, MOSI=10, MISO=11, NSS=8, RST=12, BUSY=13, DIO1=14).
        #[allow(clippy::expect_used)] // Boot-time SPI2 SX1262 hardware init: fail-fast.
        let spi = RefCell::new(
            Spi::new(
                hw.spi2,
                SpiConfig::default()
                    .with_frequency(Rate::from_mhz(4))
                    .with_mode(SpiMode::_0),
            )
            .expect("SPI2 SX1262 init")
            .with_sck(hw.gpio9)
            .with_mosi(hw.gpio10)
            .with_miso(hw.gpio11),
        );

        let cs = Output::new(hw.gpio8, Level::High, OutputConfig::default());
        let rst = Output::new(hw.gpio12, Level::High, OutputConfig::default());
        let busy = Input::new(hw.gpio13, InputConfig::default().with_pull(Pull::None));
        let dio1 = Input::new(hw.gpio14, InputConfig::default().with_pull(Pull::None));

        let bus = SharedSpiSx1262Bus {
            spi: &spi,
            cs,
            rst,
            busy,
            dio1,
            rf_sw: None,
            delay,
        };

        let flash = EspRawFlash(FlashStorage::new(hw.flash));
        #[allow(clippy::expect_used)] // Boot-time hardware TRNG init: fail-fast.
        let mut storage = ResilientFlashStorage::new_unopened(
            flash,
            EspHwRng {
                rng: Trng::try_new().expect("hardware TRNG"),
            },
            KENC_SLOT_A_OFFSET,
            KENC_SLOT_B_OFFSET,
            KENC_DEK_OFFSET,
        );
        if !boot_wipe_incomplete {
            storage.open_in_place();
        }

        let mut app = BenchApp::new_persistent_staged(
            "heltec-paper",
            NodeRole::Client,
            bus,
            hw_cfg,
            console,
            rng,
            clock,
            led,
            epd,
            &mut storage,
        );
        app.set_default_ui_theme(UiTheme::Light);
        // Security (MUST 2): Heltec Wireless Paper's only user button (GPIO0) is driven directly
        // by the CP2102 USB-UART DTR/RTS auto-program transistor (`DTR=1, RTS=0` pulls GPIO0 LOW
        // without resetting EN). Disable local GPIO0 pairing approval so a USB host can never
        // self-approve companion pairing.
        app.set_local_pairing_confirm_supported(false);
        app.finish_persistent_boot();
        if boot_wipe_incomplete {
            app.latch_boot_wipe_incomplete();
        }
        Uart0Console.write_str(
            "[KESTREL SEC] heltec-paper local GPIO0 pairing disabled (CP2102 DTR shares GPIO0)\r\n",
        );
        {
            use kestrel_bench_app::DisplaySink as _;
            let mut diag: heapless::String<256> = heapless::String::new();
            app.display_mut().dump_diagnostics(false, &mut |s| {
                let _ = diag.push_str(s);
            });
            Uart0Console.write_str(diag.as_str());
        }

        let local_info = PiconetInfoRecord {
            proto_ver: KS_BLE_PROTO_VERSION,
            node_id: app.node_id(),
            role_flags: ROLE_FLAG_HANDHELD,
            gw_family_mask: 0,
            max_frame_len: LORA_MAX_FRAME_LEN as u16,
        };
        #[allow(clippy::expect_used)] // Boot-time BLE controller init: fail-fast.
        let bt_connector =
            BleConnector::new(hw.bt, Default::default()).expect("BLE connector init");

        let ble_fut = ble_piconet::run_ble_piconet(bt_connector, local_info, !app.is_fault_mode());
        let uart_tx_fut = async move {
            let mut chunk = [0u8; 64];
            loop {
                let n = UART0_TX_RING.lock(|r| r.borrow_mut().pop_chunk(&mut chunk));
                if n > 0 {
                    let mut off = 0usize;
                    while off < n {
                        let Some(slice) = chunk.get(off..n) else {
                            break;
                        };
                        match uart0_tx.write_async(slice).await {
                            Ok(w) if w > 0 => off += w,
                            _ => break,
                        }
                    }
                } else {
                    UART0_TX_SIG.wait().await;
                }
            }
        };
        let uart_rx_fut = async move {
            let mut rx_buf = [0u8; 64];
            loop {
                match uart0_rx.read_async(&mut rx_buf).await {
                    Ok(n) if n > 0 => {
                        for &b in rx_buf.get(..n).unwrap_or(&[]) {
                            let _ = UART0_RX_CH.try_send(b);
                        }
                    }
                    _ => {
                        Timer::after(Duration::from_millis(5)).await;
                    }
                }
            }
        };
        let app_fut = async {
            const MIN_APPROVE_HOLD_MS: u64 = 400;
            const MAX_APPROVE_HOLD_MS: u64 = 3_000;
            const MIN_FAULT_WIPE_HOLD_MS: u64 = 5_000;
            const MAX_FAULT_WIPE_HOLD_MS: u64 = 10_000;
            const MIN_IDLE_HIGH_ARM_MS: u64 = 100;
            const MIN_PAIRING_SETTLE_REJECT_MS: u64 = 250;

            let mut ble_tx_buf = [0u8; kestrel_core::piconet::BLE_AUTH_MAX_FRAME_LEN];
            let mut btn_high_since: Option<Instant> = None;
            let mut btn_armed = false;
            let mut btn_down_since: Option<Instant> = None;
            let mut btn_pair_arm_sas: Option<u32> = None;
            let mut btn_pressed_during_pairing = false;
            let mut btn_dtr_warned = false;
            let mut pairing_started_at: Option<Instant> = None;
            let mut page: u8 = 0;
            let mut last_logged_pof: u32 = app.display_mut().pof_count();
            loop {
                while let Ok(evt) = BLE_EVENT_QUEUE.try_receive() {
                    match evt {
                        BleLinkEvent::Connected(slot, info, rssi) => {
                            app.set_ble_peer_connected(slot, info, rssi);
                        }
                        BleLinkEvent::ConnectedDeferred(slot, info, rssi) => {
                            app.set_ble_peer_connected_deferred(slot, info, rssi);
                        }
                        BleLinkEvent::Subscribed(slot) => {
                            app.set_ble_slot_subscribed(slot);
                        }
                        BleLinkEvent::Disconnected(slot) => {
                            app.set_ble_peer_disconnected(slot);
                        }
                    }
                }
                while let Ok(pkt) = BLE_RX_QUEUE.try_receive() {
                    if let Some(frame) = pkt.buf.get(..pkt.len) {
                        app.on_ble_rx_frame(pkt.slot, frame, pkt.rssi);
                    }
                }
                app.poll();
                let cur_pof = app.display_mut().pof_count();
                if cur_pof != last_logged_pof {
                    last_logged_pof = cur_pof;
                    use kestrel_bench_app::DisplaySink as _;
                    let mut diag: heapless::String<256> = heapless::String::new();
                    app.display_mut().dump_diagnostics(false, &mut |s| {
                        let _ = diag.push_str(s);
                    });
                    Uart0Console.write_str(diag.as_str());
                }
                if let Some(reason) = app.reboot_requested_reason() {
                    if reason == kestrel_bench_app::RebootReason::FaultRecovery {
                        mark_wipe_incomplete_flag();
                    } else {
                        clear_wipe_incomplete_flag();
                    }
                    Timer::after(Duration::from_millis(50)).await;
                    esp_hal::system::software_reset();
                }
                while let Some(slot) = app.take_ble_disconnect_request() {
                    ble_piconet::request_disconnect(slot);
                }
                while !BLE_TX_QUEUE.is_full() {
                    let Some((len, origin, target)) = app.pop_ble_tx_frame_routed(&mut ble_tx_buf)
                    else {
                        break;
                    };
                    let mut pkt = BleFramePkt {
                        slot: origin.unwrap_or(ble_piconet::BLE_SLOT_ALL),
                        target_slot: target.unwrap_or(ble_piconet::BLE_SLOT_ALL),
                        buf: [0u8; kestrel_core::piconet::BLE_AUTH_MAX_FRAME_LEN],
                        len,
                        rssi: 0,
                    };
                    if let (Some(src), Some(dst)) = (ble_tx_buf.get(..len), pkt.buf.get_mut(..len))
                    {
                        dst.copy_from_slice(src);
                        let _ = BLE_TX_QUEUE.try_send(pkt);
                    }
                }

                let pairing_active = app.has_pending_companion_pairing();
                if pairing_active {
                    if pairing_started_at.is_none() {
                        pairing_started_at = Some(Instant::now());
                    }
                } else {
                    pairing_started_at = None;
                }

                // Heltec Wireless Paper PRG button (GPIO0 active-low) with CP2102 DTR/GPIO0 guard:
                // CP2102 auto-program circuits pull GPIO0 LOW on DTR=1/RTS=0 without resetting EN.
                // Security (MUST 2): GPIO0 NEVER approves companion pairing on this board; it is
                // limited to page cycling, manual beacons, pairing rejection, and fault-mode wipe.
                // Require GPIO0 cleanly HIGH >= 100 ms before arming a fresh falling edge; a
                // stuck-LOW DTR line > 3.5 s is ignored and logged.
                if prg_btn.is_low() {
                    btn_high_since = None;
                    if btn_down_since.is_none() {
                        btn_down_since = Some(Instant::now());
                        btn_pressed_during_pairing = btn_armed && pairing_active;
                        btn_pair_arm_sas = if btn_armed {
                            app.pairing_sas_armed_on_press()
                        } else {
                            None
                        };
                        btn_dtr_warned = false;
                    } else if !btn_dtr_warned
                        && !app.is_fault_mode()
                        && btn_down_since
                            .is_some_and(|t0| t0.elapsed().as_millis() > MAX_APPROVE_HOLD_MS + 500)
                    {
                        btn_dtr_warned = true;
                        UART0_TX_RING.lock(|r| {
                            r.borrow_mut()
                                .push_bytes(b"[KESTREL BTN] gpio0_held_low_dtr_guard ignored\r\n");
                        });
                        UART0_TX_SIG.signal(());
                    }
                } else if let Some(t0) = btn_down_since.take() {
                    let held = t0.elapsed().as_millis();
                    let was_armed = btn_armed;
                    let was_pairing_edge = btn_pressed_during_pairing;
                    let armed_sas = btn_pair_arm_sas.take();
                    app.clear_pairing_hold_arm();
                    btn_pressed_during_pairing = false;
                    btn_dtr_warned = false;
                    btn_armed = false;
                    btn_high_since = Some(Instant::now());

                    if was_armed
                        && (MIN_FAULT_WIPE_HOLD_MS..=MAX_FAULT_WIPE_HOLD_MS).contains(&held)
                        && app.is_fault_mode()
                    {
                        let _ = app.trigger_factory_reset_recovery();
                    } else if pairing_active {
                        // Security (MUST 2): Never approve companion pairing from GPIO0 on Heltec
                        // Wireless Paper (CP2102 DTR can synthesize arbitrary GPIO0 holds).
                        let _ = armed_sas;
                        if was_pairing_edge
                            && (80..MIN_APPROVE_HOLD_MS).contains(&held)
                            && pairing_started_at.is_some_and(|p| {
                                p.elapsed().as_millis() >= MIN_PAIRING_SETTLE_REJECT_MS
                            })
                        {
                            let _ = app.reject_companion_pairing();
                        }
                    } else if was_armed && held <= MAX_APPROVE_HOLD_MS {
                        if held >= 600 {
                            app.trigger_beacon();
                        } else if held >= 35 {
                            page = (page + 1) % 5;
                            app.set_ui_page(page);
                        }
                    }
                } else if let Some(h0) = btn_high_since {
                    if !btn_armed && h0.elapsed().as_millis() >= MIN_IDLE_HIGH_ARM_MS {
                        btn_armed = true;
                    }
                } else {
                    btn_high_since = Some(Instant::now());
                }

                Timer::after(Duration::from_millis(2)).await;
            }
        };
        join(join(ble_fut, app_fut), join(uart_tx_fut, uart_rx_fut)).await;
    }

    #[cfg(feature = "tdongle-s3")]
    {
        console.write_str(
            "\r\n[KESTREL] Starting LilyGO T-Dongle-S3 (ESP32-S3 BLE 5.0 Dongle + ST7735S 160x80 IPS + APA102)...\r\n",
        );

        let mut apa_led = Apa102Led {
            din: Output::new(hw.gpio40, Level::Low, OutputConfig::default()),
            clk: Output::new(hw.gpio39, Level::Low, OutputConfig::default()),
        };
        apa_led.set_rgb(0, 24, 48, 2);

        let user_btn = Input::new(hw.gpio0, InputConfig::default().with_pull(Pull::Up));

        #[allow(clippy::expect_used)] // Boot-time SPI2 display hardware init: fail-fast.
        let spi = Spi::new(
            hw.spi2,
            SpiConfig::default()
                .with_frequency(Rate::from_mhz(26))
                .with_mode(SpiMode::_0),
        )
        .expect("SPI2 init")
        .with_sck(hw.gpio5)
        .with_mosi(hw.gpio3);

        let tft_cs = Output::new(hw.gpio4, Level::High, OutputConfig::default());
        let tft_dc = Output::new(hw.gpio2, Level::Low, OutputConfig::default());
        let tft_rst = Output::new(hw.gpio1, Level::High, OutputConfig::default());
        let tft_bl = Output::new(hw.gpio38, Level::High, OutputConfig::default());
        let tft = display::st7735::St7735Tft::init(spi, tft_cs, tft_dc, tft_rst, tft_bl, &delay);

        let bus = NullSx126xBus { delay };
        let flash = EspRawFlash(FlashStorage::new(hw.flash));
        #[allow(clippy::expect_used)] // Boot-time hardware TRNG init: fail-fast.
        let mut storage = ResilientFlashStorage::new_unopened(
            flash,
            EspHwRng {
                rng: Trng::try_new().expect("hardware TRNG"),
            },
            KENC_SLOT_A_OFFSET,
            KENC_SLOT_B_OFFSET,
            KENC_DEK_OFFSET,
        );
        if !boot_wipe_incomplete {
            storage.open_in_place();
        }

        let mut app = BenchApp::new_persistent_staged(
            "t-dongle-s3",
            NodeRole::Client,
            bus,
            hw_cfg,
            console,
            rng,
            clock,
            NoopLed,
            tft,
            &mut storage,
        );
        app.set_ble_only_mode();
        #[cfg(feature = "ble-peripheral")]
        {
            app.set_ble_hub_mode(true);
        }
        app.finish_persistent_boot();
        if boot_wipe_incomplete {
            app.latch_boot_wipe_incomplete();
        }

        #[cfg(feature = "ble-peripheral")]
        let role_flags = ROLE_FLAG_HANDHELD | ROLE_FLAG_ROUTER | ROLE_FLAG_GATEWAY;
        #[cfg(not(feature = "ble-peripheral"))]
        let role_flags = ROLE_FLAG_HANDHELD;

        let local_info = PiconetInfoRecord {
            proto_ver: KS_BLE_PROTO_VERSION,
            node_id: app.node_id(),
            role_flags,
            gw_family_mask: 0,
            max_frame_len: LORA_MAX_FRAME_LEN as u16,
        };
        #[allow(clippy::expect_used)] // Boot-time BLE controller init: fail-fast.
        let bt_connector =
            BleConnector::new(hw.bt, Default::default()).expect("BLE connector init");

        let ble_fut = ble_piconet::run_ble_piconet(bt_connector, local_info, !app.is_fault_mode());
        let app_fut = async {
            use core::sync::atomic::Ordering;
            let mut ble_tx_buf = [0u8; kestrel_core::piconet::BLE_AUTH_MAX_FRAME_LEN];
            let mut btn_down_since: Option<Instant> = None;
            let mut btn_pair_arm_sas: Option<u32> = None;
            let mut btn_confirm_arm_seq: Option<u32> = None;
            let mut page: u8 = 0;
            let mut last_led_update = Instant::now();
            let mut last_in_seq = display::st7735::INCOMING_MSG_SEQ.load(Ordering::Relaxed);
            let mut last_out_seq = display::st7735::OUTGOING_MSG_SEQ.load(Ordering::Relaxed);
            // (start_time, is_incoming)
            let mut msg_pulse: Option<(Instant, bool)> = None;
            let led_epoch = Instant::now();
            loop {
                while let Ok(evt) = BLE_EVENT_QUEUE.try_receive() {
                    match evt {
                        BleLinkEvent::Connected(slot, info, rssi) => {
                            app.set_ble_peer_connected(slot, info, rssi);
                        }
                        BleLinkEvent::ConnectedDeferred(slot, info, rssi) => {
                            app.set_ble_peer_connected_deferred(slot, info, rssi);
                        }
                        BleLinkEvent::Subscribed(slot) => {
                            app.set_ble_slot_subscribed(slot);
                        }
                        BleLinkEvent::Disconnected(slot) => {
                            app.set_ble_peer_disconnected(slot);
                        }
                    }
                }
                while let Ok(pkt) = BLE_RX_QUEUE.try_receive() {
                    if let Some(frame) = pkt.buf.get(..pkt.len) {
                        app.on_ble_rx_frame(pkt.slot, frame, pkt.rssi);
                    }
                }
                let ul_up = ble_piconet::is_uplink_connected();
                let ul_en = app.ble_uplink_enabled();
                let peer_cnt = app.ble_connected_count() as u8;
                let prev_cnt = display::st7735::BLE_PEER_COUNT.swap(peer_cnt, Ordering::Relaxed);
                let prev_en = display::st7735::UPLINK_ENABLED.swap(ul_en, Ordering::Relaxed);
                let prev_up = display::st7735::UPLINK_CONNECTED.swap(ul_up, Ordering::Relaxed);
                if prev_cnt != peer_cnt || prev_en != ul_en || prev_up != ul_up {
                    app.mark_display_dirty();
                }
                app.set_ble_uplink_connected(ul_up);
                app.poll();
                if let Some(reason) = app.reboot_requested_reason() {
                    if reason == kestrel_bench_app::RebootReason::FaultRecovery {
                        mark_wipe_incomplete_flag();
                    } else {
                        clear_wipe_incomplete_flag();
                    }
                    Timer::after(Duration::from_millis(50)).await;
                    esp_hal::system::software_reset();
                }
                if let Some((en, target_id)) = app.take_ble_uplink_request() {
                    ble_piconet::configure_uplink(en, target_id);
                }
                while let Some(slot) = app.take_ble_disconnect_request() {
                    ble_piconet::request_disconnect(slot);
                }
                while !BLE_TX_QUEUE.is_full() {
                    let Some((len, origin, target)) = app.pop_ble_tx_frame_routed(&mut ble_tx_buf)
                    else {
                        break;
                    };
                    let mut pkt = BleFramePkt {
                        slot: origin.unwrap_or(ble_piconet::BLE_SLOT_ALL),
                        target_slot: target.unwrap_or(ble_piconet::BLE_SLOT_ALL),
                        buf: [0u8; kestrel_core::piconet::BLE_AUTH_MAX_FRAME_LEN],
                        len,
                        rssi: 0,
                    };
                    if let (Some(src), Some(dst)) = (ble_tx_buf.get(..len), pkt.buf.get_mut(..len))
                    {
                        dst.copy_from_slice(src);
                        let _ = BLE_TX_QUEUE.try_send(pkt);
                    }
                }

                // Trigger transient pulses ONLY on real user chat messages (never protocol chatter).
                let cur_in = display::st7735::INCOMING_MSG_SEQ.load(Ordering::Relaxed);
                if cur_in != last_in_seq {
                    last_in_seq = cur_in;
                    msg_pulse = Some((Instant::now(), true));
                }
                let cur_out = display::st7735::OUTGOING_MSG_SEQ.load(Ordering::Relaxed);
                if cur_out != last_out_seq {
                    last_out_seq = cur_out;
                    if msg_pulse.is_none() {
                        msg_pulse = Some((Instant::now(), false));
                    }
                }

                // Smooth 50 Hz APA102 RGB LED:
                // - 0..1.2 s after boot: smooth HSB rainbow flourish (full-spectrum self-test)
                // - Incoming user message: warm gold/white double-pulse (1.5 s)
                // - Outgoing user message: crisp cyan-white confirm swell (0.36 s)
                // - Steady-state calm 3.6 s organic breath:
                //     * Soft Cyan  = listening / scanning for BLE mesh peers
                //     * Emerald    = BLE piconet linked & active
                //     * Warm Amber = companion pairing awaits button hold
                //     * Crimson    = fault mode
                if last_led_update.elapsed().as_millis() >= 20 {
                    last_led_update = Instant::now();
                    let up_ms = led_epoch.elapsed().as_millis() as u32;
                    if up_ms < 1_200 {
                        let hue = ((up_ms * 360) / 1_200) as u16;
                        // Smooth fade-in (0..180 ms) and gentle settle (960..1200 ms)
                        let val = if up_ms < 180 {
                            ((up_ms * 220) / 180) as u8
                        } else if up_ms > 960 {
                            (60 + ((1_200 - up_ms) * 160) / 240) as u8
                        } else {
                            220
                        };
                        let (r, g, b) = Apa102Led::hsv_to_rgb(hue, 235, val);
                        apa_led.set_rgb(r, g, b, 6);
                    } else {
                        if let Some((t_msg, is_incoming)) = msg_pulse {
                            let ms = t_msg.elapsed().as_millis() as u32;
                            if is_incoming {
                                if ms >= 1_500 {
                                    msg_pulse = None;
                                } else {
                                    let level: u32 = if ms < 175 {
                                        (ms * 255) / 175
                                    } else if ms < 350 {
                                        ((350 - ms) * 255) / 175
                                    } else if ms < 500 {
                                        18
                                    } else if ms < 675 {
                                        ((ms - 500) * 255) / 175
                                    } else {
                                        ((1_500 - ms) * 255) / 825
                                    };
                                    let r = ((255 * level) / 255) as u8;
                                    let g = ((210 * level) / 255) as u8;
                                    let b = ((90 * level) / 255) as u8;
                                    apa_led.set_rgb(r, g, b, 10);
                                }
                            } else if ms >= 360 {
                                msg_pulse = None;
                            } else {
                                let level: u32 = if ms < 120 {
                                    (ms * 255) / 120
                                } else {
                                    ((360 - ms) * 255) / 240
                                };
                                let r = ((120 * level) / 255) as u8;
                                let g = ((230 * level) / 255) as u8;
                                let b = ((255 * level) / 255) as u8;
                                apa_led.set_rgb(r, g, b, 8);
                            }
                        }
                        if msg_pulse.is_none() {
                            if let Some((mr, mg, mb)) =
                                app.modal_led_pattern().sample_rgb(u64::from(up_ms))
                            {
                                apa_led.set_rgb(mr, mg, mb, 6);
                            } else {
                                let phase = (up_ms - 1_200) % 3_600;
                                let tri = if phase < 1_800 { phase } else { 3_600 - phase };
                                let eased = (tri * tri) / (1_800 * 1_800 / 255);
                                let (r, g, b, bri) =
                                    if display::st7735::BLE_LINKED.load(Ordering::Relaxed) {
                                        (
                                            0,
                                            (10 + (eased * 95) / 255) as u8,
                                            (4 + (eased * 34) / 255) as u8,
                                            3,
                                        )
                                    } else {
                                        (
                                            0,
                                            (6 + (eased * 58) / 255) as u8,
                                            (14 + (eased * 115) / 255) as u8,
                                            3,
                                        )
                                    };
                                apa_led.set_rgb(r, g, b, bri);
                            }
                        }
                    }
                }

                // LilyGO T-Dongle-S3 BOOT/User button (GPIO0 active-low): 5s fault wipe (`KA-56`),
                // pairing approval (`KA-30`), long press (>= 600 ms) transmits a signed beacon,
                // short press cycles ST7735S UI pages (DASH -> CHAT -> PEERS -> BLE -> INFO).
                if user_btn.is_low() {
                    if btn_down_since.is_none() {
                        btn_down_since = Some(Instant::now());
                        btn_pair_arm_sas = app.pairing_sas_armed_on_press();
                        btn_confirm_arm_seq = app.pending_confirm_armed_on_press();
                    }
                } else if let Some(t0) = btn_down_since.take() {
                    let held = t0.elapsed().as_millis();
                    let armed_sas = btn_pair_arm_sas.take();
                    let armed_confirm = btn_confirm_arm_seq.take();
                    app.clear_pairing_hold_arm();
                    if held >= 5_000 && app.is_fault_mode() {
                        let _ = app.trigger_factory_reset_recovery();
                    } else if held >= 400 && app.has_pending_companion_pairing() {
                        // KA-30 / Step 2.3: only approve if press began AFTER SAS finished drawing.
                        let _ = app.confirm_companion_pairing_if_armed(armed_sas, false);
                    } else if held >= 35 && app.has_pending_companion_pairing() {
                        if armed_sas.is_some() {
                            let _ = app.reject_companion_pairing();
                        }
                    } else if held >= 400 && app.has_pending_confirm() {
                        let _ = app.confirm_pending_action_if_armed(armed_confirm);
                    } else if held >= 35 && app.has_pending_confirm() {
                        let _ = app.reject_pending_action_if_armed(armed_confirm);
                    } else if held >= 3_000 {
                        let _ = app.open_enroll_window();
                    } else if held >= 35 && app.cancel_enroll_window() {
                        // Short tap during ENROLL OPEN cancels the enroll window cleanly.
                    } else if held >= 600 {
                        app.trigger_beacon();
                    } else if held >= 35 {
                        page = (page + 1) % 5;
                        app.set_ui_page(page);
                    }
                    app.clear_pending_confirm_hold_arm();
                }

                Timer::after(Duration::from_millis(2)).await;
            }
        };
        join(ble_fut, app_fut).await;
    }
}
