// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Kestrel v1 bare-metal `#![no_std]` firmware for Nordic nRF52840 SX1262 boards:
//! - `--features techo` (default): **LilyGO T-Echo v1** (SX1262 `SCK=P0.19, MOSI=P0.22,
//!   MISO=P0.23, CS=P0.24, RST=P0.25, BUSY=P0.17, DIO1=P0.20`, SSD1681 200x200 E-Paper
//!   `SCK=P0.31, MOSI=P0.29, CS=P0.30, DC=P0.28, RST=P0.02, BUSY=P0.03, BL=P1.11`,
//!   L76K GPS `RX=P1.09, TX=P1.08, WAKE=P1.02, RST=P1.05`, UserBtn `P1.10`, Touch `P0.11`,
//!   RGB LED `G=P1.01, R=P1.03, B=P0.14`, PowerEn `P0.12/P0.13`)
//! - `--features techo-lite`: **LilyGO T-Echo Lite** (RT9080_EN `P0.30`, SX1262 S62F
//!   `SCK=P0.13, MOSI=P0.15, MISO=P0.17, CS=P0.11, RST=P0.07, BUSY=P0.14, DIO1=P1.08`,
//!   AcSiP Mode A external RF switch `VC1=P0.27, VC2=P1.01`, SSD1681 176x192 E-Paper
//!   `SCK=P0.19, MOSI=P0.20, CS=P0.22, DC=P0.21, RST=P0.28, BUSY=P0.03, BS1=P1.12`,
//!   Boot/UserBtn `P0.24`, LEDs `P1.07/P1.05/P1.14`, optional L76K GPS header)

#![no_std]
#![no_main]

mod epaper;
mod gps;

use core::cell::RefCell;

use embassy_executor::Spawner;
use embassy_nrf::gpio::{Input, Level, Output, OutputDrive, Pull};
use embassy_nrf::nvmc::Nvmc;
#[cfg(feature = "dev-1200-dfu")]
use embassy_nrf::pac;
use embassy_nrf::rng::Rng;
use embassy_nrf::spim::{self, Spim};
use embassy_nrf::uarte::{self, UarteRx};
use embassy_nrf::usb::vbus_detect::HardwareVbusDetect;
use embassy_nrf::usb::{self, Driver as UsbDriver};
use embassy_nrf::{bind_interrupts, peripherals};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::blocking_mutex::Mutex;
use embassy_time::{Duration, Instant, Timer};
use embassy_usb::class::cdc_acm::{CdcAcmClass, State as CdcState};
use embassy_usb::Builder as UsbBuilder;
use embedded_storage::nor_flash::{NorFlash, ReadNorFlash};
use kestrel_bench_app::storage::{KencFlashStorage, RawFlash, SECTOR_SIZE};
use kestrel_bench_app::{BenchApp, SerialConsole, StatusLed, UiTheme};
use kestrel_core::routing::NodeRole;
use kestrel_hal::{CryptoRng, MonotonicClock, RadioError, RngError, StorageError};
use kestrel_radio_sx126x::{Sx126xBus, Sx126xHardwareConfig, Sx126xVariant, TcxoVoltage};
use panic_halt as _;
use static_cell::StaticCell;

bind_interrupts!(struct Irqs {
    USBD => usb::InterruptHandler<peripherals::USBD>;
    CLOCK_POWER => usb::vbus_detect::InterruptHandler;
    RNG => embassy_nrf::rng::InterruptHandler<peripherals::RNG>;
    SPI2 => spim::InterruptHandler<peripherals::SPI2>;
    SPIM3 => spim::InterruptHandler<peripherals::SPI3>;
    UARTE0 => uarte::InterruptHandler<peripherals::UARTE0>;
});

// Top 3 user-flash pages below Adafruit nRF52 Bootloader (`0x000F4000`) & LittleFS (`0x000ED000`).
const KENC_SLOT_A_OFFSET: u32 = 0x000E_8000;
const KENC_SLOT_B_OFFSET: u32 = 0x000E_9000;
const KENC_DEK_OFFSET: u32 = 0x000E_A000;

#[cfg(feature = "dev-1200-dfu")]
/// Adafruit nRF52 Bootloader magic value in `POWER.GPREGRET` for Serial DFU entry.
const DFU_MAGIC_SERIAL_ONLY_RESET: u8 = 0x4E;

#[cfg(feature = "dev-1200-dfu")]
fn enter_serial_dfu_bootloader() -> ! {
    // Write Serial DFU magic (`0x4E`, or `0x57` for UF2+Serial) into GPREGRET and reset.
    pac::POWER.gpregret().write(|w| w.set_gpregret(DFU_MAGIC_SERIAL_ONLY_RESET));
    cortex_m::peripheral::SCB::sys_reset();
}

// ---------------- Lock-free-style Byte Ring Buffers for USB-CDC SerialConsole ----------------

struct ByteRing<const N: usize> {
    buf: [u8; N],
    head: usize,
    tail: usize,
}

impl<const N: usize> ByteRing<N> {
    const fn new() -> Self {
        Self {
            buf: [0u8; N],
            head: 0,
            tail: 0,
        }
    }

    fn push(&mut self, b: u8) {
        let next = (self.head + 1) % N;
        if next != self.tail {
            self.buf[self.head] = b;
            self.head = next;
        }
    }

    fn pop(&mut self) -> Option<u8> {
        if self.tail == self.head {
            return None;
        }
        let b = self.buf[self.tail];
        self.tail = (self.tail + 1) % N;
        Some(b)
    }

    fn pop_chunk(&mut self, dst: &mut [u8]) -> usize {
        let mut n = 0;
        while n < dst.len() {
            match self.pop() {
                Some(b) => {
                    dst[n] = b;
                    n += 1;
                }
                None => break,
            }
        }
        n
    }
}

static USB_TX_RING: Mutex<CriticalSectionRawMutex, RefCell<ByteRing<16384>>> =
    Mutex::new(RefCell::new(ByteRing::new()));
static USB_RX_RING: Mutex<CriticalSectionRawMutex, RefCell<ByteRing<1024>>> =
    Mutex::new(RefCell::new(ByteRing::new()));
static GPS_RX_RING: Mutex<CriticalSectionRawMutex, RefCell<ByteRing<256>>> =
    Mutex::new(RefCell::new(ByteRing::new()));

struct UsbCdcConsole;

impl SerialConsole for UsbCdcConsole {
    fn write_str(&mut self, s: &str) {
        USB_TX_RING.lock(|r| {
            let mut ring = r.borrow_mut();
            for &b in s.as_bytes() {
                ring.push(b);
            }
        });
    }

    fn try_read_byte(&mut self) -> Option<u8> {
        USB_RX_RING.lock(|r| r.borrow_mut().pop())
    }
}

// ---------------- Hardware Adapters (Clock, RNG, Flash, LED, SX1262 Bus) ----------------

struct NrfClock {
    start: Instant,
}

impl MonotonicClock for NrfClock {
    fn now_ms(&self) -> u64 {
        self.start.elapsed().as_millis()
    }
}

struct NrfHwRng<'a, 'd> {
    rng: &'a RefCell<Rng<'d, embassy_nrf::mode::Blocking>>,
}

impl CryptoRng for NrfHwRng<'_, '_> {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.rng.borrow_mut().blocking_fill_bytes(dest);
        Ok(())
    }
}

struct NrfNvmcFlash<'d>(Nvmc<'d>);

impl RawFlash for NrfNvmcFlash<'_> {
    fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), StorageError> {
        self.0.read(offset, buf).map_err(|_| StorageError::Io)
    }

    fn erase_sector(&mut self, offset: u32) -> Result<(), StorageError> {
        self.0
            .erase(offset, offset.saturating_add(SECTOR_SIZE as u32))
            .map_err(|_| StorageError::Io)
    }

    fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), StorageError> {
        // nRF52840 NVMC writes require 4-byte aligned length/address; pad tail with 0xFF if needed.
        let mut aligned = [0xFFu8; 256];
        let mut off = offset;
        for chunk in data.chunks(256) {
            let padded_len = (chunk.len() + 3) & !3;
            aligned[..padded_len].fill(0xFF);
            aligned[..chunk.len()].copy_from_slice(chunk);
            self.0
                .write(off, &aligned[..padded_len])
                .map_err(|_| StorageError::Io)?;
            off = off.saturating_add(padded_len as u32);
        }
        Ok(())
    }
}

struct ActiveLowLed<'d> {
    pin: Output<'d>,
}

impl StatusLed for ActiveLowLed<'_> {
    fn set(&mut self, on: bool) {
        if on {
            self.pin.set_low();
        } else {
            self.pin.set_high();
        }
    }
}

struct NrfSx1262Bus<'d> {
    spi: Spim<'d>,
    cs: Output<'d>,
    rst: Output<'d>,
    busy: Input<'d>,
    dio1: Input<'d>,
    rf_vc1: Option<Output<'d>>,
    rf_vc2: Option<Output<'d>>,
}

impl Sx126xBus for NrfSx1262Bus<'_> {
    fn spi_transfer_in_place(&mut self, buf: &mut [u8]) -> Result<(), RadioError> {
        self.cs.set_low();
        let res = self.spi.blocking_transfer_in_place(buf);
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
        let end = Instant::now() + Duration::from_millis(u64::from(ms));
        while Instant::now() < end {}
    }

    fn set_rf_switch(&mut self, tx: bool) {
        // AcSiP S62F Mode A (T-Echo Lite): TX -> VC1=HIGH, VC2=LOW; RX -> VC1=LOW, VC2=HIGH.
        if let (Some(vc1), Some(vc2)) = (self.rf_vc1.as_mut(), self.rf_vc2.as_mut()) {
            if tx {
                vc1.set_high();
                vc2.set_low();
            } else {
                vc1.set_low();
                vc2.set_high();
            }
        }
    }
}

// ---------------- Async USB-CDC ACM + 1200-Baud DFU Task ----------------

#[embassy_executor::task]
async fn usb_task(
    mut usb: embassy_usb::UsbDevice<'static, UsbDriver<'static, HardwareVbusDetect>>,
) {
    usb.run().await;
}

#[embassy_executor::task]
async fn usb_cdc_io_task(
    mut cdc: CdcAcmClass<'static, UsbDriver<'static, HardwareVbusDetect>>,
) {
    let mut rx_buf = [0u8; 64];
    let mut tx_buf = [0u8; 64];
    loop {
        cdc.wait_connection().await;
        loop {
            // Security (KST-10): 1200-baud auto-DFU is disabled by default; require physical
            // double-tap Reset unless built explicitly with `--features dev-1200-dfu`.
            #[cfg(feature = "dev-1200-dfu")]
            if cdc.line_coding().data_rate() == 1200 {
                Timer::after(Duration::from_millis(40)).await;
                enter_serial_dfu_bootloader();
            }

            // Drain outbound console bytes in 64-byte USB bulk packets (+ ZLP when exact 64 B).
            let (tx_n, more_pending) = USB_TX_RING.lock(|r| {
                let mut ring = r.borrow_mut();
                let n = ring.pop_chunk(&mut tx_buf);
                let more = ring.head != ring.tail;
                (n, more)
            });
            if tx_n > 0 {
                if cdc.write_packet(&tx_buf[..tx_n]).await.is_err() {
                    break;
                }
                if tx_n == tx_buf.len() && !more_pending {
                    let _ = cdc.write_packet(&[]).await;
                }
            }

            // Poll inbound USB packets with a short 8 ms timeout so TX stays snappy.
            match embassy_futures::select::select(
                cdc.read_packet(&mut rx_buf),
                Timer::after(Duration::from_millis(8)),
            )
            .await
            {
                embassy_futures::select::Either::First(Ok(n)) => {
                    USB_RX_RING.lock(|r| {
                        let mut ring = r.borrow_mut();
                        for &b in &rx_buf[..n] {
                            ring.push(b);
                        }
                    });
                }
                embassy_futures::select::Either::First(Err(_)) => break,
                embassy_futures::select::Either::Second(()) => {}
            }
        }
    }
}

#[embassy_executor::task]
async fn gps_rx_task(mut rx: UarteRx<'static>) {
    let mut buf = [0u8; 16];
    loop {
        if rx.read(&mut buf).await.is_ok() {
            GPS_RX_RING.lock(|r| {
                let mut ring = r.borrow_mut();
                for &b in &buf {
                    ring.push(b);
                }
            });
        } else {
            Timer::after(Duration::from_millis(20)).await;
        }
    }
}

// ---------------- Main Entry ----------------

#[embassy_executor::main]
async fn main(spawner: Spawner) {
    let mut cfg = embassy_nrf::config::Config::default();
    cfg.hfclk_source = embassy_nrf::config::HfclkSource::ExternalXtal;
    cfg.lfclk_source = embassy_nrf::config::LfclkSource::InternalRC;
    cfg.debug = embassy_nrf::config::Debug::NotConfigured;
    let p = embassy_nrf::init(cfg);

    // USB-CDC ACM setup (appears as /dev/ttyACM* for Kestrel Console Web Serial & kestrel-cli).
    let usb_driver = UsbDriver::new(p.USBD, Irqs, HardwareVbusDetect::new(Irqs));
    let mut usb_cfg = embassy_usb::Config::new(0x239A, 0x4405);
    usb_cfg.manufacturer = Some("KitchenSinkLabs");
    #[cfg(not(feature = "techo-lite"))]
    {
        usb_cfg.product = Some("Kestrel T-Echo");
    }
    #[cfg(feature = "techo-lite")]
    {
        usb_cfg.product = Some("Kestrel T-Echo-Lite");
    }
    usb_cfg.serial_number = Some("KS-NRF52840");
    usb_cfg.max_power = 250;
    usb_cfg.max_packet_size_0 = 64;

    static CONFIG_DESC: StaticCell<[u8; 256]> = StaticCell::new();
    static BOS_DESC: StaticCell<[u8; 256]> = StaticCell::new();
    static CONTROL_BUF: StaticCell<[u8; 64]> = StaticCell::new();
    static CDC_STATE: StaticCell<CdcState> = StaticCell::new();

    let mut builder = UsbBuilder::new(
        usb_driver,
        usb_cfg,
        CONFIG_DESC.init([0u8; 256]),
        BOS_DESC.init([0u8; 256]),
        &mut [],
        CONTROL_BUF.init([0u8; 64]),
    );
    let cdc = CdcAcmClass::new(&mut builder, CDC_STATE.init(CdcState::new()), 64);
    let usb = builder.build();
    spawner.spawn(usb_task(usb).expect("spawn usb_task"));
    spawner.spawn(usb_cdc_io_task(cdc).expect("spawn usb_cdc_io_task"));

    Timer::after(Duration::from_millis(250)).await;

    let rng_cell = RefCell::new(Rng::new_blocking(p.RNG));
    let clock = NrfClock {
        start: Instant::now(),
    };
    let nvmc = Nvmc::new(p.NVMC);
    let storage = KencFlashStorage::open(
        NrfNvmcFlash(nvmc),
        NrfHwRng { rng: &rng_cell },
        KENC_SLOT_A_OFFSET,
        KENC_SLOT_B_OFFSET,
        KENC_DEK_OFFSET,
    )
    .expect("KENC NVMC open");

    #[cfg(not(feature = "techo-lite"))]
    {
        // LilyGO T-Echo v1 power rails & indicator LEDs
        let _pwr_en = Output::new(p.P0_12, Level::High, OutputDrive::Standard);
        let _pwr_en1 = Output::new(p.P0_13, Level::High, OutputDrive::Standard);
        let _red_led = Output::new(p.P1_03, Level::High, OutputDrive::Standard);
        let _blue_led = Output::new(p.P0_14, Level::High, OutputDrive::Standard);
        let led = ActiveLowLed {
            pin: Output::new(p.P1_01, Level::High, OutputDrive::Standard),
        };
        let mut epd_bl = Output::new(p.P1_11, Level::High, OutputDrive::Standard);
        let user_btn = Input::new(p.P1_10, Pull::Up);
        let touch_btn = Input::new(p.P0_11, Pull::Up);

        // Wake L76K GPS and spawn background NMEA RX task
        let _gps_wake = Output::new(p.P1_02, Level::High, OutputDrive::Standard);
        let _gps_rst = Output::new(p.P1_05, Level::High, OutputDrive::Standard);
        let mut gps_cfg = uarte::Config::default();
        gps_cfg.baudrate = uarte::Baudrate::Baud9600;
        let gps_rx = UarteRx::new(p.UARTE0, Irqs, p.P1_09, gps_cfg);
        spawner.spawn(gps_rx_task(gps_rx).expect("spawn gps_rx_task"));

        Timer::after(Duration::from_millis(60)).await;

        let mut console = UsbCdcConsole;
        console.write_str(
            "\r\n[KESTREL] Starting LilyGO T-Echo v1 (nRF52840 + SX1262 + SSD1681 + L76K GPS)...\r\n",
        );

        // SX1262 on SPIM2 (`SCK=P0.19, MOSI=P0.22, MISO=P0.23`)
        let mut radio_spi_cfg = spim::Config::default();
        radio_spi_cfg.frequency = spim::Frequency::M4;
        let radio_spi = Spim::new(p.SPI2, Irqs, p.P0_19, p.P0_23, p.P0_22, radio_spi_cfg);
        let radio_bus = NrfSx1262Bus {
            spi: radio_spi,
            cs: Output::new(p.P0_24, Level::High, OutputDrive::Standard),
            rst: Output::new(p.P0_25, Level::High, OutputDrive::Standard),
            busy: Input::new(p.P0_17, Pull::None),
            dio1: Input::new(p.P0_20, Pull::None),
            rf_vc1: None,
            rf_vc2: None,
        };

        // SSD1681 200x200 E-Paper on SPIM3 (`SCK=P0.31, MOSI=P0.29, CS=P0.30, DC=P0.28, RST=P0.02, BUSY=P0.03`)
        let mut epd_spi_cfg = spim::Config::default();
        epd_spi_cfg.frequency = spim::Frequency::M4;
        let epd_spi = Spim::new_txonly(p.SPI3, Irqs, p.P0_31, p.P0_29, epd_spi_cfg);
        let epd = epaper::Ssd1681Epaper::init(
            epd_spi,
            Output::new(p.P0_30, Level::High, OutputDrive::Standard),
            Output::new(p.P0_28, Level::High, OutputDrive::Standard),
            Output::new(p.P0_02, Level::High, OutputDrive::Standard),
            Input::new(p.P0_03, Pull::None),
        );

        let hw_cfg = Sx126xHardwareConfig {
            variant: Sx126xVariant::Sx1262,
            tcxo_voltage: Some(TcxoVoltage::V1_8),
            tcxo_delay_ms: 5,
            use_dcdc: true,
            dio2_rf_switch: true,
            cad_before_tx: false,
            tx_timeout_ms: 8_000,
        };

        let mut app = BenchApp::init_persistent(
            "t-echo",
            NodeRole::Client,
            radio_bus,
            hw_cfg,
            console,
            NrfHwRng { rng: &rng_cell },
            clock,
            led,
            epd,
            storage,
        );
        // Reflective e-paper looks sharpest with black ink on paper-white by default.
        app.set_ui_theme(UiTheme::Light);

        let mut nmea = gps::NmeaParser::new();
        let mut last_gps_sync: Option<Instant> = None;
        let mut btn_down_since: Option<Instant> = None;
        let mut touch_was_low = false;
        let mut bl_on = true;
        let mut page: u8 = 0;

        loop {
            // Drain NMEA bytes from L76K GPS and feed kestrel-geotz on active fix.
            let mut gbuf = [0u8; 64];
            let gn = GPS_RX_RING.lock(|r| r.borrow_mut().pop_chunk(&mut gbuf));
            for &b in &gbuf[..gn] {
                if let Some(fix) = nmea.push_byte(b) {
                    if last_gps_sync.is_none_or(|t| t.elapsed() >= Duration::from_secs(30)) {
                        last_gps_sync = Some(Instant::now());
                        app.set_location_and_utc(
                            fix.lat_deg,
                            fix.lon_deg,
                            Some(fix.unix_secs as i64),
                        );
                    }
                }
            }

            app.poll();

            // User button (P1.10 active-low): short = cycle page, hold >= 600ms = beacon.
            if user_btn.is_low() {
                if btn_down_since.is_none() {
                    btn_down_since = Some(Instant::now());
                }
            } else if let Some(t0) = btn_down_since.take() {
                let held = t0.elapsed().as_millis();
                if held >= 600 {
                    app.trigger_beacon();
                } else if held >= 35 {
                    page = (page + 1) % 5;
                    app.set_ui_page(page);
                }
            }

            // Capacitive touch (P0.11 active-low): toggle e-paper frontlight.
            let t_low = touch_btn.is_low();
            if t_low && !touch_was_low {
                bl_on = !bl_on;
                if bl_on {
                    epd_bl.set_high();
                } else {
                    epd_bl.set_low();
                }
            }
            touch_was_low = t_low;

            Timer::after(Duration::from_millis(2)).await;
        }
    }

    #[cfg(feature = "techo-lite")]
    {
        // LilyGO T-Echo Lite power rails & LEDs
        let _rt9080_en = Output::new(p.P0_30, Level::High, OutputDrive::Standard);
        let _epd_bs1 = Output::new(p.P1_12, Level::Low, OutputDrive::Standard);
        let _led2 = Output::new(p.P1_05, Level::High, OutputDrive::Standard);
        let _led3 = Output::new(p.P1_14, Level::High, OutputDrive::Standard);
        let led = ActiveLowLed {
            pin: Output::new(p.P1_07, Level::High, OutputDrive::Standard),
        };
        let user_btn = Input::new(p.P0_24, Pull::Up);

        // Optional external L76K GPS header on T-Echo Lite
        let _gps_en = Output::new(p.P1_11, Level::High, OutputDrive::Standard);
        let _gps_wake = Output::new(p.P1_13, Level::High, OutputDrive::Standard);
        let mut gps_cfg = uarte::Config::default();
        gps_cfg.baudrate = uarte::Baudrate::Baud9600;
        let gps_rx = UarteRx::new(p.UARTE0, Irqs, p.P1_10, gps_cfg);
        spawner.spawn(gps_rx_task(gps_rx).expect("spawn gps_rx_task"));

        Timer::after(Duration::from_millis(60)).await;

        let mut console = UsbCdcConsole;
        console.write_str(
            "\r\n[KESTREL] Starting LilyGO T-Echo Lite (nRF52840 + SX1262 S62F + SSD1681)...\r\n",
        );

        // SX1262 S62F on SPIM2 (`SCK=P0.13, MOSI=P0.15, MISO=P0.17`, AcSiP Mode A `VC1=P0.27, VC2=P1.01`)
        let mut radio_spi_cfg = spim::Config::default();
        radio_spi_cfg.frequency = spim::Frequency::M4;
        let radio_spi = Spim::new(p.SPI2, Irqs, p.P0_13, p.P0_17, p.P0_15, radio_spi_cfg);
        let radio_bus = NrfSx1262Bus {
            spi: radio_spi,
            cs: Output::new(p.P0_11, Level::High, OutputDrive::Standard),
            rst: Output::new(p.P0_07, Level::High, OutputDrive::Standard),
            busy: Input::new(p.P0_14, Pull::None),
            dio1: Input::new(p.P1_08, Pull::None),
            rf_vc1: Some(Output::new(p.P0_27, Level::Low, OutputDrive::Standard)),
            rf_vc2: Some(Output::new(p.P1_01, Level::High, OutputDrive::Standard)),
        };

        // SSD1681 176x192 E-Paper on SPIM3 (`SCK=P0.19, MOSI=P0.20, CS=P0.22, DC=P0.21, RST=P0.28, BUSY=P0.03`)
        let mut epd_spi_cfg = spim::Config::default();
        epd_spi_cfg.frequency = spim::Frequency::M4;
        let epd_spi = Spim::new_txonly(p.SPI3, Irqs, p.P0_19, p.P0_20, epd_spi_cfg);
        let epd = epaper::Ssd1681Epaper::init(
            epd_spi,
            Output::new(p.P0_22, Level::High, OutputDrive::Standard),
            Output::new(p.P0_21, Level::High, OutputDrive::Standard),
            Output::new(p.P0_28, Level::High, OutputDrive::Standard),
            Input::new(p.P0_03, Pull::None),
        );

        let hw_cfg = Sx126xHardwareConfig {
            variant: Sx126xVariant::Sx1262,
            tcxo_voltage: Some(TcxoVoltage::V3_0),
            tcxo_delay_ms: 5,
            use_dcdc: true,
            dio2_rf_switch: false,
            cad_before_tx: false,
            tx_timeout_ms: 8_000,
        };

        let mut app = BenchApp::init_persistent(
            "t-echo-lite",
            NodeRole::Client,
            radio_bus,
            hw_cfg,
            console,
            NrfHwRng { rng: &rng_cell },
            clock,
            led,
            epd,
            storage,
        );
        // Reflective e-paper looks sharpest with black ink on paper-white by default.
        app.set_ui_theme(UiTheme::Light);

        let mut nmea = gps::NmeaParser::new();
        let mut last_gps_sync: Option<Instant> = None;
        let mut btn_down_since: Option<Instant> = None;
        let mut page: u8 = 0;

        loop {
            let mut gbuf = [0u8; 64];
            let gn = GPS_RX_RING.lock(|r| r.borrow_mut().pop_chunk(&mut gbuf));
            for &b in &gbuf[..gn] {
                if let Some(fix) = nmea.push_byte(b) {
                    if last_gps_sync.is_none_or(|t| t.elapsed() >= Duration::from_secs(30)) {
                        last_gps_sync = Some(Instant::now());
                        app.set_location_and_utc(
                            fix.lat_deg,
                            fix.lon_deg,
                            Some(fix.unix_secs as i64),
                        );
                    }
                }
            }

            app.poll();

            if user_btn.is_low() {
                if btn_down_since.is_none() {
                    btn_down_since = Some(Instant::now());
                }
            } else if let Some(t0) = btn_down_since.take() {
                let held = t0.elapsed().as_millis();
                if held >= 600 {
                    app.trigger_beacon();
                } else if held >= 35 {
                    page = (page + 1) % 5;
                    app.set_ui_page(page);
                }
            }

            Timer::after(Duration::from_millis(2)).await;
        }
    }
}
