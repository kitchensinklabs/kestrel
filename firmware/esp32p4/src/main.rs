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

mod ble_piconet;
mod c6_sdio;
mod display;

use esp_backtrace as _;
use esp_hal::{
    clock::CpuClock,
    delay::Delay,
    gpio::{DriveMode, Input, InputConfig, Level, Output, OutputConfig, Pull},
    i2c::master::{Config as I2cConfig, I2c},
    psram::{Psram, PsramConfig, PsramTimingParams},
    rng::Rng,
    spi::{
        master::{Config as SpiConfig, Spi},
        Mode as SpiMode,
    },
    time::{Instant, Rate},
    uart::{Config as UartConfig, Uart},
    Blocking,
};
use esp_storage::FlashStorage;

/// True hardware-timer millisecond delay backed by ESP32-P4 SYSTIMER (`Instant`).
fn rom_delay_ms(ms: u32) {
    Delay::new().delay_millis(ms);
}
use kestrel_bench_app::storage::{RawFlash, ResilientFlashStorage, SECTOR_SIZE};
use kestrel_bench_app::{BenchApp, SerialConsole, StatusLed};
use kestrel_core::routing::NodeRole;
use kestrel_hal::{CryptoRng, MonotonicClock, RadioError, RngError, StorageError};
use kestrel_radio_sx126x::{Sx126xBus, Sx126xHardwareConfig, Sx126xVariant, TcxoVoltage};

const KENC_SLOT_A_OFFSET: u32 = 0x9000;
const KENC_SLOT_B_OFFSET: u32 = 0xB000;
const KENC_DEK_OFFSET: u32 = 0xD000;

const WIPE_INCOMPLETE_MAGIC: [u32; 2] = [0x4B53_5749, 0xA5C3_961E]; // "KSWI" + guard word

#[esp_hal::ram(unstable(rtc_fast, persistent))]
static mut WIPE_INCOMPLETE_TOKEN: [u32; 2] = [0, 0];

/// Check whether `WIPE_INCOMPLETE` is armed in retained RAM.
///
/// Sticky across resets: when armed, leaves `WIPE_INCOMPLETE_MAGIC` intact until an on-device
/// 5 s recovery hold succeeds and calls [`clear_wipe_incomplete_flag`].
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
        // Port 0: IO0(3.3V_EN)=0 (ON), IO1(SKY13453)=1 (internal ant), IO2(SCREEN_RST)=0,
        //         IO3(TOUCH_RST)=0, IO5(ETH_RST)=1, IO6(5.0V_EN)=1 (ON)
        let out_p0: u8 = (1 << 1) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 7);
        // Port 1: IO10(VCCA_EN)=0 (ON), IO14(C6_EN)=0, IO15(SD_EN)=1 (off), IO16(RADIO_RST)=1
        let out_p1: u8 = (1 << 5) | (1 << 6);

        // Direction (0 = output, 1 = input):
        // Port 0 outputs: IO0, IO1, IO2, IO3, IO5, IO6; inputs: IO4 (TOUCH_INT), IO7
        let cfg_p0: u8 = !((1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 5) | (1 << 6));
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

    fn reset_display_and_touch(&mut self) -> Result<(), RadioError> {
        // Assert SCREEN_RST (IO2) & TOUCH_RST (IO3) HIGH -> LOW -> HIGH
        self.out_p0 |= (1 << 2) | (1 << 3);
        let _ = self
            .i2c
            .write(XL9535_ADDR, &[XL9535_REG_OUTPUT_0, self.out_p0]);
        rom_delay_ms(50);
        self.out_p0 &= !((1 << 2) | (1 << 3));
        let _ = self
            .i2c
            .write(XL9535_ADDR, &[XL9535_REG_OUTPUT_0, self.out_p0]);
        rom_delay_ms(100);
        self.out_p0 |= (1 << 2) | (1 << 3);
        self.i2c
            .write(XL9535_ADDR, &[XL9535_REG_OUTPUT_0, self.out_p0])
            .map_err(|_| RadioError::HardwareFault)?;
        rom_delay_ms(150);
        Ok(())
    }

    fn probe_i2c_addr(&mut self, addr: u8) -> bool {
        let mut dummy = [0u8; 1];
        self.i2c.read(addr, &mut dummy).is_ok() || self.i2c.write(addr, &[]).is_ok()
    }

    /// Poll GT9895 capacitive touch controller (`0x5D` on I2C0) for first finger `(x, y)`
    /// scaled to the `568×1232` RM69A10 portrait coordinate space.
    ///
    /// Returns `Err(())` on I2C errors or out-of-range finger counts (`> 10`) so callers treat
    /// bus glitches as "no change" rather than a false finger-lift event.
    fn poll_gt9895_touch(&mut self) -> Result<Option<(usize, usize)>, ()> {
        const GT9895_ADDR: u8 = 0x5D;
        const TOUCH_INFO_REG: [u8; 4] = [0x00, 0x01, 0x03, 0x08];
        let mut buf = [0u8; 16];
        self.i2c
            .write_read(GT9895_ADDR, &TOUCH_INFO_REG, &mut buf)
            .map_err(|_| ())?;
        let fingers = buf[2];
        if fingers == 0 {
            return Ok(None);
        }
        if fingers > 10 {
            return Err(());
        }
        let raw_x = u16::from_le_bytes([buf[10], buf[11]]) as usize;
        let raw_y = u16::from_le_bytes([buf[12], buf[13]]) as usize;
        let x = ((raw_x * display::WIDTH) / 1060).min(display::WIDTH - 1);
        let y = ((raw_y * display::HEIGHT) / 2400).min(display::HEIGHT - 1);
        Ok(Some((x, y)))
    }

    fn set_c6_enable(&mut self, en: bool) -> Result<(), RadioError> {
        // IO14 = Port 1 bit 4 (`kEsp32c6En`, active-HIGH)
        if en {
            self.out_p1 |= 1 << 4;
        } else {
            self.out_p1 &= !(1 << 4);
        }
        self.i2c
            .write(XL9535_ADDR, &[XL9535_REG_OUTPUT_1, self.out_p1])
            .map_err(|_| RadioError::HardwareFault)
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
        let mut retries = 0u32;
        while !rem.is_empty() && retries < 256 {
            match self.uart.write(rem) {
                Ok(n) if n > 0 => {
                    rem = rem.get(n..).unwrap_or(&[]);
                    retries = 0;
                }
                _ => {
                    retries += 1;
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

/// Hardware RNG whitened with BLAKE2s-256 over LP-TRNG reads, chip eFuse MAC, and SYSTIMER jitter (`KST-04`).
struct EspHwRng {
    rng: Rng,
    pool: [u8; 32],
    counter: u64,
}

impl EspHwRng {
    fn new() -> Self {
        let rng = Rng::new();
        let mut raw = [0u8; 64];
        rng.read(&mut raw);
        let mac_addr = esp_hal::efuse::base_mac_address();
        let mac = mac_addr.as_bytes();
        let t0 = Instant::now()
            .duration_since_epoch()
            .as_micros()
            .to_le_bytes();
        // Second delayed read after SYSTIMER tick to gather additional ring-oscillator jitter.
        rom_delay_ms(2);
        let mut raw2 = [0u8; 32];
        rng.read(&mut raw2);
        let t1 = Instant::now()
            .duration_since_epoch()
            .as_micros()
            .to_le_bytes();
        let pool = kestrel_core::crypto::blake2s_256_parts(&[
            b"kestrel-esp32p4-trng-v1",
            mac,
            &t0,
            &t1,
            &raw,
            &raw2,
        ]);
        Self {
            rng,
            pool,
            counter: 0,
        }
    }
}

impl CryptoRng for EspHwRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        let mut offset = 0usize;
        while offset < dest.len() {
            let mut hw_sample = [0u8; 32];
            self.rng.read(&mut hw_sample);
            self.counter = self.counter.wrapping_add(1);
            let t = Instant::now()
                .duration_since_epoch()
                .as_micros()
                .to_le_bytes();
            let block = kestrel_core::crypto::blake2s_256_parts(&[
                &self.pool,
                &hw_sample,
                &self.counter.to_le_bytes(),
                &t,
            ]);
            // Ratchet pool forward (forward-secret PRNG + continuous hardware TRNG reseed)
            self.pool =
                kestrel_core::crypto::blake2s_256_parts(&[b"reseed", &self.pool, &hw_sample]);
            let take = (dest.len() - offset).min(32);
            if let (Some(dst), Some(src)) = (dest.get_mut(offset..offset + take), block.get(..take))
            {
                dst.copy_from_slice(src);
            } else {
                return Err(RngError);
            }
            offset += take;
        }
        Ok(())
    }
}

struct EspClock;

impl MonotonicClock for EspClock {
    fn now_ms(&self) -> u64 {
        Instant::now().duration_since_epoch().as_millis()
    }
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

#[esp_hal::main]
fn main() -> ! {
    paint_cpu0_stack();
    // Run CPU/MEM/SYS at 200 MHz (2x AXI/PSRAM/VDMA bus bandwidth vs default 100 MHz;
    // safely within ESP32-P4 rev v1.0 ECO2 360 MHz silicon rating).
    let peripherals = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::_200MHz));
    let clock = EspClock;
    let rng = EspHwRng::new();

    #[allow(clippy::expect_used)] // Boot-time UART0 hardware init: fail-fast.
    let uart = Uart::new(
        peripherals.UART0,
        UartConfig::default().with_baudrate(115_200),
    )
    .expect("UART0 init")
    .with_tx(peripherals.GPIO37)
    .with_rx(peripherals.GPIO38);
    let mut console = EspUartConsole { uart };
    console.write_str("\r\n[KESTREL] Starting LilyGO T-Display-P4 V1 (ESP32-P4 RISC-V)...\r\n");

    // Textbook I2C0 bus recovery (9 open-drain SCL clocks + STOP) before attaching I2C master:
    // if the MCU warm-resets mid-GT9895/XL9535 read, the slave can hold SDA LOW until clocked out.
    let (mut sda_pin, mut scl_pin) = (peripherals.GPIO7, peripherals.GPIO8);
    {
        let mut scl = Output::new(
            scl_pin.reborrow(),
            Level::High,
            OutputConfig::default()
                .with_drive_mode(DriveMode::OpenDrain)
                .with_pull(Pull::Up),
        );
        let mut sda = Output::new(
            sda_pin.reborrow(),
            Level::High,
            OutputConfig::default()
                .with_drive_mode(DriveMode::OpenDrain)
                .with_pull(Pull::Up),
        );
        let delay = Delay::new();
        for _ in 0..9 {
            scl.set_low();
            delay.delay_micros(10);
            scl.set_high();
            delay.delay_micros(10);
        }
        sda.set_low();
        delay.delay_micros(10);
        scl.set_high();
        delay.delay_micros(10);
        sda.set_high();
        delay.delay_micros(10);
    }

    #[allow(clippy::expect_used)] // Boot-time I2C0 hardware init: fail-fast.
    let i2c = I2c::new(
        peripherals.I2C0,
        I2cConfig::default().with_frequency(Rate::from_khz(100)),
    )
    .expect("I2C0 init")
    .with_sda(sda_pin)
    .with_scl(scl_pin);

    let mut xl9535 = match Xl9535::init(i2c) {
        Ok(x) => x,
        Err(_) => {
            console.write_str("[KESTREL ERROR] XL9535 init failed on I2C0 (0x20)\r\n");
            loop {
                rom_delay_ms(1000);
            }
        }
    };
    // Allow 3.3V & 5.0V peripheral rails to stabilize, then reset display/touch and detect panel.
    rom_delay_ms(100);
    let _ = xl9535.reset_display_and_touch();
    let has_gt9895_0x5d = xl9535.probe_i2c_addr(0x5D);
    let has_hi8561_0x68 = xl9535.probe_i2c_addr(0x68);
    let panel_name = if has_gt9895_0x5d {
        "RM69A10_AMOLED_568x1232"
    } else if has_hi8561_0x68 {
        "HI8561_LCD_540x1168"
    } else {
        "UNKNOWN_FALLBACK_HI8561"
    };

    // Initialize 32MB HEX PSRAM @ 125 MHz (divides 500 MHz MPLL evenly on ECO2 & ECO5).
    let psram = Psram::new(
        peripherals.PSRAM,
        PsramConfig {
            timing: PsramTimingParams::MHZ_125,
            ..Default::default()
        },
    );
    let (psram_ptr, psram_len) = psram.raw_parts();
    let psram_ok = if psram_len >= 4096 && !psram_ptr.is_null() {
        // SAFETY: `Psram::raw_parts()` returns mapped external PSRAM of `psram_len` bytes.
        let slice = unsafe { core::slice::from_raw_parts_mut(psram_ptr, 4096) };
        for (i, b) in slice.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(0xA5);
        }
        slice
            .iter()
            .enumerate()
            .all(|(i, &b)| b == (i as u8).wrapping_mul(37).wrapping_add(0xA5))
    } else {
        false
    };

    {
        use core::fmt::Write as _;
        struct UartFmt<'a, 'b>(&'a mut EspUartConsole<'b>);
        impl core::fmt::Write for UartFmt<'_, '_> {
            fn write_str(&mut self, s: &str) -> core::fmt::Result {
                self.0.write_str(s);
                Ok(())
            }
        }
        let _ = writeln!(
            UartFmt(&mut console),
            "[KESTREL P4 PROBE] panel={} i2c_0x5d={} i2c_0x68={} psram_mb={} psram_ok={}",
            panel_name,
            has_gt9895_0x5d,
            has_hi8561_0x68,
            psram_len / (1024 * 1024),
            psram_ok
        );

        // Power-cycle onboard ESP32-C6 co-processor (`XL9535 IO14`) and bring up SDIO2 (`GPIO14..19`).
        let _ = xl9535.set_c6_enable(false);
        rom_delay_ms(40);
        let _ = xl9535.set_c6_enable(true);
        rom_delay_ms(600);
    }

    static SDHOST_CELL: static_cell::StaticCell<esp_hal::sdmmc::SdHostController<'static>> =
        static_cell::StaticCell::new();
    let sdhost = esp_hal::sdmmc::SdHostController::new(peripherals.SDHOST, Default::default())
        .ok()
        .map(|h| &*SDHOST_CELL.init(h));
    let c6_link = sdhost.and_then(|host| {
        let mut sdio_slot = host.slot::<1>(Default::default()).ok()?;
        sdio_slot = sdio_slot
            .with_clk(peripherals.GPIO18)
            .with_cmd(peripherals.GPIO19)
            .with_data0(peripherals.GPIO14)
            .with_data1(peripherals.GPIO15)
            .with_data2(peripherals.GPIO16)
            .with_data3(peripherals.GPIO17);
        struct UartFmt<'a, 'b>(&'a mut EspUartConsole<'b>);
        impl core::fmt::Write for UartFmt<'_, '_> {
            fn write_str(&mut self, s: &str) -> core::fmt::Result {
                self.0.write_str(s);
                Ok(())
            }
        }
        match c6_sdio::EspHostedSdio::init(sdio_slot, rom_delay_ms) {
            Ok((sdio, info)) => {
                c6_sdio::format_init_line(&mut UartFmt(&mut console), Ok(&info));
                Some(c6_sdio::EspHostedHciTransport::new(sdio))
            }
            Err(step) => {
                c6_sdio::format_init_line(&mut UartFmt(&mut console), Err(step));
                None
            }
        }
    });

    #[allow(clippy::expect_used)] // Boot-time SPI2 hardware init: fail-fast.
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
        cad_before_tx: true,
        tx_timeout_ms: 8_000,
    };

    // Open KENC flash and complete the boot-epoch NOR sector erase BEFORE starting
    // MIPI-DSI VDMA scanout so the ~70 ms flash erase cannot stall DW-GDMA mid-scanline
    // and introduce a permanent horizontal pixel-stream phase offset.
    let boot_wipe_incomplete = is_wipe_incomplete_flag_set();
    let flash = EspRawFlash(FlashStorage::new(peripherals.FLASH));
    let mut storage = ResilientFlashStorage::new_unopened(
        flash,
        EspHwRng::new(),
        KENC_SLOT_A_OFFSET,
        KENC_SLOT_B_OFFSET,
        KENC_DEK_OFFSET,
    );
    if !boot_wipe_incomplete {
        storage.open_in_place();
    }

    let mut app = BenchApp::new_persistent_staged(
        "t-display-p4",
        NodeRole::Client,
        bus,
        chosen_hw,
        console,
        rng,
        clock,
        led,
        display::Rm69a10Display::disabled(),
        &mut storage,
    );
    app.finish_persistent_boot();
    if boot_wipe_incomplete {
        app.latch_boot_wipe_incomplete();
    }
    let (hwm_avail, hwm_used) = read_stack_hwm();
    let hwm_pct = hwm_used.saturating_mul(100) / hwm_avail.max(1);
    esp_println::println!(
        "[KESTREL STACK_HWM] avail={} used={} pct={}",
        hwm_avail,
        hwm_used,
        hwm_pct
    );

    // Start 2-lane 1000 Mbps Non-Burst MIPI-DSI AMOLED scanout after KENC flash boot completes.
    let am_display = if has_gt9895_0x5d && psram_ok {
        // SAFETY: PSRAM is exclusively owned here and verified >= 2 * FB_ALIGNED_STRIDE inside init().
        match unsafe {
            display::Rm69a10Display::init(
                peripherals.MIPI_DSI,
                peripherals.VDMA_CH0,
                psram_ptr,
                psram_len,
                rom_delay_ms,
            )
        } {
            Ok(d) => d,
            Err(_) => display::Rm69a10Display::disabled(),
        }
    } else {
        display::Rm69a10Display::disabled()
    };
    app.attach_display(am_display);
    app.set_brightness_pct(100);
    app.poll();

    run_event_loop(&mut app, c6_link, has_gt9895_0x5d)
}

#[inline(never)]
fn run_event_loop<L: StatusLed, S: kestrel_bench_app::storage::PersistentStorage>(
    app_ref: &mut BenchApp<
        TDisplayP4Sx1262Bus<'static>,
        EspUartConsole<'static>,
        EspHwRng,
        EspClock,
        L,
        display::Rm69a10Display<'static>,
        S,
    >,
    c6_link: Option<c6_sdio::EspHostedHciTransport<'static>>,
    has_gt9895_0x5d: bool,
) -> ! {
    let local_node_id = app_ref.node_id();
    let ble_enabled = !app_ref.is_fault_mode();
    let app_fut = async move {
        use ble_piconet::{
            BleFramePkt, BleLinkEvent, BLE_EVENT_QUEUE, BLE_RESCAN_SIGNAL, BLE_RX_QUEUE,
            BLE_TX_QUEUE,
        };
        use kestrel_bench_app::BleLinkUiState;

        const BRIGHTNESS_STEPS: [(u8, u8); 3] = [(100, 0xFF), (55, 0x8C), (20, 0x34)];
        let mut brightness_idx: usize = 0;
        let mut touch_was_down = false;
        let mut fault_touch_down_since_ms: Option<u64> = None;
        // S-3: Deliberate 3 s hold on the dedicated Page 4 `ENROLL` card only (latched once per
        // touch-down, never repeating every 3 s while held, cancelled on slide-off).
        let mut enroll_touch_hold_since_ms: Option<u64> = None;
        let mut enroll_touch_fired = false;
        // E2 (PR 2b-iii): Deliberate 2 s hold on the dedicated Page 4 `COMPANION PORT` card to
        // lock or unlock `companion_locked` via local UI (T-Display-P4 is a self-sufficient UI board).
        let mut lock_touch_hold_since_ms: Option<u64> = None;
        let mut lock_touch_fired = false;
        // PR #16 should-fix 1 + PR 2b-i S-2: sample SAS & non-SAS confirm eligibility ONLY while
        // no finger is on the glass (with >= 500 ms visual dwell), then require a >= 400 ms hold
        // on ActionButton and confirm strictly on release so a resting finger or tap race never
        // approves a pairing or privileged action.
        let mut idle_armed_pair_sas: Option<u32> = None;
        let mut pair_touch_hold: Option<(u64, u32)> = None;
        let mut idle_armed_confirm_seq: Option<u32> = None;
        let mut confirm_touch_hold: Option<(u64, u32)> = None;
        let mut no_finger_streak: u8 = 0;
        let mut prev_pairing_active = false;
        let mut prev_confirm_active = false;
        let mut pair_end_guard_until_ms: u64 = 0;
        let mut last_poll_ms: u64 = 0;
        let mut last_touch_poll_ms: u64 = 0;
        let mut last_touch_action_ms: u64 = 0;
        let mut kb_open = false;
        let mut kb_layer: u8 = 1; // Auto-ShiftOnce on fresh compose
        let mut kb_pressed: Option<(u8, u8)> = None;
        let mut bksp_held_since_ms: Option<u64> = None;
        let mut bksp_last_rep_ms: u64 = 0;
        let mut compose_buf = [0u8; 64];
        let mut compose_len: usize = 0;
        let mut ble_tx_buf = [0u8; kestrel_core::piconet::BLE_AUTH_MAX_FRAME_LEN];

        loop {
            let mut ble_activity = false;
            while let Ok(evt) = BLE_EVENT_QUEUE.try_receive() {
                ble_activity = true;
                match evt {
                    BleLinkEvent::Scanning => {
                        app_ref.set_ble_ui_state(BleLinkUiState::Scanning);
                    }
                    BleLinkEvent::Connecting(_rssi) => {
                        app_ref.set_ble_ui_state(BleLinkUiState::Connecting);
                    }
                    BleLinkEvent::Connected(info, rssi, _mtu) => {
                        app_ref.set_ble_peer_connected(0, info, rssi);
                    }
                    BleLinkEvent::Disconnected => {
                        app_ref.set_ble_peer_disconnected(0);
                    }
                }
            }
            while let Ok(pkt) = BLE_RX_QUEUE.try_receive() {
                ble_activity = true;
                if let Some(frame) = pkt.buf.get(..pkt.len) {
                    app_ref.on_ble_rx_frame(0, frame, pkt.rssi);
                }
            }

            let now = Instant::now().duration_since_epoch().as_millis();
            if ble_activity || now.saturating_sub(last_poll_ms) >= 2 {
                last_poll_ms = now;
                app_ref.poll();
                if let Some(reason) = app_ref.reboot_requested_reason() {
                    if reason == kestrel_bench_app::RebootReason::FaultRecovery {
                        mark_wipe_incomplete_flag();
                    } else {
                        clear_wipe_incomplete_flag();
                    }
                    Delay::new().delay_millis(50);
                    esp_hal::system::software_reset();
                }
                // Keep local kb_open in sync if toggled remotely via debug CLI (`kb open`/`kb close`)
                kb_open = app_ref.kb_open();
            }

            while let Some(slot) = app_ref.take_ble_disconnect_request() {
                ble_piconet::request_disconnect(slot);
            }
            while !BLE_TX_QUEUE.is_full() {
                let Some(len) = app_ref.pop_ble_tx_frame(&mut ble_tx_buf) else {
                    break;
                };
                let mut pkt = BleFramePkt {
                    buf: [0u8; kestrel_core::piconet::BLE_AUTH_MAX_FRAME_LEN],
                    len,
                    rssi: 0,
                };
                if let (Some(src), Some(dst)) = (ble_tx_buf.get(..len), pkt.buf.get_mut(..len)) {
                    dst.copy_from_slice(src);
                    let _ = BLE_TX_QUEUE.try_send(pkt);
                }
            }

            let pairing_now = app_ref.has_pending_companion_pairing();
            if prev_pairing_active && !pairing_now {
                // Guard against a finger already descending to tap PAIR+/REJ right as the 90 s
                // timeout expires accidentally firing a LoRa TX or beacon.
                pair_end_guard_until_ms = now.saturating_add(2_000);
                idle_armed_pair_sas = None;
                pair_touch_hold = None;
            }
            prev_pairing_active = pairing_now;

            let confirm_now = app_ref.has_pending_confirm();
            if prev_confirm_active && !confirm_now {
                pair_end_guard_until_ms = now.saturating_add(2_000);
                idle_armed_confirm_seq = None;
                confirm_touch_hold = None;
                app_ref.clear_pending_confirm_hold_arm();
            }
            prev_confirm_active = confirm_now;

            // R-2: Whenever ANY focus modal covers the display, force the hidden virtual keyboard
            // closed immediately so stale compose state cannot leak beneath or intercept modal hits.
            let modal_now = app_ref.active_ui_modal().is_modal();
            if modal_now && kb_open {
                kb_open = false;
                kb_pressed = None;
                bksp_held_since_ms = None;
                app_ref.set_kb_ui(false, kb_layer, None);
            }

            let touch_poll_interval = if kb_open { 15 } else { 25 };
            if has_gt9895_0x5d && now.saturating_sub(last_touch_poll_ms) >= touch_poll_interval {
                last_touch_poll_ms = now;
                match app_ref.bus_mut().xl9535.poll_gt9895_touch() {
                    Err(()) => {
                        // Treat I2C read errors or garbage finger counts as "no change" so a
                        // resting finger can never falsely arm or confirm on release.
                    }
                    Ok(Some((tx, ty))) => {
                        no_finger_streak = 0;
                        // KC-10 (`KA-56`): On ESP32-P4, holding anywhere on the AMOLED touchscreen
                        // continuously for >= 5 s while in FAULT mode triggers KENC factory reset.
                        if app_ref.is_fault_mode() {
                            enroll_touch_hold_since_ms = None;
                            lock_touch_hold_since_ms = None;
                            match fault_touch_down_since_ms {
                                None => fault_touch_down_since_ms = Some(now),
                                Some(t0) if now.saturating_sub(t0) >= 5_000 => {
                                    fault_touch_down_since_ms = None;
                                    let _ = app_ref.trigger_factory_reset_recovery();
                                }
                                _ => {}
                            }
                        } else {
                            fault_touch_down_since_ms = None;
                        }
                        let debounce_ms = if kb_open { 65 } else { 260 };
                        if !touch_was_down
                            && now.saturating_sub(last_touch_action_ms) >= debounce_ms
                        {
                            last_touch_action_ms = now;
                            if let Some(action) = display::hit_test_touch(
                                tx,
                                ty,
                                app_ref.ui_page(),
                                kb_open,
                                kb_layer,
                                modal_now,
                            ) {
                                match action {
                                    display::TouchAction::Beacon => {
                                        if app_ref.has_pending_companion_pairing() {
                                            if idle_armed_pair_sas.is_some() {
                                                idle_armed_pair_sas = None;
                                                let _ = app_ref.reject_companion_pairing();
                                            }
                                        } else if app_ref.has_pending_confirm() {
                                            if let Some(armed_seq) = idle_armed_confirm_seq.take() {
                                                let _ = app_ref.reject_pending_action_if_armed(
                                                    Some(armed_seq),
                                                );
                                            }
                                        } else if app_ref.cancel_enroll_window() {
                                            // Tap left modal bar during ENROLL OPEN cancels cleanly.
                                        } else if !modal_now && now >= pair_end_guard_until_ms {
                                            app_ref.trigger_beacon();
                                        }
                                    }
                                    display::TouchAction::ActionButton => {
                                        if app_ref.has_pending_companion_pairing() {
                                            if let Some(armed_sas) = idle_armed_pair_sas {
                                                pair_touch_hold = Some((now, armed_sas));
                                                app_ref.mark_pairing_hold_armed(armed_sas);
                                            }
                                        } else if app_ref.has_pending_confirm() {
                                            if let Some(armed_seq) = idle_armed_confirm_seq {
                                                confirm_touch_hold = Some((now, armed_seq));
                                                app_ref.mark_pending_confirm_hold_armed(armed_seq);
                                            }
                                        } else if !modal_now && now >= pair_end_guard_until_ms {
                                            app_ref.trigger_action_button(
                                                "P4 AMOLED touch ping!",
                                                "P4 Noise_IK DM ping!",
                                            );
                                        }
                                    }
                                    display::TouchAction::SelectPage(page) => {
                                        if kb_open {
                                            kb_open = false;
                                            kb_pressed = None;
                                            bksp_held_since_ms = None;
                                            app_ref.set_kb_ui(false, kb_layer, None);
                                        }
                                        app_ref.set_ui_page(page);
                                    }
                                    display::TouchAction::ToggleTheme => {
                                        app_ref.toggle_ui_theme();
                                    }
                                    display::TouchAction::SelectPeer(idx) => {
                                        app_ref.select_peer_by_index(Some(idx));
                                    }
                                    display::TouchAction::SelectFilter(flt) => {
                                        app_ref.set_chat_filter(flt);
                                    }
                                    display::TouchAction::ToggleBridgeMaster => {
                                        app_ref.toggle_gw_bridge();
                                    }
                                    display::TouchAction::EnrollWindow => {
                                        if !kb_open
                                            && !app_ref.is_fault_mode()
                                            && !app_ref.has_pending_companion_pairing()
                                            && !app_ref.has_pending_confirm()
                                        {
                                            enroll_touch_hold_since_ms = Some(now);
                                            enroll_touch_fired = false;
                                        }
                                    }
                                    display::TouchAction::ToggleCompanionLock => {
                                        if !kb_open
                                            && !app_ref.is_fault_mode()
                                            && !app_ref.has_pending_companion_pairing()
                                            && !app_ref.has_pending_confirm()
                                        {
                                            lock_touch_hold_since_ms = Some(now);
                                            lock_touch_fired = false;
                                        }
                                    }
                                    display::TouchAction::BlePill => {
                                        if kb_open {
                                            kb_open = false;
                                            kb_pressed = None;
                                            app_ref.set_kb_ui(false, kb_layer, None);
                                        }
                                        if app_ref.is_ble_connected() {
                                            let next = if app_ref.ui_page() == 3 { 2 } else { 3 };
                                            app_ref.set_ui_page(next);
                                        } else {
                                            BLE_RESCAN_SIGNAL.signal(());
                                            app_ref.notify_ble_rescan();
                                        }
                                    }
                                    display::TouchAction::CycleBrightness => {
                                        brightness_idx =
                                            (brightness_idx + 1) % BRIGHTNESS_STEPS.len();
                                        if let Some(&(pct, raw)) =
                                            BRIGHTNESS_STEPS.get(brightness_idx)
                                        {
                                            app_ref.display_mut().set_brightness(raw);
                                            app_ref.set_brightness_pct(pct);
                                        }
                                    }
                                    display::TouchAction::OpenKeyboard => {
                                        app_ref.set_ui_page(1);
                                        kb_open = true;
                                        kb_layer = if compose_len == 0 { 1 } else { 0 };
                                        kb_pressed = None;
                                        app_ref.set_kb_and_compose(
                                            true,
                                            kb_layer,
                                            None,
                                            compose_buf.get(..compose_len).unwrap_or(&[]),
                                        );
                                    }
                                    display::TouchAction::CloseKeyboard => {
                                        kb_open = false;
                                        kb_pressed = None;
                                        bksp_held_since_ms = None;
                                        app_ref.set_kb_ui(false, kb_layer, None);
                                    }
                                    display::TouchAction::KbCycleTarget => {
                                        app_ref.cycle_target_peer();
                                    }
                                    display::TouchAction::KbClear => {
                                        compose_len = 0;
                                        kb_layer = 1;
                                        kb_pressed = None;
                                        app_ref.set_kb_and_compose(true, kb_layer, None, &[]);
                                    }
                                    display::TouchAction::KbKey { row, col, key } => {
                                        kb_pressed = Some((row, col));
                                        match key {
                                            display::KbKey::Char(ch) => {
                                                if let Some(dst) = compose_buf.get_mut(compose_len)
                                                {
                                                    *dst = ch;
                                                    compose_len += 1;
                                                }
                                                if kb_layer == 1 {
                                                    kb_layer = 0;
                                                }
                                                app_ref.set_kb_and_compose(
                                                    true,
                                                    kb_layer,
                                                    kb_pressed,
                                                    compose_buf.get(..compose_len).unwrap_or(&[]),
                                                );
                                            }
                                            display::KbKey::Space => {
                                                let prev_ch = compose_len
                                                    .checked_sub(1)
                                                    .and_then(|i| compose_buf.get(i).copied());
                                                if let Some(dst) = compose_buf.get_mut(compose_len)
                                                {
                                                    *dst = b' ';
                                                    compose_len += 1;
                                                }
                                                // Auto-capitalize after sentence punctuation `. ` / `! ` / `? `
                                                if kb_layer == 0
                                                    && matches!(prev_ch, Some(b'.' | b'!' | b'?'))
                                                {
                                                    kb_layer = 1;
                                                }
                                                app_ref.set_kb_and_compose(
                                                    true,
                                                    kb_layer,
                                                    kb_pressed,
                                                    compose_buf.get(..compose_len).unwrap_or(&[]),
                                                );
                                            }
                                            display::KbKey::Backspace => {
                                                compose_len = compose_len.saturating_sub(1);
                                                if compose_len == 0 && kb_layer == 0 {
                                                    kb_layer = 1;
                                                }
                                                bksp_held_since_ms = Some(now);
                                                bksp_last_rep_ms = now;
                                                app_ref.set_kb_and_compose(
                                                    true,
                                                    kb_layer,
                                                    kb_pressed,
                                                    compose_buf.get(..compose_len).unwrap_or(&[]),
                                                );
                                            }
                                            display::KbKey::Shift => {
                                                kb_layer = match kb_layer {
                                                    0 => 1,
                                                    1 => 2,
                                                    _ => 0,
                                                };
                                                app_ref.set_kb_ui(true, kb_layer, kb_pressed);
                                            }
                                            display::KbKey::ToggleNum => {
                                                kb_layer = if kb_layer >= 3 {
                                                    if compose_len == 0 {
                                                        1
                                                    } else {
                                                        0
                                                    }
                                                } else {
                                                    3
                                                };
                                                app_ref.set_kb_ui(true, kb_layer, kb_pressed);
                                            }
                                            display::KbKey::ToggleSym => {
                                                kb_layer = if kb_layer == 4 { 3 } else { 4 };
                                                app_ref.set_kb_ui(true, kb_layer, kb_pressed);
                                            }
                                            display::KbKey::Send => {
                                                if compose_len > 0 {
                                                    if let Ok(msg) = core::str::from_utf8(
                                                        compose_buf
                                                            .get(..compose_len)
                                                            .unwrap_or(&[]),
                                                    ) {
                                                        app_ref.send_composed_message(msg);
                                                    }
                                                    compose_len = 0;
                                                    kb_layer = 1;
                                                    kb_pressed = None;
                                                    app_ref.set_kb_and_compose(
                                                        true,
                                                        kb_layer,
                                                        None,
                                                        &[],
                                                    );
                                                } else if app_ref.selected_peer().is_some() {
                                                    app_ref.initiate_selected_dm();
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        } else if touch_was_down {
                            // Cancel in-progress pairing hold if finger slides off ActionButton.
                            if pair_touch_hold.is_some() {
                                let still_on_action = matches!(
                                    display::hit_test_touch(
                                        tx,
                                        ty,
                                        app_ref.ui_page(),
                                        kb_open,
                                        kb_layer,
                                        modal_now
                                    ),
                                    Some(display::TouchAction::ActionButton)
                                );
                                if !still_on_action {
                                    pair_touch_hold = None;
                                    app_ref.clear_pairing_hold_arm();
                                }
                            }
                            // Cancel in-progress non-SAS confirm hold if finger slides off ActionButton.
                            if confirm_touch_hold.is_some() {
                                let still_on_action = matches!(
                                    display::hit_test_touch(
                                        tx,
                                        ty,
                                        app_ref.ui_page(),
                                        kb_open,
                                        kb_layer,
                                        modal_now
                                    ),
                                    Some(display::TouchAction::ActionButton)
                                );
                                if !still_on_action {
                                    confirm_touch_hold = None;
                                    app_ref.clear_pending_confirm_hold_arm();
                                }
                            }
                            // S-3: Track deliberate 3 s hold on Page 4 dedicated `EnrollWindow`
                            // target; fire strictly ONCE per touch-down and cancel on slide-off.
                            if let Some(t0) = enroll_touch_hold_since_ms {
                                let still_on_enroll = !kb_open
                                    && !modal_now
                                    && !app_ref.is_fault_mode()
                                    && !app_ref.has_pending_companion_pairing()
                                    && !app_ref.has_pending_confirm()
                                    && matches!(
                                        display::hit_test_touch(
                                            tx,
                                            ty,
                                            app_ref.ui_page(),
                                            kb_open,
                                            kb_layer,
                                            modal_now
                                        ),
                                        Some(display::TouchAction::EnrollWindow)
                                    );
                                if !still_on_enroll {
                                    enroll_touch_hold_since_ms = None;
                                } else if !enroll_touch_fired && now.saturating_sub(t0) >= 3_000 {
                                    enroll_touch_fired = true;
                                    enroll_touch_hold_since_ms = None;
                                    let _ = app_ref.open_enroll_window();
                                }
                            }
                            // E2 (PR 2b-iii): Track deliberate 2 s hold on Page 4 `ToggleCompanionLock`
                            // target; fire strictly ONCE per touch-down and cancel on slide-off.
                            if let Some(t0) = lock_touch_hold_since_ms {
                                let still_on_lock = !kb_open
                                    && !modal_now
                                    && !app_ref.is_fault_mode()
                                    && !app_ref.has_pending_companion_pairing()
                                    && !app_ref.has_pending_confirm()
                                    && matches!(
                                        display::hit_test_touch(
                                            tx,
                                            ty,
                                            app_ref.ui_page(),
                                            kb_open,
                                            kb_layer,
                                            modal_now
                                        ),
                                        Some(display::TouchAction::ToggleCompanionLock)
                                    );
                                if !still_on_lock {
                                    lock_touch_hold_since_ms = None;
                                } else if !lock_touch_fired && now.saturating_sub(t0) >= 2_000 {
                                    lock_touch_fired = true;
                                    lock_touch_hold_since_ms = None;
                                    let next_lock = !app_ref.is_companion_locked();
                                    let _ = app_ref.set_companion_locked(next_lock, true);
                                }
                            }
                            if kb_open {
                                // Hold-to-repeat on Backspace (`DEL`) after 420 ms initial hold
                                if let Some(held_since) = bksp_held_since_ms {
                                    if now.saturating_sub(held_since) >= 420
                                        && now.saturating_sub(bksp_last_rep_ms) >= 85
                                        && compose_len > 0
                                    {
                                        bksp_last_rep_ms = now;
                                        compose_len -= 1;
                                        if compose_len == 0 && kb_layer == 0 {
                                            kb_layer = 1;
                                        }
                                        app_ref.set_kb_and_compose(
                                            true,
                                            kb_layer,
                                            kb_pressed,
                                            compose_buf.get(..compose_len).unwrap_or(&[]),
                                        );
                                    }
                                }
                            }
                        }
                        touch_was_down = true;
                    }
                    Ok(None) => {
                        no_finger_streak = no_finger_streak.saturating_add(1);
                        if no_finger_streak >= 2 {
                            if let Some((t0, armed_sas)) = pair_touch_hold.take() {
                                if now.saturating_sub(t0) >= 400
                                    && app_ref.has_pending_companion_pairing()
                                {
                                    let _ = app_ref
                                        .confirm_companion_pairing_if_armed(Some(armed_sas), false);
                                } else {
                                    app_ref.clear_pairing_hold_arm();
                                }
                            }
                            if let Some((t0, armed_seq)) = confirm_touch_hold.take() {
                                if now.saturating_sub(t0) >= 400 && app_ref.has_pending_confirm() {
                                    let _ =
                                        app_ref.confirm_pending_action_if_armed(Some(armed_seq));
                                } else {
                                    app_ref.clear_pending_confirm_hold_arm();
                                }
                            }
                            if kb_pressed.is_some() {
                                kb_pressed = None;
                                if kb_open {
                                    app_ref.set_kb_ui(true, kb_layer, None);
                                }
                            }
                            bksp_held_since_ms = None;
                            fault_touch_down_since_ms = None;
                            enroll_touch_hold_since_ms = None;
                            enroll_touch_fired = false;
                            lock_touch_hold_since_ms = None;
                            lock_touch_fired = false;
                            touch_was_down = false;
                            // Capture pairing & confirm arm snapshots strictly after >= 2 consecutive
                            // clean no-finger samples and >= 500 ms continuous on-glass dwell.
                            idle_armed_pair_sas = app_ref.pairing_sas_ready_with_dwell(500);
                            idle_armed_confirm_seq = app_ref.pending_confirm_ready_with_dwell(500);
                        }
                    }
                }
            }
            embassy_futures::yield_now().await;
        }
    };

    if let Some(c6_transport) = c6_link {
        if ble_enabled {
            let ble_fut = ble_piconet::run_ble_piconet_central(c6_transport, local_node_id);
            embassy_futures::block_on(embassy_futures::join::join(ble_fut, app_fut));
        } else {
            esp_println::println!("[KESTREL BLE_DRV] state=disabled reason=fault_mode");
            embassy_futures::block_on(app_fut);
        }
    } else {
        embassy_futures::block_on(app_fut);
    }
    loop {
        core::hint::spin_loop();
    }
}
