// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Zero-dependency `#![no_std]` `#![forbid(unsafe_code)]` 4.7" Parallel E-Paper driver
//! for **LilyGO T5-S3 E-Paper Pro** (`ED047TC1` 960×540 + `PCA9535` `0x20` + `TPS65185` `0x68`).
//!
//! Uses ESP32-S3 hardware `LCD_CAM` `I8080` 8-bit parallel DMA (`CKH=GPIO4`, `STH=GPIO41`,
//! `D0..D7 = GPIO5,6,7,15,16,17,18,8`) with direct `LEH=GPIO42`, `STV=GPIO45`, `CKV=GPIO48`,
//! and sequences the high-voltage TPS65185 rails cleanly via PCA9535 `0x20` (`IO0_0=LORA_EN`
//! kept HIGH at all times; `IO1_0=EP_OE`, `IO1_1=EP_MODE`, `IO1_3=TPS_PWRUP`,
//! `IO1_4=VCOM_CTRL`, `IO1_5=TPS_WAKEUP`, `IO1_6=TPS_PWR_GOOD`).
//!
//! Renders a crisp `480×270` 1-bpp framebuffer scaled 2×2 to the native `960×540` glass,
//! with full `fb_snap` (`RLE16_B64`) support, full-screen K-wing boot splash, automatic HV rail
//! shutdown after every refresh, and dedicated **ESP32-S3 Core 1** (`AppCpu`) offload so Core 0
//! never stalls during the ~1.7 s parallel HV waveform while an atomic Dekker interlock +
//! `FlashStorage::multicore_auto_park()` guarantees SPI flash writes never overlap ±22 V HV rails.

#![forbid(unsafe_code)]

use core::cell::RefCell;
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::blocking_mutex::Mutex;
use embassy_time::{Duration, Instant};
use esp_hal::delay::Delay;
use esp_hal::dma::DmaTxBuf;
use esp_hal::gpio::Output;
use esp_hal::i2c::master::I2c;
use esp_hal::lcd_cam::lcd::i8080::{Command, I8080};
use esp_hal::peripherals::CPU_CTRL;
use esp_hal::system::{AppCoreGuard, CpuControl, Stack};
use esp_hal::time::Instant as HalInstant;
use esp_hal::Blocking;
use kestrel_bench_app::{DisplaySink, DisplayState, SplashOutcome, UiTheme};
use kestrel_geotz::format_utc_offset;
use static_cell::ConstStaticCell;

pub const LOGICAL_W: usize = 480;
pub const LOGICAL_H: usize = 270;
const ROW_BYTES: usize = LOGICAL_W / 8; // 60 bytes per logical row
const FB_BYTES: usize = ROW_BYTES * LOGICAL_H; // 16,200 bytes

/// Double-buffered static 1-bit framebuffers in `.bss` (Core 0 front + Core 1 paint handoff)
/// using zero-initialized `ConstStaticCell` so neither 16.2 KB buffer is ever materialized on
/// the stack or bloats `.data` in flash, and no mutex is ever held while copying pixels or
/// driving the 1.7 s HV waveform.
static EPD_FB_FRONT: ConstStaticCell<[u8; FB_BYTES]> = ConstStaticCell::new([0u8; FB_BYTES]);
static EPD_FB_BACK: ConstStaticCell<[u8; FB_BYTES]> = ConstStaticCell::new([0u8; FB_BYTES]);

/// Dedicated 4 KiB stack in `.bss` for the Core 1 (`AppCpu`) e-paper paint worker.
static EPD_CORE1_STACK: ConstStaticCell<Stack<4096>> = ConstStaticCell::new(Stack::new());

/// Full-resolution `480×270` K-wing boot splash (`RLE4`, scaled 2×2 to native `960×540` glass).
const SPLASH_480X270_RLE4: &[u8] =
    include_bytes!("../../../assets/brand/splash/splash_k-wing_epaper_480x270_rle4.bin");

/// Core 0 <-> Core 1 ownership handoff slots (locked only for a single pointer move, < 1 µs).
static EPD_IDLE_BUF: Mutex<CriticalSectionRawMutex, RefCell<Option<&'static mut [u8; FB_BYTES]>>> =
    Mutex::new(RefCell::new(None));
static EPD_PENDING_BUF: Mutex<
    CriticalSectionRawMutex,
    RefCell<Option<&'static mut [u8; FB_BYTES]>>,
> = Mutex::new(RefCell::new(None));

const JOB_IDLE: u8 = 0;
const JOB_PENDING: u8 = 1;
const JOB_PAINTING: u8 = 2;
const JOB_PREPARING: u8 = 3;

static EPD_JOB_STATE: AtomicU8 = AtomicU8::new(JOB_IDLE);

/// Maximum time Core 0 waits for Core 1's e-paper refresh (~1.7 s nominal) before failing closed
/// on a KENC flash erase/write rather than hanging LoRa/BLE (`KST-09`).
const EPD_FLASH_GUARD_TIMEOUT_MS: u64 = 4_000;
static EPD_FLASH_GUARD_TIMEOUTS: AtomicU32 = AtomicU32::new(0);
/// Latched after the first Core 1 guard timeout so subsequent flash writes fast-fail instead of
/// burning 4 s each while Core 1 remains stuck; clears automatically if Core 1 returns to idle.
static CORE1_STUCK: AtomicBool = AtomicBool::new(false);

/// Dekker atomic interlock between Core 0 SPI flash erase/write (`FlashStorage::multicore_auto_park`)
/// and Core 1 TPS65185 ±22 V HV refresh / handoff locks.
///
/// Invariant (`KST-09`): Whenever `FLASH_PAUSE_REQ` is true and `CORE1_ACTIVE` is observed false,
/// Core 1 is guaranteed to be in its wait-free idle loop with TPS65185 HV rails completely OFF
/// (`0x00`) and zero mutexes/critical sections held — safe to hardware-park for SPI flash writes.
static FLASH_PAUSE_REQ: AtomicBool = AtomicBool::new(false);
static CORE1_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Telemetry & fail-closed health atomics published by Core 1 upon each refresh completion.
static EPD_LAST_OK: AtomicBool = AtomicBool::new(false);
static EPD_LAST_PG: AtomicU8 = AtomicU8::new(0);
static EPD_PCA_PG: AtomicBool = AtomicBool::new(false);
static EPD_REFRESHES: AtomicU32 = AtomicU32::new(0);
static EPD_LAST_MS: AtomicU32 = AtomicU32::new(0);

/// RAII interlock acquired by Core 0 before any SPI flash erase/write (`EspRawFlash`).
///
/// Waits for any in-flight Core 1 e-paper waveform to finish and discharge ±22 V HV rails before
/// `FlashStorage::multicore_auto_park()` stalls Core 1, preventing DC glass bias or spinlock
/// deadlock during KENC flash commits.
pub struct EpdFlashGuard;

impl EpdFlashGuard {
    /// Acquire the Dekker HV/flash interlock with a bounded timeout (`EPD_FLASH_GUARD_TIMEOUT_MS`).
    ///
    /// Returns `None` (and increments `flash_guard_timeouts()`) if Core 1 does not leave its
    /// active section in time, so a stalled panel DMA transfer can never hang Core 0 radio/BLE.
    /// Once latched stuck, subsequent calls fast-fail until Core 1 returns to idle.
    pub fn try_acquire() -> Option<Self> {
        FLASH_PAUSE_REQ.store(true, Ordering::SeqCst);
        if CORE1_STUCK.load(Ordering::Acquire) {
            if CORE1_ACTIVE.load(Ordering::SeqCst) {
                FLASH_PAUSE_REQ.store(false, Ordering::Release);
                let count = EPD_FLASH_GUARD_TIMEOUTS.fetch_add(1, Ordering::Relaxed) + 1;
                esp_println::println!(
                    "[KESTREL EPD] WARN flash_guard_timeout count={} core1_stuck=true (fast-fail)",
                    count
                );
                return None;
            }
            CORE1_STUCK.store(false, Ordering::Release);
        }
        let start = HalInstant::now();
        while CORE1_ACTIVE.load(Ordering::SeqCst) {
            if start.elapsed().as_millis() >= EPD_FLASH_GUARD_TIMEOUT_MS {
                FLASH_PAUSE_REQ.store(false, Ordering::Release);
                CORE1_STUCK.store(true, Ordering::Release);
                let count = EPD_FLASH_GUARD_TIMEOUTS.fetch_add(1, Ordering::Relaxed) + 1;
                esp_println::println!(
                    "[KESTREL EPD] WARN flash_guard_timeout count={} core1_stuck=true",
                    count
                );
                return None;
            }
            core::hint::spin_loop();
        }
        Some(Self)
    }

    /// Number of times `try_acquire()` timed out waiting for Core 1 to go idle.
    #[must_use]
    pub fn timeouts() -> u32 {
        EPD_FLASH_GUARD_TIMEOUTS.load(Ordering::Relaxed)
    }
}

impl Drop for EpdFlashGuard {
    fn drop(&mut self) {
        FLASH_PAUSE_REQ.store(false, Ordering::Release);
    }
}

/// Physical ED047TC1 line width: 960 pixels / 4 pixels-per-byte = 240 bytes.
/// Byte 0 is clocked as `Command::One` (STH=LOW), bytes 1..240 via DMA (STH=HIGH).
pub const EPD_LINE_DATA_BYTES: usize = 239;

const PCA9535_ADDR: u8 = 0x20;
const TPS65185_ADDR: u8 = 0x68;

// PCA9535 Port 1 output bits (Port 1 config = 0xC4: IO1_2/6/7 inputs, IO1_0/1/3/4/5 outputs)
const PCA_P1_CFG: u8 = 0xC4;
const BIT_EP_OE: u8 = 1 << 0;
const BIT_EP_MODE: u8 = 1 << 1;
const BIT_TPS_PWRUP: u8 = 1 << 3;
const BIT_VCOM_CTRL: u8 = 1 << 4;
const BIT_TPS_WAKEUP: u8 = 1 << 5;
const BIT_TPS_PWR_GOOD: u8 = 1 << 6;

fn glyph_5x7(ch: u8) -> [u8; 5] {
    let c = if ch.is_ascii_lowercase() {
        ch.to_ascii_uppercase()
    } else {
        ch
    };
    match c {
        b' ' => [0x00, 0x00, 0x00, 0x00, 0x00],
        b'!' => [0x00, 0x00, 0x5F, 0x00, 0x00],
        b'#' => [0x14, 0x7F, 0x14, 0x7F, 0x14],
        b'%' => [0x23, 0x13, 0x08, 0x64, 0x62],
        b'&' => [0x36, 0x49, 0x55, 0x22, 0x50],
        b'(' => [0x00, 0x1C, 0x22, 0x41, 0x00],
        b')' => [0x00, 0x41, 0x22, 0x1C, 0x00],
        b'*' => [0x14, 0x08, 0x3E, 0x08, 0x14],
        b'+' => [0x08, 0x08, 0x3E, 0x08, 0x08],
        b',' => [0x00, 0x50, 0x30, 0x00, 0x00],
        b'-' => [0x08, 0x08, 0x08, 0x08, 0x08],
        b'.' => [0x00, 0x60, 0x60, 0x00, 0x00],
        b'/' => [0x20, 0x10, 0x08, 0x04, 0x02],
        b'0' => [0x3E, 0x51, 0x49, 0x45, 0x3E],
        b'1' => [0x00, 0x42, 0x7F, 0x40, 0x00],
        b'2' => [0x42, 0x61, 0x51, 0x49, 0x46],
        b'3' => [0x21, 0x41, 0x45, 0x4B, 0x31],
        b'4' => [0x18, 0x14, 0x12, 0x7F, 0x10],
        b'5' => [0x27, 0x45, 0x45, 0x45, 0x39],
        b'6' => [0x3C, 0x4A, 0x49, 0x49, 0x30],
        b'7' => [0x01, 0x71, 0x09, 0x05, 0x03],
        b'8' => [0x36, 0x49, 0x49, 0x49, 0x36],
        b'9' => [0x06, 0x49, 0x49, 0x29, 0x1E],
        b':' => [0x00, 0x36, 0x36, 0x00, 0x00],
        b'<' => [0x08, 0x14, 0x22, 0x41, 0x00],
        b'=' => [0x14, 0x14, 0x14, 0x14, 0x14],
        b'>' => [0x00, 0x41, 0x22, 0x14, 0x08],
        b'?' => [0x02, 0x01, 0x51, 0x09, 0x06],
        b'@' => [0x32, 0x49, 0x79, 0x41, 0x3E],
        b'A' => [0x7E, 0x11, 0x11, 0x11, 0x7E],
        b'B' => [0x7F, 0x49, 0x49, 0x49, 0x36],
        b'C' => [0x3E, 0x41, 0x41, 0x41, 0x22],
        b'D' => [0x7F, 0x41, 0x41, 0x22, 0x1C],
        b'E' => [0x7F, 0x49, 0x49, 0x49, 0x41],
        b'F' => [0x7F, 0x09, 0x09, 0x09, 0x01],
        b'G' => [0x3E, 0x41, 0x49, 0x49, 0x7A],
        b'H' => [0x7F, 0x08, 0x08, 0x08, 0x7F],
        b'I' => [0x00, 0x41, 0x7F, 0x41, 0x00],
        b'J' => [0x20, 0x40, 0x41, 0x3F, 0x01],
        b'K' => [0x7F, 0x08, 0x14, 0x22, 0x41],
        b'L' => [0x7F, 0x40, 0x40, 0x40, 0x40],
        b'M' => [0x7F, 0x02, 0x0C, 0x02, 0x7F],
        b'N' => [0x7F, 0x04, 0x08, 0x10, 0x7F],
        b'O' => [0x3E, 0x41, 0x41, 0x41, 0x3E],
        b'P' => [0x7F, 0x09, 0x09, 0x09, 0x06],
        b'Q' => [0x3E, 0x41, 0x51, 0x21, 0x5E],
        b'R' => [0x7F, 0x09, 0x19, 0x29, 0x46],
        b'S' => [0x46, 0x49, 0x49, 0x49, 0x31],
        b'T' => [0x01, 0x01, 0x7F, 0x01, 0x01],
        b'U' => [0x3F, 0x40, 0x40, 0x40, 0x3F],
        b'V' => [0x1F, 0x20, 0x40, 0x20, 0x1F],
        b'W' => [0x3F, 0x40, 0x38, 0x40, 0x3F],
        b'X' => [0x63, 0x14, 0x08, 0x14, 0x63],
        b'Y' => [0x07, 0x08, 0x70, 0x08, 0x07],
        b'Z' => [0x61, 0x51, 0x49, 0x45, 0x43],
        b'[' => [0x00, 0x7F, 0x41, 0x41, 0x00],
        b']' => [0x00, 0x41, 0x41, 0x7F, 0x00],
        b'_' => [0x40, 0x40, 0x40, 0x40, 0x40],
        b'|' => [0x00, 0x00, 0x7F, 0x00, 0x00],
        b'~' => [0x08, 0x04, 0x08, 0x10, 0x08],
        _ => [0x00, 0x00, 0x00, 0x00, 0x00],
    }
}

struct LineBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> LineBuf<N> {
    const fn new() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(self.buf.get(..self.len).unwrap_or(&[])).unwrap_or("")
    }
}

impl<const N: usize> Write for LineBuf<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for &b in s.as_bytes() {
            if let Some(dst) = self.buf.get_mut(self.len) {
                *dst = b;
                self.len += 1;
            } else {
                break;
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum PassKind {
    Solid(u8),
    ImageBlack,
    ImageBoth,
}

/// Low-level ED047TC1 + PCA9535 + TPS65185 hardware owner moved permanently onto ESP32-S3 Core 1.
pub struct Ed047Hardware<'d> {
    i2c: I2c<'d, Blocking>,
    i8080: Option<I8080<'d, Blocking>>,
    dma_buf: Option<DmaTxBuf>,
    leh: Output<'d>,
    stv: Output<'d>,
    ckv: Output<'d>,
    delay: Delay,
    last_pg: u8,
    pca_pg: bool,
    refreshes: u32,
    last_refresh_ms: u32,
}

impl<'d> Ed047Hardware<'d> {
    /// Initialize PCA9535 (`LORA_EN` HIGH, Port 1 EPD/TPS rails OFF), probe TPS65185 `REVID`,
    /// and leave HV rails discharged (`KST-09`). Run on Core 0 before SX1262 SPI2 bring-up.
    #[inline(never)]
    pub fn init(
        mut i2c: I2c<'d, Blocking>,
        i8080: I8080<'d, Blocking>,
        dma_buf: DmaTxBuf,
        mut leh: Output<'d>,
        mut stv: Output<'d>,
        mut ckv: Output<'d>,
        delay: Delay,
    ) -> (Self, u8) {
        leh.set_low();
        stv.set_high();
        ckv.set_low();

        // Safety first (KST-09): kill PCA9535 Port 1 EPD/TPS outputs immediately on boot,
        // keep Port 0 IO0_0 (LORA_EN) HIGH, then wake TPS briefly to force ENABLE=0x00 and read REVID.
        let _ = i2c.write(PCA9535_ADDR, &[0x03, 0x00]);
        let _ = i2c.write(PCA9535_ADDR, &[0x07, PCA_P1_CFG]);
        let _ = i2c.write(PCA9535_ADDR, &[0x02, 0x01]);
        let _ = i2c.write(PCA9535_ADDR, &[0x06, 0xFE]);

        // Probe TPS65185 REVID with WAKEUP temporarily HIGH, ensure ENABLE=0x00, then sleep cleanly.
        let _ = i2c.write(PCA9535_ADDR, &[0x03, BIT_TPS_WAKEUP]);
        delay.delay_millis(5);
        let _ = i2c.write(TPS65185_ADDR, &[0x01, 0x00]);
        let mut rev = [0u8; 1];
        let tps_rev = if i2c.write_read(TPS65185_ADDR, &[0x10], &mut rev).is_ok() {
            rev[0]
        } else {
            0xFF
        };
        let _ = i2c.write(PCA9535_ADDR, &[0x03, 0x00]);

        (
            Self {
                i2c,
                i8080: Some(i8080),
                dma_buf: Some(dma_buf),
                leh,
                stv,
                ckv,
                delay,
                last_pg: 0,
                pca_pg: false,
                refreshes: 0,
                last_refresh_ms: 0,
            },
            tps_rev,
        )
    }

    fn set_p1(&mut self, val: u8) {
        let _ = self.i2c.write(PCA9535_ADDR, &[0x03, val]);
    }

    fn read_p1(&mut self) -> u8 {
        let mut r = [0u8; 1];
        if self.i2c.write_read(PCA9535_ADDR, &[0x01], &mut r).is_ok() {
            r[0]
        } else {
            0
        }
    }

    fn power_on(&mut self) -> bool {
        // 1. Wake TPS65185 (0x68)
        self.set_p1(BIT_TPS_WAKEUP);
        self.delay.delay_millis(5);

        // 2. Program TPS65185 VCOM (-1.56 V = 156 * 10mV = 0x9C, ED047TC1 nominal) and power-up sequence
        let _ = self.i2c.write(TPS65185_ADDR, &[0x03, 0x9C]); // VCOM1
        let _ = self.i2c.write(TPS65185_ADDR, &[0x04, 0x00]); // VCOM2
        let _ = self.i2c.write(TPS65185_ADDR, &[0x09, 0xE4]); // UPSEQ0
        let _ = self.i2c.write(TPS65185_ADDR, &[0x0A, 0x55]); // UPSEQ1
        let _ = self.i2c.write(TPS65185_ADDR, &[0x0B, 0x1E]); // DWNSEQ0
        let _ = self.i2c.write(TPS65185_ADDR, &[0x0C, 0xE0]); // DWNSEQ1
        let _ = self.i2c.write(TPS65185_ADDR, &[0x01, 0xBF]); // ENABLE: ACTIVE + all rails

        // 3. Assert PWRUP + VCOM_CTRL via PCA9535
        self.set_p1(BIT_TPS_WAKEUP | BIT_TPS_PWRUP | BIT_VCOM_CTRL);

        // 4. Wait up to 80 ms for Power Good on TPS65185 (reg 0x0F) & PCA9535 IO1_6
        let mut pg = [0u8; 1];
        let mut ok = false;
        for _ in 0..40 {
            self.delay.delay_millis(2);
            let p1_in = self.read_p1();
            let pca_ok = (p1_in & BIT_TPS_PWR_GOOD) != 0;
            let _ = self.i2c.write_read(TPS65185_ADDR, &[0x0F], &mut pg);
            self.last_pg = pg[0];
            self.pca_pg = pca_ok;
            if pca_ok || (pg[0] & 0xFA) == 0xFA {
                ok = true;
                break;
            }
        }

        if !ok {
            // Hardware safety (KST-09): never assert EP_OE/EP_MODE or scan glass when HV rails failed PG.
            self.power_off();
            return false;
        }

        // 5. Enable source/gate output drivers (EP_OE + EP_MODE) only after PG is verified
        self.set_p1(BIT_TPS_WAKEUP | BIT_TPS_PWRUP | BIT_VCOM_CTRL | BIT_EP_OE | BIT_EP_MODE);
        self.delay.delay_millis(1);
        true
    }

    fn power_off(&mut self) {
        self.ckv.set_low();
        self.leh.set_low();
        self.stv.set_high();
        // Disable output drivers first, then drop PWRUP/VCOM, then TPS ENABLE=0, then WAKEUP=0.
        self.set_p1(BIT_TPS_WAKEUP | BIT_TPS_PWRUP);
        self.delay.delay_millis(1);
        let _ = self.i2c.write(TPS65185_ADDR, &[0x01, 0x00]);
        self.set_p1(BIT_TPS_WAKEUP);
        self.delay.delay_millis(15);
        self.set_p1(0x00);
    }

    fn push_line(&mut self, first_byte: u8) {
        if let (Some(i8080), Some(dma_buf)) = (self.i8080.take(), self.dma_buf.take()) {
            match i8080.send(Command::One(first_byte), 0, dma_buf) {
                Ok(xfer) => {
                    let (_res, bus, buf) = xfer.wait();
                    self.i8080 = Some(bus);
                    self.dma_buf = Some(buf);
                }
                Err((_err, bus, buf)) => {
                    self.i8080 = Some(bus);
                    self.dma_buf = Some(buf);
                }
            }
        }
        // Latch source outputs (LEH pulse)
        self.leh.set_high();
        self.delay.delay_micros(1);
        self.leh.set_low();
    }

    fn start_frame(&mut self) {
        self.ckv.set_high();
        self.stv.set_high();
        self.delay.delay_micros(5);
        self.stv.set_low();
        self.delay.delay_micros(5);
        self.ckv.set_low();
        self.delay.delay_micros(5);
        self.ckv.set_high();
        self.delay.delay_micros(2);
        self.stv.set_high();
        self.delay.delay_micros(5);
        // Advance past non-visible top gate lines
        for _ in 0..3 {
            self.ckv.set_low();
            self.delay.delay_micros(5);
            self.ckv.set_high();
            self.delay.delay_micros(5);
        }
        self.ckv.set_low();
    }

    fn end_frame(&mut self) {
        if let Some(buf) = self.dma_buf.as_mut() {
            buf.as_mut_slice().fill(0x00);
        }
        self.push_line(0x00);
        for _ in 0..4 {
            self.ckv.set_high();
            self.delay.delay_micros(8);
            self.ckv.set_low();
            self.delay.delay_micros(5);
        }
    }

    /// Pack 2 logical pixels (expanded 2× horizontally into 4 physical pixels) for one
    /// ED047TC1 8-bit parallel `CKH` transfer.
    ///
    /// On the ED047TC1 source driver with straight-through `D0..D7` wiring, the 4 pixels
    /// shifted per clock map left-to-right from `D7:D6` (px0) down to `D1:D0` (px3):
    /// - Left logical pixel  (`c0`) -> `D7:D6` (px0) and `D5:D4` (px1)
    /// - Right logical pixel (`c1`) -> `D3:D2` (px2) and `D1:D0` (px3)
    #[inline]
    const fn pack_ed047_pair(left_white: bool, right_white: bool, white_code: u8) -> u8 {
        let c0 = if left_white { white_code } else { 0b01 };
        let c1 = if right_white { white_code } else { 0b01 };
        (c0 << 6) | (c0 << 4) | (c1 << 2) | c1
    }

    fn scan_pass(&mut self, fb: &[u8; FB_BYTES], kind: PassKind, hold_us: u32) {
        self.start_frame();

        match kind {
            PassKind::Solid(pat) => {
                if let Some(buf) = self.dma_buf.as_mut() {
                    buf.as_mut_slice().fill(pat);
                }
                for _ in 0..(LOGICAL_H * 2) {
                    self.push_line(pat);
                    self.ckv.set_high();
                    self.delay.delay_micros(hold_us);
                    self.ckv.set_low();
                    self.delay.delay_micros(5);
                }
            }
            PassKind::ImageBlack | PassKind::ImageBoth => {
                let white_code: u8 = if matches!(kind, PassKind::ImageBoth) {
                    0b10
                } else {
                    0b00
                };
                for ly in 0..LOGICAL_H {
                    let row_off = ly * ROW_BYTES;
                    let mut first_byte = 0u8;
                    if let Some(buf) = self.dma_buf.as_mut() {
                        let out = buf.as_mut_slice();
                        // Each 1 logical byte (8 pixels) expands 2× horizontally into 4 EPD bytes
                        // (each 2 logical pixels -> 4 physical pixels = 1 EPD byte).
                        for bx in 0..ROW_BYTES {
                            let src = fb.get(row_off + bx).copied().unwrap_or(0xFF);
                            for pair in 0..4 {
                                let p_left_white = ((src >> (7 - pair * 2)) & 1) != 0;
                                let p_right_white = ((src >> (6 - pair * 2)) & 1) != 0;
                                let epd_b =
                                    Self::pack_ed047_pair(p_left_white, p_right_white, white_code);
                                let idx = bx * 4 + pair;
                                if idx == 0 {
                                    first_byte = epd_b;
                                } else if let Some(slot) = out.get_mut(idx - 1) {
                                    *slot = epd_b;
                                }
                            }
                        }
                    }
                    // Scan each logical row twice for native 540 physical rows
                    for _ in 0..2 {
                        self.push_line(first_byte);
                        self.ckv.set_high();
                        self.delay.delay_micros(hold_us);
                        self.ckv.set_low();
                        self.delay.delay_micros(5);
                    }
                }
            }
        }

        self.end_frame();
    }

    fn flush_panel(&mut self, fb: &[u8; FB_BYTES]) -> bool {
        let t0 = HalInstant::now();
        if !self.power_on() {
            // Rails did not reach Power Good; power_on() already powered rails off.
            return false;
        }

        // DC-balanced ED047TC1 full monochrome refresh:
        // 1. Three alternating black/white clear cycles dissolve residual microcapsule charge
        //    so dynamically changing small text leaves zero ghosting.
        for _ in 0..3 {
            for _ in 0..4 {
                self.scan_pass(fb, PassKind::Solid(0x55), 25); // Darken
            }
            for _ in 0..4 {
                self.scan_pass(fb, PassKind::Solid(0xAA), 25); // Lighten
            }
        }
        self.scan_pass(fb, PassKind::Solid(0x00), 10);

        // 2. Active contrast-balanced image write: drive both white surround and black strokes
        //    so thin 2-physical-px (scale=1) glyphs stay sharp without edge haloing, then deepen ink.
        for _ in 0..4 {
            self.scan_pass(fb, PassKind::ImageBoth, 22);
        }
        for _ in 0..6 {
            self.scan_pass(fb, PassKind::ImageBlack, 22);
        }

        // 3. Neutral discharge passes + brief settle before cutting HV rails to prevent ink fade.
        for _ in 0..2 {
            self.scan_pass(fb, PassKind::Solid(0x00), 12);
        }
        self.delay.delay_millis(5);

        self.power_off();
        self.last_refresh_ms = t0.elapsed().as_millis() as u32;
        self.refreshes = self.refreshes.saturating_add(1);
        true
    }
}

impl Drop for Ed047Hardware<'_> {
    fn drop(&mut self) {
        // Hardware safety (KST-09): always discharge TPS65185 HV rails on drop.
        self.power_off();
    }
}

/// Core 0 non-blocking `DisplaySink` facade for the T5-S3 Pro `ED047TC1` e-paper display.
///
/// Renders into its Core-0-exclusive front framebuffer and dispatches completed frames to the
/// dedicated Core 1 (`AppCpu`) paint worker in < 0.1 ms, returning immediately so LoRa, BLE, and
/// USB-JTAG companion sessions never stall during the ~1.7 s HV refresh.
pub struct Ed047Epaper {
    fb: &'static mut [u8; FB_BYTES],
    last_refresh: Option<Instant>,
    last_hash: u32,
    last_sig_hash: u32,
    last_fault_key: u32,
    last_modal_fp: u32,
    last_pair_sas: Option<u32>,
    last_confirm_seq: Option<u32>,
    last_page_theme: u8,
    tps_rev: u8,
    core1_running: bool,
    _core1_guard: Option<AppCoreGuard<'static>>,
}

impl Ed047Epaper {
    /// Launch the dedicated bare-metal Core 1 paint worker owning `hw` and return the non-blocking
    /// Core 0 `DisplaySink`. Call after `ResilientFlashStorage::open()` completes on Core 0.
    #[inline(never)]
    pub fn spawn_core1(
        cpu_ctrl: CPU_CTRL<'static>,
        hw: Ed047Hardware<'static>,
        tps_rev: u8,
    ) -> Self {
        let front_fb = EPD_FB_FRONT.take();
        let back_fb = EPD_FB_BACK.take();
        front_fb.fill(0xFF);
        back_fb.fill(0xFF);
        EPD_IDLE_BUF.lock(|cell| {
            *cell.borrow_mut() = Some(back_fb);
        });
        EPD_JOB_STATE.store(JOB_IDLE, Ordering::Release);
        EPD_LAST_OK.store(false, Ordering::Release);
        CORE1_ACTIVE.store(false, Ordering::Release);

        let mut cpu = CpuControl::new(cpu_ctrl);
        let stack = EPD_CORE1_STACK.take();
        let guard = cpu
            .start_app_core(stack, move || core1_paint_worker(hw))
            .ok();
        let core1_running = guard.is_some();

        Self {
            fb: front_fb,
            last_refresh: None,
            last_hash: 0,
            last_sig_hash: 0,
            last_fault_key: 0,
            last_modal_fp: 0,
            last_pair_sas: None,
            last_confirm_seq: None,
            last_page_theme: 0xFF,
            tps_rev,
            core1_running,
            _core1_guard: guard,
        }
    }

    fn submit_frame(&self) -> bool {
        if !self.core1_running {
            return false;
        }
        // Structural CAS handoff: claim IDLE -> PREPARING atomically so a future caller that skips
        // `is_refreshing()` can NEVER race Core 1's trailing `JOB_IDLE` store and drop a frame
        // while `visible_pair_sas()` reports it visible.
        if EPD_JOB_STATE
            .compare_exchange(JOB_IDLE, JOB_PREPARING, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        let Some(back) = EPD_IDLE_BUF.lock(|cell| cell.borrow_mut().take()) else {
            EPD_JOB_STATE.store(JOB_IDLE, Ordering::Release);
            return false;
        };
        // Copy outside any mutex (~30 µs on 240 MHz ESP32-S3); `back` is uniquely owned here.
        back.copy_from_slice(&self.fb[..]);
        EPD_PENDING_BUF.lock(|cell| {
            *cell.borrow_mut() = Some(back);
        });
        EPD_JOB_STATE.store(JOB_PENDING, Ordering::Release);
        true
    }

    fn clear_fb(&mut self, white: bool) {
        self.fb.fill(if white { 0xFF } else { 0x00 });
    }

    fn set_px(&mut self, x: usize, y: usize, white: bool) {
        if x >= LOGICAL_W || y >= LOGICAL_H {
            return;
        }
        let idx = y * ROW_BYTES + (x / 8);
        let bit = 0x80u8 >> (x & 7);
        if let Some(cell) = self.fb.get_mut(idx) {
            if white {
                *cell |= bit;
            } else {
                *cell &= !bit;
            }
        }
    }

    fn fill_rect(&mut self, x0: usize, y0: usize, w: usize, h: usize, white: bool) {
        let x1 = x0.saturating_add(w).min(LOGICAL_W);
        let y1 = y0.saturating_add(h).min(LOGICAL_H);
        for y in y0..y1 {
            for x in x0..x1 {
                self.set_px(x, y, white);
            }
        }
    }

    fn draw_box(&mut self, x0: usize, y0: usize, w: usize, h: usize, fg_w: bool) {
        self.fill_rect(x0, y0, w, 1, fg_w);
        self.fill_rect(x0, y0 + h.saturating_sub(1), w, 1, fg_w);
        self.fill_rect(x0, y0, 1, h, fg_w);
        self.fill_rect(x0 + w.saturating_sub(1), y0, 1, h, fg_w);
    }

    fn draw_text(
        &mut self,
        x0: usize,
        y0: usize,
        scale: usize,
        text: &str,
        fg_white: bool,
        bg_white: bool,
    ) {
        let cell_w = 6 * scale;
        for (ci, &ch) in text.as_bytes().iter().enumerate() {
            let gx = x0.saturating_add(ci * cell_w);
            if gx + cell_w > LOGICAL_W {
                break;
            }
            let cols = glyph_5x7(ch);
            for (c_i, &bits) in cols.iter().enumerate() {
                for r in 0..7 {
                    let on = ((bits >> r) & 1) != 0;
                    self.fill_rect(
                        gx + c_i * scale,
                        y0 + r * scale,
                        scale,
                        scale,
                        if on { fg_white } else { bg_white },
                    );
                }
            }
            self.fill_rect(gx + 5 * scale, y0, scale, 7 * scale, bg_white);
        }
    }

    fn fb_fnv1a(&self) -> u32 {
        let mut h = 0x811C_9DC5u32;
        for &b in self.fb.iter() {
            h ^= u32::from(b);
            h = h.wrapping_mul(0x0100_0193);
        }
        h
    }
}

impl DisplaySink for Ed047Epaper {
    fn render_boot_splash(&mut self) -> SplashOutcome {
        if !self.core1_running {
            return SplashOutcome::Unsupported;
        }
        if self.is_refreshing() {
            return SplashOutcome::Busy;
        }
        let _ = kestrel_bench_app::splash::decode_rle4_to_1bit_fb(
            SPLASH_480X270_RLE4,
            LOGICAL_W,
            LOGICAL_H,
            self.fb,
        );
        self.last_hash = self.fb_fnv1a();
        self.last_pair_sas = None;
        self.last_confirm_seq = None;
        self.last_modal_fp = 0;
        if self.submit_frame() {
            SplashOutcome::Shown
        } else {
            SplashOutcome::Busy
        }
    }

    fn is_refreshing(&mut self) -> bool {
        EPD_JOB_STATE.load(Ordering::Acquire) != JOB_IDLE
    }

    fn render(&mut self, s: &DisplayState) -> bool {
        let page_theme = (s.ui_page & 0x0F)
            | if s.theme == UiTheme::Light {
                0x80
            } else {
                0x00
            };
        let sig_hash = kestrel_bench_app::epaper_significant_hash(s);
        let fault_key = kestrel_bench_app::display_fault_key(s);
        let modal_fp = s.modal.epaper_hash_fingerprint();
        let user_switched = page_theme != self.last_page_theme;

        if self.last_refresh.is_some()
            && sig_hash == self.last_sig_hash
            && modal_fp == self.last_modal_fp
            && !user_switched
        {
            return true;
        }
        let modal_changed = modal_fp != self.last_modal_fp;
        let pairing_changed = (s.pending_pairing && s.pair_sas != self.last_pair_sas)
            || (!s.pending_pairing && self.last_pair_sas.is_some());
        let fault_changed = fault_key != self.last_fault_key;
        let should_flush = match self.last_refresh {
            None => true,
            Some(_) if modal_changed || pairing_changed || fault_changed => true,
            Some(prev) if user_switched => prev.elapsed() >= Duration::from_millis(2_500),
            Some(prev) => {
                prev.elapsed()
                    >= Duration::from_millis(kestrel_bench_app::EPAPER_STATUS_REFRESH_COOLDOWN_MS)
            }
        };
        if !should_flush || self.is_refreshing() {
            return false;
        }

        // Full-screen pure-state focus modal (`D-1`, `A1`–`A8`) rendered before any dashboard chrome.
        let family = kestrel_bench_app::ui_modal::DisplayFamily::EpaperT5S3Pro480x270;
        if let Some(plan) =
            kestrel_bench_app::ui_modal::ModalRenderPlan::for_family(&s.modal, family)
        {
            let geom = family.geometry();
            let bg_w = s.theme == UiTheme::Light;
            let fg_w = !bg_w;
            self.clear_fb(bg_w);
            self.draw_box(0, 0, LOGICAL_W, LOGICAL_H, fg_w);
            if plan.severity == kestrel_bench_app::ui_modal::ModalSeverity::Danger {
                self.draw_box(3, 3, LOGICAL_W - 6, LOGICAL_H - 6, fg_w);
            }
            self.fill_rect(0, 0, LOGICAL_W, 36, fg_w);
            let hdr_x = LOGICAL_W.saturating_sub(usize::from(plan.header.pixel_width(geom))) / 2;
            self.draw_text(
                hdr_x,
                11,
                usize::from(plan.header.scale),
                plan.header.as_str(),
                bg_w,
                fg_w,
            );

            let pri_w = usize::from(plan.primary.pixel_width(geom));
            let pri_x = LOGICAL_W.saturating_sub(pri_w) / 2;
            let pri_y = if plan.primary.scale >= 4 { 72 } else { 88 };
            self.draw_text(
                pri_x,
                pri_y,
                usize::from(plan.primary.scale),
                plan.primary.as_str(),
                fg_w,
                bg_w,
            );

            if !plan.secondary.is_empty() {
                let sec_w = usize::from(plan.secondary.pixel_width(geom));
                let sec_x = LOGICAL_W.saturating_sub(sec_w) / 2;
                self.draw_text(
                    sec_x,
                    146,
                    usize::from(plan.secondary.scale),
                    plan.secondary.as_str(),
                    fg_w,
                    bg_w,
                );
            }

            self.fill_rect(0, LOGICAL_H - 36, LOGICAL_W, 36, fg_w);
            let ftr_w = usize::from(plan.footer.pixel_width(geom));
            let ftr_x = LOGICAL_W.saturating_sub(ftr_w) / 2;
            self.draw_text(
                ftr_x,
                LOGICAL_H - 25,
                usize::from(plan.footer.scale),
                plan.footer.as_str(),
                bg_w,
                fg_w,
            );

            let hash = self.fb_fnv1a();
            if self.submit_frame() {
                self.last_hash = hash;
                self.last_sig_hash = sig_hash;
                self.last_fault_key = fault_key;
                self.last_modal_fp = modal_fp;
                self.last_page_theme = page_theme;
                self.last_pair_sas = match s.modal {
                    kestrel_bench_app::ui_modal::UiModal::PairingSasKey { sas, .. } => Some(sas),
                    _ => None,
                };
                self.last_confirm_seq = s.modal.confirm_seq();
                self.last_refresh = Some(Instant::now());
                return true;
            }
            return false;
        }

        // E-Paper readability: Light = black ink on bright paper-white; Dark = inverted.
        let bg_w = s.theme == UiTheme::Light;
        let fg_w = !bg_w;

        self.clear_fb(bg_w);

        // Top Header Banner (height 34 logical px = 68 physical px).
        // Security: pending companion pairing SAS MUST ALWAYS take precedence over fault banners
        // so the user can never approve a companion bond blindly on a radio-faulted or faulted board.
        self.fill_rect(0, 0, LOGICAL_W, 34, fg_w);
        if s.pending_pairing {
            let mut pl = LineBuf::<26>::new();
            let _ = write!(pl, "PAIR {:06} BOOT=OK", s.pair_sas.unwrap_or(0));
            self.draw_text(8, 10, 2, pl.as_str(), bg_w, fg_w);
        } else if let Some(fault) = s.fault_reason {
            self.draw_text(8, 10, 2, fault, bg_w, fg_w);
        } else if !s.radio_ok {
            self.draw_text(8, 10, 2, "RADIO FAULT", bg_w, fg_w);
        } else if s.region_code == "RX-ONLY" {
            self.draw_text(
                8,
                10,
                2,
                if s.dev_mode {
                    "DEV // RX-ONLY"
                } else {
                    "KESTREL // RX-ONLY"
                },
                bg_w,
                fg_w,
            );
        } else if s.dev_mode {
            self.draw_text(8, 10, 2, "KESTREL // DEV MODE", bg_w, fg_w);
        } else {
            self.draw_text(8, 10, 2, "KESTREL // T5-S3 PRO", bg_w, fg_w);
        }

        // Right-aligned page + local time pill
        let p_lbl = match s.ui_page {
            1 => "CHAT",
            2 => "PEER",
            3 => "GW",
            4 => "RF",
            _ => "DASH",
        };
        let mut r_hdr = LineBuf::<24>::new();
        if let Some((hh, mm)) = s.geotz.local_hhmm {
            let _ = write!(r_hdr, "{} {:02}:{:02}", p_lbl, hh, mm);
        } else {
            let _ = write!(r_hdr, "PAGE:{}", p_lbl);
        }
        self.draw_text(338, 13, 1, r_hdr.as_str(), bg_w, fg_w);

        // Page-specific body (y = 40..250)
        match s.ui_page {
            1 => {
                self.draw_text(10, 42, 2, "MESH FEED", fg_w, bg_w);
                self.fill_rect(10, 60, LOGICAL_W - 20, 2, fg_w);
                if s.chat_count == 0 {
                    self.draw_text(10, 78, 2, "NO MESSAGES YET", fg_w, bg_w);
                } else {
                    let start = s.chat_count.saturating_sub(6);
                    for (slot, i) in (start..s.chat_count).enumerate() {
                        if let Some(e) = s.chat_log.get(i) {
                            let y = 68 + slot * 30;
                            let mut meta = LineBuf::<48>::new();
                            let src = core::str::from_utf8(&e.src_short).unwrap_or("????");
                            let _ = write!(
                                meta,
                                "[{}] {} H:{} {}dBm",
                                e.net_tag_str(),
                                src,
                                e.hops,
                                e.rssi
                            );
                            self.draw_text(10, y, 1, meta.as_str(), fg_w, bg_w);
                            let txt = core::str::from_utf8(e.text.get(..e.text_len).unwrap_or(&[]))
                                .unwrap_or("");
                            self.draw_text(10, y + 10, 1, txt, fg_w, bg_w);
                            self.fill_rect(10, y + 24, LOGICAL_W - 20, 1, fg_w);
                        }
                    }
                }
            }
            2 => {
                let mut hdr = LineBuf::<40>::new();
                let _ = write!(hdr, "PEERS:{}  ROUTES:{}", s.peer_count, s.route_count);
                self.draw_text(10, 42, 2, hdr.as_str(), fg_w, bg_w);
                self.fill_rect(10, 60, LOGICAL_W - 20, 2, fg_w);
                for (i, p) in s.peer_list.iter().enumerate().take(s.peer_count.min(6)) {
                    let y = 68 + i * 28;
                    let id_s = core::str::from_utf8(&p.id_hex).unwrap_or("?");
                    let mut row = LineBuf::<64>::new();
                    if let Some(sas) = p.dm_sas {
                        let _ = write!(row, "{}  EP:{}  SAS:{:06}", id_s, p.epoch, sas);
                    } else {
                        let _ = write!(row, "{}  EP:{}  NH:{:04X}", id_s, p.epoch, p.next_hop);
                    }
                    self.draw_text(10, y, 1, row.as_str(), fg_w, bg_w);
                    self.fill_rect(10, y + 18, LOGICAL_W - 20, 1, fg_w);
                }
            }
            3 => {
                self.draw_text(10, 42, 2, "BRIDGE & BLE PICONET", fg_w, bg_w);
                self.fill_rect(10, 60, LOGICAL_W - 20, 2, fg_w);
                let mut g1 = LineBuf::<48>::new();
                let _ = write!(
                    g1,
                    "MASTER: {}   OPAQUE: {}",
                    if s.gw_bridge_master {
                        "ENABLED"
                    } else {
                        "FAIL-CLOSED"
                    },
                    if s.opaque_bridge_enabled { "ON" } else { "OFF" }
                );
                self.draw_text(10, 72, 1, g1.as_str(), fg_w, bg_w);
                let mut g2 = LineBuf::<48>::new();
                let _ = write!(
                    g2,
                    "RULES: {}   ALLOW: {}   DROP: {}",
                    s.gw_rule_count, s.gw_allow_count, s.gw_drop_count
                );
                self.draw_text(10, 92, 1, g2.as_str(), fg_w, bg_w);
                let mut g3 = LineBuf::<48>::new();
                let _ = write!(
                    g3,
                    "BLE PICONET: {}   TX:{} RX:{}",
                    if s.ble_connected {
                        "CONNECTED"
                    } else {
                        "SCANNING"
                    },
                    s.ble_tx_count,
                    s.ble_rx_count
                );
                self.draw_text(10, 112, 1, g3.as_str(), fg_w, bg_w);
            }
            4 => {
                self.draw_text(10, 42, 2, "RF & GEO-TZ TELEMETRY", fg_w, bg_w);
                self.fill_rect(10, 60, LOGICAL_W - 20, 2, fg_w);
                let mut r1 = LineBuf::<48>::new();
                let _ = write!(
                    r1,
                    "{} {}.{:03}M SF{} BW{} CR4/{}",
                    s.region_code,
                    s.freq_hz / 1_000_000,
                    (s.freq_hz % 1_000_000) / 1_000,
                    s.sf,
                    s.bw_khz,
                    s.cr_denom
                );
                self.draw_text(10, 74, 1, r1.as_str(), fg_w, bg_w);
                let mut r2 = LineBuf::<48>::new();
                if s.pa_gain_tenths_db > 0 {
                    let out = s.tx_output_tenths_dbm;
                    let sign = if out < 0 { "-" } else { "" };
                    let abs = out.unsigned_abs();
                    let _ = write!(
                        r2,
                        "OUT: {}{}.{} dBm (D{})  CRC:{}  RSSI:{}",
                        sign,
                        abs / 10,
                        abs % 10,
                        s.tx_power_dbm,
                        s.crc_errors,
                        s.last_rssi
                    );
                } else {
                    let _ = write!(
                        r2,
                        "TX PWR: {} dBm   CRC ERR: {}   LAST RSSI: {} dBm",
                        s.tx_power_dbm, s.crc_errors, s.last_rssi
                    );
                }
                self.draw_text(10, 94, 1, r2.as_str(), fg_w, bg_w);
                let mut r3 = LineBuf::<48>::new();
                let _ = write!(
                    r3,
                    "WATCHDOG  BASE:{}  INST:{}  FLR:{}  PRE:{}",
                    s.watchdog.baseline_half_db.unwrap_or(0),
                    s.watchdog.inst_rssi_half_db.unwrap_or(0),
                    s.watchdog.restarts_floor,
                    s.watchdog.restarts_preamble
                );
                self.draw_text(10, 114, 1, r3.as_str(), fg_w, bg_w);
                let off_b = format_utc_offset(s.geotz.offset_min);
                let off_s = core::str::from_utf8(&off_b).unwrap_or("+00:00");
                let mut r4 = LineBuf::<48>::new();
                let _ = write!(
                    r4,
                    "GEO-TZ: UTC{} ({})  COORDS: {}",
                    off_s,
                    if s.geotz.dst_active { "DST" } else { "STD" },
                    if s.geotz.has_coords { "SET" } else { "NONE" }
                );
                self.draw_text(10, 134, 1, r4.as_str(), fg_w, bg_w);
                let mut r5 = LineBuf::<48>::new();
                let _ = write!(
                    r5,
                    "EPD C1: REF:{} {}ms FG_TO:{}",
                    EPD_REFRESHES.load(Ordering::Relaxed),
                    EPD_LAST_MS.load(Ordering::Relaxed),
                    EpdFlashGuard::timeouts()
                );
                self.draw_text(10, 154, 1, r5.as_str(), fg_w, bg_w);
            }
            _ => {
                // Page 0: Two-Column High-Contrast 4.7" Dashboard
                // Left Card: Identity & Radio
                self.draw_box(8, 42, 228, 120, fg_w);
                self.draw_text(16, 48, 1, "NODE IDENTITY & RADIO", fg_w, bg_w);
                self.fill_rect(14, 58, 216, 1, fg_w);

                let nid = core::str::from_utf8(&s.node_id_hex).unwrap_or("?");
                self.draw_text(16, 66, 2, nid.get(..8).unwrap_or(nid), fg_w, bg_w);
                self.draw_text(16, 84, 1, nid, fg_w, bg_w);

                let mut l_role = LineBuf::<32>::new();
                let _ = write!(
                    l_role,
                    "ROLE:{}  EP:{}  {}",
                    s.role,
                    s.epoch,
                    if s.persisted { "KENC" } else { "RAM" }
                );
                self.draw_text(16, 100, 1, l_role.as_str(), fg_w, bg_w);

                let mut l_rf = LineBuf::<32>::new();
                let _ = write!(
                    l_rf,
                    "{} {}.{:03}M SF{} {}dBm",
                    s.region_code,
                    s.freq_hz / 1_000_000,
                    (s.freq_hz % 1_000_000) / 1_000,
                    s.sf,
                    s.tx_power_dbm
                );
                self.draw_text(16, 116, 1, l_rf.as_str(), fg_w, bg_w);

                let mut l_ble = LineBuf::<32>::new();
                let _ = write!(
                    l_ble,
                    "BLE:{}  GW:{}",
                    if s.ble_connected { "UP" } else { "SCAN" },
                    if s.gw_bridge_master { "ON" } else { "CLOSED" }
                );
                self.draw_text(16, 130, 1, l_ble.as_str(), fg_w, bg_w);

                let cfp = core::str::from_utf8(&s.companion_fp_hex).unwrap_or("?");
                let mut l_key = LineBuf::<24>::new();
                let _ = write!(l_key, "KEY:{}", cfp);
                self.draw_text(16, 144, 1, l_key.as_str(), fg_w, bg_w);

                // Right Card: Live Mesh Counters
                self.draw_box(244, 42, 228, 120, fg_w);
                self.draw_text(252, 48, 1, "LIVE MESH METRICS", fg_w, bg_w);
                self.fill_rect(250, 58, 216, 1, fg_w);

                let mut r_peers = LineBuf::<24>::new();
                let _ = write!(r_peers, "PEERS: {}", s.peer_count);
                self.draw_text(252, 66, 2, r_peers.as_str(), fg_w, bg_w);

                let mut r_cnt = LineBuf::<32>::new();
                let _ = write!(
                    r_cnt,
                    "TX:{}  RX:{}  RLY:{}",
                    s.tx_count, s.rx_count, s.relay_count
                );
                self.draw_text(252, 92, 1, r_cnt.as_str(), fg_w, bg_w);

                let mut r_sig = LineBuf::<32>::new();
                let _ = write!(r_sig, "RSSI:{}dBm  CRC_ERR:{}", s.last_rssi, s.crc_errors);
                self.draw_text(252, 110, 1, r_sig.as_str(), fg_w, bg_w);

                let off_b = format_utc_offset(s.geotz.offset_min);
                let off_s = core::str::from_utf8(&off_b).unwrap_or("+00:00");
                let mut r_tz = LineBuf::<32>::new();
                let _ = write!(
                    r_tz,
                    "TZ:{} {}",
                    off_s,
                    if s.geotz.dst_active { "DST" } else { "STD" }
                );
                self.draw_text(252, 130, 1, r_tz.as_str(), fg_w, bg_w);

                // Bottom Wide Card: Latest Authenticated Activity
                self.draw_box(8, 170, 464, 76, fg_w);
                let hl = if s.tentative_pin {
                    "PINNING..."
                } else {
                    core::str::from_utf8(s.headline.get(..s.headline_len).unwrap_or(&[]))
                        .unwrap_or("KESTREL READY")
                };
                self.draw_text(16, 178, 1, hl, fg_w, bg_w);
                self.fill_rect(14, 190, 452, 1, fg_w);

                let msg = core::str::from_utf8(s.last_msg.get(..s.last_msg_len).unwrap_or(&[]))
                    .unwrap_or("LISTENING...");
                self.draw_text(
                    16,
                    200,
                    2,
                    msg.get(..msg.len().min(36)).unwrap_or(msg),
                    fg_w,
                    bg_w,
                );

                if let Some(sas) = s.last_sas {
                    let mut sl = LineBuf::<32>::new();
                    let _ = write!(sl, "NOISE_IK SAS: {:06}", sas);
                    self.draw_text(16, 228, 1, sl.as_str(), fg_w, bg_w);
                }
            }
        }

        // Bottom Status Footer Bar
        self.fill_rect(0, LOGICAL_H - 18, LOGICAL_W, 18, fg_w);
        self.draw_text(
            8,
            LOGICAL_H - 13,
            1,
            "KESTREL V1  |  ED047TC1 960X540  |  BOOT:PAGE  HOLD:BEACON",
            bg_w,
            fg_w,
        );

        let hash = self.fb_fnv1a();
        if kestrel_bench_app::should_skip_epaper_pixel_flush(
            self.last_refresh.is_some(),
            hash,
            self.last_hash,
            user_switched,
            modal_changed,
            pairing_changed,
            fault_changed,
        ) {
            self.last_sig_hash = sig_hash;
            return true;
        }
        if self.submit_frame() {
            self.last_hash = hash;
            self.last_sig_hash = sig_hash;
            self.last_fault_key = fault_key;
            self.last_modal_fp = modal_fp;
            self.last_page_theme = page_theme;
            self.last_pair_sas = None;
            self.last_confirm_seq = None;
            self.last_refresh = Some(Instant::now());
            true
        } else {
            false
        }
    }

    fn visible_pair_sas(&mut self) -> Option<Option<u32>> {
        // Security (PR #8): fail closed while Core 1 is still painting the SAS onto glass or
        // if TPS65185 HV rails failed Power Good on the latest refresh.
        Some(
            if !self.core1_running || self.is_refreshing() || !EPD_LAST_OK.load(Ordering::Acquire) {
                None
            } else {
                self.last_pair_sas
            },
        )
    }

    fn visible_confirm_seq(&mut self) -> Option<Option<u32>> {
        // A7: fail closed while Core 1 is still painting the confirm modal or HV rails failed PG.
        Some(
            if !self.core1_running || self.is_refreshing() || !EPD_LAST_OK.load(Ordering::Acquire) {
                None
            } else {
                self.last_confirm_seq
            },
        )
    }

    fn dump_diagnostics(&mut self, include_fb: bool, emit: &mut dyn FnMut(&str)) {
        let busy = self.is_refreshing();
        let mut line = LineBuf::<192>::new();
        let _ = writeln!(
            line,
            "[KESTREL EPD_STAT] driver=ED047TC1 core1={} busy={} ok={} logical={}x{} native=960x540 tps_rev=0x{:02x} pg=0x{:02x} pca_pg={} refreshes={} last_ms={} hash=0x{:08x}",
            self.core1_running,
            busy,
            EPD_LAST_OK.load(Ordering::Acquire),
            LOGICAL_W,
            LOGICAL_H,
            self.tps_rev,
            EPD_LAST_PG.load(Ordering::Relaxed),
            EPD_PCA_PG.load(Ordering::Relaxed),
            EPD_REFRESHES.load(Ordering::Relaxed),
            EPD_LAST_MS.load(Ordering::Relaxed),
            self.last_hash
        );
        emit(line.as_str());
        if !include_fb {
            return;
        }
        let mut hdr = LineBuf::<48>::new();
        let _ = writeln!(
            hdr,
            "[KESTREL FB_BEGIN {} {} RLE16_B64]",
            LOGICAL_W, LOGICAL_H
        );
        emit(hdr.as_str());

        const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut raw_chunk = [0u8; 48];
        let mut raw_len = 0usize;
        let mut b64_line = [0u8; 72];
        let flush_chunk = |buf: &[u8], b64: &mut [u8; 72], emit: &mut dyn FnMut(&str)| {
            if buf.is_empty() {
                return;
            }
            let mut o = 0usize;
            for tri in buf.chunks(3) {
                let b0 = tri.first().copied().unwrap_or(0);
                let has1 = tri.len() > 1;
                let has2 = tri.len() > 2;
                let b1 = tri.get(1).copied().unwrap_or(0);
                let b2 = tri.get(2).copied().unwrap_or(0);
                let enc = [
                    B64.get(usize::from(b0 >> 2)).copied().unwrap_or(b'='),
                    B64.get(usize::from(((b0 & 0x03) << 4) | (b1 >> 4)))
                        .copied()
                        .unwrap_or(b'='),
                    if has1 {
                        B64.get(usize::from(((b1 & 0x0F) << 2) | (b2 >> 6)))
                            .copied()
                            .unwrap_or(b'=')
                    } else {
                        b'='
                    },
                    if has2 {
                        B64.get(usize::from(b2 & 0x3F)).copied().unwrap_or(b'=')
                    } else {
                        b'='
                    },
                ];
                if let Some(dst) = b64.get_mut(o..o + 4) {
                    dst.copy_from_slice(&enc);
                    o += 4;
                }
            }
            if let Some(tail) = b64.get_mut(o..o + 2) {
                tail.copy_from_slice(b"\r\n");
                o += 2;
            }
            if let Some(slice) = b64.get(..o) {
                if let Ok(s) = core::str::from_utf8(slice) {
                    emit(s);
                }
            }
        };

        let mut run_color: u16 = 0;
        let mut run_len: u16 = 0;
        for y in 0..LOGICAL_H {
            for x in 0..LOGICAL_W {
                let idx = y * ROW_BYTES + (x / 8);
                let is_w = (self.fb.get(idx).copied().unwrap_or(0xFF) & (0x80 >> (x & 7))) != 0;
                let col: u16 = if is_w { 0xFFFF } else { 0x0000 };
                if run_len == 0 {
                    run_color = col;
                    run_len = 1;
                } else if col == run_color && run_len < u16::MAX {
                    run_len += 1;
                } else {
                    let c = run_len.to_le_bytes();
                    let p = run_color.to_le_bytes();
                    if let Some(dst) = raw_chunk.get_mut(raw_len..raw_len + 4) {
                        dst.copy_from_slice(&[c[0], c[1], p[0], p[1]]);
                        raw_len += 4;
                    }
                    if raw_len == raw_chunk.len() {
                        if let Some(chunk) = raw_chunk.get(..raw_len) {
                            flush_chunk(chunk, &mut b64_line, emit);
                        }
                        raw_len = 0;
                    }
                    run_color = col;
                    run_len = 1;
                }
            }
        }
        if run_len > 0 {
            let c = run_len.to_le_bytes();
            let p = run_color.to_le_bytes();
            if let Some(dst) = raw_chunk.get_mut(raw_len..raw_len + 4) {
                dst.copy_from_slice(&[c[0], c[1], p[0], p[1]]);
                raw_len += 4;
            }
        }
        if let Some(chunk) = raw_chunk.get(..raw_len) {
            if !chunk.is_empty() {
                flush_chunk(chunk, &mut b64_line, emit);
            }
        }
        emit("[KESTREL FB_END]\r\n");
    }
}

impl Drop for Ed047Epaper {
    fn drop(&mut self) {
        // Hardware safety (KST-09): wait up to the bounded timeout for Core 1 to discharge TPS65185
        // HV rails and leave its active section before `_core1_guard` parks Core 1.
        let _guard = EpdFlashGuard::try_acquire();
        self._core1_guard.take();
    }
}

/// Dedicated bare-metal Core 1 (`AppCpu`) paint loop.
///
/// Never invokes `esp-rtos` or heap allocation; uses only wait-free atomics while idle so
/// `FlashStorage::multicore_auto_park()` can safely stall Core 1 during Core 0 SPI flash commits
/// once `EpdFlashGuard` observes `CORE1_ACTIVE == false`.
fn core1_paint_worker(mut hw: Ed047Hardware<'static>) -> ! {
    loop {
        if EPD_JOB_STATE.load(Ordering::Acquire) != JOB_PENDING {
            if FLASH_PAUSE_REQ.load(Ordering::Acquire) {
                core::hint::spin_loop();
            } else {
                hw.delay.delay_micros(500);
            }
            continue;
        }

        // Dekker handshake: never enter active mutex/HV section while Core 0 is writing flash.
        loop {
            while FLASH_PAUSE_REQ.load(Ordering::Acquire) {
                core::hint::spin_loop();
            }
            CORE1_ACTIVE.store(true, Ordering::SeqCst);
            if !FLASH_PAUSE_REQ.load(Ordering::SeqCst) {
                break;
            }
            CORE1_ACTIVE.store(false, Ordering::Release);
        }

        let maybe_buf = EPD_PENDING_BUF.lock(|cell| cell.borrow_mut().take());
        if let Some(buf) = maybe_buf {
            EPD_JOB_STATE.store(JOB_PAINTING, Ordering::Release);
            let ok = hw.flush_panel(buf);
            EPD_LAST_OK.store(ok, Ordering::Release);
            EPD_LAST_PG.store(hw.last_pg, Ordering::Relaxed);
            EPD_PCA_PG.store(hw.pca_pg, Ordering::Relaxed);
            EPD_REFRESHES.store(hw.refreshes, Ordering::Relaxed);
            EPD_LAST_MS.store(hw.last_refresh_ms, Ordering::Relaxed);
            EPD_IDLE_BUF.lock(|cell| {
                *cell.borrow_mut() = Some(buf);
            });
            EPD_JOB_STATE.store(JOB_IDLE, Ordering::Release);
        } else {
            EPD_JOB_STATE.store(JOB_IDLE, Ordering::Release);
        }

        // HV rails are guaranteed discharged (`0x00`) and zero locks are held here.
        CORE1_ACTIVE.store(false, Ordering::Release);
        // Clear any transient stuck latch as soon as Core 1 returns cleanly to idle.
        CORE1_STUCK.store(false, Ordering::Release);
    }
}
