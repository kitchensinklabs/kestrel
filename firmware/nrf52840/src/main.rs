// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Kestrel v1 bare-metal `#![no_std]` firmware for Nordic nRF52840 boards with native
//! BLE 5.0 `KS-BLE-1` piconet transport (`nrf-sdc 0.4` + `nrf-mpsl 0.4` + `trouble-host 0.8`):
//!
//! - `--features techo` (default): **LilyGO T-Echo v1** (SX1262 `SCK=P0.19, MOSI=P0.22,
//!   MISO=P0.23, CS=P0.24, RST=P0.25, BUSY=P0.17, DIO1=P0.20`, SSD1681 200x200 E-Paper
//!   `SCK=P0.31, MOSI=P0.29, CS=P0.30, DC=P0.28, RST=P0.02, BUSY=P0.03, BL=P1.11`,
//!   L76K GPS `RX=P1.09, TX=P1.08, WAKE=P1.02, RST=P1.05`, UserBtn `P1.10`, Touch `P0.11`,
//!   RGB LED `G=P1.01, R=P1.03, B=P1.14`, PowerEn `P0.12/P0.13`, BLE 5.0 `KS-BLE-1`).
//! - `--features techo-lite`: **LilyGO T-Echo Lite** (RT9080_EN `P0.30`, SX1262 S62F
//!   `SCK=P0.13, MOSI=P0.15, MISO=P0.17, CS=P0.11, RST=P0.07, BUSY=P0.14, DIO1=P1.08`,
//!   AcSiP Mode A external RF switch `VC1=P0.27, VC2=P1.01`, SSD1681 192x176 E-Paper
//!   `SCK=P0.19, MOSI=P0.20, CS=P0.22, DC=P0.21, RST=P0.28, BUSY=P0.03, BS1=P1.12`,
//!   Boot/UserBtn `P0.24`, LEDs `P1.07/P1.05/P1.14`, optional L76K GPS header, BLE 5.0).
//! - `--features dongle` / `--features dongle-nordic`: **Standalone Kestrel nRF52840 USB Dongle**
//!   (Nordic PCA10059 pinout: `LED1=P0.06`, RGB `R=P0.08, G=P1.09, B=P0.12`, `SW1=P1.06`,
//!   USB-CDC Console + Companion CLI + KENC NVMC flash + native BLE 5.0 `KS-BLE-1` piconet).
//! - Optional `--features ble-peripheral`: run 4-slot concurrent `KS-BLE-1` GATT Peripheral
//!   hub instead of default BLE Central client on any of the 3 targets above.

#![no_std]
#![no_main]

mod ble_piconet;
#[cfg(not(feature = "dongle"))]
mod epaper;
#[cfg(not(feature = "dongle"))]
mod gps;

use core::cell::RefCell;
use core::sync::atomic::{AtomicU8, Ordering};

use embassy_executor::Spawner;
use embassy_futures::join::join;
use embassy_nrf::gpio::{Input, Level, Output, OutputDrive, Pull};
use embassy_nrf::pac;
use embassy_nrf::rng::Rng;
#[cfg(not(feature = "dongle"))]
use embassy_nrf::spim::{self, Spim};
#[cfg(not(feature = "dongle"))]
use embassy_nrf::uarte::{self, UarteRx};
use embassy_nrf::usb::vbus_detect::SoftwareVbusDetect;
use embassy_nrf::usb::{self, Driver as UsbDriver};
use embassy_nrf::{bind_interrupts, peripherals};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::blocking_mutex::Mutex;
use embassy_time::{Duration, Instant, Timer};
use embassy_usb::class::cdc_acm::{CdcAcmClass, State as CdcState};
use embassy_usb::Builder as UsbBuilder;
use kestrel_bench_app::storage::{RawFlash, ResilientFlashStorage, MAX_SLOT_SIZE, SECTOR_SIZE};
#[cfg(feature = "dongle")]
use kestrel_bench_app::NoopDisplay;
#[cfg(not(feature = "dongle"))]
use kestrel_bench_app::UiTheme;
use kestrel_bench_app::{BenchApp, BleLinkUiState, FlashWearProfile, SerialConsole, StatusLed};
use kestrel_core::crypto::hkdf_expand_32;
use kestrel_core::piconet::{
    PiconetInfoRecord, KS_BLE_PROTO_VERSION, ROLE_FLAG_GATEWAY, ROLE_FLAG_HANDHELD,
    ROLE_FLAG_ROUTER,
};
use kestrel_core::routing::NodeRole;
use kestrel_core::wire::LORA_MAX_FRAME_LEN;
use kestrel_hal::{CryptoRng, MonotonicClock, RadioError, RngError, StorageError};
#[cfg(not(feature = "dongle"))]
use kestrel_radio_sx126x::TcxoVoltage;
use kestrel_radio_sx126x::{Sx126xBus, Sx126xHardwareConfig, Sx126xVariant};
use nrf_mpsl::{
    raw as mpsl_raw, Flash as MpslFlash, Hfclk, MultiprotocolServiceLayer,
    Peripherals as MpslPeripherals, SessionMem,
};
use nrf_sdc::{self as sdc, Peripherals as SdcPeripherals, SoftdeviceController};
use panic_halt as _;
use static_cell::StaticCell;

use crate::ble_piconet::{BleFramePkt, BleLinkEvent, BLE_EVENT_QUEUE, BLE_RX_QUEUE, BLE_TX_QUEUE};

bind_interrupts!(struct Irqs {
    USBD => usb::InterruptHandler<peripherals::USBD>;
    EGU0_SWI0 => nrf_mpsl::LowPrioInterruptHandler;
    CLOCK_POWER => nrf_mpsl::ClockInterruptHandler;
    RADIO => nrf_mpsl::HighPrioInterruptHandler;
    TIMER0 => nrf_mpsl::HighPrioInterruptHandler;
    RTC0 => nrf_mpsl::HighPrioInterruptHandler;
    RNG => embassy_nrf::rng::InterruptHandler<peripherals::RNG>;
    SPI2 => embassy_nrf::spim::InterruptHandler<peripherals::SPI2>;
    SPIM3 => embassy_nrf::spim::InterruptHandler<peripherals::SPI3>;
    UARTE0 => embassy_nrf::uarte::InterruptHandler<peripherals::UARTE0>;
});

// KENC v1 5-page NVMC flash layout (8 KiB Slot A + 8 KiB Slot B + 4 KiB DEK, `KA-27`):
// - Adafruit nRF52 Bootloader (`0x000F4000`) & LittleFS (`0x000ED000`): 0x000E8000..0x000ED000
// - Nordic PCA10059 Open USB Bootloader (`0x000E0000`): 0x000DB000..0x000E0000
#[cfg(not(feature = "dongle-nordic"))]
const KENC_BASE_OFFSET: u32 = 0x000E_8000;
#[cfg(feature = "dongle-nordic")]
const KENC_BASE_OFFSET: u32 = 0x000D_B000;

const KENC_SLOT_A_OFFSET: u32 = KENC_BASE_OFFSET;
const KENC_SLOT_B_OFFSET: u32 = KENC_BASE_OFFSET + (SECTOR_SIZE as u32) * 2;
const KENC_DEK_OFFSET: u32 = KENC_BASE_OFFSET + (SECTOR_SIZE as u32) * 4;
const KENC_PAGES: usize = 5;
const KENC_TOTAL_BYTES: usize = SECTOR_SIZE * KENC_PAGES;

/// Adafruit nRF52 Bootloader GPREGRET magic: enter UF2 mass-storage + USB-CDC serial DFU.
#[cfg(not(feature = "dongle-nordic"))]
const DFU_MAGIC_DEFAULT: u8 = 0x57;
/// Adafruit nRF52 Bootloader GPREGRET magic: enter USB-CDC serial-only DFU (`adafruit-nrfutil`).
#[cfg(not(feature = "dongle-nordic"))]
const DFU_MAGIC_SERIAL_ONLY: u8 = 0x4E;
/// Nordic Open USB Bootloader GPREGRET magic (`BOOTLOADER_DFU_START`).
#[cfg(feature = "dongle-nordic")]
const DFU_MAGIC_DEFAULT: u8 = 0xB1;
#[cfg(feature = "dongle-nordic")]
const DFU_MAGIC_SERIAL_ONLY: u8 = 0xB1;

async fn flush_kenc_and_enter_dfu(
    cdc: &mut CdcAcmClass<'static, UsbDriver<'static, &'static SoftwareVbusDetect>>,
    magic: u8,
) -> ! {
    // Wait up to 400 ms for any pending MPSL timeslot KENC flash write to finish cleanly.
    for _ in 0..20 {
        if KENC_DIRTY_MASK.load(Ordering::Acquire) == 0 {
            break;
        }
        Timer::after(Duration::from_millis(20)).await;
    }
    let _ = cdc
        .write_packet(b"\r\n[KESTREL DFU] entering nRF52840 bootloader...\r\n")
        .await;
    Timer::after(Duration::from_millis(120)).await;
    pac::POWER.gpregret().write(|w| w.set_gpregret(magic));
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
#[cfg(not(feature = "dongle"))]
static GPS_RX_RING: Mutex<CriticalSectionRawMutex, RefCell<ByteRing<256>>> =
    Mutex::new(RefCell::new(ByteRing::new()));

fn console_log(s: &str) {
    USB_TX_RING.lock(|r| {
        let mut ring = r.borrow_mut();
        for &b in s.as_bytes() {
            ring.push(b);
        }
    });
}

struct UsbCdcConsole;

impl SerialConsole for UsbCdcConsole {
    fn write_str(&mut self, s: &str) {
        console_log(s);
    }

    fn try_read_byte(&mut self) -> Option<u8> {
        USB_RX_RING.lock(|r| r.borrow_mut().pop())
    }
}

// ---------------- Synchronous Boot NVMC + MPSL-Safe Runtime Flash (`KC-11`) ----------------
// During boot (before BLE/MPSL SoftDevice radio activity starts), all NVMC erases, word writes,
// and physical XIP readbacks execute synchronously directly on hardware NVMC so boot DEK,
// identity, monotonic epoch advance, and `commit_dual_slot` are 100% physically durable and
// error-checked BEFORE any RF/BLE frame can ever be transmitted (`KA-15`, `KC-11`).
// Once runtime MPSL starts, `kenc_flash_flush_task` flushes updated pages via MPSL timeslots,
// verifies BOTH erase AND program AND physical flash readback, and latches `KENC_FLUSH_FAULT`
// on any persistent physical error so `RawFlash::write` returns `Err(StorageError::Io)`.

// Logical-slot dirty bits (`KC-63`): flush each 2-page (8 KiB) KENC slot atomically from a
// single coherent snapshot so rapid alternating writes can never leave half-old/half-new pages
// on physical flash across a power loss.
const DIRTY_SLOT_A: u8 = 1 << 0; // pages 0..2 (8 KiB)
const DIRTY_SLOT_B: u8 = 1 << 1; // pages 2..4 (8 KiB)
const DIRTY_SLOT_DEK: u8 = 1 << 2; // page 4 (4 KiB)

fn slot_bit_for_page(page: usize) -> u8 {
    match page {
        0 | 1 => DIRTY_SLOT_A,
        2 | 3 => DIRTY_SLOT_B,
        _ => DIRTY_SLOT_DEK,
    }
}

static KENC_MIRROR: Mutex<CriticalSectionRawMutex, RefCell<[u8; KENC_TOTAL_BYTES]>> =
    Mutex::new(RefCell::new([0xFFu8; KENC_TOTAL_BYTES]));
static KENC_DIRTY_MASK: AtomicU8 = AtomicU8::new(0);
static KENC_MPSL_MODE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static KENC_FLUSH_FAULT: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

fn nvmc_wait_ready() {
    let nvmc = embassy_nrf::pac::NVMC;
    while !nvmc.ready().read().ready() {}
}

fn nvmc_sync_erase_page(addr: u32) -> Result<(), StorageError> {
    if addr < KENC_BASE_OFFSET
        || addr >= KENC_BASE_OFFSET + KENC_TOTAL_BYTES as u32
        || (addr as usize) % SECTOR_SIZE != 0
    {
        return Err(StorageError::Io);
    }
    let nvmc = embassy_nrf::pac::NVMC;
    nvmc_wait_ready();
    nvmc.config()
        .write(|w| w.set_wen(embassy_nrf::pac::nvmc::vals::Wen::Een));
    nvmc_wait_ready();
    nvmc.erasepage().write_value(addr);
    nvmc_wait_ready();
    nvmc.config()
        .write(|w| w.set_wen(embassy_nrf::pac::nvmc::vals::Wen::Ren));
    nvmc_wait_ready();
    // Physical XIP readback verification that page actually erased to 0xFF.
    for off in (0..SECTOR_SIZE).step_by(4) {
        let word = unsafe { core::ptr::read_volatile((addr as usize + off) as *const u32) };
        if word != 0xFFFF_FFFF {
            return Err(StorageError::Io);
        }
    }
    Ok(())
}

fn nvmc_sync_write(addr: u32, data: &[u8]) -> Result<(), StorageError> {
    let end = addr
        .checked_add(data.len() as u32)
        .ok_or(StorageError::Io)?;
    if addr < KENC_BASE_OFFSET
        || end > KENC_BASE_OFFSET + KENC_TOTAL_BYTES as u32
        || (addr & 3) != 0
        || (data.len() & 3) != 0
    {
        return Err(StorageError::Io);
    }
    let nvmc = embassy_nrf::pac::NVMC;
    nvmc_wait_ready();
    nvmc.config()
        .write(|w| w.set_wen(embassy_nrf::pac::nvmc::vals::Wen::Wen));
    nvmc_wait_ready();
    for (i, chunk) in data.chunks_exact(4).enumerate() {
        let word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let dst = (addr as usize + i * 4) as *mut u32;
        unsafe { core::ptr::write_volatile(dst, word) };
        nvmc_wait_ready();
    }
    nvmc.config()
        .write(|w| w.set_wen(embassy_nrf::pac::nvmc::vals::Wen::Ren));
    nvmc_wait_ready();
    // Physical XIP readback verification.
    for (i, &expected) in data.iter().enumerate() {
        let actual = unsafe { core::ptr::read_volatile((addr as usize + i) as *const u8) };
        if actual != expected {
            return Err(StorageError::Io);
        }
    }
    Ok(())
}

struct MpslMirroredFlash;

impl MpslMirroredFlash {
    fn page_idx(offset: u32) -> Option<(usize, usize)> {
        let rel = offset.checked_sub(KENC_BASE_OFFSET)? as usize;
        if rel >= KENC_TOTAL_BYTES {
            return None;
        }
        Some((rel / SECTOR_SIZE, rel))
    }
}

impl RawFlash for MpslMirroredFlash {
    fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), StorageError> {
        let (_, rel) = Self::page_idx(offset).ok_or(StorageError::Io)?;
        let end = rel.checked_add(buf.len()).ok_or(StorageError::Io)?;
        if end > KENC_TOTAL_BYTES {
            return Err(StorageError::Io);
        }
        if !KENC_MPSL_MODE.load(Ordering::Acquire) {
            // Direct physical XIP flash read during synchronous boot phase (`KC-11`).
            for (i, dst) in buf.iter_mut().enumerate() {
                *dst = unsafe { core::ptr::read_volatile((offset as usize + i) as *const u8) };
            }
            return Ok(());
        }
        KENC_MIRROR.lock(|m| {
            let mirror = m.borrow();
            buf.copy_from_slice(&mirror[rel..end]);
        });
        Ok(())
    }

    fn erase_sector(&mut self, offset: u32) -> Result<(), StorageError> {
        let (page, rel) = Self::page_idx(offset).ok_or(StorageError::Io)?;
        if rel % SECTOR_SIZE != 0 {
            return Err(StorageError::Io);
        }
        if KENC_FLUSH_FAULT.load(Ordering::Acquire) {
            return Err(StorageError::Io);
        }
        if !KENC_MPSL_MODE.load(Ordering::Acquire) {
            nvmc_sync_erase_page(offset)?;
        }
        KENC_MIRROR.lock(|m| {
            let mut mirror = m.borrow_mut();
            mirror[rel..rel + SECTOR_SIZE].fill(0xFF);
        });
        if KENC_MPSL_MODE.load(Ordering::Acquire) {
            KENC_DIRTY_MASK.fetch_or(slot_bit_for_page(page), Ordering::Release);
        }
        Ok(())
    }

    fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), StorageError> {
        let (page, rel) = Self::page_idx(offset).ok_or(StorageError::Io)?;
        let end = rel.checked_add(data.len()).ok_or(StorageError::Io)?;
        if end > KENC_TOTAL_BYTES {
            return Err(StorageError::Io);
        }
        if KENC_FLUSH_FAULT.load(Ordering::Acquire) {
            return Err(StorageError::Io);
        }
        if !KENC_MPSL_MODE.load(Ordering::Acquire) {
            nvmc_sync_write(offset, data)?;
        }
        KENC_MIRROR.lock(|m| {
            let mut mirror = m.borrow_mut();
            mirror[rel..end].copy_from_slice(data);
        });
        if KENC_MPSL_MODE.load(Ordering::Acquire) {
            let end_page = (end.saturating_sub(1)) / SECTOR_SIZE;
            let mut mask = 0u8;
            for p in page..=end_page {
                mask |= slot_bit_for_page(p);
            }
            KENC_DIRTY_MASK.fetch_or(mask, Ordering::Release);
        }
        Ok(())
    }
}

fn enable_mpsl_runtime_flash(spawner: Spawner, mut flash: MpslFlash<'static>) {
    KENC_MIRROR.lock(|m| {
        let mut mirror = m.borrow_mut();
        if flash.read(KENC_BASE_OFFSET, &mut mirror[..]).is_err() {
            KENC_FLUSH_FAULT.store(true, Ordering::Release);
        }
    });
    KENC_MPSL_MODE.store(true, Ordering::Release);
    spawner.spawn(kenc_flash_flush_task(flash).expect("spawn kenc_flash_flush_task"));
}

async fn flush_page_with_verify(
    flash: &mut MpslFlash<'static>,
    addr: u32,
    expected: &[u8; SECTOR_SIZE],
    verify: &mut [u8; SECTOR_SIZE],
) -> bool {
    for _ in 0..3u8 {
        let ok = flash.erase(addr, addr + SECTOR_SIZE as u32).await.is_ok()
            && flash.write(addr, expected).await.is_ok()
            && flash.read(addr, verify).is_ok()
            && verify == expected;
        if ok {
            return true;
        }
        Timer::after(Duration::from_millis(20)).await;
    }
    false
}

#[embassy_executor::task]
async fn kenc_flash_flush_task(mut flash: MpslFlash<'static>) {
    // KC-63: Snapshot an entire 2-page (8 KiB) slot atomically before erasing either page so
    // interleaved runtime writes can never leave a torn half-old/half-new slot on flash.
    static STAGE_SLOT: StaticCell<[u8; MAX_SLOT_SIZE]> = StaticCell::new();
    static VERIFY: StaticCell<[u8; SECTOR_SIZE]> = StaticCell::new();
    let stage = STAGE_SLOT.init([0xFFu8; MAX_SLOT_SIZE]);
    let verify = VERIFY.init([0xFFu8; SECTOR_SIZE]);
    loop {
        let mask = KENC_DIRTY_MASK.swap(0, Ordering::AcqRel);
        if mask != 0 {
            // Flush DEK sector first if ever dirtied (e.g. factory reset).
            if (mask & DIRTY_SLOT_DEK) != 0 {
                let off = 4 * SECTOR_SIZE;
                KENC_MIRROR.lock(|m| {
                    let mirror = m.borrow();
                    stage[..SECTOR_SIZE].copy_from_slice(&mirror[off..off + SECTOR_SIZE]);
                });
                let page_buf: &[u8; SECTOR_SIZE] = stage[..SECTOR_SIZE].try_into().unwrap();
                let addr = KENC_BASE_OFFSET + off as u32;
                if !flush_page_with_verify(&mut flash, addr, page_buf, verify).await {
                    KENC_FLUSH_FAULT.store(true, Ordering::Release);
                }
            }
            // Flush each dirty 8 KiB A/B snapshot slot atomically from one coherent 8 KiB snapshot.
            for (bit, slot_off) in [(DIRTY_SLOT_A, 0usize), (DIRTY_SLOT_B, MAX_SLOT_SIZE)] {
                if (mask & bit) == 0 {
                    continue;
                }
                KENC_MIRROR.lock(|m| {
                    let mirror = m.borrow();
                    stage.copy_from_slice(&mirror[slot_off..slot_off + MAX_SLOT_SIZE]);
                });
                let p0: &[u8; SECTOR_SIZE] = stage[..SECTOR_SIZE].try_into().unwrap();
                let p1: &[u8; SECTOR_SIZE] = stage[SECTOR_SIZE..MAX_SLOT_SIZE].try_into().unwrap();
                let addr0 = KENC_BASE_OFFSET + slot_off as u32;
                let addr1 = addr0 + SECTOR_SIZE as u32;
                let ok0 = flush_page_with_verify(&mut flash, addr0, p0, verify).await;
                let ok1 = ok0 && flush_page_with_verify(&mut flash, addr1, p1, verify).await;
                if !ok1 {
                    // KC-11: Latch flush fault immediately on unrecoverable physical flash failure.
                    KENC_FLUSH_FAULT.store(true, Ordering::Release);
                }
            }
        }
        Timer::after(Duration::from_millis(80)).await;
    }
}

// ---------------- Hardware Adapters (Clock, TRNG-seeded CSPRNG, LED, SX1262 / Null Bus) ----------------

struct NrfClock {
    start: Instant,
}

impl MonotonicClock for NrfClock {
    fn now_ms(&self) -> u64 {
        self.start.elapsed().as_millis()
    }
}

/// Hardware-TRNG-seeded BLAKE2s-256 CSPRNG so `BenchApp` and `nrf-sdc` never contend for `RNG`.
struct Blake2sHwCsprng {
    key: [u8; 32],
    counter: u64,
}

impl Blake2sHwCsprng {
    fn from_hw_seed(seed: [u8; 64]) -> Self {
        let mut prk = [0u8; 32];
        prk.copy_from_slice(&seed[..32]);
        let key = hkdf_expand_32(&prk, &[b"kestrel-nrf52840-csprng-v1", &seed[32..]]);
        Self { key, counter: 1 }
    }
}

impl CryptoRng for Blake2sHwCsprng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        let mut off = 0usize;
        while off < dest.len() {
            self.counter = self.counter.wrapping_add(1);
            let ctr = self.counter.to_le_bytes();
            let ticks = Instant::now().as_ticks().to_le_bytes();
            let block = hkdf_expand_32(&self.key, &[b"ks-rng-blk", &ctr, &ticks]);
            // Forward-secret rekey after every output block.
            self.key = hkdf_expand_32(&self.key, &[b"ks-rng-key", &ctr]);
            let take = (dest.len() - off).min(block.len());
            dest[off..off + take].copy_from_slice(&block[..take]);
            off += take;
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

#[cfg(not(feature = "dongle"))]
struct NrfSx1262Bus<'d> {
    spi: Spim<'d>,
    cs: Output<'d>,
    rst: Output<'d>,
    busy: Input<'d>,
    dio1: Input<'d>,
    rf_vc1: Option<Output<'d>>,
    rf_vc2: Option<Output<'d>>,
}

#[cfg(not(feature = "dongle"))]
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

/// Null SX126x bus for radio-less standalone BLE 5.0 nRF52840 USB Dongles (`--features dongle`).
#[cfg(feature = "dongle")]
struct NullSx126xBus;

#[cfg(feature = "dongle")]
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
        let end = Instant::now() + Duration::from_millis(u64::from(ms));
        while Instant::now() < end {}
    }
}

// ---------------- Async Background Tasks (MPSL, USB-CDC, GPS) ----------------

#[embassy_executor::task]
async fn mpsl_task(mpsl: &'static MultiprotocolServiceLayer<'static>) -> ! {
    mpsl.run().await
}

#[embassy_executor::task]
async fn usb_task(
    mut usb: embassy_usb::UsbDevice<'static, UsbDriver<'static, &'static SoftwareVbusDetect>>,
) {
    usb.run().await;
}

#[embassy_executor::task]
async fn usb_cdc_io_task(
    mut cdc: CdcAcmClass<'static, UsbDriver<'static, &'static SoftwareVbusDetect>>,
) {
    let mut rx_buf = [0u8; 64];
    let mut tx_buf = [0u8; 64];
    let mut cmd_line = [0u8; 24];
    loop {
        cdc.wait_connection().await;
        let mut cmd_len: usize = 0;
        loop {
            // Security (KST-10): silent 1200-baud auto-DFU is enabled only with `dev-1200-dfu`
            // (included in `bench-dev`). Interactive `dfu` / `dfu_serial` CLI commands over
            // USB-CDC work on all builds after flushing pending KENC flash writes.
            #[cfg(feature = "dev-1200-dfu")]
            if cdc.line_coding().data_rate() == 1200 {
                flush_kenc_and_enter_dfu(&mut cdc, DFU_MAGIC_DEFAULT).await;
            }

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

            match embassy_futures::select::select(
                cdc.read_packet(&mut rx_buf),
                Timer::after(Duration::from_millis(8)),
            )
            .await
            {
                embassy_futures::select::Either::First(Ok(n)) => {
                    let mut trigger_dfu: Option<u8> = None;
                    for &b in &rx_buf[..n] {
                        if b == b'\r' || b == b'\n' {
                            let line = &cmd_line[..cmd_len];
                            if line == b"dfu" || line == b"dfu_uf2" || line == b"bootloader" {
                                trigger_dfu = Some(DFU_MAGIC_DEFAULT);
                            } else if line == b"dfu_serial" {
                                trigger_dfu = Some(DFU_MAGIC_SERIAL_ONLY);
                            }
                            cmd_len = 0;
                        } else if cmd_len < cmd_line.len() {
                            cmd_line[cmd_len] = b;
                            cmd_len += 1;
                        }
                    }
                    if let Some(magic) = trigger_dfu {
                        flush_kenc_and_enter_dfu(&mut cdc, magic).await;
                    }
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

#[cfg(not(feature = "dongle"))]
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

// ---------------- SoftDevice Controller Builder ----------------

fn build_sdc(
    sdc_p: SdcPeripherals<'static>,
    rng: &'static mut Rng<'static, embassy_nrf::mode::Async>,
    mpsl: &'static MultiprotocolServiceLayer<'static>,
) -> Option<SoftdeviceController<'static>> {
    use core::fmt::Write as _;

    #[cfg(feature = "ble-peripheral")]
    const SDC_MEM_SIZE: usize = 24_576;
    #[cfg(not(feature = "ble-peripheral"))]
    const SDC_MEM_SIZE: usize = 16_384;

    static SDC_MEM: StaticCell<sdc::Mem<SDC_MEM_SIZE>> = StaticCell::new();
    let sdc_mem = SDC_MEM.init(sdc::Mem::new());

    let Ok(builder) = sdc::Builder::new() else {
        console_log("[KESTREL BLE_SDC] err=builder_new\r\n");
        return None;
    };

    #[cfg(feature = "ble-peripheral")]
    let builder = {
        let Ok(b) = builder
            .support_adv()
            .support_peripheral()
            .support_dle_peripheral()
            .support_phy_update_peripheral()
            .peripheral_count(ble_piconet::CONNECTIONS_MAX as u8)
        else {
            console_log("[KESTREL BLE_SDC] err=peripheral_count\r\n");
            return None;
        };
        let Ok(b) = b.buffer_cfg(251, 251, 4, 4) else {
            console_log("[KESTREL BLE_SDC] err=buffer_cfg\r\n");
            return None;
        };
        let Ok(b) = b.default_tx_power(4) else {
            console_log("[KESTREL BLE_SDC] err=tx_power\r\n");
            return None;
        };
        b
    };

    #[cfg(not(feature = "ble-peripheral"))]
    let builder = {
        let Ok(b) = builder
            .support_scan()
            .support_central()
            .support_dle_central()
            .support_phy_update_central()
            .central_count(ble_piconet::CONNECTIONS_MAX as u8)
        else {
            console_log("[KESTREL BLE_SDC] err=central_count\r\n");
            return None;
        };
        let Ok(b) = b.buffer_cfg(251, 251, 4, 4) else {
            console_log("[KESTREL BLE_SDC] err=buffer_cfg\r\n");
            return None;
        };
        let Ok(b) = b.default_tx_power(4) else {
            console_log("[KESTREL BLE_SDC] err=tx_power\r\n");
            return None;
        };
        b
    };

    let req_mem = builder.required_memory().unwrap_or(0);
    match builder.build(sdc_p, rng, mpsl, sdc_mem) {
        Ok(ctrl) => {
            let mut msg = heapless::String::<96>::new();
            let _ = writeln!(
                msg,
                "[KESTREL BLE_SDC] ok mem_req={} mem_cap={}",
                req_mem, SDC_MEM_SIZE
            );
            console_log(msg.as_str());
            Some(ctrl)
        }
        Err(_) => {
            let mut msg = heapless::String::<96>::new();
            let _ = writeln!(
                msg,
                "[KESTREL BLE_SDC] err=build_failed mem_req={} mem_cap={}",
                req_mem, SDC_MEM_SIZE
            );
            console_log(msg.as_str());
            None
        }
    }
}

async fn run_ble_opt(sdc: Option<SoftdeviceController<'static>>, local_info: PiconetInfoRecord) {
    if let Some(ctrl) = sdc {
        ble_piconet::run_ble_piconet(ctrl, local_info, console_log).await;
    } else {
        core::future::pending::<()>().await;
    }
}

// ---------------- Main Entry ----------------

#[embassy_executor::main]
async fn main(spawner: Spawner) {
    let mut cfg = embassy_nrf::config::Config::default();
    // MPSL owns Priority::P0 (RADIO/TIMER0/RTC0) and P4 (EGU0_SWI0/CLOCK_POWER);
    // move Embassy time-driver (RTC1) and GPIOTE to P2 so they never collide with MPSL.
    cfg.gpiote_interrupt_priority = embassy_nrf::interrupt::Priority::P2;
    cfg.time_interrupt_priority = embassy_nrf::interrupt::Priority::P2;
    cfg.lfclk_source = embassy_nrf::config::LfclkSource::InternalRC;
    cfg.debug = embassy_nrf::config::Debug::NotConfigured;
    let p = embassy_nrf::init(cfg);

    // 1. Hardware TRNG (`KA-17`): enable hardware bias correction (`DERCEN=1`) and seed
    // BenchApp's forward-secret CSPRNG BEFORE opening KENC NVMC storage or starting MPSL.
    static SDC_RNG: StaticCell<Rng<'static, embassy_nrf::mode::Async>> = StaticCell::new();
    let sdc_rng = SDC_RNG.init(Rng::new(p.RNG, Irqs));
    sdc_rng.set_bias_correction(true);
    let mut hw_seed = [0u8; 64];
    sdc_rng.fill_bytes(&mut hw_seed).await;
    let app_rng = Blake2sHwCsprng::from_hw_seed(hw_seed);
    let storage_rng = Blake2sHwCsprng::from_hw_seed({
        let mut s2 = hw_seed;
        s2[0] ^= 0x5A;
        s2[32] ^= 0xA5;
        s2
    });

    // 2. Open KENC NVMC storage SYNCHRONOUSLY against physical NVMC flash BEFORE MPSL is ever
    // initialized (`KA-15`, `KC-11`). `BenchApp::init_persistent` runs its boot DEK check,
    // migration, monotonic epoch advance, and `commit_dual_slot` on bare NVMC, and ONLY THEN
    // `start_mpsl_usb_and_ble` initializes MPSL, USB-CDC, SDC BLE, and `kenc_flash_flush_task`.
    let clock = NrfClock {
        start: Instant::now(),
    };
    let mut storage = ResilientFlashStorage::open(
        MpslMirroredFlash,
        storage_rng,
        KENC_SLOT_A_OFFSET,
        KENC_SLOT_B_OFFSET,
        KENC_DEK_OFFSET,
    );

    let mpsl_p = MpslPeripherals::new(p.RTC0, p.TIMER0, p.TEMP, p.PPI_CH19, p.PPI_CH30, p.PPI_CH31);
    let sdc_p = SdcPeripherals::new(
        p.PPI_CH17, p.PPI_CH18, p.PPI_CH20, p.PPI_CH21, p.PPI_CH22, p.PPI_CH23, p.PPI_CH24,
        p.PPI_CH25, p.PPI_CH26, p.PPI_CH27, p.PPI_CH28, p.PPI_CH29,
    );
    let usbd_peri = p.USBD;
    let nvmc_peri = p.NVMC;

    async fn start_mpsl_usb_and_ble(
        spawner: Spawner,
        mpsl_p: MpslPeripherals<'static>,
        usbd_peri: embassy_nrf::Peri<'static, peripherals::USBD>,
        nvmc_peri: embassy_nrf::Peri<'static, peripherals::NVMC>,
        sdc_p: SdcPeripherals<'static>,
        sdc_rng: &'static mut Rng<'static, embassy_nrf::mode::Async>,
    ) -> Option<SoftdeviceController<'static>> {
        // Initialize Nordic MPSL with 1 timeslot session (required for MpslFlash NVMC writes).
        let lfclk_cfg = mpsl_raw::mpsl_clock_lfclk_cfg_t {
            source: mpsl_raw::MPSL_CLOCK_LF_SRC_RC as u8,
            rc_ctiv: 16,
            rc_temp_ctiv: 2,
            accuracy_ppm: 500,
            skip_wait_lfclk_started: false,
        };
        static MPSL_SESSIONS: StaticCell<SessionMem<1>> = StaticCell::new();
        static MPSL: StaticCell<MultiprotocolServiceLayer<'static>> = StaticCell::new();
        let mpsl = MPSL.init(
            MultiprotocolServiceLayer::with_timeslots(
                mpsl_p,
                Irqs,
                lfclk_cfg,
                MPSL_SESSIONS.init(SessionMem::new()),
            )
            .expect("MPSL init"),
        );
        spawner.spawn(mpsl_task(mpsl).expect("spawn mpsl_task"));

        // Keep the 64 MHz HFXO crystal running permanently via MPSL so nRF52840 USBD enumerates.
        let _hfclk = mpsl.request_hfclk().await.expect("MPSL hfclk");
        let _ = Hfclk::wait().await;
        core::mem::forget(_hfclk);

        // Bring up USB-CDC (drains boot banner already queued in `USB_TX_RING`).
        static VBUS: StaticCell<SoftwareVbusDetect> = StaticCell::new();
        let vbus = VBUS.init(SoftwareVbusDetect::new(true, true));
        let usb_driver = UsbDriver::new(usbd_peri, Irqs, &*vbus);
        let mut usb_cfg = embassy_usb::Config::new(0x239A, 0x4405);
        usb_cfg.manufacturer = Some("KitchenSinkLabs");
        #[cfg(feature = "dongle")]
        {
            usb_cfg.product = Some("Kestrel nRF52840 Dongle");
        }
        #[cfg(all(feature = "techo-lite", not(feature = "dongle")))]
        {
            usb_cfg.product = Some("Kestrel T-Echo-Lite");
        }
        #[cfg(not(any(feature = "techo-lite", feature = "dongle")))]
        {
            usb_cfg.product = Some("Kestrel T-Echo");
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

        // Hand NVMC over to MPSL timeslot-safe runtime flash flusher now that boot NVMC is done.
        let mpsl_flash = MpslFlash::take(mpsl, nvmc_peri);
        enable_mpsl_runtime_flash(spawner, mpsl_flash);

        // Build Nordic SoftDevice Controller (BLE 5.0 Link Layer).
        build_sdc(sdc_p, sdc_rng, mpsl)
    }

    // ==================== BOARD 1: STANDALONE nRF52840 USB DONGLE (PCA10059) ====================
    #[cfg(feature = "dongle")]
    {
        // Nordic PCA10059 nRF52840 USB Dongle LEDs & User Switch (all active-low):
        //   LED1 (Green): P0.06 -> BenchApp status heartbeat / TX-RX pulse
        //   LED2 RGB: R=P0.08, G=P1.09, B=P0.12 -> live BLE piconet state indicator
        //   SW1: P1.06 (Pull::Up) -> short press = BLE beacon, hold >= 600 ms = status dump
        let led1_green = ActiveLowLed {
            pin: Output::new(p.P0_06, Level::High, OutputDrive::Standard),
        };
        let mut rgb_r = Output::new(p.P0_08, Level::High, OutputDrive::Standard);
        let mut rgb_g = Output::new(p.P1_09, Level::High, OutputDrive::Standard);
        let mut rgb_b = Output::new(p.P0_12, Level::High, OutputDrive::Standard);
        let user_btn = Input::new(p.P1_06, Pull::Up);

        let mut console = UsbCdcConsole;
        console.write_str(
            "\r\n[KESTREL] Starting Standalone Kestrel nRF52840 USB Dongle (BLE 5.0 KS-BLE-1 + USB-CDC + KENC)...\r\n",
        );

        let hw_cfg = Sx126xHardwareConfig {
            variant: Sx126xVariant::Sx1262,
            tcxo_voltage: None,
            tcxo_delay_ms: 0,
            use_dcdc: true,
            dio2_rf_switch: false,
            cad_before_tx: true,
            tx_timeout_ms: 1_000,
        };

        let mut app = BenchApp::new_persistent_staged(
            "nrf52840-dongle",
            NodeRole::Client,
            NullSx126xBus,
            hw_cfg,
            console,
            app_rng,
            clock,
            led1_green,
            NoopDisplay,
            &mut storage,
        );
        app.finish_persistent_boot();
        app.set_ble_only_mode();
        app.set_flash_wear_profile(FlashWearProfile::Nvmc10k);
        let sdc =
            start_mpsl_usb_and_ble(spawner, mpsl_p, usbd_peri, nvmc_peri, sdc_p, sdc_rng).await;

        let role_flags = if cfg!(feature = "ble-peripheral") {
            ROLE_FLAG_GATEWAY | ROLE_FLAG_ROUTER
        } else {
            ROLE_FLAG_HANDHELD
        };
        let local_info = PiconetInfoRecord {
            proto_ver: KS_BLE_PROTO_VERSION,
            node_id: app.node_id(),
            role_flags,
            gw_family_mask: 0,
            max_frame_len: LORA_MAX_FRAME_LEN as u16,
        };

        let ble_fut = run_ble_opt(sdc, local_info);
        let app_fut = async {
            let mut ble_tx_buf = [0u8; LORA_MAX_FRAME_LEN];
            let mut btn_down_since: Option<Instant> = None;
            let mut rgb_flash_until: Option<Instant> = None;

            loop {
                while let Ok(evt) = BLE_EVENT_QUEUE.try_receive() {
                    match evt {
                        BleLinkEvent::Scanning => app.set_ble_ui_state(BleLinkUiState::Scanning),
                        BleLinkEvent::Connecting => {
                            app.set_ble_ui_state(BleLinkUiState::Connecting);
                        }
                        BleLinkEvent::Connected(slot, info, rssi) => {
                            app.set_ble_peer_connected(slot, info, rssi);
                            app.trigger_beacon();
                        }
                        BleLinkEvent::Disconnected(slot) => app.set_ble_peer_disconnected(slot),
                    }
                }
                while let Ok(pkt) = BLE_RX_QUEUE.try_receive() {
                    if let Some(frame) = pkt.buf.get(..pkt.len) {
                        app.on_ble_rx_frame(pkt.slot, frame, pkt.rssi);
                        rgb_flash_until = Some(Instant::now() + Duration::from_millis(180));
                    }
                }

                app.poll();

                while let Some(len) = app.pop_ble_tx_frame(&mut ble_tx_buf) {
                    let mut pkt = BleFramePkt {
                        slot: 0,
                        buf: [0u8; LORA_MAX_FRAME_LEN],
                        len,
                        rssi: 0,
                    };
                    if let (Some(src), Some(dst)) = (ble_tx_buf.get(..len), pkt.buf.get_mut(..len))
                    {
                        dst.copy_from_slice(src);
                        let _ = BLE_TX_QUEUE.try_send(pkt);
                        rgb_flash_until = Some(Instant::now() + Duration::from_millis(180));
                    }
                }

                // RGB LED2 visual feedback (active-low):
                // - Flash Cyan (G+B) on active BLE packet TX/RX
                // - Solid Green when BLE piconet connected
                // - Gentle Blue pulse when scanning / advertising
                let now = Instant::now();
                if rgb_flash_until.is_some_and(|until| now < until) {
                    rgb_r.set_high();
                    rgb_g.set_low();
                    rgb_b.set_low();
                } else if app.is_ble_connected() {
                    rgb_r.set_high();
                    rgb_g.set_low();
                    rgb_b.set_high();
                } else {
                    rgb_r.set_high();
                    rgb_g.set_high();
                    if (now.as_millis() % 1_200) < 250 {
                        rgb_b.set_low();
                    } else {
                        rgb_b.set_high();
                    }
                }

                // User switch SW1 (P1.06 active-low): 5s fault wipe (`KA-56`), physical companion
                // pairing approval (`KA-30`), or BLE beacon.
                if user_btn.is_low() {
                    if btn_down_since.is_none() {
                        btn_down_since = Some(Instant::now());
                    }
                } else if let Some(t0) = btn_down_since.take() {
                    let held = t0.elapsed().as_millis();
                    if held >= 5_000 && app.is_fault_mode() {
                        let _ = app.trigger_factory_reset_recovery();
                        rgb_flash_until = Some(Instant::now() + Duration::from_millis(500));
                    } else if held >= 400 && app.has_pending_companion_pairing() {
                        // KA-30: Deliberate hold (>= 400 ms) approves pairing; short tap rejects.
                        let _ = app.confirm_companion_pairing(false);
                        rgb_flash_until = Some(Instant::now() + Duration::from_millis(500));
                    } else if held >= 35 && app.has_pending_companion_pairing() {
                        let _ = app.reject_companion_pairing();
                        rgb_flash_until = Some(Instant::now() + Duration::from_millis(250));
                    } else if held >= 35 {
                        app.trigger_beacon();
                        rgb_flash_until = Some(Instant::now() + Duration::from_millis(250));
                    }
                }

                Timer::after(Duration::from_millis(2)).await;
            }
        };

        join(ble_fut, app_fut).await;
    }

    // ==================== BOARD 2: LILYGO T-ECHO v1 ====================
    #[cfg(not(any(feature = "techo-lite", feature = "dongle")))]
    {
        let _pwr_en = Output::new(p.P0_12, Level::High, OutputDrive::Standard);
        let _pwr_en1 = Output::new(p.P0_13, Level::High, OutputDrive::Standard);
        let _red_led = Output::new(p.P1_03, Level::High, OutputDrive::Standard);
        let mut blue_led = Output::new(p.P1_14, Level::High, OutputDrive::Standard);
        let led = ActiveLowLed {
            pin: Output::new(p.P1_01, Level::High, OutputDrive::Standard),
        };
        let mut epd_bl = Output::new(p.P1_11, Level::High, OutputDrive::Standard);
        let user_btn = Input::new(p.P1_10, Pull::Up);
        let touch_btn = Input::new(p.P0_11, Pull::Up);

        let _gps_wake = Output::new(p.P1_02, Level::High, OutputDrive::Standard);
        let _gps_rst = Output::new(p.P1_05, Level::High, OutputDrive::Standard);
        let mut gps_cfg = uarte::Config::default();
        gps_cfg.baudrate = uarte::Baudrate::Baud9600;
        let gps_rx = UarteRx::new(p.UARTE0, Irqs, p.P1_09, gps_cfg);
        spawner.spawn(gps_rx_task(gps_rx).expect("spawn gps_rx_task"));

        Timer::after(Duration::from_millis(60)).await;

        let mut console = UsbCdcConsole;
        console.write_str(
            "\r\n[KESTREL] Starting LilyGO T-Echo v1 (nRF52840 + SX1262 + SSD1681 + L76K GPS + BLE 5.0)...\r\n",
        );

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
            cad_before_tx: true,
            tx_timeout_ms: 8_000,
        };

        let mut app = BenchApp::new_persistent_staged(
            "t-echo",
            NodeRole::Client,
            radio_bus,
            hw_cfg,
            console,
            app_rng,
            clock,
            led,
            epd,
            &mut storage,
        );
        app.finish_persistent_boot();
        let sdc =
            start_mpsl_usb_and_ble(spawner, mpsl_p, usbd_peri, nvmc_peri, sdc_p, sdc_rng).await;
        app.set_ui_theme(UiTheme::Light);
        app.set_flash_wear_profile(FlashWearProfile::Nvmc10k);

        let role_flags = if cfg!(feature = "ble-peripheral") {
            ROLE_FLAG_HANDHELD | ROLE_FLAG_ROUTER | ROLE_FLAG_GATEWAY
        } else {
            ROLE_FLAG_HANDHELD
        };
        let local_info = PiconetInfoRecord {
            proto_ver: KS_BLE_PROTO_VERSION,
            node_id: app.node_id(),
            role_flags,
            gw_family_mask: 0,
            max_frame_len: LORA_MAX_FRAME_LEN as u16,
        };

        let ble_fut = run_ble_opt(sdc, local_info);
        let app_fut = async {
            let mut ble_tx_buf = [0u8; LORA_MAX_FRAME_LEN];
            let mut nmea = gps::NmeaParser::new();
            let mut last_gps_sync: Option<Instant> = None;
            let mut btn_down_since: Option<Instant> = None;
            let mut touch_was_low = false;
            let mut bl_on = true;
            let mut page: u8 = 0;

            loop {
                while let Ok(evt) = BLE_EVENT_QUEUE.try_receive() {
                    match evt {
                        BleLinkEvent::Scanning => app.set_ble_ui_state(BleLinkUiState::Scanning),
                        BleLinkEvent::Connecting => {
                            app.set_ble_ui_state(BleLinkUiState::Connecting);
                        }
                        BleLinkEvent::Connected(slot, info, rssi) => {
                            app.set_ble_peer_connected(slot, info, rssi);
                        }
                        BleLinkEvent::Disconnected(slot) => app.set_ble_peer_disconnected(slot),
                    }
                }
                while let Ok(pkt) = BLE_RX_QUEUE.try_receive() {
                    if let Some(frame) = pkt.buf.get(..pkt.len) {
                        app.on_ble_rx_frame(pkt.slot, frame, pkt.rssi);
                    }
                }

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

                while let Some(len) = app.pop_ble_tx_frame(&mut ble_tx_buf) {
                    let mut pkt = BleFramePkt {
                        slot: 0,
                        buf: [0u8; LORA_MAX_FRAME_LEN],
                        len,
                        rssi: 0,
                    };
                    if let (Some(src), Some(dst)) = (ble_tx_buf.get(..len), pkt.buf.get_mut(..len))
                    {
                        dst.copy_from_slice(src);
                        let _ = BLE_TX_QUEUE.try_send(pkt);
                    }
                }

                // Blue LED indicates active BLE piconet link (active-low).
                if app.is_ble_connected() {
                    blue_led.set_low();
                } else {
                    blue_led.set_high();
                }

                if user_btn.is_low() {
                    if btn_down_since.is_none() {
                        btn_down_since = Some(Instant::now());
                    }
                } else if let Some(t0) = btn_down_since.take() {
                    let held = t0.elapsed().as_millis();
                    if held >= 5_000 && app.is_fault_mode() {
                        let _ = app.trigger_factory_reset_recovery();
                    } else if held >= 400 && app.has_pending_companion_pairing() {
                        // KA-30: Deliberate hold (>= 400 ms) approves pairing; short tap rejects.
                        let _ = app.confirm_companion_pairing(false);
                    } else if held >= 35 && app.has_pending_companion_pairing() {
                        let _ = app.reject_companion_pairing();
                    } else if held >= 600 {
                        app.trigger_beacon();
                    } else if held >= 35 {
                        page = (page + 1) % 5;
                        app.set_ui_page(page);
                    }
                }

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
        };

        join(ble_fut, app_fut).await;
    }

    // ==================== BOARD 3: LILYGO T-ECHO LITE ====================
    #[cfg(all(feature = "techo-lite", not(feature = "dongle")))]
    {
        let _rt9080_en = Output::new(p.P0_30, Level::High, OutputDrive::Standard);
        let _epd_bs1 = Output::new(p.P1_12, Level::Low, OutputDrive::Standard);
        let mut ble_led = Output::new(p.P1_05, Level::High, OutputDrive::Standard);
        let _led3 = Output::new(p.P1_14, Level::High, OutputDrive::Standard);
        let led = ActiveLowLed {
            pin: Output::new(p.P1_07, Level::High, OutputDrive::Standard),
        };
        let user_btn = Input::new(p.P0_24, Pull::Up);

        let _gps_en = Output::new(p.P1_11, Level::High, OutputDrive::Standard);
        let _gps_wake = Output::new(p.P1_13, Level::High, OutputDrive::Standard);
        let mut gps_cfg = uarte::Config::default();
        gps_cfg.baudrate = uarte::Baudrate::Baud9600;
        let gps_rx = UarteRx::new(p.UARTE0, Irqs, p.P1_10, gps_cfg);
        spawner.spawn(gps_rx_task(gps_rx).expect("spawn gps_rx_task"));

        Timer::after(Duration::from_millis(60)).await;

        let mut console = UsbCdcConsole;
        console.write_str(
            "\r\n[KESTREL] Starting LilyGO T-Echo Lite (nRF52840 + SX1262 S62F + SSD1681 + BLE 5.0)...\r\n",
        );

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
            cad_before_tx: true,
            tx_timeout_ms: 8_000,
        };

        let mut app = BenchApp::new_persistent_staged(
            "t-echo-lite",
            NodeRole::Client,
            radio_bus,
            hw_cfg,
            console,
            app_rng,
            clock,
            led,
            epd,
            &mut storage,
        );
        app.finish_persistent_boot();
        let sdc =
            start_mpsl_usb_and_ble(spawner, mpsl_p, usbd_peri, nvmc_peri, sdc_p, sdc_rng).await;
        app.set_ui_theme(UiTheme::Light);
        app.set_flash_wear_profile(FlashWearProfile::Nvmc10k);

        let role_flags = if cfg!(feature = "ble-peripheral") {
            ROLE_FLAG_HANDHELD | ROLE_FLAG_ROUTER | ROLE_FLAG_GATEWAY
        } else {
            ROLE_FLAG_HANDHELD
        };
        let local_info = PiconetInfoRecord {
            proto_ver: KS_BLE_PROTO_VERSION,
            node_id: app.node_id(),
            role_flags,
            gw_family_mask: 0,
            max_frame_len: LORA_MAX_FRAME_LEN as u16,
        };

        let ble_fut = run_ble_opt(sdc, local_info);
        let app_fut = async {
            let mut ble_tx_buf = [0u8; LORA_MAX_FRAME_LEN];
            let mut nmea = gps::NmeaParser::new();
            let mut last_gps_sync: Option<Instant> = None;
            let mut btn_down_since: Option<Instant> = None;
            let mut page: u8 = 0;

            loop {
                while let Ok(evt) = BLE_EVENT_QUEUE.try_receive() {
                    match evt {
                        BleLinkEvent::Scanning => app.set_ble_ui_state(BleLinkUiState::Scanning),
                        BleLinkEvent::Connecting => {
                            app.set_ble_ui_state(BleLinkUiState::Connecting);
                        }
                        BleLinkEvent::Connected(slot, info, rssi) => {
                            app.set_ble_peer_connected(slot, info, rssi);
                        }
                        BleLinkEvent::Disconnected(slot) => app.set_ble_peer_disconnected(slot),
                    }
                }
                while let Ok(pkt) = BLE_RX_QUEUE.try_receive() {
                    if let Some(frame) = pkt.buf.get(..pkt.len) {
                        app.on_ble_rx_frame(pkt.slot, frame, pkt.rssi);
                    }
                }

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

                while let Some(len) = app.pop_ble_tx_frame(&mut ble_tx_buf) {
                    let mut pkt = BleFramePkt {
                        slot: 0,
                        buf: [0u8; LORA_MAX_FRAME_LEN],
                        len,
                        rssi: 0,
                    };
                    if let (Some(src), Some(dst)) = (ble_tx_buf.get(..len), pkt.buf.get_mut(..len))
                    {
                        dst.copy_from_slice(src);
                        let _ = BLE_TX_QUEUE.try_send(pkt);
                    }
                }

                // Secondary LED indicates active BLE piconet link.
                if app.is_ble_connected() {
                    ble_led.set_low();
                } else {
                    ble_led.set_high();
                }

                if user_btn.is_low() {
                    if btn_down_since.is_none() {
                        btn_down_since = Some(Instant::now());
                    }
                } else if let Some(t0) = btn_down_since.take() {
                    let held = t0.elapsed().as_millis();
                    if held >= 5_000 && app.is_fault_mode() {
                        let _ = app.trigger_factory_reset_recovery();
                    } else if held >= 400 && app.has_pending_companion_pairing() {
                        // KA-30: Deliberate hold (>= 400 ms) approves pairing; short tap rejects.
                        let _ = app.confirm_companion_pairing(false);
                    } else if held >= 35 && app.has_pending_companion_pairing() {
                        let _ = app.reject_companion_pairing();
                    } else if held >= 600 {
                        app.trigger_beacon();
                    } else if held >= 35 {
                        page = (page + 1) % 5;
                        app.set_ui_page(page);
                    }
                }

                Timer::after(Duration::from_millis(2)).await;
            }
        };

        join(ble_fut, app_fut).await;
    }
}
