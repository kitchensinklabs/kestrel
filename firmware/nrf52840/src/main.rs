// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Kestrel v1 bare-metal `#![no_std]` firmware for Nordic nRF52840 boards with native
//! BLE 5.0 `KS-BLE-1` piconet transport (`nrf-sdc 0.4` + `nrf-mpsl 0.4` + `trouble-host 0.8`):
//!
//! - `--features techo` (default): **LilyGO T-Echo v1** (SX1262 `SCK=P0.19, MOSI=P0.22,
//!   MISO=P0.23, CS=P0.24, RST=P0.25, BUSY=P0.17, DIO1=P0.20`, SSD1681 200x200 E-Paper
//!   `SCK=P0.31, MOSI=P0.29, CS=P0.30, DC=P0.28, RST=P0.02, BUSY=P0.03, BL=P1.11`,
//!   L76K GPS `RX=P1.09, TX=P1.08, WAKE=P1.02, RST=P1.05`, UserBtn `P1.10`, Touch `P0.11`,
//!   RGB LED `G=P1.01, R=P1.03, B=P0.14`, PowerEn `P0.12/P0.13`, BLE 5.0 `KS-BLE-1`).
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
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};

use cortex_m::peripheral::{NVIC, SCB, SYST};
use embassy_executor::Spawner;
use embassy_nrf::gpio::{Input, Level, Output, OutputDrive, Pin as GpioPin, Pull};
use embassy_nrf::interrupt::InterruptExt as _;
use embassy_nrf::pac;
use embassy_nrf::pwm::{
    CounterMode, DutyCycle, Instance as PwmInstance, Prescaler, SimpleConfig, SimplePwm,
};
use embassy_nrf::rng::Rng;
#[cfg(not(feature = "dongle"))]
use embassy_nrf::spim::{self, Spim};
#[cfg(not(feature = "dongle"))]
use embassy_nrf::uarte::{self, UarteRx};
use embassy_nrf::usb::vbus_detect::SoftwareVbusDetect;
use embassy_nrf::usb::{self, Driver as UsbDriver};
use embassy_nrf::{bind_interrupts, peripherals, Peri};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::blocking_mutex::Mutex;
use embassy_time::{Duration, Instant, Timer};
use embassy_usb::class::cdc_acm::{CdcAcmClass, State as CdcState};
use embassy_usb::Builder as UsbBuilder;
use kestrel_bench_app::storage::{
    compact_mirror_erase_page, compact_mirror_read, compact_mirror_stage_dek, compact_mirror_write,
    next_slot_to_flush, slot_header_generation, verify_erased_chunked, verify_page_chunked,
    RawFlash, ResilientFlashStorage, FLUSH_DIRTY_A, FLUSH_DIRTY_B, KENC_COMPACT_MIRROR_BYTES,
    KENC_DEK_MIRROR_BYTES, MAX_SLOT_SIZE, SECTOR_SIZE,
};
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
use static_cell::StaticCell;

/// Retained flags in `POWER.GPREGRET2` (not used by the Adafruit nRF52 bootloader, which uses
/// `GPREGRET`). All 8 bits are mutually disjoint and set by read-modify-write so flags never
/// clobber each other:
/// - bit 0: clean-start self-reset guard (`CLEAN_RESET_DONE`)
/// - bits 1..=4: dirty bootloader-handoff causes preserved across self-reset (`DIRTY_*`)
/// - bit 5: previous `HardFault` (`HARDFAULT_FLAG`)
/// - bit 6: previous unbound IRQ (`DEFAULT_IRQ_FLAG`)
/// - bit 7: previous Rust panic (`PANIC_FLAG`)
const GPREGRET2_CLEAN_RESET_DONE: u8 = 1 << 0;
const GPREGRET2_DIRTY_NVIC0: u8 = 1 << 1;
const GPREGRET2_DIRTY_NVIC1: u8 = 1 << 2;
const GPREGRET2_DIRTY_POWER: u8 = 1 << 3;
const GPREGRET2_DIRTY_USBD: u8 = 1 << 4;
const GPREGRET2_DIRTY_MASK: u8 =
    GPREGRET2_DIRTY_NVIC0 | GPREGRET2_DIRTY_NVIC1 | GPREGRET2_DIRTY_POWER | GPREGRET2_DIRTY_USBD;
const GPREGRET2_HARDFAULT_FLAG: u8 = 1 << 5;
const GPREGRET2_DEFAULT_IRQ_FLAG: u8 = 1 << 6;
const GPREGRET2_PANIC_FLAG: u8 = 1 << 7;
/// Non-`0xA8` 4-bit corroborating sentinel (`0x56`) retained across `SCB::sys_reset()` in
/// `POWER.GPREGRET2` alongside [`WIPE_INCOMPLETE_RECORD`] in `.uninit` RAM so `WIPE INCOMPLETE`
/// survives BOTH the Nordic PCA10059 Open USB Bootloader (which masks `GPREGRET2` with `~0xA8`)
/// and the Adafruit nRF52 Bootloader without ever touching `GPREGRET` (never enters DFU).
const GPREGRET2_WIPE_INCOMPLETE_SENTINEL: u8 =
    kestrel_bench_app::wipe_retention::NRF_GPREGRET2_WIPE_SENTINEL;

/// Bitmask of the 6 `POWER` interrupt bits in the shared `POWER`/`CLOCK` `INTENSET`/`INTENCLR`
/// register (`0x4000_0304`/`0x4000_0308`): POFWARN(2), SLEEPENTER(5), SLEEPEXIT(6),
/// USBDETECTED(7), USBREMOVED(8), USBPWRRDY(9). Leaves all `CLOCK` bits (`0,1,3,4,10,11`) clear.
const POWER_INTEN_MASK: u32 = 0x0000_03E4;

const DIRTY_BOOT_MAGIC: u32 = 0x4B53_4432; // "KSD2" (56-byte layout with ICSR/ISPR/IABR)

use kestrel_bench_app::fault_record::{
    DtrBootDiagGate, DtrEdgeTracker, FaultRecord, CDC_REQ_SET_CONTROL_LINE_STATE,
    FAULT_KIND_DEFAULT_IRQ, FAULT_KIND_HARDFAULT, FAULT_KIND_PANIC,
};

#[repr(C)]
#[derive(Copy, Clone)]
struct DirtyBootSnapshot {
    magic: u32,
    iser0: u32,
    iser1: u32,
    pwrclk_ien: u32,
    pwr_events: u32,
    usbd_en: u32,
    usbd_inten: u32,
    resetreas: u32,
    icsr: u32,
    ispr0: u32,
    ispr1: u32,
    iabr0: u32,
    iabr1: u32,
    checksum: u32,
}

impl DirtyBootSnapshot {
    #[allow(clippy::too_many_arguments)]
    const fn compute_checksum(
        magic: u32,
        iser0: u32,
        iser1: u32,
        pwrclk_ien: u32,
        pwr_events: u32,
        usbd_en: u32,
        usbd_inten: u32,
        resetreas: u32,
        icsr: u32,
        ispr0: u32,
        ispr1: u32,
        iabr0: u32,
        iabr1: u32,
    ) -> u32 {
        (magic
            ^ iser0
            ^ iser1
            ^ pwrclk_ien
            ^ pwr_events
            ^ usbd_en
            ^ usbd_inten
            ^ resetreas
            ^ icsr
            ^ ispr0
            ^ ispr1
            ^ iabr0
            ^ iabr1)
            .wrapping_add(0x9E37_79B9)
    }

    #[allow(clippy::too_many_arguments)]
    const fn new(
        iser0: u32,
        iser1: u32,
        pwrclk_ien: u32,
        pwr_events: u32,
        usbd_en: u32,
        usbd_inten: u32,
        resetreas: u32,
        icsr: u32,
        ispr0: u32,
        ispr1: u32,
        iabr0: u32,
        iabr1: u32,
    ) -> Self {
        Self {
            magic: DIRTY_BOOT_MAGIC,
            iser0,
            iser1,
            pwrclk_ien,
            pwr_events,
            usbd_en,
            usbd_inten,
            resetreas,
            icsr,
            ispr0,
            ispr1,
            iabr0,
            iabr1,
            checksum: Self::compute_checksum(
                DIRTY_BOOT_MAGIC,
                iser0,
                iser1,
                pwrclk_ien,
                pwr_events,
                usbd_en,
                usbd_inten,
                resetreas,
                icsr,
                ispr0,
                ispr1,
                iabr0,
                iabr1,
            ),
        }
    }

    const fn is_valid(&self) -> bool {
        self.magic == DIRTY_BOOT_MAGIC
            && self.checksum
                == Self::compute_checksum(
                    self.magic,
                    self.iser0,
                    self.iser1,
                    self.pwrclk_ien,
                    self.pwr_events,
                    self.usbd_en,
                    self.usbd_inten,
                    self.resetreas,
                    self.icsr,
                    self.ispr0,
                    self.ispr1,
                    self.iabr0,
                    self.iabr1,
                )
    }
}

/// Retained across `SCB::sys_reset()` in `.uninit` (untouched by `cortex-m-rt` `.bss` zeroing)
/// so the post-cleanup boot banner reports exact raw handover registers (`KC-112`). `GPREGRET2`
/// bits remain the hardware loop-guard record even if a bootloader overwrites RAM.
#[link_section = ".uninit.kestrel_dirty_boot"]
static mut DIRTY_BOOT_SNAPSHOT: core::mem::MaybeUninit<DirtyBootSnapshot> =
    core::mem::MaybeUninit::uninit();

#[link_section = ".uninit.kestrel_fault_record"]
static mut FAULT_RECORD: core::mem::MaybeUninit<FaultRecord> = core::mem::MaybeUninit::uninit();

#[link_section = ".uninit.kestrel_wipe_incomplete"]
static mut WIPE_INCOMPLETE_RECORD: core::mem::MaybeUninit<
    kestrel_bench_app::wipe_retention::WipeIncompleteRecord,
> = core::mem::MaybeUninit::uninit();

fn read_power_events_mask() -> u32 {
    let pwr = pac::POWER;
    let mut m = 0u32;
    if pwr.events_pofwarn().read() != 0 {
        m |= 1 << 2;
    }
    if pwr.events_sleepenter().read() != 0 {
        m |= 1 << 5;
    }
    if pwr.events_sleepexit().read() != 0 {
        m |= 1 << 6;
    }
    if pwr.events_usbdetected().read() != 0 {
        m |= 1 << 7;
    }
    if pwr.events_usbremoved().read() != 0 {
        m |= 1 << 8;
    }
    if pwr.events_usbpwrrdy().read() != 0 {
        m |= 1 << 9;
    }
    m
}

fn fault_halt_with_record(flag: u8, rec: FaultRecord) -> ! {
    cortex_m::interrupt::disable();
    // Record fault marker in BOTH `.uninit` RAM (`KC-121`, best-effort across soft/pin reset when
    // RAM is retained) and `GPREGRET2`, and drop the USB D+ pull-up so a halted processor cleanly
    // disconnects instead of leaving a stale host device handle.
    unsafe {
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!(FAULT_RECORD).cast::<FaultRecord>(),
            rec,
        );
    }
    let g2 = pac::POWER.gpregret2().read().0 as u8;
    pac::POWER
        .gpregret2()
        .write_value(pac::power::regs::Gpregret2(u32::from(g2 | flag)));
    pac::USBD.usbpullup().write(|w| w.set_connect(false));
    cortex_m::asm::dsb();
    loop {
        cortex_m::asm::nop();
    }
}

#[panic_handler]
fn kestrel_panic(info: &core::panic::PanicInfo<'_>) -> ! {
    // Minimal panic path: zero formatting, zero allocation, copies sanitized inline file + line/col
    // (or line=0 when location is unavailable) into `.uninit` `FAULT_RECORD`.
    let rec = match info.location() {
        Some(loc) => FaultRecord::panic(Some(loc.file()), loc.line(), loc.column()),
        None => FaultRecord::panic(None, 0, 0),
    };
    fault_halt_with_record(GPREGRET2_PANIC_FLAG, rec)
}

#[cortex_m_rt::exception]
unsafe fn HardFault(_ef: &cortex_m_rt::ExceptionFrame) -> ! {
    fault_halt_with_record(
        GPREGRET2_HARDFAULT_FLAG,
        FaultRecord::new_non_panic(FAULT_KIND_HARDFAULT, -13),
    )
}

#[cortex_m_rt::exception]
unsafe fn DefaultHandler(irqn: i16) {
    fault_halt_with_record(
        GPREGRET2_DEFAULT_IRQ_FLAG,
        FaultRecord::new_non_panic(FAULT_KIND_DEFAULT_IRQ, i32::from(irqn)),
    )
}

static POWER_GUARD_HITS: AtomicU32 = AtomicU32::new(0);

/// Secondary `CLOCK_POWER` handler bound right after `nrf_mpsl::ClockInterruptHandler` as a
/// defense-in-depth guard for the suspected `KC-112` handover mechanism (the hardware-proven cure
/// is the clean-start self-reset in `main()`).
///
/// On nRF52840, `CLOCK` and `POWER` share IRQ 0 (`CLOCK_POWER`) as well as `INTENSET`
/// (`0x4000_0304`) and `INTENCLR` (`0x4000_0308`) with disjoint bit masks. This firmware uses
/// `SoftwareVbusDetect` and does not use `POWER` interrupts; if any of the 6 `POWER` interrupt
/// enable bits (`POWER_INTEN_MASK = 0x3E4`) is ever found set on IRQ 0 entry, this handler masks
/// only those 6 bits (never touching MPSL's `CLOCK` bits), clears the 6 `POWER` event registers
/// with an APB read-back barrier, and increments `POWER_GUARD_HITS`. Do not bind a `POWER`
/// interrupt user (such as `HardwareVbusDetect`) alongside this guard without removing it.
struct PowerIrqGuardHandler;

impl embassy_nrf::interrupt::typelevel::Handler<embassy_nrf::interrupt::typelevel::CLOCK_POWER>
    for PowerIrqGuardHandler
{
    unsafe fn on_interrupt() {
        let pwr = pac::POWER;
        if (pwr.intenset().read().0 & POWER_INTEN_MASK) != 0 {
            POWER_GUARD_HITS.fetch_add(1, Ordering::Relaxed);
            pwr.intenclr().write(|w| {
                w.set_pofwarn(true);
                w.set_sleepenter(true);
                w.set_sleepexit(true);
                w.set_usbdetected(true);
                w.set_usbremoved(true);
                w.set_usbpwrrdy(true);
            });
            pwr.events_pofwarn().write_value(0);
            pwr.events_sleepenter().write_value(0);
            pwr.events_sleepexit().write_value(0);
            pwr.events_usbdetected().write_value(0);
            pwr.events_usbremoved().write_value(0);
            pwr.events_usbpwrrdy().write_value(0);
            // APB read-back barrier per nRF52840 Product Specification §6.1.8 so the cleared
            // event line settles before returning from the ISR.
            let _ = pwr.events_usbpwrrdy().read();
        }
    }
}

static USB_CONFIGURED: AtomicBool = AtomicBool::new(false);
static USB_RECOVER_COUNT: AtomicU32 = AtomicU32::new(0);
static USB_DTR_RISING_EDGES: AtomicU32 = AtomicU32::new(0);
/// Dedicated boot-diagnostic buffer (`[KESTREL NRF_BOOT]`, held across the entire boot and
/// re-emitted on every caught USB-CDC DTR `false -> true` port-open edge so post-halt `file:line`
/// sites never drop before the host opens `/dev/ttyACM*`).
static NRF_BOOT_DIAG: Mutex<CriticalSectionRawMutex, RefCell<heapless::String<640>>> =
    Mutex::new(RefCell::new(heapless::String::new()));

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn log_nrf_boot_diag(
    resetreas: u32,
    nvic_iser0: u32,
    nvic_iser1: u32,
    pwrclk_ien: u32,
    usbd_enable: bool,
    cleaned_from_dirty: bool,
    prev_dirty_bits: u8,
    prev_hardfault: bool,
    prev_default_irq: bool,
    prev_panic: bool,
    usbreg: u32,
    wipe_ram: bool,
    wipe_gpreg: bool,
    wipe_boots: u32,
    prev_raw_snap: Option<DirtyBootSnapshot>,
    prev_fault_ram: Option<FaultRecord>,
) {
    let mut boot_diag = heapless::String::<640>::new();
    let _ = write!(
        boot_diag,
        "[KESTREL NRF_BOOT] resetreas=0x{:08x} iser0=0x{:08x} iser1=0x{:08x} pwrclk_ien=0x{:08x} usbd_en={} cleaned={} prev_dirty=0x{:x} prev_hf={} prev_dirq={} prev_panic={} usbreg=0x{:02x} wipe_ram={} wipe_gpreg={} wipe_boots={}",
        resetreas,
        nvic_iser0,
        nvic_iser1,
        pwrclk_ien,
        usbd_enable as u8,
        cleaned_from_dirty as u8,
        prev_dirty_bits,
        prev_hardfault as u8,
        prev_default_irq as u8,
        prev_panic as u8,
        usbreg,
        wipe_ram as u8,
        wipe_gpreg as u8,
        wipe_boots
    );
    match prev_fault_ram {
        Some(f) if f.kind == FAULT_KIND_HARDFAULT => {
            let _ = write!(boot_diag, " fault_ram=hf");
        }
        Some(f) if f.kind == FAULT_KIND_DEFAULT_IRQ => {
            let _ = write!(boot_diag, " fault_ram=dirq({})", f.irqn);
        }
        Some(f) if f.kind == FAULT_KIND_PANIC => {
            if let Some(file) = f.file_str() {
                let _ = write!(
                    boot_diag,
                    " fault_ram=panic loc={}:{}:{}",
                    file, f.line, f.col
                );
            } else if f.line != 0 {
                let _ = write!(boot_diag, " fault_ram=panic loc=?:{}:{}", f.line, f.col);
            } else {
                let _ = write!(boot_diag, " fault_ram=panic");
            }
        }
        _ => {}
    }
    if let Some(snap) = prev_raw_snap {
        let _ = write!(
            boot_diag,
            " prev_iser0=0x{:08x} prev_iser1=0x{:08x} prev_pwrclk_ien=0x{:08x} prev_pwr_ev=0x{:03x} prev_usbd_en={} prev_usbd_ien=0x{:08x} prev_rr=0x{:08x} prev_icsr=0x{:08x} prev_ispr0=0x{:08x} prev_ispr1=0x{:08x} prev_iabr0=0x{:08x} prev_iabr1=0x{:08x}",
            snap.iser0,
            snap.iser1,
            snap.pwrclk_ien,
            snap.pwr_events,
            snap.usbd_en,
            snap.usbd_inten,
            snap.resetreas,
            snap.icsr,
            snap.ispr0,
            snap.ispr1,
            snap.iabr0,
            snap.iabr1
        );
    } else if cleaned_from_dirty {
        let _ = write!(boot_diag, " prev_raw=lost");
    }
    let _ = write!(boot_diag, "\r\n");
    NRF_BOOT_DIAG.lock(|d| {
        let mut slot = d.borrow_mut();
        slot.clear();
        let _ = slot.push_str(boot_diag.as_str());
    });
}

/// Force nRF52840 USBD out of `LOWPOWER` back to `ForceNormal` using the Nordic Errata 171
/// sequence, polling for `USBWUALLOWED` / `RESUME` / `USBRESET` (bounded ~15 ms) before closing
/// the errata window (`KC-120`).
fn usbd_force_normal_wakeup() {
    let usbd = pac::USBD;
    if usbd.lowpower().read().lowpower() == pac::usbd::vals::Lowpower::LowPower {
        unsafe {
            if (0x4006_EC00 as *const u32).read_volatile() == 0 {
                (0x4006_EC00 as *mut u32).write_volatile(0x0000_9375);
            }
            (0x4006_EC14 as *mut u32).write_volatile(0x0000_00C0);
            (0x4006_EC00 as *mut u32).write_volatile(0x0000_9375);
        }
        usbd.lowpower()
            .write(|w| w.set_lowpower(pac::usbd::vals::Lowpower::ForceNormal));
        // Poll up to ~15 ms (1000 iterations * ~960 cycles/iter @ 64 MHz, matching the benched
        // PR #2 timing) for wake-up completion before closing the Errata 171 window.
        for _ in 0..1000u16 {
            let cause = usbd.eventcause().read().0;
            if (cause & ((1 << 10) | (1 << 9))) != 0 || usbd.events_usbreset().read() != 0 {
                break;
            }
            cortex_m::asm::delay(320);
        }
        unsafe {
            if (0x4006_EC00 as *const u32).read_volatile() == 0 {
                (0x4006_EC00 as *mut u32).write_volatile(0x0000_9375);
            }
            (0x4006_EC14 as *mut u32).write_volatile(0x0000_0000);
            (0x4006_EC00 as *mut u32).write_volatile(0x0000_9375);
        }
    }
}

struct KestrelUsbHandler {
    dtr_tracker: DtrEdgeTracker,
}

impl KestrelUsbHandler {
    const fn new() -> Self {
        Self {
            dtr_tracker: DtrEdgeTracker::new(),
        }
    }
}

impl embassy_usb::Handler for KestrelUsbHandler {
    fn reset(&mut self) {
        USB_CONFIGURED.store(false, Ordering::Release);
        self.dtr_tracker.on_usb_reset();
        usbd_force_normal_wakeup();
    }

    fn configured(&mut self, configured: bool) {
        USB_CONFIGURED.store(configured, Ordering::Release);
        if !configured {
            self.dtr_tracker.on_usb_reset();
        }
    }

    fn control_out(
        &mut self,
        req: embassy_usb::control::Request,
        _data: &[u8],
    ) -> Option<embassy_usb::control::OutResponse> {
        // Registered before `CdcAcmClass` so every `SET_CONTROL_LINE_STATE` (0x22) is observed
        // synchronously at arrival (catching sub-millisecond `open() -> TIOCMBIC` pulses while
        // ignoring RTS-only toggles), then returns `None` so `CdcAcmClass` accepts it normally.
        if req.request_type == embassy_usb::control::RequestType::Class
            && req.recipient == embassy_usb::control::Recipient::Interface
            && req.request == CDC_REQ_SET_CONTROL_LINE_STATE
            && self.dtr_tracker.on_control_line_state(req.value)
        {
            USB_DTR_RISING_EDGES.fetch_add(1, Ordering::Release);
        }
        None
    }

    fn suspended(&mut self, suspended: bool) {
        // KC-120: Only force normal wakeup on host resume (`suspended == false`), never on
        // suspend entry so USB stays cleanly in low-power mode while the bus is idle/suspended.
        if !suspended {
            usbd_force_normal_wakeup();
        }
    }
}

use crate::ble_piconet::{BleFramePkt, BleLinkEvent, BLE_EVENT_QUEUE, BLE_RX_QUEUE, BLE_TX_QUEUE};

bind_interrupts!(struct Irqs {
    USBD => usb::InterruptHandler<peripherals::USBD>;
    EGU0_SWI0 => nrf_mpsl::LowPrioInterruptHandler;
    CLOCK_POWER => nrf_mpsl::ClockInterruptHandler, PowerIrqGuardHandler;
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

async fn flush_kenc_and_reset(
    cdc: &mut CdcAcmClass<'static, UsbDriver<'static, &'static SoftwareVbusDetect>>,
    dfu_magic: Option<u8>,
) -> ! {
    // KC-122: Wait up to 1500 ms for queued (`KENC_DIRTY_MASK`) and currently in-flight
    // (`KENC_FLUSH_BUSY`) MPSL timeslot KENC flash writes to finish before resetting (nominal
    // idle-radio need is ~660–870 ms for 2–3 slot flushes; behavior under heavy radio load is
    // unmeasured, and a new flush started during the final 120 ms banner delay is still possible).
    let mut flushed_clean = false;
    for _ in 0..75 {
        if KENC_DIRTY_MASK.load(Ordering::Acquire) == 0 && !KENC_FLUSH_BUSY.load(Ordering::Acquire)
        {
            flushed_clean = true;
            break;
        }
        Timer::after(Duration::from_millis(20)).await;
    }
    // Single short <= 64-byte packet with a bounded 50 ms timeout so a closed host USB-CDC port
    // (such as after 1200-baud touch) can never stall `SCB::sys_reset()`.
    let banner: &[u8] = match (dfu_magic.is_some(), flushed_clean) {
        (true, true) => b"\r\n[KESTREL DFU] entering nRF52840 bootloader...\r\n",
        (true, false) => b"\r\n[KESTREL DFU] flush timeout; entering bootloader...\r\n",
        (false, true) => b"\r\n[KESTREL REBOOT] resetting nRF52840...\r\n",
        (false, false) => b"\r\n[KESTREL REBOOT] flush timeout; resetting...\r\n",
    };
    let _ = embassy_futures::select::select(
        cdc.write_packet(banner),
        Timer::after(Duration::from_millis(50)),
    )
    .await;
    Timer::after(Duration::from_millis(120)).await;
    pac::POWER
        .gpregret()
        .write(|w| w.set_gpregret(dfu_magic.unwrap_or(0)));
    cortex_m::asm::dsb();
    cortex_m::peripheral::SCB::sys_reset();
}

/// Software reboot into Kestrel application firmware after a wipe (`W-1`/`W-4`/`W-6`, failed-erase
/// ruling). Always drains `USB_TX_RING` (bounded 300 ms so battery-powered boards without USB
/// never stall) and clears `GPREGRET = 0` so Nordic/Adafruit bootloaders NEVER trap in DFU.
///
/// - [`kestrel_bench_app::RebootReason::CleanFactory`]: re-verifies that physical flash wipe is
///   durably committed and `0xFF` read-back verified (`!KENC_FLUSH_FAULT && KENC_DIRTY_MASK == 0
///   && !KENC_FLUSH_BUSY && KENC_WIPE_VERIFIED`). Clears both `.uninit` [`WIPE_INCOMPLETE_RECORD`]
///   and `POWER.GPREGRET2`. If a late fault occurred, escalates to `FaultRecovery` so the radio
///   NEVER reboots back into stale flash keys/bonds/lock.
/// - [`kestrel_bench_app::RebootReason::FaultRecovery`]: waits up to `1500 ms` (`KC-122`) for any
///   in-flight KENC erase/write to finish, then latches BOTH `.uninit` [`WIPE_INCOMPLETE_RECORD`]
///   and non-`0xA8` `POWER.GPREGRET2` sentinel (`0x56`) so the next boot immediately enters the
///   on-device `WIPE INCOMPLETE` recovery screen with KENC unopened and BLE disabled.
async fn execute_reboot_nrf52840(reason: kestrel_bench_app::RebootReason) -> ! {
    use kestrel_bench_app::wipe_retention::WipeIncompleteRecord;

    for _ in 0..30 {
        let empty = USB_TX_RING.lock(|r| r.borrow().is_empty());
        if empty {
            break;
        }
        Timer::after(Duration::from_millis(10)).await;
    }
    let clean_durable = reason == kestrel_bench_app::RebootReason::CleanFactory
        && (!KENC_MPSL_MODE.load(Ordering::Acquire)
            || (!KENC_FLUSH_FAULT.load(Ordering::Acquire)
                && KENC_DIRTY_MASK.load(Ordering::Acquire) == 0
                && !KENC_FLUSH_BUSY.load(Ordering::Acquire)
                && KENC_WIPE_VERIFIED.load(Ordering::Acquire)));
    if clean_durable {
        unsafe {
            core::ptr::write_volatile(
                core::ptr::addr_of_mut!(WIPE_INCOMPLETE_RECORD).cast::<WipeIncompleteRecord>(),
                WipeIncompleteRecord::cleared(),
            );
        }
        pac::POWER
            .gpregret2()
            .write_value(pac::power::regs::Gpregret2(0));
    } else {
        if reason == kestrel_bench_app::RebootReason::CleanFactory {
            console_log(
                "[KESTREL ERR] late KENC durability fault — escalating reboot to WIPE INCOMPLETE\r\n",
            );
        }
        // KC-122: Bounded <= 1500 ms wait for any in-flight MPSL KENC flash erase/write to finish
        // before resetting into WIPE INCOMPLETE so an already-started DEK/slot erase can complete.
        if KENC_MPSL_MODE.load(Ordering::Acquire) {
            for _ in 0..75 {
                if KENC_FLUSH_FAULT.load(Ordering::Acquire)
                    || (KENC_DIRTY_MASK.load(Ordering::Acquire) == 0
                        && !KENC_FLUSH_BUSY.load(Ordering::Acquire))
                {
                    break;
                }
                Timer::after(Duration::from_millis(20)).await;
            }
        }
        unsafe {
            let ptr =
                core::ptr::addr_of_mut!(WIPE_INCOMPLETE_RECORD).cast::<WipeIncompleteRecord>();
            let cur = core::ptr::read_volatile(ptr);
            let next = if cur.is_valid() {
                cur
            } else {
                WipeIncompleteRecord::armed(1)
            };
            core::ptr::write_volatile(ptr, next);
        }
        pac::POWER
            .gpregret2()
            .write_value(pac::power::regs::Gpregret2(u32::from(
                GPREGRET2_WIPE_INCOMPLETE_SENTINEL,
            )));
    }
    Timer::after(Duration::from_millis(50)).await;
    pac::POWER.gpregret().write(|w| w.set_gpregret(0));
    cortex_m::asm::dsb();
    cortex_m::peripheral::SCB::sys_reset();
}

// ---------------- Lock-free-style Byte Ring Buffers for USB-CDC SerialConsole ----------------

use kestrel_bench_app::{ByteRing, NRF_USB_TX_RING_CAP};

static USB_TX_RING: Mutex<CriticalSectionRawMutex, RefCell<ByteRing<NRF_USB_TX_RING_CAP>>> =
    Mutex::new(RefCell::new(ByteRing::new()));

const STACK_PAINT_WORD: u32 = 0xA5A5_A5A5;

/// Paint unused main-stack RAM (`_stack_end .. sp - 512`) with `0xA5A5A5A5` at early boot so
/// `read_stack_hwm()` can measure true stack high-water mark (`M1`).
#[inline(never)]
fn paint_main_stack() {
    extern "C" {
        static mut _stack_end: u32;
    }
    let anchor: u32 = 0;
    let sp = (&anchor as *const u32) as usize;
    let low = (core::ptr::addr_of!(_stack_end) as usize + 3) & !3;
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

/// Return `(stack_avail_bytes, stack_used_hwm_bytes)` from the painted main-stack region (`M1`).
#[inline(never)]
fn read_stack_hwm() -> (usize, usize) {
    extern "C" {
        static _stack_end: u32;
        static _stack_start: u32;
    }
    let low = (core::ptr::addr_of!(_stack_end) as usize + 3) & !3;
    let high = (core::ptr::addr_of!(_stack_start) as usize) & !3;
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
        let mut msg = heapless::String::<80>::new();
        let _ = write!(
            msg,
            "[KESTREL STACK_HWM] avail={} used={} pct={}\r\n",
            avail, used, pct
        );
        console_log(msg.as_str());
        Timer::after(Duration::from_secs(60)).await;
    }
}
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
const DIRTY_SLOT_A: u8 = FLUSH_DIRTY_A; // pages 0..2 (8 KiB)
const DIRTY_SLOT_B: u8 = FLUSH_DIRTY_B; // pages 2..4 (8 KiB)
const DIRTY_SLOT_DEK: u8 = 1 << 2; // page 4 (4 KiB)

fn slot_bit_for_page(page: usize) -> u8 {
    match page {
        0 | 1 => DIRTY_SLOT_A,
        2 | 3 => DIRTY_SLOT_B,
        _ => DIRTY_SLOT_DEK,
    }
}

/// Compact RAM mirror of KENC NVMC storage (`16,640 B`: Slot A 8 KiB + Slot B 8 KiB + DEK
/// head 256 B; DEK tail `256..4096` is guaranteed `0xFF`, reclaiming `3,840 B` of dead `.bss`).
/// Zero-initialized in `.bss` and populated from physical flash by `enable_mpsl_runtime_flash()`
/// before `KENC_MPSL_MODE` is ever enabled.
static KENC_MIRROR: Mutex<CriticalSectionRawMutex, RefCell<[u8; KENC_COMPACT_MIRROR_BYTES]>> =
    Mutex::new(RefCell::new([0u8; KENC_COMPACT_MIRROR_BYTES]));
static KENC_DIRTY_MASK: AtomicU8 = AtomicU8::new(0);
static KENC_FLUSH_BUSY: AtomicBool = AtomicBool::new(false);
static KENC_MPSL_MODE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static KENC_FLUSH_FAULT: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
/// True strictly after `kenc_flash_flush_task` has flushed an all-`0xFF` wipe to physical flash
/// AND verified all 5 KENC pages (Slot A, Slot B, DEK) read back `0xFF` (`W-6`).
static KENC_WIPE_VERIFIED: AtomicBool = AtomicBool::new(false);

fn nvmc_wait_ready() {
    let nvmc = embassy_nrf::pac::NVMC;
    while !nvmc.ready().read().ready() {}
}

fn nvmc_sync_erase_page(addr: u32) -> Result<(), StorageError> {
    if addr < KENC_BASE_OFFSET
        || addr >= KENC_BASE_OFFSET + KENC_TOTAL_BYTES as u32
        || !(addr as usize).is_multiple_of(SECTOR_SIZE)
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
    for (i, chunk) in data.as_chunks::<4>().0.iter().enumerate() {
        let word = u32::from_le_bytes(*chunk);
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
            compact_mirror_read(&mirror, rel, buf)
        })
    }

    fn erase_sector(&mut self, offset: u32) -> Result<(), StorageError> {
        let (page, rel) = Self::page_idx(offset).ok_or(StorageError::Io)?;
        if !rel.is_multiple_of(SECTOR_SIZE) {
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
            compact_mirror_erase_page(&mut mirror, page)?;
            if KENC_MPSL_MODE.load(Ordering::Acquire) {
                KENC_WIPE_VERIFIED.store(false, Ordering::Release);
                KENC_DIRTY_MASK.fetch_or(slot_bit_for_page(page), Ordering::Release);
            }
            Ok(())
        })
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
            compact_mirror_write(&mut mirror, rel, data)?;
            if KENC_MPSL_MODE.load(Ordering::Acquire) {
                KENC_WIPE_VERIFIED.store(false, Ordering::Release);
                let end_page = (end.saturating_sub(1)) / SECTOR_SIZE;
                let mut mask = 0u8;
                for p in page..=end_page {
                    mask |= slot_bit_for_page(p);
                }
                KENC_DIRTY_MASK.fetch_or(mask, Ordering::Release);
            }
            Ok(())
        })
    }

    fn wipe_flush_state(&self) -> kestrel_bench_app::storage::WipeFlushState {
        use kestrel_bench_app::storage::WipeFlushState;
        if !KENC_MPSL_MODE.load(Ordering::Acquire) {
            return WipeFlushState::Complete;
        }
        if KENC_FLUSH_FAULT.load(Ordering::Acquire) {
            return WipeFlushState::Failed;
        }
        if KENC_DIRTY_MASK.load(Ordering::Acquire) == 0
            && !KENC_FLUSH_BUSY.load(Ordering::Acquire)
            && KENC_WIPE_VERIFIED.load(Ordering::Acquire)
        {
            WipeFlushState::Complete
        } else {
            WipeFlushState::Pending
        }
    }

    fn write_durability_state(&self) -> kestrel_bench_app::storage::WriteDurabilityState {
        use kestrel_bench_app::storage::mpsl_write_durability_state;
        let fault0 = KENC_FLUSH_FAULT.load(Ordering::Acquire);
        let mpsl = KENC_MPSL_MODE.load(Ordering::Acquire);
        let dirty = KENC_DIRTY_MASK.load(Ordering::Acquire);
        let busy = KENC_FLUSH_BUSY.load(Ordering::Acquire);
        // Re-read `KENC_FLUSH_FAULT` after observing `busy == false` (Release/Acquire pair with
        // `kenc_flash_flush_task` setting fault before clearing busy) so a concurrent fault can
        // never be misclassified as `Clean`.
        let fault1 = KENC_FLUSH_FAULT.load(Ordering::Acquire);
        mpsl_write_durability_state(mpsl, dirty, busy, fault0 || fault1)
    }
}

fn enable_mpsl_runtime_flash(spawner: Spawner, mut flash: MpslFlash<'static>) {
    let mut initial_flash_gens = [None, None];
    KENC_MIRROR.lock(|m| {
        let mut mirror = m.borrow_mut();
        mirror.fill(0xFF);
        let slots_ok = mirror
            .get_mut(..2 * MAX_SLOT_SIZE)
            .is_some_and(|dst| flash.read(KENC_BASE_OFFSET, dst).is_ok());
        let dek_ok = mirror
            .get_mut(2 * MAX_SLOT_SIZE..2 * MAX_SLOT_SIZE + KENC_DEK_MIRROR_BYTES)
            .is_some_and(|dst| {
                flash
                    .read(KENC_BASE_OFFSET + (2 * MAX_SLOT_SIZE) as u32, dst)
                    .is_ok()
            });
        if !slots_ok || !dek_ok {
            KENC_FLUSH_FAULT.store(true, Ordering::Release);
        } else {
            // Mirror == physical flash here; record the generations verified on physical flash
            // for `KC-113` flash-oldest-first slot flush ordering.
            initial_flash_gens = [
                mirror.get(0..16).and_then(slot_header_generation),
                mirror
                    .get(MAX_SLOT_SIZE..MAX_SLOT_SIZE + 16)
                    .and_then(slot_header_generation),
            ];
        }
    });
    KENC_MPSL_MODE.store(true, Ordering::Release);
    #[allow(clippy::expect_used)]
    // Boot-time executor task spawn: fail-fast if task pool exhausted.
    let flush_tok =
        kenc_flash_flush_task(flash, initial_flash_gens).expect("spawn kenc_flash_flush_task");
    spawner.spawn(flush_tok);
}

async fn flush_page_with_verify(
    flash: &mut MpslFlash<'static>,
    addr: u32,
    expected: &[u8; SECTOR_SIZE],
) -> bool {
    let all_ff = expected.iter().all(|&b| b == 0xFF);
    for _ in 0..3u8 {
        let erased = flash.erase(addr, addr + SECTOR_SIZE as u32).await.is_ok();
        let written = erased && (all_ff || flash.write(addr, expected).await.is_ok());
        // Synchronous 256 B stack-chunked read-back strictly between `.await` points so no
        // static 4 KiB `.bss` verify buffer is needed and no chunk buffer sits in the future.
        let ok = written && verify_page_chunked(addr, expected, |off, buf| flash.read(off, buf));
        if ok {
            return true;
        }
        Timer::after(Duration::from_millis(20)).await;
    }
    false
}

#[embassy_executor::task]
async fn kenc_flash_flush_task(mut flash: MpslFlash<'static>, mut flash_gens: [Option<u64>; 2]) {
    // KC-63 / KC-113: Snapshot and flush at most ONE logical slot per pass from `KENC_MIRROR`,
    // choosing the slot with the lower generation last verified *on physical flash* so the
    // physical slot holding the highest durable generation remains untouched throughout every
    // erase/program cycle.
    static STAGE_SLOT: StaticCell<[u8; MAX_SLOT_SIZE]> = StaticCell::new();
    let stage = STAGE_SLOT.init([0xFFu8; MAX_SLOT_SIZE]);

    enum FlushWork {
        None,
        Dek,
        Slot(usize, Option<u64>),
    }

    loop {
        if KENC_FLUSH_FAULT.load(Ordering::Acquire) {
            KENC_FLUSH_BUSY.store(false, Ordering::Release);
            Timer::after(Duration::from_millis(80)).await;
            continue;
        }
        if KENC_DIRTY_MASK.load(Ordering::Acquire) != 0 {
            // Set `KENC_FLUSH_BUSY` BEFORE clearing any dirty bits so `flush_kenc_and_reset`
            // never observes a zero-window while a flash erase/write is in flight (`KC-122`).
            KENC_FLUSH_BUSY.store(true, Ordering::Release);
            loop {
                if KENC_FLUSH_FAULT.load(Ordering::Acquire) {
                    break;
                }
                let work = KENC_MIRROR.lock(|m| {
                    let mask = KENC_DIRTY_MASK.load(Ordering::Acquire);
                    if mask == 0 {
                        return FlushWork::None;
                    }
                    let mirror = m.borrow();
                    if (mask & DIRTY_SLOT_DEK) != 0 {
                        if let Some(dst) = stage
                            .get_mut(..SECTOR_SIZE)
                            .and_then(|s| <&mut [u8; SECTOR_SIZE]>::try_from(s).ok())
                        {
                            compact_mirror_stage_dek(&mirror, dst);
                            KENC_DIRTY_MASK.fetch_and(!DIRTY_SLOT_DEK, Ordering::AcqRel);
                            return FlushWork::Dek;
                        }
                        return FlushWork::None;
                    }
                    if let Some(slot_idx) = next_slot_to_flush(mask, flash_gens) {
                        let bit = if slot_idx == 0 {
                            DIRTY_SLOT_A
                        } else {
                            DIRTY_SLOT_B
                        };
                        let slot_off = slot_idx * MAX_SLOT_SIZE;
                        let staged_gen = mirror
                            .get(slot_off..slot_off + 16)
                            .and_then(slot_header_generation);
                        if let Some(src) = mirror.get(slot_off..slot_off + MAX_SLOT_SIZE) {
                            stage.copy_from_slice(src);
                            KENC_DIRTY_MASK.fetch_and(!bit, Ordering::AcqRel);
                            FlushWork::Slot(slot_idx, staged_gen)
                        } else {
                            FlushWork::None
                        }
                    } else {
                        FlushWork::None
                    }
                });
                match work {
                    FlushWork::None => break,
                    FlushWork::Dek => {
                        let off = 4 * SECTOR_SIZE;
                        let Some(page_buf): Option<&[u8; SECTOR_SIZE]> =
                            stage.get(..SECTOR_SIZE).and_then(|s| s.try_into().ok())
                        else {
                            KENC_FLUSH_FAULT.store(true, Ordering::Release);
                            break;
                        };
                        let addr = KENC_BASE_OFFSET + off as u32;
                        if !flush_page_with_verify(&mut flash, addr, page_buf).await {
                            KENC_FLUSH_FAULT.store(true, Ordering::Release);
                            console_log(
                                "[KESTREL ERR] KENC DEK flush fault latched — halting further writes\r\n",
                            );
                            break;
                        }
                    }
                    FlushWork::Slot(slot_idx, staged_gen) => {
                        let slot_off = slot_idx * MAX_SLOT_SIZE;
                        let (Some(p0), Some(p1)): (
                            Option<&[u8; SECTOR_SIZE]>,
                            Option<&[u8; SECTOR_SIZE]>,
                        ) = (
                            stage.get(..SECTOR_SIZE).and_then(|s| s.try_into().ok()),
                            stage
                                .get(SECTOR_SIZE..MAX_SLOT_SIZE)
                                .and_then(|s| s.try_into().ok()),
                        ) else {
                            KENC_FLUSH_FAULT.store(true, Ordering::Release);
                            break;
                        };
                        let addr0 = KENC_BASE_OFFSET + slot_off as u32;
                        let addr1 = addr0 + SECTOR_SIZE as u32;
                        let ok0 = flush_page_with_verify(&mut flash, addr0, p0).await;
                        let ok1 = ok0 && flush_page_with_verify(&mut flash, addr1, p1).await;
                        if ok1 {
                            if let Some(fg) = flash_gens.get_mut(slot_idx) {
                                *fg = staged_gen;
                            }
                        } else {
                            // KC-11: Latch flush fault and STOP immediately so the other physical
                            // slot on flash is never erased during a systemic NVMC/timeslot fault.
                            if let Some(fg) = flash_gens.get_mut(slot_idx) {
                                *fg = None;
                            }
                            KENC_FLUSH_FAULT.store(true, Ordering::Release);
                            console_log(
                                "[KESTREL ERR] KENC slot flush fault latched — halting further writes\r\n",
                            );
                            break;
                        }
                    }
                }
            }
            // W-6: When every dirty page has been flushed cleanly and the mirror represents a full
            // factory wipe (all 5 pages 0xFF), explicitly read back all 5 physical flash pages
            // (Slot A, Slot B, DEK) and verify every byte is 0xFF BEFORE marking `KENC_WIPE_VERIFIED`.
            if !KENC_FLUSH_FAULT.load(Ordering::Acquire) {
                let wipe_mirror_clean = KENC_MIRROR.lock(|m| {
                    KENC_DIRTY_MASK.load(Ordering::Acquire) == 0
                        && m.borrow().iter().all(|&b| b == 0xFF)
                });
                if wipe_mirror_clean {
                    let mut all_pages_ff = true;
                    for p in 0..KENC_PAGES {
                        let addr = KENC_BASE_OFFSET + (p * SECTOR_SIZE) as u32;
                        if !verify_erased_chunked(addr, SECTOR_SIZE, |off, buf| {
                            flash.read(off, buf)
                        }) {
                            all_pages_ff = false;
                            break;
                        }
                    }
                    if all_pages_ff && KENC_DIRTY_MASK.load(Ordering::Acquire) == 0 {
                        KENC_WIPE_VERIFIED.store(true, Ordering::Release);
                    } else if !all_pages_ff {
                        KENC_FLUSH_FAULT.store(true, Ordering::Release);
                        console_log(
                            "[KESTREL ERR] KENC wipe 0xFF read-back verify failed — halting\r\n",
                        );
                    }
                }
            }
            KENC_FLUSH_BUSY.store(false, Ordering::Release);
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
            if let (Some(dst), Some(src)) = (dest.get_mut(off..off + take), block.get(..take)) {
                dst.copy_from_slice(src);
            } else {
                return Err(RngError);
            }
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

/// Flicker-free active-low hardware PWM driver (`PWM0`, 16 MHz / 8 / 255 = 7.84 kHz) for modal
/// RGB/LED breathing (`H3`).
///
/// Caches the last written duty tuple so `SimplePwm::set_all_duties()` (one 128 us EasyDMA reload)
/// is only invoked when target LED brightness actually changes, and disables `PWM0` (`ENABLE = 0`)
/// whenever all channels are dark (`0, 0, 0`) so idle devices release the 16 MHz HFCLK request
/// while GPIO output latches remain at `Level::High` (active-low OFF).
struct ActiveLowPwmLeds<'d> {
    pwm: SimplePwm<'d>,
    last: Option<[u8; 3]>,
}

impl<'d> ActiveLowPwmLeds<'d> {
    fn config() -> SimpleConfig {
        let mut cfg = SimpleConfig::default();
        cfg.counter_mode = CounterMode::Up;
        cfg.prescaler = Prescaler::Div8; // 16 MHz / 8 = 2 MHz -> 2 MHz / 255 = 7,843 Hz
        cfg.max_duty = 255;
        cfg.ch0_idle_level = Level::High; // Active-low LEDs: High = OFF
        cfg.ch1_idle_level = Level::High;
        cfg.ch2_idle_level = Level::High;
        cfg.ch3_idle_level = Level::High;
        cfg
    }

    #[cfg(feature = "dongle")]
    fn new_3ch<T: PwmInstance>(
        pwm: Peri<'d, T>,
        ch0: Peri<'d, impl GpioPin>,
        ch1: Peri<'d, impl GpioPin>,
        ch2: Peri<'d, impl GpioPin>,
    ) -> Self {
        let cfg = Self::config();
        let pwm = SimplePwm::new_3ch(pwm, ch0, ch1, ch2, &cfg);
        // `SimplePwm::new_3ch` sets connected pins to `Level::High` (OFF) and enables `PWM0`;
        // disable immediately until a non-zero duty is requested so idle current stays low.
        pwm.disable();
        Self {
            pwm,
            last: Some([0, 0, 0]),
        }
    }

    #[cfg(not(feature = "dongle"))]
    fn new_2ch<T: PwmInstance>(
        pwm: Peri<'d, T>,
        ch0: Peri<'d, impl GpioPin>,
        ch1: Peri<'d, impl GpioPin>,
    ) -> Self {
        let cfg = Self::config();
        let pwm = SimplePwm::new_2ch(pwm, ch0, ch1, &cfg);
        // `SimplePwm::new_2ch` sets connected pins to `Level::High` (OFF) and enables `PWM0`;
        // disable immediately until a non-zero duty is requested so idle current stays low.
        pwm.disable();
        Self {
            pwm,
            last: Some([0, 0, 0]),
        }
    }

    fn set_rgb(&mut self, c0: u8, c1: u8, c2: u8) {
        let target = [c0, c1, c2];
        if self.last == Some(target) {
            return;
        }
        if target == [0, 0, 0] {
            // Zero duties while `PWM0` is still enabled so `events_seqend(0)` completes and pins
            // settle at `Level::High` (OFF), then disable `PWM0` to release the 16 MHz clock.
            if self.pwm.is_enabled() {
                self.pwm.set_all_duties([DutyCycle::normal(0); 4]);
                self.pwm.disable();
            }
            self.last = Some(target);
            return;
        }
        // Enable `PWM0` before `set_all_duties()` so EasyDMA runs and `events_seqend(0)` fires.
        if !self.pwm.is_enabled() {
            self.pwm.enable();
        }
        // `DutyCycle::normal(val)` drives LOW for `0..val` and HIGH for `val..255`: exact
        // active-low brightness (`0` = 100% HIGH = OFF, `255` = 100% LOW = ON).
        self.pwm.set_all_duties([
            DutyCycle::normal(u16::from(c0)),
            DutyCycle::normal(u16::from(c1)),
            DutyCycle::normal(u16::from(c2)),
            DutyCycle::normal(0),
        ]);
        self.last = Some(target);
    }

    #[cfg(not(feature = "dongle"))]
    fn set_pair(&mut self, c0: u8, c1: u8) {
        self.set_rgb(c0, c1, 0);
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
    vbus: &'static SoftwareVbusDetect,
) {
    // Pull-up recovery watchdog: armed on VBUS presence (including after a battery boot and later
    // cable plug-in). If VBUS stays continuously present for 6 s without reaching Configured, run
    // embassy-usb's `PowerRemoved` (explicit D+ pull-up drop + 250 ms SE0) -> `PowerDetected`
    // cycle up to 3 times per plug-in; re-arms after 3 consecutive VBUS-absent seconds (debounced
    // so a transient 1 s VBUS sag never forces re-enumeration on a live host link).
    let mut attempts: u8 = 0;
    let mut vbus_absent_secs: u8 = 0;
    loop {
        let watchdog = async {
            loop {
                if !pac::POWER.usbregstatus().read().vbusdetect() {
                    vbus_absent_secs = vbus_absent_secs.saturating_add(1);
                    if vbus_absent_secs >= 3 {
                        USB_CONFIGURED.store(false, Ordering::Release);
                        attempts = 0;
                    }
                    Timer::after(Duration::from_secs(1)).await;
                    continue;
                }
                vbus_absent_secs = 0;
                if USB_CONFIGURED.load(Ordering::Acquire) || attempts >= 3 {
                    Timer::after(Duration::from_secs(1)).await;
                    continue;
                }
                // Require 6 consecutive seconds of continuous VBUS without Configured before
                // cycling the pull-up so normal host enumeration has ample headroom to finish.
                let mut unconf_secs: u8 = 0;
                while unconf_secs < 6 {
                    Timer::after(Duration::from_secs(1)).await;
                    if !pac::POWER.usbregstatus().read().vbusdetect() {
                        vbus_absent_secs = vbus_absent_secs.saturating_add(1);
                        if vbus_absent_secs >= 3 {
                            USB_CONFIGURED.store(false, Ordering::Release);
                            attempts = 0;
                        }
                        unconf_secs = 0;
                        break;
                    }
                    vbus_absent_secs = 0;
                    if USB_CONFIGURED.load(Ordering::Acquire) {
                        unconf_secs = 0;
                        break;
                    }
                    unconf_secs += 1;
                }
                if unconf_secs >= 6 {
                    attempts += 1;
                    break;
                }
            }
        };
        match embassy_futures::select::select(usb.run(), watchdog).await {
            embassy_futures::select::Either::First(_) => unreachable!(),
            embassy_futures::select::Either::Second(()) => {
                USB_RECOVER_COUNT.fetch_add(1, Ordering::AcqRel);
                let mut msg = heapless::String::<64>::new();
                let _ = write!(msg, "[KESTREL USB_RECOVER] attempt={}\r\n", attempts);
                console_log(msg.as_str());
                // Drop D+ pull-up explicitly BEFORE `usb.disable()` and the 250 ms SE0 disconnect
                // window so the host is guaranteed to see a clean detach before re-attach.
                pac::USBD.usbpullup().write(|w| w.set_connect(false));
                usb.disable().await;
                vbus.detected(false);
                let _ = embassy_futures::select::select(
                    usb.run(),
                    Timer::after(Duration::from_millis(250)),
                )
                .await;
                usb.disable().await;
                usbd_force_normal_wakeup();
                vbus.detected(true);
                vbus.ready();
            }
        }
    }
}

#[embassy_executor::task]
async fn usb_cdc_io_task(
    mut cdc: CdcAcmClass<'static, UsbDriver<'static, &'static SoftwareVbusDetect>>,
) {
    let mut rx_buf = [0u8; 64];
    let mut tx_buf = [0u8; 64];
    let mut cmd_line = [0u8; 24];
    let mut tx_gate = DtrBootDiagGate::new();
    loop {
        cdc.wait_connection().await;
        tx_gate.on_usb_disconnect();
        let mut cmd_len: usize = 0;
        loop {
            // Security (KST-10): silent 1200-baud auto-DFU is enabled only with `dev-1200-dfu`
            // (included in `bench-dev`). Interactive `dfu` / `dfu_serial` CLI commands over
            // USB-CDC work on all builds after flushing pending KENC flash writes.
            #[cfg(feature = "dev-1200-dfu")]
            if cdc.line_coding().data_rate() == 1200 {
                flush_kenc_and_reset(&mut cdc, Some(DFU_MAGIC_DEFAULT)).await;
            }

            // Hold initial boot TX until the first caught DTR rising edge (or any RX byte),
            // re-emitting `NRF_BOOT_DIAG` intact on every caught `false -> true` DTR edge and
            // never withholding `USB_TX_RING` after release (including when `kestrel-cli` clears
            // DTR/RTS via `TIOCMBIC` immediately after `open()`).
            let edges = USB_DTR_RISING_EDGES.load(Ordering::Acquire);
            let (tx_n, more_pending) = NRF_BOOT_DIAG.lock(|d| {
                let diag = d.borrow();
                USB_TX_RING.lock(|r| {
                    let mut ring = r.borrow_mut();
                    tx_gate.next_tx_chunk(edges, diag.as_bytes(), &mut ring, &mut tx_buf)
                })
            });
            if tx_n > 0 {
                if let Some(chunk) = tx_buf.get(..tx_n) {
                    if cdc.write_packet(chunk).await.is_err() {
                        tx_gate.on_usb_disconnect();
                        break;
                    }
                }
                if tx_n == tx_buf.len() && !more_pending {
                    let _ = cdc.write_packet(&[]).await;
                }
            }

            match embassy_futures::select::select(
                cdc.read_packet(&mut rx_buf),
                Timer::after(Duration::from_millis(if more_pending { 1 } else { 8 })),
            )
            .await
            {
                embassy_futures::select::Either::First(Ok(n)) => {
                    if n > 0 {
                        tx_gate.on_rx_activity();
                    }
                    let rx_slice = rx_buf.get(..n).unwrap_or(&[]);
                    let mut trigger_reset: Option<Option<u8>> = None;
                    let mut print_nrf_boot = false;
                    for &b in rx_slice {
                        if b == b'\r' || b == b'\n' {
                            let line = cmd_line.get(..cmd_len).unwrap_or(&[]);
                            if line == b"dfu" || line == b"dfu_uf2" || line == b"bootloader" {
                                trigger_reset = Some(Some(DFU_MAGIC_DEFAULT));
                            } else if line == b"dfu_serial" {
                                trigger_reset = Some(Some(DFU_MAGIC_SERIAL_ONLY));
                            } else if cfg!(feature = "dev-1200-dfu") && line == b"reboot" {
                                trigger_reset = Some(None);
                            } else if cfg!(feature = "dev-1200-dfu") && line == b"nrf_boot" {
                                print_nrf_boot = true;
                            }
                            cmd_len = 0;
                        } else if let Some(slot) = cmd_line.get_mut(cmd_len) {
                            *slot = b;
                            cmd_len += 1;
                        }
                    }
                    if let Some(magic_opt) = trigger_reset {
                        flush_kenc_and_reset(&mut cdc, magic_opt).await;
                    }
                    #[cfg(feature = "dev-1200-dfu")]
                    if print_nrf_boot {
                        NRF_BOOT_DIAG.lock(|d| {
                            console_log(d.borrow().as_str());
                        });
                        let mut rmsg = heapless::String::<80>::new();
                        let _ = write!(
                            rmsg,
                            "[KESTREL NRF_USB] recover_count={} pwr_guard_hits={}\r\n",
                            USB_RECOVER_COUNT.load(Ordering::Acquire),
                            POWER_GUARD_HITS.load(Ordering::Relaxed)
                        );
                        console_log(rmsg.as_str());
                    }
                    #[cfg(not(feature = "dev-1200-dfu"))]
                    let _ = print_nrf_boot;
                    // Always forward every received byte to `USB_RX_RING` so partial/typed/split
                    // packets around `nrf_boot` are never dropped (`BenchApp` ignores `nrf_boot`
                    // silently in `debug-plaintext-cli`).
                    USB_RX_RING.lock(|r| {
                        let mut ring = r.borrow_mut();
                        for &b in rx_slice {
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

    // Sized from Nordic SoftDevice Controller's measured `builder.required_memory()` boot logs
    // (`[KESTREL BLE_SDC] ok mem_req=14568` for 4-slot peripheral `buffer_cfg(251, 251, 4, 4)`;
    // `mem_req=5960` for central), keeping >1.8 KiB headroom while reclaiming 8 KiB of dead `.bss`.
    // `builder.build(...)` checks exact `required_memory()` at boot and fails closed with
    // `[KESTREL BLE_SDC] err=build_failed` if the controller ever needs more.
    #[cfg(feature = "ble-peripheral")]
    const SDC_MEASURED_MEM_REQ: usize = 14_568;
    #[cfg(feature = "ble-peripheral")]
    const SDC_MEM_SIZE: usize = 16_384;
    #[cfg(not(feature = "ble-peripheral"))]
    const SDC_MEASURED_MEM_REQ: usize = 5_960;
    #[cfg(not(feature = "ble-peripheral"))]
    const SDC_MEM_SIZE: usize = 8_192;

    const _: () = assert!(SDC_MEM_SIZE >= SDC_MEASURED_MEM_REQ + 1_024);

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

#[embassy_executor::task]
async fn ble_piconet_task(sdc: SoftdeviceController<'static>, local_info: PiconetInfoRecord) {
    ble_piconet::run_ble_piconet(sdc, local_info, console_log).await;
}

fn spawn_ble_opt(
    spawner: Spawner,
    sdc: Option<SoftdeviceController<'static>>,
    local_info: PiconetInfoRecord,
) {
    if let Some(ctrl) = sdc {
        #[allow(clippy::expect_used)] // Boot-time BLE task spawn: fail-fast if executor pool full.
        let tok = ble_piconet_task(ctrl, local_info).expect("spawn ble_piconet_task");
        spawner.spawn(tok);
    }
}

// ---------------- Main Entry ----------------

#[embassy_executor::main]
async fn main(spawner: Spawner) {
    // 0. Mask interrupts at main-task entry before inspecting bootloader hand-off state (note
    // cortex-m-rt startup RAM init precedes this point). If the bootloader jumped to the app
    // after DFU/UF2 without a chip reset (leaving NVIC IRQs, POWER/CLOCK interrupts, or USBD
    // active — `KC-112`), record exact raw register state (including SCB ICSR and NVIC ISPR/IABR)
    // in retained `.uninit` RAM and perform one clean `SCB::sys_reset()` guarded by
    // `POWER.GPREGRET2` bit 0 so it can never loop.
    cortex_m::interrupt::disable();
    let resetreas = pac::POWER.resetreas().read().0;
    let (nvic_iser0, nvic_iser1, scb_icsr, nvic_ispr0, nvic_ispr1, nvic_iabr0, nvic_iabr1) = unsafe {
        let nvic = &*NVIC::PTR;
        let scb = &*SCB::PTR;
        (
            nvic.iser[0].read(),
            nvic.iser[1].read(),
            scb.icsr.read(),
            nvic.ispr[0].read(),
            nvic.ispr[1].read(),
            nvic.iabr[0].read(),
            nvic.iabr[1].read(),
        )
    };
    let pwrclk_ien = pac::POWER.intenset().read().0;
    let pwr_events = read_power_events_mask();
    let usbd_enable = pac::USBD.enable().read().enable();
    let usbd_inten = pac::USBD.inten().read().0;
    let gpregret2_raw = pac::POWER.gpregret2().read().0 as u8;
    let wipe_ram_rec = unsafe {
        core::ptr::read_volatile(
            core::ptr::addr_of!(WIPE_INCOMPLETE_RECORD)
                .cast::<kestrel_bench_app::wipe_retention::WipeIncompleteRecord>(),
        )
    };
    let wipe_ram_valid = wipe_ram_rec.is_valid();
    let wipe_gpreg_valid =
        (gpregret2_raw & GPREGRET2_WIPE_INCOMPLETE_SENTINEL) == GPREGRET2_WIPE_INCOMPLETE_SENTINEL;
    let (boot_wipe_incomplete, next_wipe_rec, next_wipe_gpreg) =
        kestrel_bench_app::wipe_retention::eval_nrf_wipe_incomplete_boot(
            wipe_ram_rec,
            gpregret2_raw,
        );
    let wipe_boots = if boot_wipe_incomplete {
        wipe_ram_rec.boots
    } else {
        0
    };
    let cleaned_from_dirty = (gpregret2_raw & GPREGRET2_CLEAN_RESET_DONE) != 0;
    let prev_dirty_bits = if boot_wipe_incomplete {
        0
    } else {
        (gpregret2_raw & GPREGRET2_DIRTY_MASK) >> 1
    };
    let prev_hardfault = !boot_wipe_incomplete && (gpregret2_raw & GPREGRET2_HARDFAULT_FLAG) != 0;
    let prev_default_irq =
        !boot_wipe_incomplete && (gpregret2_raw & GPREGRET2_DEFAULT_IRQ_FLAG) != 0;
    let prev_panic = !boot_wipe_incomplete && (gpregret2_raw & GPREGRET2_PANIC_FLAG) != 0;
    let mut dirty_bits: u8 = 0;
    if nvic_iser0 != 0 {
        dirty_bits |= GPREGRET2_DIRTY_NVIC0;
    }
    if nvic_iser1 != 0 {
        dirty_bits |= GPREGRET2_DIRTY_NVIC1;
    }
    if pwrclk_ien != 0 {
        dirty_bits |= GPREGRET2_DIRTY_POWER;
    }
    if usbd_enable {
        dirty_bits |= GPREGRET2_DIRTY_USBD;
    }

    if dirty_bits != 0 && !cleaned_from_dirty {
        let snap = DirtyBootSnapshot::new(
            nvic_iser0,
            nvic_iser1,
            pwrclk_ien,
            pwr_events,
            u32::from(usbd_enable),
            usbd_inten,
            resetreas,
            scb_icsr,
            nvic_ispr0,
            nvic_ispr1,
            nvic_iabr0,
            nvic_iabr1,
        );
        unsafe {
            core::ptr::write_volatile(
                core::ptr::addr_of_mut!(DIRTY_BOOT_SNAPSHOT).cast::<DirtyBootSnapshot>(),
                snap,
            );
        }
        pac::POWER
            .gpregret2()
            .write_value(pac::power::regs::Gpregret2(u32::from(
                gpregret2_raw | GPREGRET2_CLEAN_RESET_DONE | dirty_bits,
            )));
        pac::POWER.gpregret().write(|w| w.set_gpregret(0));
        cortex_m::asm::dsb();
        cortex_m::peripheral::SCB::sys_reset();
    }

    // Read and immediately invalidate retained `.uninit` dirty-boot snapshot and fault record.
    let prev_raw_snap = unsafe {
        let ptr = core::ptr::addr_of_mut!(DIRTY_BOOT_SNAPSHOT).cast::<DirtyBootSnapshot>();
        let snap = core::ptr::read_volatile(ptr);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*ptr).magic), 0);
        if cleaned_from_dirty && snap.is_valid() {
            Some(snap)
        } else {
            None
        }
    };
    let prev_fault_ram = unsafe {
        let ptr = core::ptr::addr_of_mut!(FAULT_RECORD).cast::<FaultRecord>();
        let rec = core::ptr::read_volatile(ptr);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*ptr).magic), 0);
        if rec.is_valid() {
            Some(rec)
        } else {
            None
        }
    };

    // Clear sticky RESETREAS (W1C) and consumed GPREGRET2 flags, then mask POWER, USBD,
    // SysTick, and NVIC interrupt sources BEFORE clearing pending latches and re-enabling PRIMASK.
    if resetreas != 0 {
        pac::POWER
            .resetreas()
            .write_value(pac::power::regs::Resetreas(resetreas));
    }
    // Persist sticky re-arm on WIPE INCOMPLETE boots (cleared ONLY when 5 s recovery hold
    // completes `CleanFactory`), or explicitly zero both `.uninit` RAM and `GPREGRET2` on
    // normal boots.
    unsafe {
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!(WIPE_INCOMPLETE_RECORD)
                .cast::<kestrel_bench_app::wipe_retention::WipeIncompleteRecord>(),
            next_wipe_rec,
        );
    }
    if gpregret2_raw != next_wipe_gpreg {
        pac::POWER
            .gpregret2()
            .write_value(pac::power::regs::Gpregret2(u32::from(next_wipe_gpreg)));
    }
    pac::POWER.intenclr().write(|w| w.0 = 0xFFFF_FFFF);
    pac::POWER.events_pofwarn().write_value(0);
    pac::POWER.events_sleepenter().write_value(0);
    pac::POWER.events_sleepexit().write_value(0);
    pac::POWER.events_usbdetected().write_value(0);
    pac::POWER.events_usbremoved().write_value(0);
    pac::POWER.events_usbpwrrdy().write_value(0);
    pac::USBD.intenclr().write(|w| w.0 = 0xFFFF_FFFF);
    unsafe {
        let syst = &*SYST::PTR;
        syst.csr.write(0);
        let scb = &*SCB::PTR;
        // PENDSTCLR (bit 25) | PENDSVCLR (bit 27)
        scb.icsr.write((1 << 25) | (1 << 27));
        let nvic = &*NVIC::PTR;
        nvic.icer[0].write(0xFFFF_FFFF);
        nvic.icer[1].write(0xFFFF_FFFF);
        nvic.icpr[0].write(0xFFFF_FFFF);
        nvic.icpr[1].write(0xFFFF_FFFF);
        cortex_m::asm::dsb();
        cortex_m::asm::isb();
        cortex_m::interrupt::enable();
    }
    paint_main_stack();

    let mut cfg = embassy_nrf::config::Config::default();
    // MPSL owns Priority::P0 (RADIO/TIMER0/RTC0) and P4 (EGU0_SWI0/CLOCK_POWER);
    // move Embassy time-driver (RTC1) and GPIOTE to P2 so they never collide with MPSL.
    cfg.gpiote_interrupt_priority = embassy_nrf::interrupt::Priority::P2;
    cfg.time_interrupt_priority = embassy_nrf::interrupt::Priority::P2;
    cfg.lfclk_source = embassy_nrf::config::LfclkSource::InternalRC;
    cfg.debug = embassy_nrf::config::Debug::NotConfigured;
    let p = embassy_nrf::init(cfg);

    // Move CLOCK_POWER to P4 before `mpsl_init` enables IRQ 0, and move all bound application
    // peripheral IRQs off reset-default Priority::P0 (`KC-115`).
    embassy_nrf::interrupt::CLOCK_POWER.set_priority(embassy_nrf::interrupt::Priority::P4);
    embassy_nrf::interrupt::USBD.set_priority(embassy_nrf::interrupt::Priority::P3);
    embassy_nrf::interrupt::RNG.set_priority(embassy_nrf::interrupt::Priority::P3);
    embassy_nrf::interrupt::SPI2.set_priority(embassy_nrf::interrupt::Priority::P3);
    embassy_nrf::interrupt::SPIM3.set_priority(embassy_nrf::interrupt::Priority::P3);
    embassy_nrf::interrupt::UARTE0.set_priority(embassy_nrf::interrupt::Priority::P3);

    log_nrf_boot_diag(
        resetreas,
        nvic_iser0,
        nvic_iser1,
        pwrclk_ien,
        usbd_enable,
        cleaned_from_dirty,
        prev_dirty_bits,
        prev_hardfault,
        prev_default_irq,
        prev_panic,
        pac::POWER.usbregstatus().read().0,
        wipe_ram_valid,
        wipe_gpreg_valid,
        wipe_boots,
        prev_raw_snap,
        prev_fault_ram,
    );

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
    let mut storage = ResilientFlashStorage::new_unopened(
        MpslMirroredFlash,
        storage_rng,
        KENC_SLOT_A_OFFSET,
        KENC_SLOT_B_OFFSET,
        KENC_DEK_OFFSET,
    );
    if !boot_wipe_incomplete {
        storage.open_in_place();
    }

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
        #[allow(clippy::expect_used)] // Boot-time MPSL hardware init & task spawn: fail-fast.
        let mpsl = MPSL.init(
            MultiprotocolServiceLayer::with_timeslots(
                mpsl_p,
                Irqs,
                lfclk_cfg,
                MPSL_SESSIONS.init(SessionMem::new()),
            )
            .expect("MPSL init"),
        );
        #[allow(clippy::expect_used)] // Boot-time MPSL task spawn: fail-fast.
        let mpsl_tok = mpsl_task(mpsl).expect("spawn mpsl_task");
        spawner.spawn(mpsl_tok);
        if let Ok(tok) = diag_hwm_task() {
            spawner.spawn(tok);
        }

        // Keep the 64 MHz HFXO crystal running permanently via MPSL so nRF52840 USBD enumerates.
        // Bound `Hfclk::wait()` with a 500 ms timeout (`KC-117`) so a missing crystal logs rather
        // than hanging silently before USB starts.
        #[allow(clippy::expect_used)] // Boot-time HFXO clock request: required for USB/BLE.
        let _hfclk = mpsl.request_hfclk().await.expect("MPSL hfclk");
        match embassy_futures::select::select(
            Hfclk::wait(),
            Timer::after(Duration::from_millis(500)),
        )
        .await
        {
            embassy_futures::select::Either::First(Ok(())) => {}
            embassy_futures::select::Either::First(Err(err)) => {
                let mut hmsg = heapless::String::<96>::new();
                let _ = write!(
                    hmsg,
                    "[KESTREL WARN] MPSL Hfclk::wait failed: {:?}\r\n",
                    err
                );
                console_log(hmsg.as_str());
            }
            embassy_futures::select::Either::Second(()) => {
                console_log("[KESTREL WARN] MPSL Hfclk::wait timed out after 500ms\r\n");
            }
        }
        core::mem::forget(_hfclk);

        // Wait briefly for the USB 3.3 V regulator if VBUS is present, then cleanly reset USBD
        // registers before handing USBD to `embassy-nrf` so no stale pull-up/LOWPOWER/event state
        // can wedge enumeration.
        if pac::POWER.usbregstatus().read().vbusdetect() {
            for _ in 0..20u8 {
                if pac::POWER.usbregstatus().read().outputrdy() {
                    break;
                }
                Timer::after(Duration::from_millis(10)).await;
            }
        }
        pac::USBD.usbpullup().write(|w| w.set_connect(false));
        usbd_force_normal_wakeup();
        pac::USBD.enable().write(|w| w.set_enable(false));
        pac::USBD.intenclr().write(|w| w.0 = 0xFFFF_FFFF);
        pac::USBD.events_usbreset().write_value(0);
        pac::USBD.events_usbevent().write_value(0);
        pac::USBD.events_ep0setup().write_value(0);
        pac::USBD.events_ep0datadone().write_value(0);
        pac::USBD.events_epdata().write_value(0);
        pac::USBD.eventcause().write(|w| w.0 = 0x0000_0F01);
        Timer::after(Duration::from_millis(25)).await;

        // Bring up USB-CDC (drains boot banner already queued in `USB_TX_RING`).
        static VBUS: StaticCell<SoftwareVbusDetect> = StaticCell::new();
        static USB_HANDLER: StaticCell<KestrelUsbHandler> = StaticCell::new();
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

        // USB CDC-ACM emits a 67-75 B configuration descriptor and a 5 B BOS descriptor;
        // sizing to 128 B / 64 B preserves >1.7x / 12x margin while reclaiming 320 B of .bss RAM.
        static CONFIG_DESC: StaticCell<[u8; 128]> = StaticCell::new();
        static BOS_DESC: StaticCell<[u8; 64]> = StaticCell::new();
        static CONTROL_BUF: StaticCell<[u8; 64]> = StaticCell::new();
        static CDC_STATE: StaticCell<CdcState> = StaticCell::new();

        let mut builder = UsbBuilder::new(
            usb_driver,
            usb_cfg,
            CONFIG_DESC.init([0u8; 128]),
            BOS_DESC.init([0u8; 64]),
            &mut [],
            CONTROL_BUF.init([0u8; 64]),
        );
        builder.handler(USB_HANDLER.init(KestrelUsbHandler::new()));
        let cdc = CdcAcmClass::new(&mut builder, CDC_STATE.init(CdcState::new()), 64);
        let usb = builder.build();
        #[allow(clippy::expect_used)] // Boot-time USB task spawn: fail-fast.
        let usb_tok = usb_task(usb, vbus).expect("spawn usb_task");
        spawner.spawn(usb_tok);
        #[allow(clippy::expect_used)] // Boot-time USB-CDC IO task spawn: fail-fast.
        let cdc_tok = usb_cdc_io_task(cdc).expect("spawn usb_cdc_io_task");
        spawner.spawn(cdc_tok);

        // Hand NVMC over to MPSL timeslot-safe runtime flash flusher now that boot NVMC is done.
        let mpsl_flash = MpslFlash::take(mpsl, nvmc_peri);
        enable_mpsl_runtime_flash(spawner, mpsl_flash);

        // Build Nordic SoftDevice Controller (BLE 5.0 Link Layer).
        let sdc = build_sdc(sdc_p, sdc_rng, mpsl);

        // Give `usb_task` a clean enumeration window (up to 400 ms, returning early once
        // Configured) before `BenchApp` / `MpslFlash` / BLE start competing on the executor.
        for _ in 0..40u8 {
            if USB_CONFIGURED.load(Ordering::Acquire) {
                break;
            }
            Timer::after(Duration::from_millis(10)).await;
        }

        sdc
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
        let mut rgb_leds = ActiveLowPwmLeds::new_3ch(p.PWM0, p.P0_08, p.P1_09, p.P0_12);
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
        app.set_ble_only_mode();
        app.finish_persistent_boot();
        if boot_wipe_incomplete {
            app.latch_boot_wipe_incomplete();
        }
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

        // Boot-time fault-mode BLE gate (nRF52840; runtime fault recovery still requires reboot).
        if !app.is_fault_mode() {
            spawn_ble_opt(spawner, sdc, local_info);
        } else {
            console_log("[KESTREL BLE_DRV] state=disabled reason=fault_mode\r\n");
        }
        let app_fut = async {
            let mut ble_tx_buf = [0u8; kestrel_core::piconet::BLE_AUTH_MAX_FRAME_LEN];
            let mut btn_down_since: Option<Instant> = None;
            let mut btn_pair_arm_sas: Option<u32> = None;
            let mut btn_confirm_arm_seq: Option<u32> = None;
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
                        BleLinkEvent::ConnectedDeferred(slot, info, rssi) => {
                            app.set_ble_peer_connected_deferred(slot, info, rssi);
                        }
                        BleLinkEvent::Subscribed(slot) => {
                            app.set_ble_slot_subscribed(slot);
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
                if let Some(reason) = app.reboot_requested_reason() {
                    execute_reboot_nrf52840(reason).await;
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
                        rgb_flash_until = Some(Instant::now() + Duration::from_millis(180));
                    }
                }

                // RGB LED2 visual feedback (active-low hardware PWM0 at 7.84 kHz; `H3` modal LED
                // table takes strict priority):
                // - Active modal (`Fault` / `ActionConfirm` / `PairingSasKey` / `EnrollOpen`):
                //   sampled from `app.modal_led_pattern().sample_rgb(now_ms)` (full 8-bit duty)
                // - Flash Cyan (G+B) on active BLE packet TX/RX or confirm release
                // - Solid Green when BLE piconet connected
                // - Gentle Blue pulse when scanning / advertising
                let now = Instant::now();
                let now_ms = now.as_millis();
                if let Some((mr, mg, mb)) = app.modal_led_pattern().sample_rgb(now_ms) {
                    rgb_leds.set_rgb(mr, mg, mb);
                } else if rgb_flash_until.is_some_and(|until| now < until) {
                    rgb_leds.set_rgb(0, 255, 255);
                } else if app.is_ble_connected() {
                    rgb_leds.set_rgb(0, 255, 0);
                } else {
                    let blue = if (now_ms % 1_200) < 250 { 255 } else { 0 };
                    rgb_leds.set_rgb(0, 0, blue);
                }

                // User switch SW1 (P1.06 active-low): 5s fault wipe (`KA-56`), physical companion
                // pairing approval (`KA-30`), or BLE beacon.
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
                        rgb_flash_until = Some(Instant::now() + Duration::from_millis(500));
                    } else if held >= 400 && app.has_pending_companion_pairing() {
                        // KA-30 / Step 2.3: only approve if press began AFTER SAS was armed.
                        if app.confirm_companion_pairing_if_armed(armed_sas, false) {
                            rgb_flash_until = Some(Instant::now() + Duration::from_millis(500));
                        }
                    } else if held >= 35 && app.has_pending_companion_pairing() {
                        if armed_sas.is_some() {
                            let _ = app.reject_companion_pairing();
                            rgb_flash_until = Some(Instant::now() + Duration::from_millis(250));
                        }
                    } else if held >= 400 && app.has_pending_confirm() {
                        if app.confirm_pending_action_if_armed(armed_confirm) {
                            rgb_flash_until = Some(Instant::now() + Duration::from_millis(500));
                        }
                    } else if held >= 35 && app.has_pending_confirm() {
                        if app.reject_pending_action_if_armed(armed_confirm) {
                            rgb_flash_until = Some(Instant::now() + Duration::from_millis(250));
                        }
                    } else if held >= 3_000 {
                        if app.open_enroll_window() {
                            rgb_flash_until = Some(Instant::now() + Duration::from_millis(500));
                        }
                    } else if held >= 35 && app.cancel_enroll_window() {
                        rgb_flash_until = Some(Instant::now() + Duration::from_millis(250));
                    } else if held >= 35 {
                        app.trigger_beacon();
                        rgb_flash_until = Some(Instant::now() + Duration::from_millis(250));
                    }
                    app.clear_pending_confirm_hold_arm();
                }

                Timer::after(Duration::from_millis(2)).await;
            }
        };

        app_fut.await;
    }

    // ==================== BOARD 2: LILYGO T-ECHO v1 ====================
    #[cfg(not(any(feature = "techo-lite", feature = "dongle")))]
    {
        let _pwr_en = Output::new(p.P0_12, Level::High, OutputDrive::Standard);
        let _pwr_en1 = Output::new(p.P0_13, Level::High, OutputDrive::Standard);
        let mut modal_leds = ActiveLowPwmLeds::new_2ch(p.PWM0, p.P1_03, p.P0_14);
        let led = ActiveLowLed {
            pin: Output::new(p.P1_01, Level::High, OutputDrive::Standard),
        };
        // Default frontlight OFF at boot to save battery; top capacitive touch toggles ON/OFF.
        let mut epd_bl = Output::new(p.P1_11, Level::Low, OutputDrive::Standard);
        let user_btn = Input::new(p.P1_10, Pull::Up);
        let touch_btn = Input::new(p.P0_11, Pull::Up);

        let _gps_wake = Output::new(p.P1_02, Level::High, OutputDrive::Standard);
        let _gps_rst = Output::new(p.P1_05, Level::High, OutputDrive::Standard);
        let mut gps_cfg = uarte::Config::default();
        gps_cfg.baudrate = uarte::Baudrate::Baud9600;
        let gps_rx = UarteRx::new(p.UARTE0, Irqs, p.P1_09, gps_cfg);
        #[allow(clippy::expect_used)] // Boot-time GPS RX task spawn: fail-fast.
        let gps_tok = gps_rx_task(gps_rx).expect("spawn gps_rx_task");
        spawner.spawn(gps_tok);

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
        if boot_wipe_incomplete {
            app.latch_boot_wipe_incomplete();
        }
        let sdc =
            start_mpsl_usb_and_ble(spawner, mpsl_p, usbd_peri, nvmc_peri, sdc_p, sdc_rng).await;
        if app.ui_theme() != UiTheme::Light {
            app.set_ui_theme(UiTheme::Light);
        }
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

        // Boot-time fault-mode BLE gate (nRF52840; runtime fault recovery still requires reboot).
        if !app.is_fault_mode() {
            spawn_ble_opt(spawner, sdc, local_info);
        } else {
            console_log("[KESTREL BLE_DRV] state=disabled reason=fault_mode\r\n");
        }
        let app_fut = async {
            let mut ble_tx_buf = [0u8; kestrel_core::piconet::BLE_AUTH_MAX_FRAME_LEN];
            let mut nmea = gps::NmeaParser::new();
            // Deep review a5-2: when the last valid fix arrived (GNSS health goes stale after 10 s).
            let mut last_gnss_fix_at: Option<Instant> = None;
            let mut last_gps_sync: Option<Instant> = None;
            let mut btn_down_since: Option<Instant> = None;
            let mut btn_pair_arm_sas: Option<u32> = None;
            let mut btn_confirm_arm_seq: Option<u32> = None;
            let mut touch_was_low = false;
            let mut bl_on = false;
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
                        BleLinkEvent::ConnectedDeferred(slot, info, rssi) => {
                            app.set_ble_peer_connected_deferred(slot, info, rssi);
                        }
                        BleLinkEvent::Subscribed(slot) => {
                            app.set_ble_slot_subscribed(slot);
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
                if last_gnss_fix_at.is_some_and(|t| t.elapsed() >= Duration::from_secs(10)) {
                    last_gnss_fix_at = None;
                    app.update_gnss_health(nrf_gnss_health(None));
                }
                for &b in gbuf.get(..gn).unwrap_or(&[]) {
                    if let Some(fix) = nmea.push_byte(b) {
                        // Deep review a5-2 / Medium #1: feed real 3D fix, satellites, MSL altitude,
                        // and conservative HDOP accuracy estimate so DISTRESS never claims 0 m / 0 m.
                        last_gnss_fix_at = Some(Instant::now());
                        app.update_gnss_health(nrf_gnss_health(Some(&fix)));
                        if last_gps_sync.is_none_or(|t| t.elapsed() >= Duration::from_secs(30)) {
                            last_gps_sync = Some(Instant::now());
                            app.set_gps_location_and_utc(
                                fix.lat_deg,
                                fix.lon_deg,
                                Some(fix.unix_secs as i64),
                            );
                        }
                    }
                }

                app.poll();
                if let Some(reason) = app.reboot_requested_reason() {
                    execute_reboot_nrf52840(reason).await;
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

                // Modal RGB LED feedback (`H3`, hardware PWM0 at 7.84 kHz) + immediate tactile
                // pulse on confirm release (masks ~2 s e-paper refresh lag after user releases
                // BOTTOM BTN).
                let now_ms = Instant::now().as_millis();
                if let Some((mr, _mg, mb)) = app.modal_led_pattern().sample_rgb(now_ms) {
                    modal_leds.set_pair(mr, mb);
                } else {
                    modal_leds.set_pair(0, if app.is_ble_connected() { 255 } else { 0 });
                }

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

        app_fut.await;
    }

    // ==================== BOARD 3: LILYGO T-ECHO LITE ====================
    #[cfg(all(feature = "techo-lite", not(feature = "dongle")))]
    {
        let _rt9080_en = Output::new(p.P0_30, Level::High, OutputDrive::Standard);
        let _epd_bs1 = Output::new(p.P1_12, Level::Low, OutputDrive::Standard);
        let mut modal_leds = ActiveLowPwmLeds::new_2ch(p.PWM0, p.P1_14, p.P1_05);
        let led = ActiveLowLed {
            pin: Output::new(p.P1_07, Level::High, OutputDrive::Standard),
        };
        let user_btn = Input::new(p.P0_24, Pull::Up);

        let _gps_en = Output::new(p.P1_11, Level::High, OutputDrive::Standard);
        let _gps_wake = Output::new(p.P1_13, Level::High, OutputDrive::Standard);
        let mut gps_cfg = uarte::Config::default();
        gps_cfg.baudrate = uarte::Baudrate::Baud9600;
        let gps_rx = UarteRx::new(p.UARTE0, Irqs, p.P1_10, gps_cfg);
        #[allow(clippy::expect_used)] // Boot-time GPS RX task spawn: fail-fast.
        let gps_tok = gps_rx_task(gps_rx).expect("spawn gps_rx_task");
        spawner.spawn(gps_tok);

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
        if boot_wipe_incomplete {
            app.latch_boot_wipe_incomplete();
        }
        let sdc =
            start_mpsl_usb_and_ble(spawner, mpsl_p, usbd_peri, nvmc_peri, sdc_p, sdc_rng).await;
        if app.ui_theme() != UiTheme::Light {
            app.set_ui_theme(UiTheme::Light);
        }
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

        // Boot-time fault-mode BLE gate (nRF52840; runtime fault recovery still requires reboot).
        if !app.is_fault_mode() {
            spawn_ble_opt(spawner, sdc, local_info);
        } else {
            console_log("[KESTREL BLE_DRV] state=disabled reason=fault_mode\r\n");
        }
        let app_fut = async {
            let mut ble_tx_buf = [0u8; kestrel_core::piconet::BLE_AUTH_MAX_FRAME_LEN];
            let mut nmea = gps::NmeaParser::new();
            // Deep review a5-2: when the last valid fix arrived (GNSS health goes stale after 10 s).
            let mut last_gnss_fix_at: Option<Instant> = None;
            let mut last_gps_sync: Option<Instant> = None;
            let mut btn_down_since: Option<Instant> = None;
            let mut btn_pair_arm_sas: Option<u32> = None;
            let mut btn_confirm_arm_seq: Option<u32> = None;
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
                        BleLinkEvent::ConnectedDeferred(slot, info, rssi) => {
                            app.set_ble_peer_connected_deferred(slot, info, rssi);
                        }
                        BleLinkEvent::Subscribed(slot) => {
                            app.set_ble_slot_subscribed(slot);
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
                if last_gnss_fix_at.is_some_and(|t| t.elapsed() >= Duration::from_secs(10)) {
                    last_gnss_fix_at = None;
                    app.update_gnss_health(nrf_gnss_health(None));
                }
                for &b in gbuf.get(..gn).unwrap_or(&[]) {
                    if let Some(fix) = nmea.push_byte(b) {
                        // Deep review a5-2 / Medium #1: feed real 3D fix, satellites, MSL altitude,
                        // and conservative HDOP accuracy estimate so DISTRESS never claims 0 m / 0 m.
                        last_gnss_fix_at = Some(Instant::now());
                        app.update_gnss_health(nrf_gnss_health(Some(&fix)));
                        if last_gps_sync.is_none_or(|t| t.elapsed() >= Duration::from_secs(30)) {
                            last_gps_sync = Some(Instant::now());
                            app.set_gps_location_and_utc(
                                fix.lat_deg,
                                fix.lon_deg,
                                Some(fix.unix_secs as i64),
                            );
                        }
                    }
                }

                app.poll();
                if let Some(reason) = app.reboot_requested_reason() {
                    execute_reboot_nrf52840(reason).await;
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

                // Modal LED feedback (`H3`, hardware PWM0 at 7.84 kHz) + BLE piconet link LED.
                let now_ms = Instant::now().as_millis();
                if let Some((mr, mg, mb)) = app.modal_led_pattern().sample_rgb(now_ms) {
                    modal_leds.set_pair(mr.max(mg).max(mb), mb);
                } else {
                    modal_leds.set_pair(0, if app.is_ble_connected() { 255 } else { 0 });
                }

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

        app_fut.await;
    }
}

/// Deep review a5-2 / combined-review Medium #1: GNSS health for an NMEA-only L76K (no UBX).
/// A valid RMC fix paired with a 3D-capable GGA (`quality > 0`, `>= 4` sats) populates `num_sv`,
/// `alt_m` (MSL), and a conservative horizontal accuracy estimate (`HDOP * 5 m`, floored at `5 m`,
/// or `u32::MAX` unknown when HDOP is absent) so T-Echo `DISTRESS` never claims `0 m` / `0 m`.
#[cfg(not(feature = "dongle"))]
#[inline(never)]
fn nrf_gnss_health(fix: Option<&gps::GpsFix>) -> kestrel_bench_app::GnssHealth {
    match fix {
        Some(f) if f.three_d => {
            let h_acc_mm = if f.hdop_tenths > 0 {
                u32::from(f.hdop_tenths).saturating_mul(500).max(5_000)
            } else {
                u32::MAX
            };
            kestrel_bench_app::GnssHealth {
                fix_ok: true,
                fix_type: 3,
                num_sv: f.sats,
                h_acc_mm,
                alt_m: f.alt_m,
                ..kestrel_bench_app::GnssHealth::default()
            }
        }
        _ => kestrel_bench_app::GnssHealth::default(),
    }
}
