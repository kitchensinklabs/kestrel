// SPDX-License-Identifier: Apache-2.0 OR MIT

//! ESP32-P4 <-> ESP32-C6 SDIO Host (`SDHOST` Slot 1) & ESP-Hosted BLE HCI Transport
//! for **LilyGO T-Display-P4 V1** (`RFC-0006 §2.3`, Axiom G2).
//!
//! Hardware pinout verified from `Xinyuan-LilyGO/lilygo_device_driver` (`v1/config.h`):
//! - `XL9535 IO14` (`kEsp32c6En`): ESP32-C6 CHIP_PU / Enable (`1` = ON, `0` = Reset/OFF)
//! - `SDHOST Slot 1` (`sdio2`):
//!   - `CLK = GPIO18`, `CMD = GPIO19`
//!   - `D0 = GPIO14`, `D1 = GPIO15`, `D2 = GPIO16`, `D3 = GPIO17`
//!
//! Wire framing verified live against the factory ESP-Hosted-MCU ESP32-C6 firmware:
//! - 12-byte little-endian `esp_payload_header`:
//!   `[if_type:4 | if_num:4, flags, len_le:u16, offset_le:u16, checksum_le:u16, seq_le:u16, throttle, hci_pkt_type]`
//! - `ESP_HCI_IF = 4`:
//!   - Host -> C6 TX: H4 packet kind in header byte 11 (`hci_pkt_type`), HCI body (no leading H4 byte) at `offset = 12`.
//!   - C6 -> Host RX: Complete H4 packet (with leading `0x04` Event / `0x02` ACL byte) at `offset = 12`.
//! - All Kestrel `Noise_IK` / Mode A cryptography executes exclusively on the ESP32-P4 RISC-V CPU;
//!   the ESP32-C6 acts strictly as an untrusted BLE 5.3 HCI modem (Axiom G2).

use core::fmt;

use bt_hci::transport::Transport;
use bt_hci::{ControllerToHostPacket, FromHciBytes, FromHciBytesError, HostToControllerPacket};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::mutex::Mutex;
use esp_hal::dma::aligned::DmaAlignedMut;
use esp_hal::sdmmc::{BusWidth, CommandFlags, ResponseLen, Slot};
use esp_hal::time::Instant;
use esp_hal::Blocking;

/// Espressif ESP32-C6 SDIO Slave `SLCHOST` Function-1 register offsets.
const SLCHOST_TOKEN_RDATA: u32 = 0x0044;
const SLCHOST_PKT_LEN: u32 = 0x0060;
const SLCHOST_INT_CLR: u32 = 0x00D4;
const SLCHOST_INT_ENA: u32 = 0x00DC;
const SLCHOST_CONF_W7: u32 = 0x008C;
const SLCHOST_FIFO_BASE: u32 = 0x1F800;

/// Bit 23 of `SLCHOST_INT_RAW`: slave has queued a new RX packet for the host.
const HOST_SLC0_RX_NEW_PACKET_INT_ST: u32 = 1 << 23;

/// Standard SDIO block size used by Espressif ESP-Hosted SDIO slave.
const SDIO_BLOCK_SIZE: usize = 512;

/// ESP-Hosted interface ID for raw Bluetooth HCI packets.
const ESP_HCI_IF: u8 = 4;
/// ESP-Hosted fixed header size (bytes).
const ESP_HDR_LEN: usize = 12;

/// 64-byte L2-cache-line aligned internal SRAM DMA buffer for SDHOST IDMAC (`zero unsafe`).
#[repr(C, align(64))]
struct AlignedDmaBuf([u8; 2048]);

/// Summary returned after bringing up the ESP32-C6 SDIO co-processor link.
#[derive(Debug, Clone, Copy)]
pub struct C6InitInfo {
    pub vendor_id: u16,
    pub device_id: u16,
    pub initial_tokens: u16,
    pub drained_boot_pkts: u8,
}

/// Transport error surfaced to `bt-hci` / `trouble-host`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SdioHciError {
    SdioIo,
    BufferTooSmall,
    Parse,
}

impl fmt::Display for SdioHciError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SdioIo => write!(f, "SDIO I/O error"),
            Self::BufferTooSmall => write!(f, "HCI buffer too small"),
            Self::Parse => write!(f, "HCI parse error"),
        }
    }
}

impl core::error::Error for SdioHciError {}

impl From<FromHciBytesError> for SdioHciError {
    fn from(_: FromHciBytesError) -> Self {
        Self::Parse
    }
}

impl embedded_io::Error for SdioHciError {
    fn kind(&self) -> embedded_io::ErrorKind {
        match self {
            Self::SdioIo => embedded_io::ErrorKind::Other,
            Self::BufferTooSmall => embedded_io::ErrorKind::OutOfMemory,
            Self::Parse => embedded_io::ErrorKind::InvalidData,
        }
    }
}

/// Minimal `embedded_io::Write` sink into a fixed stack slice (for `HostToControllerPacket::write_hci`).
struct SliceWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> SliceWriter<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }
}

impl embedded_io::ErrorType for SliceWriter<'_> {
    type Error = SdioHciError;
}

impl embedded_io::Write for SliceWriter<'_> {
    fn write(&mut self, data: &[u8]) -> Result<usize, Self::Error> {
        let end = self.pos.saturating_add(data.len());
        let dst = self
            .buf
            .get_mut(self.pos..end)
            .ok_or(SdioHciError::BufferTooSmall)?;
        dst.copy_from_slice(data);
        self.pos = end;
        Ok(data.len())
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

fn cmd_flags_normal() -> CommandFlags {
    CommandFlags {
        wait_complete: true,
        stop_abort: false,
        busy: false,
    }
}

fn cmd52_read(slot: &mut Slot<'_, 1, Blocking>, func: u8, addr: u32) -> Result<u8, ()> {
    let arg = ((u32::from(func) & 0x7) << 28) | ((addr & 0x1_FFFF) << 9);
    let resp = slot
        .command_blocking(52, arg, ResponseLen::Short, true, cmd_flags_normal())
        .map_err(|_| ())?;
    Ok((resp[0] & 0xFF) as u8)
}

fn cmd52_write(slot: &mut Slot<'_, 1, Blocking>, func: u8, addr: u32, val: u8) -> Result<u8, ()> {
    let arg =
        (1u32 << 31) | ((u32::from(func) & 0x7) << 28) | ((addr & 0x1_FFFF) << 9) | u32::from(val);
    let resp = slot
        .command_blocking(52, arg, ResponseLen::Short, true, cmd_flags_normal())
        .map_err(|_| ())?;
    Ok((resp[0] & 0xFF) as u8)
}

fn slchost_read_u32(slot: &mut Slot<'_, 1, Blocking>, addr: u32) -> Result<u32, ()> {
    let b0 = cmd52_read(slot, 1, addr)?;
    let b1 = cmd52_read(slot, 1, addr + 1)?;
    let b2 = cmd52_read(slot, 1, addr + 2)?;
    let b3 = cmd52_read(slot, 1, addr + 3)?;
    Ok(u32::from_le_bytes([b0, b1, b2, b3]))
}

fn slchost_write_u32(slot: &mut Slot<'_, 1, Blocking>, addr: u32, val: u32) -> Result<(), ()> {
    let b = val.to_le_bytes();
    let _ = cmd52_write(slot, 1, addr, b[0])?;
    let _ = cmd52_write(slot, 1, addr + 1, b[1])?;
    let _ = cmd52_write(slot, 1, addr + 2, b[2])?;
    let _ = cmd52_write(slot, 1, addr + 3, b[3])?;
    Ok(())
}

fn sdio_read_packet(
    slot: &mut Slot<'_, 1, Blocking>,
    pkt_len: usize,
    dma_buf: &mut [u8],
) -> Result<usize, ()> {
    if pkt_len == 0 || pkt_len > dma_buf.len() {
        return Err(());
    }
    let blocks = pkt_len.div_ceil(SDIO_BLOCK_SIZE);
    let total = blocks * SDIO_BLOCK_SIZE;
    if total > dma_buf.len() || blocks > 511 {
        return Err(());
    }
    let addr = SLCHOST_FIFO_BASE.saturating_sub(pkt_len as u32);
    let arg = (1u32 << 28)
        | (1u32 << 27)
        | (1u32 << 26)
        | ((addr & 0x1_FFFF) << 9)
        | (blocks as u32 & 0x1FF);
    let slice = dma_buf.get_mut(..total).ok_or(())?;
    let aligned = DmaAlignedMut::new(slice).map_err(|_| ())?;
    slot.read_blocks_blocking(53, arg, aligned, SDIO_BLOCK_SIZE as u16, blocks as u32)
        .map_err(|_| ())?;
    Ok(pkt_len)
}

fn sdio_write_packet(
    slot: &mut Slot<'_, 1, Blocking>,
    data: &[u8],
    dma_buf: &mut [u8],
) -> Result<(), ()> {
    let pkt_len = data.len();
    if pkt_len == 0 || pkt_len > dma_buf.len() {
        return Err(());
    }
    let blocks = pkt_len.div_ceil(SDIO_BLOCK_SIZE);
    let total = blocks * SDIO_BLOCK_SIZE;
    if total > dma_buf.len() || blocks > 511 {
        return Err(());
    }
    let slice = dma_buf.get_mut(..total).ok_or(())?;
    slice.fill(0);
    if let Some(dst) = slice.get_mut(..pkt_len) {
        dst.copy_from_slice(data);
    }
    let addr = SLCHOST_FIFO_BASE.saturating_sub(pkt_len as u32);
    let arg = (1u32 << 31)
        | (1u32 << 28)
        | (1u32 << 27)
        | (1u32 << 26)
        | ((addr & 0x1_FFFF) << 9)
        | (blocks as u32 & 0x1FF);
    let aligned = DmaAlignedMut::new(slice).map_err(|_| ())?;
    slot.write_blocks_blocking(53, arg, aligned, SDIO_BLOCK_SIZE as u16, blocks as u32)
        .map_err(|_| ())?;
    Ok(())
}

/// Stateful ESP-Hosted 4-bit SDIO link to the onboard ESP32-C6 co-processor.
pub struct EspHostedSdio<'d> {
    slot: Slot<'d, 1, Blocking>,
    dma_buf: &'static mut AlignedDmaBuf,
    rx_queue: &'static mut [u8; 2048],
    rx_head: usize,
    rx_tail: usize,
    rx_got_bytes: u32,
    tx_sent_bufs: u32,
    tx_seq: u16,
    last_poll_us: u64,
}

impl<'d> EspHostedSdio<'d> {
    /// Enumerate the ESP32-C6 SDIO slave on Slot 1, switch to 4-bit 20 MHz mode,
    /// wake ESP-Hosted, and drain the initial boot announcements (`ESP_PRIV_EVENT_INIT` + `RPCEvt`).
    pub fn init(
        mut slot: Slot<'d, 1, Blocking>,
        delay_ms: fn(u32),
    ) -> Result<(Self, C6InitInfo), &'static str> {
        slot.set_bus_low_level(BusWidth::Bit1, 400_000)
            .map_err(|_| "set_bus_400k")?;
        slot.send_init_sequence().map_err(|_| "init_seq")?;
        delay_ms(10);

        let mut r4_0 = None;
        for _ in 0..15 {
            if let Ok(resp) =
                slot.command_blocking(5, 0, ResponseLen::Short, false, cmd_flags_normal())
            {
                r4_0 = Some(resp);
                break;
            }
            delay_ms(100);
        }
        let r4_0 = r4_0.ok_or("cmd5_probe")?;
        let ocr_avail = r4_0[0] & 0x00FF_FFFF;
        let ocr_req = if (ocr_avail & 0x0030_0000) != 0 {
            0x0030_0000
        } else if ocr_avail != 0 {
            ocr_avail
        } else {
            0x0030_0000
        };

        let mut ready_ocr = 0u32;
        for _ in 0..50 {
            if let Ok(r4) =
                slot.command_blocking(5, ocr_req, ResponseLen::Short, false, cmd_flags_normal())
            {
                if (r4[0] & (1 << 31)) != 0 {
                    ready_ocr = r4[0];
                    break;
                }
            }
            delay_ms(10);
        }
        if ready_ocr == 0 {
            return Err("cmd5_ready_timeout");
        }

        let r6 = slot
            .command_blocking(3, 0, ResponseLen::Short, true, cmd_flags_normal())
            .map_err(|_| "cmd3_rca")?;
        let rca = ((r6[0] >> 16) & 0xFFFF) as u16;
        if rca == 0 {
            return Err("cmd3_rca_zero");
        }
        slot.command_blocking(
            7,
            u32::from(rca) << 16,
            ResponseLen::Short,
            true,
            cmd_flags_normal(),
        )
        .map_err(|_| "cmd7_select")?;

        // Read CIS MANFID tuple (`0x20`) from Function 0.
        let cis0 = u32::from(cmd52_read(&mut slot, 0, 0x09).unwrap_or(0));
        let cis1 = u32::from(cmd52_read(&mut slot, 0, 0x0A).unwrap_or(0));
        let cis2 = u32::from(cmd52_read(&mut slot, 0, 0x0B).unwrap_or(0));
        let mut cis_ptr = cis0 | (cis1 << 8) | (cis2 << 16);
        let mut vendor_id = 0u16;
        let mut device_id = 0u16;
        if (0x1000..=0x1_FF00).contains(&cis_ptr) {
            for _ in 0..16 {
                let Ok(tpl) = cmd52_read(&mut slot, 0, cis_ptr) else {
                    break;
                };
                if tpl == 0xFF {
                    break;
                }
                let Ok(tlen) = cmd52_read(&mut slot, 0, cis_ptr + 1) else {
                    break;
                };
                if tpl == 0x20 && tlen >= 4 {
                    let v0 = cmd52_read(&mut slot, 0, cis_ptr + 2).unwrap_or(0);
                    let v1 = cmd52_read(&mut slot, 0, cis_ptr + 3).unwrap_or(0);
                    let d0 = cmd52_read(&mut slot, 0, cis_ptr + 4).unwrap_or(0);
                    let d1 = cmd52_read(&mut slot, 0, cis_ptr + 5).unwrap_or(0);
                    vendor_id = u16::from_le_bytes([v0, v1]);
                    device_id = u16::from_le_bytes([d0, d1]);
                    break;
                }
                cis_ptr = cis_ptr.saturating_add(2 + u32::from(tlen));
            }
        }

        // Enable Function 1, 512-byte blocks, 4-bit bus width @ 20 MHz.
        cmd52_write(&mut slot, 0, 0x02, 0x02).map_err(|_| "enable_fn1")?;
        let mut fn1_ready = false;
        for _ in 0..50 {
            if cmd52_read(&mut slot, 0, 0x03).unwrap_or(0) & 0x02 != 0 {
                fn1_ready = true;
                break;
            }
            delay_ms(10);
        }
        if !fn1_ready {
            return Err("fn1_ready_timeout");
        }
        let _ = cmd52_write(&mut slot, 0, 0x04, 0x03);
        let _ = cmd52_write(&mut slot, 0, 0x110, (SDIO_BLOCK_SIZE & 0xFF) as u8);
        let _ = cmd52_write(&mut slot, 0, 0x111, ((SDIO_BLOCK_SIZE >> 8) & 0xFF) as u8);
        if cmd52_write(&mut slot, 0, 0x07, 0x02).is_ok() {
            let _ = slot.set_bus_low_level(BusWidth::Bit4, 20_000_000);
        }
        let _ = slchost_write_u32(&mut slot, SLCHOST_INT_ENA, 0x00FF_FFFF);

        // Signal ESP-Hosted host-ready (`HOST_INT_BIT0`).
        let _ = cmd52_write(&mut slot, 1, SLCHOST_CONF_W7, 0x01);

        static DMA_CELL: static_cell::StaticCell<AlignedDmaBuf> = static_cell::StaticCell::new();
        static RXQ_CELL: static_cell::StaticCell<[u8; 2048]> = static_cell::StaticCell::new();
        let dma_buf = DMA_CELL.init(AlignedDmaBuf([0u8; 2048]));
        let rx_queue = RXQ_CELL.init([0u8; 2048]);
        let mut rx_got_bytes: u32 = 0;
        let mut drained_boot_pkts: u8 = 0;
        let mut initial_tokens: u16 = 0;

        // Drain the ESP-Hosted startup packets (`ESP_PRIV_EVENT_INIT` + `RPCEvt` `ESPInit`).
        for _ in 0..10 {
            delay_ms(35);
            if let Ok(tok) = slchost_read_u32(&mut slot, SLCHOST_TOKEN_RDATA) {
                initial_tokens = ((tok >> 16) & 0xFFF) as u16;
            }
            let pl = slchost_read_u32(&mut slot, SLCHOST_PKT_LEN).unwrap_or(0);
            let pending = ((pl & 0x000F_FFFF).wrapping_sub(rx_got_bytes) & 0x000F_FFFF) as usize;
            if pending > 0 && pending <= dma_buf.0.len() {
                let _ =
                    slchost_write_u32(&mut slot, SLCHOST_INT_CLR, HOST_SLC0_RX_NEW_PACKET_INT_ST);
                if let Ok(n) = sdio_read_packet(&mut slot, pending, &mut dma_buf.0) {
                    rx_got_bytes = rx_got_bytes.wrapping_add(n as u32) & 0x000F_FFFF;
                    drained_boot_pkts = drained_boot_pkts.saturating_add(1);
                }
            } else if drained_boot_pkts >= 2 {
                break;
            }
        }

        let info = C6InitInfo {
            vendor_id,
            device_id,
            initial_tokens,
            drained_boot_pkts,
        };
        Ok((
            Self {
                slot,
                dma_buf,
                rx_queue,
                rx_head: 0,
                rx_tail: 0,
                rx_got_bytes,
                tx_sent_bufs: 0,
                tx_seq: 0,
                last_poll_us: 0,
            },
            info,
        ))
    }

    /// Try to send one pre-framed ESP-Hosted HCI packet if a slave RX token is available.
    fn try_send_frame(&mut self, frame: &[u8]) -> Result<bool, SdioHciError> {
        let tok_reg = slchost_read_u32(&mut self.slot, SLCHOST_TOKEN_RDATA)
            .map_err(|_| SdioHciError::SdioIo)?;
        let tok_total = (tok_reg >> 16) & 0xFFF;
        let avail = tok_total.wrapping_sub(self.tx_sent_bufs) & 0xFFF;
        if avail == 0 {
            return Ok(false);
        }
        sdio_write_packet(&mut self.slot, frame, &mut self.dma_buf.0)
            .map_err(|_| SdioHciError::SdioIo)?;
        // Each BLE HCI packet (`<= 270 B`) fits inside one 512 B SDIO block = 1 slave RX buffer.
        self.tx_sent_bufs = self.tx_sent_bufs.wrapping_add(1) & 0xFFF;
        Ok(true)
    }

    /// Pull the next complete `ESP_HCI_IF` H4 payload into `out`, reading from SDIO if needed.
    fn try_pop_hci_raw(&mut self, out: &mut [u8]) -> Result<Option<usize>, SdioHciError> {
        for _ in 0..8 {
            // 1. Parse any already-buffered frames in `rx_queue[rx_head..rx_tail]`.
            if self.rx_head < self.rx_tail {
                let rem = self.rx_tail - self.rx_head;
                if rem < ESP_HDR_LEN {
                    self.rx_head = 0;
                    self.rx_tail = 0;
                    continue;
                }
                let Some(hdr) = self.rx_queue.get(self.rx_head..self.rx_tail) else {
                    self.rx_head = 0;
                    self.rx_tail = 0;
                    continue;
                };
                let (Some(&h0), Some(&h2), Some(&h3), Some(&h4), Some(&h5)) =
                    (hdr.first(), hdr.get(2), hdr.get(3), hdr.get(4), hdr.get(5))
                else {
                    self.rx_head = 0;
                    self.rx_tail = 0;
                    continue;
                };
                let if_type = h0 & 0x0F;
                let plen = u16::from_le_bytes([h2, h3]) as usize;
                let offset = u16::from_le_bytes([h4, h5]) as usize;
                let total = offset.saturating_add(plen);
                if offset < ESP_HDR_LEN || total > rem {
                    // Corrupted or partial framing — flush residual queue cleanly.
                    self.rx_head = 0;
                    self.rx_tail = 0;
                    continue;
                }
                let payload_start = self.rx_head + offset;
                let payload_end = payload_start + plen;
                self.rx_head += total;
                if self.rx_head >= self.rx_tail {
                    self.rx_head = 0;
                    self.rx_tail = 0;
                }
                if if_type == ESP_HCI_IF && plen > 0 {
                    if plen > out.len() {
                        return Err(SdioHciError::BufferTooSmall);
                    }
                    if let (Some(src), Some(dst)) = (
                        self.rx_queue.get(payload_start..payload_end),
                        out.get_mut(..plen),
                    ) {
                        dst.copy_from_slice(src);
                        return Ok(Some(plen));
                    }
                }
                // Non-HCI ESP-Hosted packet (`ESP_PRIV_IF` / `ESP_SERIAL_IF`) — keep draining.
                continue;
            }

            // 2. Buffer empty: throttle idle SDIO register polls to ~2 kHz (500 us).
            let now_us = Instant::now().duration_since_epoch().as_micros();
            if now_us.saturating_sub(self.last_poll_us) < 500 {
                return Ok(None);
            }
            self.last_poll_us = now_us;

            let pl = slchost_read_u32(&mut self.slot, SLCHOST_PKT_LEN)
                .map_err(|_| SdioHciError::SdioIo)?;
            let pending =
                ((pl & 0x000F_FFFF).wrapping_sub(self.rx_got_bytes) & 0x000F_FFFF) as usize;
            if pending == 0 {
                return Ok(None);
            }

            let to_read = pending.min(self.dma_buf.0.len());
            let _ = slchost_write_u32(
                &mut self.slot,
                SLCHOST_INT_CLR,
                HOST_SLC0_RX_NEW_PACKET_INT_ST,
            );
            let n = sdio_read_packet(&mut self.slot, to_read, &mut self.dma_buf.0)
                .map_err(|_| SdioHciError::SdioIo)?;
            self.rx_got_bytes = self.rx_got_bytes.wrapping_add(n as u32) & 0x000F_FFFF;
            if let (Some(src), Some(dst)) = (self.dma_buf.0.get(..n), self.rx_queue.get_mut(..n)) {
                dst.copy_from_slice(src);
                self.rx_head = 0;
                self.rx_tail = n;
            }
            // Loop immediately to parse the newly read frame(s).
        }
        Ok(None)
    }
}

/// Async `bt_hci::transport::Transport` adapter over the ESP32-C6 ESP-Hosted SDIO link.
pub struct EspHostedHciTransport<'d> {
    sdio: Mutex<CriticalSectionRawMutex, EspHostedSdio<'d>>,
}

impl<'d> EspHostedHciTransport<'d> {
    pub fn new(sdio: EspHostedSdio<'d>) -> Self {
        Self {
            sdio: Mutex::new(sdio),
        }
    }
}

impl embedded_io::ErrorType for EspHostedHciTransport<'_> {
    type Error = SdioHciError;
}

impl Transport for EspHostedHciTransport<'_> {
    async fn read<'a>(&self, rx: &'a mut [u8]) -> Result<ControllerToHostPacket<'a>, Self::Error> {
        let mut tmp = [0u8; 320];
        let pkt_len = loop {
            let maybe_n = {
                let mut guard = self.sdio.lock().await;
                guard.try_pop_hci_raw(&mut tmp)?
            };
            if let Some(n) = maybe_n {
                // Validate packet before handing off to `rx` so any unexpected vendor event
                // cannot terminate the BLE host runner.
                if n <= rx.len()
                    && tmp
                        .get(..n)
                        .is_some_and(|s| ControllerToHostPacket::from_hci_bytes_complete(s).is_ok())
                {
                    break n;
                }
            }
            embassy_futures::yield_now().await;
        };
        let src = tmp.get(..pkt_len).ok_or(SdioHciError::BufferTooSmall)?;
        let dst = rx.get_mut(..pkt_len).ok_or(SdioHciError::BufferTooSmall)?;
        dst.copy_from_slice(src);
        ControllerToHostPacket::from_hci_bytes_complete(dst).map_err(|_| SdioHciError::Parse)
    }

    async fn write<T: HostToControllerPacket>(&self, val: &T) -> Result<(), Self::Error> {
        let mut frame = [0u8; 512];
        let body_len = {
            let mut w = SliceWriter::new(&mut frame[ESP_HDR_LEN..]);
            val.write_hci(&mut w)?;
            w.pos
        };
        let total_len = ESP_HDR_LEN + body_len;
        let len_le = (body_len as u16).to_le_bytes();
        let off_le = (ESP_HDR_LEN as u16).to_le_bytes();

        loop {
            let sent = {
                let mut guard = self.sdio.lock().await;
                let seq_le = guard.tx_seq.to_le_bytes();
                frame[0] = ESP_HCI_IF;
                frame[1] = 0;
                frame[2] = len_le[0];
                frame[3] = len_le[1];
                frame[4] = off_le[0];
                frame[5] = off_le[1];
                frame[6] = 0;
                frame[7] = 0;
                frame[8] = seq_le[0];
                frame[9] = seq_le[1];
                frame[10] = 0;
                frame[11] = T::KIND as u8;
                let frame_slice = frame.get(..total_len).ok_or(SdioHciError::BufferTooSmall)?;
                let ok = guard.try_send_frame(frame_slice)?;
                if ok {
                    guard.tx_seq = guard.tx_seq.wrapping_add(1);
                }
                ok
            };
            if sent {
                return Ok(());
            }
            embassy_futures::yield_now().await;
        }
    }
}

/// Format compact ESP32-C6 SDIO bringup status banner.
pub fn format_init_line<W: fmt::Write>(w: &mut W, res: Result<&C6InitInfo, &str>) {
    match res {
        Ok(info) => {
            let _ = writeln!(
                w,
                "[KESTREL C6_SDIO] ok=true vid=0x{:04x} did=0x{:04x} tok={} boot_pkts={} hci=ESP_HCI_IF(4)",
                info.vendor_id, info.device_id, info.initial_tokens, info.drained_boot_pkts
            );
        }
        Err(step) => {
            let _ = writeln!(w, "[KESTREL C6_SDIO] ok=false step={}", step);
        }
    }
}
