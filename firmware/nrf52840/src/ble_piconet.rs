// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Native Nordic nRF52840 BLE 5.0 `KS-BLE-1` Piconet Transport (`RFC-0006 §3`)
//! built on `nrf-sdc 0.4` + `nrf-mpsl 0.4` + `trouble-host 0.8`.
//!
//! - `--features ble-peripheral`: 4-slot concurrent BLE 5.0 GATT Peripheral / Server
//!   advertising `BLE_PICONET_SERVICE_UUID` (`61006c13-f5e0-4462-a5b0-4142258f333c`)
//!   with `KS_PICONET_INFO` (40 B Read), `KS_PICONET_TX` (Write), and `KS_PICONET_RX` (Notify),
//!   dynamic `min(active_att_mtu) - 3` chunk clamping, and 30 ms multi-chunk pacing.
//! - Default Central: BLE 5.0 Scanner + GATT Client discovering Kestrel peripherals,
//!   validating `KS_PICONET_INFO` fail-closed with bounded timeouts, subscribing to `RX`,
//!   and exchanging `KS-BLE-1` chunks carrying full encrypted Kestrel wire frames.

#[cfg(feature = "ble-peripheral")]
use core::sync::atomic::{AtomicU16, Ordering};

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use embassy_sync::signal::Signal;
use kestrel_core::piconet::{
    is_ble_auth_frame, BleChannel, BleChunkFramer, BleChunkReassembler, BleLinkAuthMsg,
    PiconetInfoRecord, BLE_AUTH_MAX_FRAME_LEN, BLE_PICONET_INFO_UUID, BLE_PICONET_RX_UUID,
    BLE_PICONET_SERVICE_UUID, BLE_PICONET_TX_UUID, PICONET_INFO_LEN,
};
use kestrel_core::wire::LORA_MAX_FRAME_LEN;
use nrf_sdc::SoftdeviceController;
use static_cell::StaticCell;
use trouble_host::prelude::*;

#[cfg(feature = "ble-peripheral")]
pub const CONNECTIONS_MAX: usize = 4;
/// Kestrel `KS-BLE-1` uses pure GATT/ATT (fixed CID `0x0004` in `ConnectionStorage`) and never
/// opens dynamic L2CAP Connection-Oriented Channels (CID `>= 0x0040`). Setting `L2CAP_CHANNELS_MAX`
/// to `0` reclaims the unused `[ChannelStorage; N]` array from `HOST_RESOURCES` while failing
/// closed (`Error::NoChannelAvailable`) on any dynamic CoC request.
pub const L2CAP_CHANNELS_MAX: usize = 0;

#[cfg(not(feature = "ble-peripheral"))]
pub const CONNECTIONS_MAX: usize = 1;

/// Complete Kestrel wire frame passed between the BLE GATT task and `BenchApp`.
#[derive(Clone, Copy)]
pub struct BleFramePkt {
    /// Piconet peer slot index (`0..MAX_PICONET_PEERS`), or `BLE_SLOT_ALL` for local broadcasts.
    pub slot: usize,
    /// Optional explicit destination slot (`BLE_SLOT_ALL` = broadcast to all slots except `slot`).
    pub target_slot: usize,
    /// Raw RFC-0002 Kestrel wire frame, `BleLinkAuthMsg` (`KSLA`), or `KSLF` authenticated envelope.
    pub buf: [u8; BLE_AUTH_MAX_FRAME_LEN],
    /// Valid byte length in `buf`.
    pub len: usize,
    /// Link RSSI in dBm.
    pub rssi: i16,
}

/// Sentinel slot index indicating broadcast across all connected slots (excluding `slot`).
pub const BLE_SLOT_ALL: usize = usize::MAX;

/// BLE piconet connection lifecycle event delivered to `BenchApp`.
#[derive(Clone, Copy)]
#[allow(dead_code)]
pub enum BleLinkEvent {
    /// Driver entered scanning / advertising state.
    Scanning,
    /// Driver spotted a Kestrel peripheral and is initiating GATT connection.
    #[allow(dead_code)]
    Connecting,
    /// Central connected and already subscribed to RX notifications.
    Connected(usize, PiconetInfoRecord, i16),
    /// Peripheral accepted a link; waiting for remote Central to subscribe to RX CCCD.
    #[allow(dead_code)]
    ConnectedDeferred(usize, PiconetInfoRecord, i16),
    /// Remote Central enabled RX CCCD notifications on `slot`.
    #[allow(dead_code)]
    Subscribed(usize),
    /// Peer disconnected.
    Disconnected(usize),
}

/// Inbound reassembled Kestrel wire frames from BLE -> `BenchApp`.
pub static BLE_RX_QUEUE: Channel<CriticalSectionRawMutex, BleFramePkt, 4> = Channel::new();
/// Outbound encrypted Kestrel wire frames from `BenchApp` -> BLE.
pub static BLE_TX_QUEUE: Channel<CriticalSectionRawMutex, BleFramePkt, 4> = Channel::new();
/// BLE connection state changes -> `BenchApp`.
pub static BLE_EVENT_QUEUE: Channel<CriticalSectionRawMutex, BleLinkEvent, 8> = Channel::new();

static BLE_DISCONNECT_SIGNALS: [Signal<CriticalSectionRawMutex, ()>; 4] =
    [Signal::new(), Signal::new(), Signal::new(), Signal::new()];

/// Request an active BLE disconnect for `slot` from `BenchApp` (e.g. unsubscribed stall,
/// `KSLA` v2 timeout, half-open `Confirm` stall, or policy rejection).
pub fn request_disconnect(slot: usize) {
    if let Some(sig) = BLE_DISCONNECT_SIGNALS.get(slot) {
        sig.signal(());
    }
}

#[cfg(feature = "ble-peripheral")]
static SLOT_TX_QUEUES: [Channel<CriticalSectionRawMutex, BleFramePkt, 2>; 4] = [
    Channel::new(),
    Channel::new(),
    Channel::new(),
    Channel::new(),
];

#[cfg(feature = "ble-peripheral")]
fn peripheral_adv_name() -> &'static [u8] {
    #[cfg(feature = "dongle")]
    {
        b"KS-DONGLE"
    }
    #[cfg(all(feature = "techo-lite", not(feature = "dongle")))]
    {
        b"KS-LITE"
    }
    #[cfg(not(any(feature = "techo-lite", feature = "dongle")))]
    {
        b"KS-TECHO"
    }
}

fn uuid_be_to_ble(be: [u8; 16]) -> Uuid {
    Uuid::from(u128::from_be_bytes(be))
}

fn svc_uuid() -> Uuid {
    uuid_be_to_ble(BLE_PICONET_SERVICE_UUID)
}

fn tx_uuid() -> Uuid {
    uuid_be_to_ble(BLE_PICONET_TX_UUID)
}

fn rx_uuid() -> Uuid {
    uuid_be_to_ble(BLE_PICONET_RX_UUID)
}

fn info_uuid() -> Uuid {
    uuid_be_to_ble(BLE_PICONET_INFO_UUID)
}

fn static_random_addr_from_node_id(node_id: [u8; 8]) -> Address {
    // BLE Static Random Address: two MSBs of byte 5 MUST be 0b11 (`0xC0`).
    Address::random([
        node_id[0],
        node_id[1],
        node_id[2],
        node_id[3],
        node_id[4],
        node_id[5] | 0xC0,
    ])
}

#[cfg(feature = "ble-peripheral")]
#[inline(never)]
fn process_ble_write_chunk(
    slot: usize,
    reasm: &mut BleChunkReassembler<BLE_AUTH_MAX_FRAME_LEN>,
    data: &[u8],
    now_ms: u64,
) {
    let mut rx_frame = [0u8; BLE_AUTH_MAX_FRAME_LEN];
    if let Ok(Some(done)) = reasm.push_chunk(data, now_ms, &mut rx_frame) {
        if let Some(src) = rx_frame.get(..done.len) {
            let is_auth = BleLinkAuthMsg::is_link_auth(src);
            let is_kslf = is_ble_auth_frame(src);
            let chan_ok = (done.chan == BleChannel::KestrelWire
                && !is_auth
                && !is_kslf
                && done.len <= LORA_MAX_FRAME_LEN)
                || (done.chan == BleChannel::LinkAuth
                    && is_auth
                    && done.len <= BLE_AUTH_MAX_FRAME_LEN)
                || (done.chan == BleChannel::AuthWire
                    && is_kslf
                    && done.len <= BLE_AUTH_MAX_FRAME_LEN);
            if chan_ok {
                let mut pkt = BleFramePkt {
                    slot,
                    target_slot: BLE_SLOT_ALL,
                    buf: [0u8; BLE_AUTH_MAX_FRAME_LEN],
                    len: done.len,
                    rssi: -45,
                };
                if let Some(dst) = pkt.buf.get_mut(..done.len) {
                    dst.copy_from_slice(src);
                    let _ = BLE_RX_QUEUE.try_send(pkt);
                }
            }
        }
    }
}

#[cfg(feature = "ble-peripheral")]
struct SlotScratch {
    reasm: BleChunkReassembler<BLE_AUTH_MAX_FRAME_LEN>,
    chunk_buf: [u8; 204],
}

#[cfg(feature = "ble-peripheral")]
#[inline(never)]
fn init_slot_scratch() -> &'static mut [SlotScratch; 4] {
    static SLOT_SCRATCH: StaticCell<[SlotScratch; 4]> = StaticCell::new();
    SLOT_SCRATCH.init_with(|| {
        core::array::from_fn(|_| SlotScratch {
            reasm: BleChunkReassembler::new_bounded(),
            chunk_buf: [0u8; 204],
        })
    })
}

#[cfg(feature = "ble-peripheral")]
#[inline(never)]
async fn notify_slot_frame<P: trouble_host::PacketPool>(
    rx_char: &Characteristic<heapless::Vec<u8, 244>>,
    conn: &GattConnection<'_, '_, P>,
    tx_pkt: &BleFramePkt,
    tx_seq: &mut u8,
    chunk_buf: &mut [u8; 204],
) {
    use embassy_time::{Duration, Timer};
    *tx_seq = tx_seq.wrapping_add(1);
    let mtu = conn.raw().att_mtu();
    let att_cap = if mtu >= 23 {
        usize::from(mtu).saturating_sub(3).clamp(20, 200)
    } else {
        20
    };
    let Some(frame_slice) = tx_pkt.buf.get(..tx_pkt.len) else {
        return;
    };
    let chan = if BleLinkAuthMsg::is_link_auth(frame_slice) {
        BleChannel::LinkAuth
    } else if is_ble_auth_frame(frame_slice) {
        BleChannel::AuthWire
    } else {
        BleChannel::KestrelWire
    };
    if let Ok(mut framer) = BleChunkFramer::new(chan, *tx_seq, frame_slice, att_cap) {
        let mut chunk_idx: u8 = 0;
        while let Ok(Some(clen)) = framer.next_chunk(chunk_buf) {
            if chunk_idx > 0 {
                Timer::after(Duration::from_millis(20)).await;
            }
            if let Some(chunk) = chunk_buf.get(..clen) {
                if rx_char.notify_raw(conn, chunk, false).await.is_err() {
                    break;
                }
            }
            chunk_idx = chunk_idx.saturating_add(1);
        }
    }
}

#[cfg(feature = "ble-peripheral")]
#[inline(never)]
fn init_ble_host_resources(
) -> &'static mut HostResources<DefaultPacketPool, CONNECTIONS_MAX, L2CAP_CHANNELS_MAX> {
    static HOST_RESOURCES: StaticCell<
        HostResources<DefaultPacketPool, CONNECTIONS_MAX, L2CAP_CHANNELS_MAX>,
    > = StaticCell::new();
    HOST_RESOURCES.init_with(HostResources::new)
}

/// Run the native nRF52840 BLE 5.0 piconet peripheral GATT server (up to 4 concurrent Centrals).
#[cfg(feature = "ble-peripheral")]
pub async fn run_ble_piconet(
    sdc: SoftdeviceController<'static>,
    local_info: PiconetInfoRecord,
    log: fn(&str),
) {
    use embassy_futures::join::{join, join4};
    use embassy_sync::blocking_mutex::raw::NoopRawMutex;
    use embassy_sync::mutex::Mutex;
    use embassy_time::{Duration, Instant, Timer};

    let resources = init_ble_host_resources();
    let local_addr = static_random_addr_from_node_id(local_info.node_id);
    let stack = trouble_host::new(sdc, resources)
        .set_random_address(local_addr)
        .build();
    let mut runner = stack.runner();
    let adv_lock = Mutex::<NoopRawMutex, _>::new(stack.peripheral());
    let active_mtu = [
        AtomicU16::new(0),
        AtomicU16::new(0),
        AtomicU16::new(0),
        AtomicU16::new(0),
    ];
    let adv_name = peripheral_adv_name();

    let mut info_raw = [0u8; PICONET_INFO_LEN];
    let _ = local_info.encode(&mut info_raw);
    let mut tx_store = [0u8; 244];
    let mut rx_store = [0u8; 244];

    let mut table: AttributeTable<'_, NoopRawMutex, 16> = AttributeTable::new();
    {
        let mut gap = table.add_service(Service::new(0x1800u16));
        let _ = gap.add_characteristic_ro(0x2a00u16, adv_name);
        let _ = gap.add_characteristic_ro(0x2a01u16, &[0x80u8, 0x07u8]);
        gap.build();
    }
    table.add_service(Service::new(0x1801u16));

    let (tx_char, rx_char) = {
        let mut ks = table.add_service(Service::new(svc_uuid()));
        let _info_char = ks.add_characteristic_ro(info_uuid(), &info_raw);
        let tx_c = ks
            .add_characteristic(
                tx_uuid(),
                [
                    CharacteristicProp::Write,
                    CharacteristicProp::WriteWithoutResponse,
                ],
                heapless::Vec::<u8, 244>::new(),
                &mut tx_store[..],
            )
            .build();
        let rx_c = ks
            .add_characteristic(
                rx_uuid(),
                [CharacteristicProp::Read, CharacteristicProp::Notify],
                heapless::Vec::<u8, 244>::new(),
                &mut rx_store[..],
            )
            .build();
        ks.build();
        (tx_c, rx_c)
    };

    let server =
        AttributeServer::<NoopRawMutex, DefaultPacketPool, 16, CONNECTIONS_MAX>::new(table);

    let svc_le = u128::from_be_bytes(BLE_PICONET_SERVICE_UUID).to_le_bytes();
    let mut adv_data = [0u8; 31];
    let adv_len = AdStructure::encode_slice(
        &[
            AdStructure::Flags(LE_GENERAL_DISCOVERABLE | BR_EDR_NOT_SUPPORTED),
            AdStructure::CompleteServiceUuids128(&[svc_le]),
        ],
        &mut adv_data[..],
    )
    .unwrap_or(0);

    let mut scan_data = [0u8; 31];
    let scan_len = AdStructure::encode_slice(
        &[AdStructure::CompleteLocalName(adv_name)],
        &mut scan_data[..],
    )
    .unwrap_or(0);

    let adv_slice = adv_data.get(..adv_len).unwrap_or(&[]);
    let scan_slice = scan_data.get(..scan_len).unwrap_or(&[]);

    let [scratch0, scratch1, scratch2, scratch3] = init_slot_scratch();
    let run_slot = |slot: usize, scratch: &'static mut SlotScratch| {
        let adv_lock = &adv_lock;
        let server = &server;
        let active_mtu = &active_mtu;
        let rx_char = &rx_char;
        async move {
            use embassy_futures::select::{select3, Either3};
            let (Some(slot_tx_q), Some(slot_disc_sig)) =
                (SLOT_TX_QUEUES.get(slot), BLE_DISCONNECT_SIGNALS.get(slot))
            else {
                return;
            };
            let mut slot_tx_seq: u8 = 0;
            loop {
                while slot_tx_q.try_receive().is_ok() {}
                let raw_conn = {
                    let mut peripheral = adv_lock.lock().await;
                    if slot == 0 {
                        let _ = BLE_EVENT_QUEUE.try_send(BleLinkEvent::Scanning);
                        log("[KESTREL BLE_DRV] role=peripheral transport=nrf_sdc state=advertising\r\n");
                    }
                    let acceptor = match peripheral
                        .advertise(
                            &Default::default(),
                            Advertisement::ConnectableScannableUndirected {
                                adv_data: adv_slice,
                                scan_data: scan_slice,
                            },
                        )
                        .await
                    {
                        Ok(a) => a,
                        Err(_) => {
                            drop(peripheral);
                            Timer::after(Duration::from_millis(500)).await;
                            continue;
                        }
                    };
                    match acceptor.accept().await {
                        Ok(c) => c,
                        Err(_) => {
                            drop(peripheral);
                            Timer::after(Duration::from_millis(200)).await;
                            continue;
                        }
                    }
                };
                let Ok(conn) = raw_conn.with_attribute_server(server) else {
                    Timer::after(Duration::from_millis(200)).await;
                    continue;
                };
                let init_mtu = conn.raw().att_mtu();
                if let Some(m) = active_mtu.get(slot) {
                    m.store(init_mtu, Ordering::Relaxed);
                }
                log("[KESTREL BLE_DRV] role=peripheral transport=nrf_sdc state=connected\r\n");
                let peer_placeholder = PiconetInfoRecord {
                    proto_ver: kestrel_core::piconet::KS_BLE_PROTO_VERSION,
                    node_id: [0u8; 8],
                    role_flags: kestrel_core::piconet::ROLE_FLAG_HANDHELD,
                    gw_family_mask: 0,
                    max_frame_len: 255,
                };
                let _ = BLE_EVENT_QUEUE.try_send(BleLinkEvent::ConnectedDeferred(
                    slot,
                    peer_placeholder,
                    -45,
                ));

                scratch.reasm.reset();
                let mut cccd_subscribed = false;
                slot_disc_sig.reset();

                loop {
                    match select3(conn.next(), slot_tx_q.receive(), slot_disc_sig.wait()).await {
                        Either3::Third(()) => {
                            if let Some(m) = active_mtu.get(slot) {
                                m.store(0, Ordering::Relaxed);
                            }
                            while slot_tx_q.try_receive().is_ok() {}
                            log("[KESTREL BLE_DRV] role=peripheral transport=nrf_sdc state=engine_disconnect\r\n");
                            let _ = BLE_EVENT_QUEUE.try_send(BleLinkEvent::Disconnected(slot));
                            break;
                        }
                        Either3::Second(tx_pkt) => {
                            if cccd_subscribed {
                                notify_slot_frame(
                                    rx_char,
                                    &conn,
                                    &tx_pkt,
                                    &mut slot_tx_seq,
                                    &mut scratch.chunk_buf,
                                )
                                .await;
                            }
                        }
                        Either3::First(GattConnectionEvent::Disconnected { .. }) => {
                            if let Some(m) = active_mtu.get(slot) {
                                m.store(0, Ordering::Relaxed);
                            }
                            while slot_tx_q.try_receive().is_ok() {}
                            log("[KESTREL BLE_DRV] role=peripheral transport=nrf_sdc state=disconnected\r\n");
                            let _ = BLE_EVENT_QUEUE.try_send(BleLinkEvent::Disconnected(slot));
                            break;
                        }
                        Either3::First(GattConnectionEvent::Gatt { event }) => {
                            if let Some(m) = active_mtu.get(slot) {
                                m.store(conn.raw().att_mtu(), Ordering::Relaxed);
                            }
                            match event {
                                GattEvent::Write(wev) => {
                                    let handle = wev.handle();
                                    let mut newly_subscribed = false;
                                    if rx_char.cccd_handle == Some(handle) {
                                        let sub_on = wev.with_data(|_off, data| {
                                            data.first().is_some_and(|&b| (b & 0x01) != 0)
                                        });
                                        if sub_on && !cccd_subscribed {
                                            cccd_subscribed = true;
                                            newly_subscribed = true;
                                        } else if !sub_on {
                                            cccd_subscribed = false;
                                        }
                                    } else if handle == tx_char.handle {
                                        let now_ms = Instant::now().as_millis();
                                        wev.with_data(|_off, data| {
                                            process_ble_write_chunk(
                                                slot,
                                                &mut scratch.reasm,
                                                data,
                                                now_ms,
                                            );
                                        });
                                    }
                                    if let Ok(reply) = wev.accept() {
                                        reply.send().await;
                                    }
                                    if newly_subscribed {
                                        log("[KESTREL BLE_DRV] role=peripheral transport=nrf_sdc state=subscribed\r\n");
                                        let _ = BLE_EVENT_QUEUE
                                            .try_send(BleLinkEvent::Subscribed(slot));
                                    }
                                }
                                GattEvent::Read(rev) => {
                                    if let Ok(reply) = rev.accept() {
                                        reply.send().await;
                                    }
                                }
                                GattEvent::Other(oev) => {
                                    if let Ok(reply) = oev.accept() {
                                        reply.send().await;
                                    }
                                }
                                GattEvent::NotAllowed(_) => {}
                            }
                        }
                        Either3::First(_) => {
                            if let Some(m) = active_mtu.get(slot) {
                                m.store(conn.raw().att_mtu(), Ordering::Relaxed);
                            }
                        }
                    }
                }
                Timer::after(Duration::from_millis(250)).await;
            }
        }
    };

    let tx_fut = async {
        loop {
            let tx_pkt = BLE_TX_QUEUE.receive().await;
            for (s, slot_mtu) in active_mtu.iter().enumerate() {
                if slot_mtu.load(Ordering::Relaxed) == 0 {
                    continue;
                }
                if tx_pkt.target_slot != BLE_SLOT_ALL && tx_pkt.target_slot != s {
                    continue;
                }
                if tx_pkt.slot == s {
                    continue;
                }
                if let Some(q) = SLOT_TX_QUEUES.get(s) {
                    let _ = q.try_send(tx_pkt);
                }
            }
        }
    };

    let runner_fut = async {
        loop {
            let _ = runner.run().await;
            Timer::after(Duration::from_millis(100)).await;
        }
    };

    let slots_fut = join4(
        run_slot(0, scratch0),
        run_slot(1, scratch1),
        run_slot(2, scratch2),
        run_slot(3, scratch3),
    );
    join(join(runner_fut, tx_fut), slots_fut).await;
}

/// Run the native nRF52840 BLE 5.0 piconet Central scanner + GATT Client.
#[cfg(not(feature = "ble-peripheral"))]
pub async fn run_ble_piconet(
    sdc: SoftdeviceController<'static>,
    local_info: PiconetInfoRecord,
    log: fn(&str),
) {
    use embassy_futures::join::join;
    use embassy_futures::select::{select, select3, Either, Either3};
    use embassy_time::{Duration, Instant, Timer};

    struct PiconetScanHandler {
        found: Signal<CriticalSectionRawMutex, (Address, i8)>,
        target_svc_le: [u8; 16],
    }

    impl EventHandler for PiconetScanHandler {
        fn on_adv_reports(&self, reports: LeAdvReportsIter<'_>) {
            for r in reports.flatten() {
                let data = r.data;
                // Match strictly on Kestrel's 128-bit KS-BLE-1 service UUID (all Kestrel
                // peripherals place CompleteServiceUuids128 in ADV_IND; never match raw names).
                if data.windows(16).any(|w| w == self.target_svc_le) {
                    let addr = Address {
                        kind: r.addr_kind,
                        addr: r.addr,
                    };
                    self.found.signal((addr, r.rssi));
                }
            }
        }
    }

    static HOST_RESOURCES: StaticCell<
        HostResources<DefaultPacketPool, CONNECTIONS_MAX, L2CAP_CHANNELS_MAX>,
    > = StaticCell::new();
    let resources = HOST_RESOURCES.init_with(HostResources::new);
    let local_addr = static_random_addr_from_node_id(local_info.node_id);
    let stack = trouble_host::new(sdc, resources)
        .set_random_address(local_addr)
        .build();
    let mut runner = stack.runner();
    let mut central = stack.central();

    let handler = PiconetScanHandler {
        found: Signal::new(),
        target_svc_le: u128::from_be_bytes(BLE_PICONET_SERVICE_UUID).to_le_bytes(),
    };

    let runner_fut = async {
        loop {
            let _ = runner.run_with_handler(&handler).await;
            Timer::after(Duration::from_millis(100)).await;
        }
    };

    let client_fut = async {
        let mut tx_seq: u8 = 0;
        Timer::after(Duration::from_millis(600)).await;
        loop {
            handler.found.reset();
            let _ = BLE_EVENT_QUEUE.try_send(BleLinkEvent::Scanning);
            log("[KESTREL BLE_DRV] role=central transport=nrf_sdc state=scanning\r\n");
            let scan_cfg = ScanConfig {
                active: true,
                ..Default::default()
            };
            let found_peer = {
                let mut scanner = Scanner::new(&mut central);
                match select(
                    scanner.scan(&scan_cfg),
                    Timer::after(Duration::from_secs(5)),
                )
                .await
                {
                    Either::First(Ok(session)) => {
                        let peer = handler.found.wait().await;
                        // Wait for nrf-sdc to finish disabling scanning before `central.connect()`
                        // issues `LE_Create_Connection` (`trouble-host 0.8` Drop only flags cancel
                        // without awaiting idle, causing immediate HCI CommandDisallowed).
                        // Bounded by 2 s (`KC-123` rider); on timeout, skip connecting, back off,
                        // and re-enter the loop (whose `scanner.scan()` is also 5 s bounded).
                        if let Either::Second(()) =
                            select(session.stop(), Timer::after(Duration::from_secs(2))).await
                        {
                            log("[KESTREL BLE_DRV] role=central transport=nrf_sdc state=scan_stop_timeout\r\n");
                            None
                        } else {
                            Some(peer)
                        }
                    }
                    Either::First(Err(_)) => None,
                    Either::Second(()) => {
                        log("[KESTREL BLE_DRV] role=central transport=nrf_sdc state=scan_start_timeout\r\n");
                        None
                    }
                }
            };
            let Some((target_addr, adv_rssi)) = found_peer else {
                Timer::after(Duration::from_millis(500)).await;
                continue;
            };
            let _ = BLE_EVENT_QUEUE.try_send(BleLinkEvent::Connecting);
            log("[KESTREL BLE_DRV] role=central transport=nrf_sdc state=connecting\r\n");

            let conn_cfg = ConnectConfig {
                connect_params: Default::default(),
                scan_config: ScanConfig {
                    active: true,
                    filter_accept_list: &[target_addr],
                    ..Default::default()
                },
            };
            let conn = match select(
                central.connect(&conn_cfg),
                Timer::after(Duration::from_secs(8)),
            )
            .await
            {
                Either::First(Ok(c)) => c,
                Either::First(Err(_)) => {
                    log("[KESTREL BLE_DRV] role=central transport=nrf_sdc state=connect_err\r\n");
                    Timer::after(Duration::from_millis(500)).await;
                    continue;
                }
                Either::Second(()) => {
                    log("[KESTREL BLE_DRV] role=central transport=nrf_sdc state=connect_timeout\r\n");
                    Timer::after(Duration::from_millis(500)).await;
                    continue;
                }
            };

            let client = match select(
                GattClient::<_, DefaultPacketPool, 10>::new(&stack, &conn),
                Timer::after(Duration::from_secs(8)),
            )
            .await
            {
                Either::First(Ok(c)) => c,
                Either::First(Err(_)) | Either::Second(()) => {
                    log("[KESTREL BLE_DRV] role=central transport=nrf_sdc state=gatt_init_timeout\r\n");
                    Timer::after(Duration::from_millis(500)).await;
                    continue;
                }
            };

            let io_fut = async {
                let setup_res = select(
                    async {
                        let svcs = client.services_by_uuid(&svc_uuid()).await.ok()?;
                        let service = svcs.first().cloned()?;
                        let info_c = client
                            .characteristic_by_uuid::<[u8; PICONET_INFO_LEN]>(
                                &service,
                                &info_uuid(),
                            )
                            .await
                            .ok()?;
                        let tx_c = client
                            .characteristic_by_uuid::<[u8]>(&service, &tx_uuid())
                            .await
                            .ok()?;
                        let rx_c = client
                            .characteristic_by_uuid::<[u8]>(&service, &rx_uuid())
                            .await
                            .ok()?;
                        let mut info_raw = [0u8; PICONET_INFO_LEN];
                        client
                            .read_characteristic(&info_c, &mut info_raw)
                            .await
                            .ok()?;
                        let Ok(peer_info) = PiconetInfoRecord::decode(&info_raw) else {
                            log("[KESTREL BLE_DRV] role=central transport=nrf_sdc state=bad_piconet_info\r\n");
                            return None;
                        };
                        let sub = client.subscribe(&rx_c, false).await.ok()?;
                        Some((tx_c, peer_info, sub))
                    },
                    Timer::after(Duration::from_secs(12)),
                )
                .await;
                let Either::First(Some((tx_c, peer_info, mut sub))) = setup_res else {
                    log("[KESTREL BLE_DRV] role=central transport=nrf_sdc state=gatt_setup_failed\r\n");
                    return;
                };

                log("[KESTREL BLE_DRV] role=central transport=nrf_sdc state=ready\r\n");
                let _ = BLE_EVENT_QUEUE.try_send(BleLinkEvent::Connected(
                    0,
                    peer_info,
                    i16::from(adv_rssi),
                ));

                let mut reasm = BleChunkReassembler::<BLE_AUTH_MAX_FRAME_LEN>::new_bounded();
                let mut rx_frame = [0u8; BLE_AUTH_MAX_FRAME_LEN];
                let mut chunk_buf = [0u8; 244];
                let Some(disc_sig) = BLE_DISCONNECT_SIGNALS.first() else {
                    return;
                };
                disc_sig.reset();

                loop {
                    match select3(sub.next(), BLE_TX_QUEUE.receive(), disc_sig.wait()).await {
                        Either3::Third(()) => {
                            log("[KESTREL BLE_DRV] role=central transport=nrf_sdc state=engine_disconnect\r\n");
                            return;
                        }
                        Either3::First(notif) => {
                            let now_ms = Instant::now().as_millis();
                            if let Ok(Some(done)) =
                                reasm.push_chunk(notif.as_ref(), now_ms, &mut rx_frame)
                            {
                                if let Some(src) = rx_frame.get(..done.len) {
                                    let is_auth = BleLinkAuthMsg::is_link_auth(src);
                                    let is_kslf = is_ble_auth_frame(src);
                                    let chan_ok = (done.chan == BleChannel::KestrelWire
                                        && !is_auth
                                        && !is_kslf
                                        && done.len <= LORA_MAX_FRAME_LEN)
                                        || (done.chan == BleChannel::LinkAuth
                                            && is_auth
                                            && done.len <= BLE_AUTH_MAX_FRAME_LEN)
                                        || (done.chan == BleChannel::AuthWire
                                            && is_kslf
                                            && done.len <= BLE_AUTH_MAX_FRAME_LEN);
                                    if chan_ok {
                                        let mut pkt = BleFramePkt {
                                            slot: 0,
                                            target_slot: BLE_SLOT_ALL,
                                            buf: [0u8; BLE_AUTH_MAX_FRAME_LEN],
                                            len: done.len,
                                            rssi: i16::from(adv_rssi),
                                        };
                                        if let Some(dst) = pkt.buf.get_mut(..done.len) {
                                            dst.copy_from_slice(src);
                                            let _ = BLE_RX_QUEUE.try_send(pkt);
                                        }
                                    }
                                }
                            }
                        }
                        Either3::Second(tx_pkt) => {
                            if tx_pkt.target_slot != BLE_SLOT_ALL && tx_pkt.target_slot != 0 {
                                continue;
                            }
                            tx_seq = tx_seq.wrapping_add(1);
                            let att_cap =
                                usize::from(conn.att_mtu()).saturating_sub(3).clamp(20, 240);
                            if let Some(frame_slice) = tx_pkt.buf.get(..tx_pkt.len) {
                                let chan = if BleLinkAuthMsg::is_link_auth(frame_slice) {
                                    BleChannel::LinkAuth
                                } else if is_ble_auth_frame(frame_slice) {
                                    BleChannel::AuthWire
                                } else {
                                    BleChannel::KestrelWire
                                };
                                if let Ok(mut framer) =
                                    BleChunkFramer::new(chan, tx_seq, frame_slice, att_cap)
                                {
                                    while let Ok(Some(clen)) = framer.next_chunk(&mut chunk_buf) {
                                        if let Some(chunk) = chunk_buf.get(..clen) {
                                            if client
                                                .write_characteristic(&tx_c, chunk)
                                                .await
                                                .is_err()
                                            {
                                                return;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            };

            let _ = select(client.task(), io_fut).await;
            log("[KESTREL BLE_DRV] role=central transport=nrf_sdc state=disconnected\r\n");
            let _ = BLE_EVENT_QUEUE.try_send(BleLinkEvent::Disconnected(0));
            Timer::after(Duration::from_millis(500)).await;
        }
    };

    join(runner_fut, client_fut).await;
}
