// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Native ESP32-S3 BLE 5.0 `KS-BLE-1` Piconet Transport (`RFC-0006 §3`).
//!
//! - `--features ble-peripheral` (default on `t3s3`): BLE Piconet Peripheral / GATT Server
//!   advertising `BLE_PICONET_SERVICE_UUID` (`61006c13-f5e0-4462-a5b0-4142258f333c`) with
//!   `KS_PICONET_INFO` (40 B Read), `KS_PICONET_TX` (Write), and `KS_PICONET_RX` (Notify).
//! - Default Central (`tdeck`, `xiao-s3`, `t5s3-pro`): BLE Piconet Central / Scanner + GATT Client
//!   discovering Kestrel piconet peripherals, validating `KS_PICONET_INFO` fail-closed,
//!   subscribing to `RX`, and exchanging `KS-BLE-1` chunks carrying full encrypted Kestrel frames.

#[cfg(feature = "ble-peripheral")]
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU8, Ordering};

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use embassy_sync::signal::Signal;
use esp_radio::ble::controller::BleConnector;
use kestrel_core::piconet::{
    is_ble_auth_frame, BleChannel, BleChunkFramer, BleChunkReassembler, BleLinkAuthMsg,
    PiconetInfoRecord, BLE_AUTH_MAX_FRAME_LEN, BLE_PICONET_INFO_UUID, BLE_PICONET_RX_UUID,
    BLE_PICONET_SERVICE_UUID, BLE_PICONET_TX_UUID, PICONET_INFO_LEN,
};
use kestrel_core::wire::LORA_MAX_FRAME_LEN;
use trouble_host::prelude::*;

#[cfg(feature = "ble-peripheral")]
const CONNECTIONS_MAX: usize = 4;
#[cfg(feature = "ble-peripheral")]
const L2CAP_CHANNELS_MAX: usize = 9;

#[cfg(not(feature = "ble-peripheral"))]
const CONNECTIONS_MAX: usize = 1;
#[cfg(not(feature = "ble-peripheral"))]
const L2CAP_CHANNELS_MAX: usize = 3;

#[cfg(feature = "ble-peripheral")]
fn peripheral_adv_name() -> &'static [u8] {
    #[cfg(feature = "t3s3")]
    {
        b"KS-T3S3"
    }
    #[cfg(feature = "xiao-s3")]
    {
        b"KS-XIAO"
    }
    #[cfg(feature = "t5s3-pro")]
    {
        b"KS-T5S3"
    }
    #[cfg(feature = "station-g2")]
    {
        b"KS-STG2"
    }
    #[cfg(feature = "heltec-paper")]
    {
        b"KS-HPAP"
    }
    #[cfg(feature = "tdongle-s3")]
    {
        b"KS-TDONG"
    }
    #[cfg(not(any(
        feature = "t3s3",
        feature = "xiao-s3",
        feature = "t5s3-pro",
        feature = "station-g2",
        feature = "heltec-paper",
        feature = "tdongle-s3"
    )))]
    {
        b"KS-TDECK"
    }
}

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

/// BLE piconet connection lifecycle event delivered to `BenchApp`.
#[derive(Clone, Copy)]
#[allow(dead_code)]
pub enum BleLinkEvent {
    /// Central connected and already subscribed to RX notifications.
    Connected(usize, PiconetInfoRecord, i16),
    /// Peripheral accepted a link; waiting for remote Central to subscribe to RX CCCD.
    ConnectedDeferred(usize, PiconetInfoRecord, i16),
    /// Remote Central enabled RX CCCD notifications on `slot` (safe to emit `KSLA` v2 `Init`).
    Subscribed(usize),
    /// Peer disconnected.
    Disconnected(usize),
}

/// Sentinel slot value for locally-originated frames broadcast to all connected BLE slots.
pub const BLE_SLOT_ALL: usize = usize::MAX;
/// Slot index used for the optional Central cross-piconet uplink on 4-slot peripheral hubs.
#[cfg(feature = "ble-peripheral")]
const UPLINK_SLOT: usize = 3;

/// Inbound reassembled Kestrel wire frames from BLE -> `BenchApp`.
pub static BLE_RX_QUEUE: Channel<CriticalSectionRawMutex, BleFramePkt, 4> = Channel::new();
/// Outbound encrypted Kestrel wire frames from `BenchApp` -> BLE.
pub static BLE_TX_QUEUE: Channel<CriticalSectionRawMutex, BleFramePkt, 8> = Channel::new();
/// BLE connection state changes -> `BenchApp`.
pub static BLE_EVENT_QUEUE: Channel<CriticalSectionRawMutex, BleLinkEvent, 4> = Channel::new();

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
static UPLINK_TX_QUEUE: Channel<CriticalSectionRawMutex, BleFramePkt, 4> = Channel::new();
#[cfg(feature = "ble-peripheral")]
static BLE_UPLINK_ENABLED: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "ble-peripheral")]
static BLE_UPLINK_CONNECTED: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "ble-peripheral")]
static BLE_UPLINK_WAKE: Signal<CriticalSectionRawMutex, ()> = Signal::new();
#[cfg(feature = "ble-peripheral")]
static BLE_UPLINK_HAS_TARGET: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "ble-peripheral")]
static BLE_UPLINK_TARGET_ID: [AtomicU8; 8] = [
    AtomicU8::new(0),
    AtomicU8::new(0),
    AtomicU8::new(0),
    AtomicU8::new(0),
    AtomicU8::new(0),
    AtomicU8::new(0),
    AtomicU8::new(0),
    AtomicU8::new(0),
];

/// Enable or disable Slot 3's cross-piconet Central uplink targeting a specific 64-bit `NodeId`.
#[cfg(feature = "ble-peripheral")]
pub fn configure_uplink(enabled: bool, target_id: Option<[u8; 8]>) {
    if let Some(id) = target_id {
        for (slot, &b) in BLE_UPLINK_TARGET_ID.iter().zip(id.iter()) {
            slot.store(b, Ordering::Relaxed);
        }
        BLE_UPLINK_HAS_TARGET.store(true, Ordering::Release);
    } else if !enabled {
        BLE_UPLINK_HAS_TARGET.store(false, Ordering::Release);
    }
    BLE_UPLINK_ENABLED.store(
        enabled && BLE_UPLINK_HAS_TARGET.load(Ordering::Acquire),
        Ordering::Release,
    );
    BLE_UPLINK_WAKE.signal(());
}

#[cfg(feature = "ble-peripheral")]
fn load_uplink_target_id() -> Option<[u8; 8]> {
    if !BLE_UPLINK_HAS_TARGET.load(Ordering::Acquire) {
        return None;
    }
    let mut id = [0u8; 8];
    for (dst, slot) in id.iter_mut().zip(BLE_UPLINK_TARGET_ID.iter()) {
        *dst = slot.load(Ordering::Relaxed);
    }
    if id.iter().all(|&b| b == 0) {
        None
    } else {
        Some(id)
    }
}

#[cfg(feature = "ble-peripheral")]
#[inline(never)]
async fn notify_slot_frame<P: trouble_host::PacketPool>(
    rx_char: &Characteristic<heapless::Vec<u8, 244>>,
    conn: &GattConnection<'_, '_, P>,
    tx_pkt: &BleFramePkt,
    tx_seq: &mut u8,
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
    let mut chunk_buf = [0u8; 204];
    if let Ok(mut framer) = BleChunkFramer::new(chan, *tx_seq, frame_slice, att_cap) {
        let mut chunk_idx: u8 = 0;
        while let Ok(Some(clen)) = framer.next_chunk(&mut chunk_buf) {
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

/// Returns `true` when the optional Slot 3 cross-piconet Central uplink is connected.
#[cfg(feature = "ble-peripheral")]
#[must_use]
pub fn is_uplink_connected() -> bool {
    BLE_UPLINK_CONNECTED.load(Ordering::Relaxed)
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

/// Run the native ESP32-S3 BLE 5.0 piconet peripheral GATT server (up to 4 concurrent Centrals,
/// with Slot 3 dynamically switchable into a Central cross-piconet uplink to e.g. `KS-T3S3`).
#[cfg(feature = "ble-peripheral")]
pub async fn run_ble_piconet(
    connector: BleConnector<'_>,
    local_info: PiconetInfoRecord,
    enabled: bool,
) {
    if !enabled {
        esp_println::println!("[KESTREL BLE_DRV] state=disabled reason=fault_mode");
        core::future::pending::<()>().await;
    }
    use embassy_futures::join::{join, join4};
    use embassy_futures::select::{select, select3, Either, Either3};
    use embassy_sync::blocking_mutex::raw::NoopRawMutex;
    use embassy_sync::mutex::Mutex;
    use embassy_time::{Duration, Instant, Timer};

    struct UplinkScanHandler {
        found: Signal<CriticalSectionRawMutex, (Address, i8)>,
        local_addr: Address,
        target_svc_le: [u8; 16],
    }

    impl EventHandler for UplinkScanHandler {
        fn on_adv_reports(&self, reports: LeAdvReportsIter<'_>) {
            if !BLE_UPLINK_ENABLED.load(Ordering::Relaxed)
                || !BLE_UPLINK_HAS_TARGET.load(Ordering::Relaxed)
            {
                return;
            }
            for r in reports.flatten() {
                let addr = Address {
                    kind: r.addr_kind,
                    addr: r.addr,
                };
                if addr == self.local_addr {
                    continue;
                }
                if r.data.windows(16).any(|w| w == self.target_svc_le) {
                    self.found.signal((addr, r.rssi));
                }
            }
        }
    }

    let controller: ExternalController<_, 10> = ExternalController::new(connector);
    let mut resources: HostResources<_, DefaultPacketPool, CONNECTIONS_MAX, L2CAP_CHANNELS_MAX> =
        HostResources::new();
    let local_addr = static_random_addr_from_node_id(local_info.node_id);
    let stack = trouble_host::new(controller, &mut resources)
        .set_random_address(local_addr)
        .build();
    let mut runner = stack.runner();
    let adv_lock = Mutex::<NoopRawMutex, _>::new(stack.peripheral());
    let uplink_handler = UplinkScanHandler {
        found: Signal::new(),
        local_addr,
        target_svc_le: u128::from_be_bytes(BLE_PICONET_SERVICE_UUID).to_le_bytes(),
    };
    // Track minimum negotiated ATT_MTU across active centrals so notifications never exceed
    // a BLE 4.2 (MTU=23) peer's ATT payload limit while still bursting up to 200 B on BLE 5.0.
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

    // Put the 128-bit KS-BLE-1 Service UUID directly in primary ADV_IND (21 B <= 31 B)
    // so both passive and active scanners discover Kestrel peripherals immediately; put the
    // board name in SCAN_RSP for human-readable Web Bluetooth / scanner display.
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

    let run_slot = |slot: usize| {
        let adv_lock = &adv_lock;
        let server = &server;
        let active_mtu = &active_mtu;
        let rx_char = &rx_char;
        let name_str = core::str::from_utf8(adv_name).unwrap_or("KS-BLE");
        async move {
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
                    esp_println::println!(
                        "[KESTREL BLE_DRV] role=peripheral slot={} state=advertising name={}",
                        slot,
                        name_str
                    );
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
                esp_println::println!(
                    "[KESTREL BLE_DRV] role=peripheral slot={} state=connected mtu={}",
                    slot,
                    init_mtu
                );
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

                let mut reasm = BleChunkReassembler::new();
                let mut rx_frame = [0u8; kestrel_core::piconet::BLE_MAX_FRAME_LEN];
                let mut cccd_subscribed = false;
                slot_disc_sig.reset();

                loop {
                    match select3(conn.next(), slot_tx_q.receive(), slot_disc_sig.wait()).await {
                        Either3::Third(()) => {
                            if let Some(m) = active_mtu.get(slot) {
                                m.store(0, Ordering::Relaxed);
                            }
                            while slot_tx_q.try_receive().is_ok() {}
                            esp_println::println!(
                                "[KESTREL BLE_DRV] role=peripheral slot={} state=engine_disconnect",
                                slot
                            );
                            let _ = BLE_EVENT_QUEUE.try_send(BleLinkEvent::Disconnected(slot));
                            break;
                        }
                        Either3::Second(tx_pkt) => {
                            if cccd_subscribed {
                                notify_slot_frame(rx_char, &conn, &tx_pkt, &mut slot_tx_seq).await;
                            }
                        }
                        Either3::First(GattConnectionEvent::Disconnected { .. }) => {
                            if let Some(m) = active_mtu.get(slot) {
                                m.store(0, Ordering::Relaxed);
                            }
                            while slot_tx_q.try_receive().is_ok() {}
                            esp_println::println!(
                                "[KESTREL BLE_DRV] role=peripheral slot={} state=disconnected",
                                slot
                            );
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
                                        let res = wev.with_data(|_off, data| {
                                            reasm.push_chunk(data, now_ms, &mut rx_frame)
                                        });
                                        if let Ok(Some(done)) = res {
                                            if let Some(src) = rx_frame.get(..done.len) {
                                                let is_auth = BleLinkAuthMsg::is_link_auth(src);
                                                let is_kslf = is_ble_auth_frame(src);
                                                let chan_ok = (done.chan
                                                    == BleChannel::KestrelWire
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
                                    if let Ok(reply) = wev.accept() {
                                        reply.send().await;
                                    }
                                    if newly_subscribed {
                                        esp_println::println!(
                                            "[KESTREL BLE_DRV] role=peripheral slot={} state=subscribed",
                                            slot
                                        );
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

    let run_hybrid_slot_3 = async {
        let slot = UPLINK_SLOT;
        let name_str = core::str::from_utf8(adv_name).unwrap_or("KS-BLE");
        let (Some(slot_tx_q), Some(slot_disc_sig), Some(slot_mtu)) = (
            SLOT_TX_QUEUES.get(slot),
            BLE_DISCONNECT_SIGNALS.get(slot),
            active_mtu.get(slot),
        ) else {
            return;
        };
        let mut scanner = Some(Scanner::new(stack.central()));
        let mut slot_tx_seq: u8 = 0;
        let mut uplink_tx_seq: u8 = 0;
        let mut rx_frame = [0u8; kestrel_core::piconet::BLE_MAX_FRAME_LEN];
        let mut chunk_buf = [0u8; 244];
        loop {
            while slot_tx_q.try_receive().is_ok() {}
            if !BLE_UPLINK_ENABLED.load(Ordering::Acquire) {
                BLE_UPLINK_CONNECTED.store(false, Ordering::Relaxed);
                BLE_UPLINK_WAKE.reset();
                let raw_conn = {
                    let mut peripheral = match select(adv_lock.lock(), BLE_UPLINK_WAKE.wait()).await
                    {
                        Either::First(p) => p,
                        Either::Second(()) => continue,
                    };
                    if BLE_UPLINK_ENABLED.load(Ordering::Acquire) {
                        drop(peripheral);
                        continue;
                    }
                    esp_println::println!(
                        "[KESTREL BLE_DRV] role=peripheral slot={} state=advertising name={}",
                        slot,
                        name_str
                    );
                    let acceptor = match select(
                        peripheral.advertise(
                            &Default::default(),
                            Advertisement::ConnectableScannableUndirected {
                                adv_data: adv_slice,
                                scan_data: scan_slice,
                            },
                        ),
                        BLE_UPLINK_WAKE.wait(),
                    )
                    .await
                    {
                        Either::First(Ok(a)) => a,
                        Either::First(Err(_)) => {
                            drop(peripheral);
                            Timer::after(Duration::from_millis(500)).await;
                            continue;
                        }
                        Either::Second(()) => {
                            drop(peripheral);
                            continue;
                        }
                    };
                    match select(acceptor.accept(), BLE_UPLINK_WAKE.wait()).await {
                        Either::First(Ok(c)) => c,
                        Either::First(Err(_)) => {
                            drop(peripheral);
                            Timer::after(Duration::from_millis(200)).await;
                            continue;
                        }
                        Either::Second(()) => {
                            drop(peripheral);
                            continue;
                        }
                    }
                };
                let Ok(conn) = raw_conn.with_attribute_server(&server) else {
                    Timer::after(Duration::from_millis(200)).await;
                    continue;
                };
                let init_mtu = conn.raw().att_mtu();
                slot_mtu.store(init_mtu, Ordering::Relaxed);
                esp_println::println!(
                    "[KESTREL BLE_DRV] role=peripheral slot={} state=connected mtu={}",
                    slot,
                    init_mtu
                );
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
                let mut reasm = BleChunkReassembler::new();
                let mut cccd_subscribed = false;
                slot_disc_sig.reset();
                loop {
                    match select3(
                        conn.next(),
                        select(BLE_UPLINK_WAKE.wait(), slot_disc_sig.wait()),
                        slot_tx_q.receive(),
                    )
                    .await
                    {
                        Either3::Third(tx_pkt) => {
                            if cccd_subscribed {
                                notify_slot_frame(&rx_char, &conn, &tx_pkt, &mut slot_tx_seq).await;
                            }
                        }
                        Either3::Second(Either::Second(())) => {
                            slot_mtu.store(0, Ordering::Relaxed);
                            while slot_tx_q.try_receive().is_ok() {}
                            esp_println::println!(
                                "[KESTREL BLE_DRV] role=peripheral slot={} state=engine_disconnect",
                                slot
                            );
                            let _ = BLE_EVENT_QUEUE.try_send(BleLinkEvent::Disconnected(slot));
                            break;
                        }
                        Either3::Second(Either::First(())) => {
                            if BLE_UPLINK_ENABLED.load(Ordering::Acquire) {
                                slot_mtu.store(0, Ordering::Relaxed);
                                while slot_tx_q.try_receive().is_ok() {}
                                esp_println::println!(
                                    "[KESTREL BLE_DRV] role=peripheral slot={} state=preempted_for_uplink",
                                    slot
                                );
                                let _ = BLE_EVENT_QUEUE.try_send(BleLinkEvent::Disconnected(slot));
                                break;
                            }
                        }
                        Either3::First(GattConnectionEvent::Disconnected { .. }) => {
                            slot_mtu.store(0, Ordering::Relaxed);
                            while slot_tx_q.try_receive().is_ok() {}
                            esp_println::println!(
                                "[KESTREL BLE_DRV] role=peripheral slot={} state=disconnected",
                                slot
                            );
                            let _ = BLE_EVENT_QUEUE.try_send(BleLinkEvent::Disconnected(slot));
                            break;
                        }
                        Either3::First(GattConnectionEvent::Gatt { event }) => {
                            slot_mtu.store(conn.raw().att_mtu(), Ordering::Relaxed);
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
                                        let res = wev.with_data(|_off, data| {
                                            reasm.push_chunk(data, now_ms, &mut rx_frame)
                                        });
                                        if let Ok(Some(done)) = res {
                                            if let Some(src) = rx_frame.get(..done.len) {
                                                let is_auth = BleLinkAuthMsg::is_link_auth(src);
                                                let is_kslf = is_ble_auth_frame(src);
                                                let chan_ok = (done.chan
                                                    == BleChannel::KestrelWire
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
                                    if let Ok(reply) = wev.accept() {
                                        reply.send().await;
                                    }
                                    if newly_subscribed {
                                        esp_println::println!(
                                            "[KESTREL BLE_DRV] role=peripheral slot={} state=subscribed",
                                            slot
                                        );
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
                            slot_mtu.store(conn.raw().att_mtu(), Ordering::Relaxed);
                        }
                    }
                }
                Timer::after(Duration::from_millis(250)).await;
                continue;
            }

            // Cross-piconet Central Uplink mode on Slot 3 (connects to target peripheral e.g. KS-T3S3).
            BLE_UPLINK_WAKE.reset();
            uplink_handler.found.reset();
            let Some(mut sc) = scanner.take() else {
                Timer::after(Duration::from_millis(250)).await;
                continue;
            };
            esp_println::println!("[KESTREL BLE_DRV] role=uplink slot=3 state=scanning");
            let scan_cfg = ScanConfig {
                active: true,
                ..Default::default()
            };
            let found_peer = {
                match sc.scan(&scan_cfg).await {
                    Ok(_session) => {
                        match select(uplink_handler.found.wait(), BLE_UPLINK_WAKE.wait()).await {
                            Either::First(peer) => Ok(Some(peer)),
                            Either::Second(()) => Ok(None),
                        }
                    }
                    Err(_) => Err(()),
                }
            };
            let found_peer = match found_peer {
                Ok(p) => p,
                Err(()) => {
                    scanner = Some(sc);
                    Timer::after(Duration::from_millis(600)).await;
                    continue;
                }
            };
            let Some((target_addr, adv_rssi)) = found_peer else {
                scanner = Some(sc);
                continue;
            };
            if !BLE_UPLINK_ENABLED.load(Ordering::Acquire) {
                scanner = Some(sc);
                continue;
            }
            esp_println::println!(
                "[KESTREL BLE_DRV] role=uplink slot=3 state=connecting rssi={}",
                adv_rssi
            );
            let mut central_ref = sc.into_inner();
            let conn_cfg = ConnectConfig {
                connect_params: Default::default(),
                scan_config: ScanConfig {
                    active: true,
                    filter_accept_list: &[target_addr],
                    ..Default::default()
                },
            };
            let conn = match select3(
                central_ref.connect(&conn_cfg),
                Timer::after(Duration::from_secs(8)),
                BLE_UPLINK_WAKE.wait(),
            )
            .await
            {
                Either3::First(Ok(c)) => c,
                _ => {
                    esp_println::println!(
                        "[KESTREL BLE_DRV] role=uplink slot=3 state=connect_retry"
                    );
                    scanner = Some(Scanner::new(central_ref));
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
                _ => {
                    esp_println::println!(
                        "[KESTREL BLE_DRV] role=uplink slot=3 state=gatt_init_timeout"
                    );
                    scanner = Some(Scanner::new(central_ref));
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
                        let peer_info = PiconetInfoRecord::decode(&info_raw).ok()?;
                        let expected_target = load_uplink_target_id()?;
                        if peer_info.node_id != expected_target {
                            esp_println::println!(
                                "[KESTREL BLE_DRV] role=uplink slot=3 state=target_mismatch"
                            );
                            return None;
                        }
                        let sub = client.subscribe(&rx_c, false).await.ok()?;
                        Some((tx_c, peer_info, sub))
                    },
                    Timer::after(Duration::from_secs(12)),
                )
                .await;
                let Either::First(Some((tx_c, peer_info, mut sub))) = setup_res else {
                    esp_println::println!(
                        "[KESTREL BLE_DRV] role=uplink slot=3 state=gatt_setup_failed"
                    );
                    return;
                };
                BLE_UPLINK_CONNECTED.store(true, Ordering::Release);
                esp_println::println!(
                    "[KESTREL BLE_DRV] role=uplink slot=3 state=ready mtu={}",
                    conn.att_mtu()
                );
                let _ = BLE_EVENT_QUEUE.try_send(BleLinkEvent::Connected(
                    slot,
                    peer_info,
                    i16::from(adv_rssi),
                ));
                let mut reasm = BleChunkReassembler::new();
                slot_disc_sig.reset();
                loop {
                    match select3(
                        sub.next(),
                        UPLINK_TX_QUEUE.receive(),
                        select(BLE_UPLINK_WAKE.wait(), slot_disc_sig.wait()),
                    )
                    .await
                    {
                        Either3::Third(Either::Second(())) => {
                            esp_println::println!(
                                "[KESTREL BLE_DRV] role=uplink slot=3 state=engine_disconnect"
                            );
                            return;
                        }
                        Either3::Third(Either::First(())) => {
                            if !BLE_UPLINK_ENABLED.load(Ordering::Acquire) {
                                return;
                            }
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
                                            slot,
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
                            uplink_tx_seq = uplink_tx_seq.wrapping_add(1);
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
                                    BleChunkFramer::new(chan, uplink_tx_seq, frame_slice, att_cap)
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
            let was_connected = BLE_UPLINK_CONNECTED.swap(false, Ordering::AcqRel);
            while UPLINK_TX_QUEUE.try_receive().is_ok() {}
            if was_connected {
                esp_println::println!("[KESTREL BLE_DRV] role=uplink slot=3 state=disconnected");
                let _ = BLE_EVENT_QUEUE.try_send(BleLinkEvent::Disconnected(slot));
            }
            scanner = Some(Scanner::new(central_ref));
            Timer::after(Duration::from_millis(500)).await;
        }
    };

    let tx_fut = async {
        loop {
            let tx_pkt = BLE_TX_QUEUE.receive().await;
            if BLE_UPLINK_CONNECTED.load(Ordering::Acquire)
                && tx_pkt.slot != UPLINK_SLOT
                && (tx_pkt.target_slot == BLE_SLOT_ALL || tx_pkt.target_slot == UPLINK_SLOT)
            {
                let _ = UPLINK_TX_QUEUE.try_send(tx_pkt);
            }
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
            let _ = runner.run_with_handler(&uplink_handler).await;
            Timer::after(Duration::from_millis(100)).await;
        }
    };

    let slots_fut = join4(run_slot(0), run_slot(1), run_slot(2), run_hybrid_slot_3);
    join(join(runner_fut, tx_fut), slots_fut).await;
}

/// Run the native ESP32-S3 BLE 5.0 piconet central scanner + GATT client (`T-Deck`, `XIAO-S3`, `T5-S3 Pro`).
#[cfg(not(feature = "ble-peripheral"))]
pub async fn run_ble_piconet(
    connector: BleConnector<'_>,
    local_info: PiconetInfoRecord,
    enabled: bool,
) {
    if !enabled {
        esp_println::println!("[KESTREL BLE_DRV] state=disabled reason=fault_mode");
        core::future::pending::<()>().await;
    }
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

    let controller: ExternalController<_, 10> = ExternalController::new(connector);
    let mut resources: HostResources<_, DefaultPacketPool, CONNECTIONS_MAX, L2CAP_CHANNELS_MAX> =
        HostResources::new();
    let local_addr = static_random_addr_from_node_id(local_info.node_id);
    let stack = trouble_host::new(controller, &mut resources)
        .set_random_address(local_addr)
        .build();
    let mut runner = stack.runner();
    let central = stack.central();
    let mut scanner = Scanner::new(central);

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
        // Brief settle so peripheral finishes boot banner before initial scan.
        Timer::after(Duration::from_millis(800)).await;
        loop {
            handler.found.reset();
            esp_println::println!("[KESTREL BLE_DRV] role=central state=scanning");
            let scan_cfg = ScanConfig {
                active: true,
                ..Default::default()
            };
            let found_peer = {
                match scanner.scan(&scan_cfg).await {
                    Ok(_session) => handler.found.wait().await,
                    Err(_) => {
                        Timer::after(Duration::from_millis(500)).await;
                        continue;
                    }
                }
            };
            let (target_addr, adv_rssi) = found_peer;
            esp_println::println!(
                "[KESTREL BLE_DRV] role=central state=connecting rssi={}",
                adv_rssi
            );

            let mut central_ref = scanner.into_inner();
            let conn_cfg = ConnectConfig {
                connect_params: Default::default(),
                scan_config: ScanConfig {
                    active: true,
                    filter_accept_list: &[target_addr],
                    ..Default::default()
                },
            };
            let conn = match select(
                central_ref.connect(&conn_cfg),
                Timer::after(Duration::from_secs(8)),
            )
            .await
            {
                Either::First(Ok(c)) => c,
                Either::First(Err(_)) | Either::Second(()) => {
                    esp_println::println!("[KESTREL BLE_DRV] role=central state=connect_timeout");
                    scanner = Scanner::new(central_ref);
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
                    esp_println::println!("[KESTREL BLE_DRV] role=central state=gatt_init_timeout");
                    scanner = Scanner::new(central_ref);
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
                            esp_println::println!(
                                "[KESTREL BLE_DRV] role=central state=bad_piconet_info"
                            );
                            return None;
                        };
                        let sub = client.subscribe(&rx_c, false).await.ok()?;
                        Some((tx_c, peer_info, sub))
                    },
                    Timer::after(Duration::from_secs(12)),
                )
                .await;
                let Either::First(Some((tx_c, peer_info, mut sub))) = setup_res else {
                    esp_println::println!("[KESTREL BLE_DRV] role=central state=gatt_setup_failed");
                    return;
                };

                esp_println::println!(
                    "[KESTREL BLE_DRV] role=central state=ready mtu={}",
                    conn.att_mtu()
                );
                let _ = BLE_EVENT_QUEUE.try_send(BleLinkEvent::Connected(
                    0,
                    peer_info,
                    i16::from(adv_rssi),
                ));

                let mut reasm = BleChunkReassembler::new();
                let mut rx_frame = [0u8; kestrel_core::piconet::BLE_MAX_FRAME_LEN];
                let mut chunk_buf = [0u8; 244];
                BLE_DISCONNECT_SIGNALS[0].reset();

                loop {
                    match select3(
                        sub.next(),
                        BLE_TX_QUEUE.receive(),
                        BLE_DISCONNECT_SIGNALS[0].wait(),
                    )
                    .await
                    {
                        Either3::Third(()) => {
                            esp_println::println!(
                                "[KESTREL BLE_DRV] role=central state=engine_disconnect"
                            );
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
            esp_println::println!("[KESTREL BLE_DRV] role=central state=disconnected");
            let _ = BLE_EVENT_QUEUE.try_send(BleLinkEvent::Disconnected(0));
            scanner = Scanner::new(central_ref);
            Timer::after(Duration::from_millis(500)).await;
        }
    };

    join(runner_fut, client_fut).await;
}
