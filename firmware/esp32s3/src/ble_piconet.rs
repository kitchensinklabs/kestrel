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
use core::sync::atomic::{AtomicU16, Ordering};

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use esp_radio::ble::controller::BleConnector;
use kestrel_core::piconet::{
    BleChannel, BleChunkFramer, BleChunkReassembler, PiconetInfoRecord, BLE_PICONET_INFO_UUID,
    BLE_PICONET_RX_UUID, BLE_PICONET_SERVICE_UUID, BLE_PICONET_TX_UUID, PICONET_INFO_LEN,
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
    #[cfg(not(any(
        feature = "t3s3",
        feature = "xiao-s3",
        feature = "t5s3-pro",
        feature = "station-g2"
    )))]
    {
        b"KS-TDECK"
    }
}

/// Complete Kestrel wire frame passed between the BLE GATT task and `BenchApp`.
#[derive(Clone, Copy)]
pub struct BleFramePkt {
    /// Piconet peer slot index (`0..MAX_PICONET_PEERS`).
    pub slot: usize,
    /// Raw RFC-0002 Kestrel wire frame bytes.
    pub buf: [u8; LORA_MAX_FRAME_LEN],
    /// Valid byte length in `buf`.
    pub len: usize,
    /// Link RSSI in dBm.
    pub rssi: i16,
}

/// BLE piconet connection lifecycle event delivered to `BenchApp`.
#[derive(Clone, Copy)]
pub enum BleLinkEvent {
    /// Peer connected and `KS_PICONET_INFO` (or placeholder) obtained.
    Connected(usize, PiconetInfoRecord, i16),
    /// Peer disconnected.
    Disconnected(usize),
}

/// Inbound reassembled Kestrel wire frames from BLE -> `BenchApp`.
pub static BLE_RX_QUEUE: Channel<CriticalSectionRawMutex, BleFramePkt, 4> = Channel::new();
/// Outbound encrypted Kestrel wire frames from `BenchApp` -> BLE.
pub static BLE_TX_QUEUE: Channel<CriticalSectionRawMutex, BleFramePkt, 4> = Channel::new();
/// BLE connection state changes -> `BenchApp`.
pub static BLE_EVENT_QUEUE: Channel<CriticalSectionRawMutex, BleLinkEvent, 4> = Channel::new();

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

/// Run the native ESP32-S3 BLE 5.0 piconet peripheral GATT server (up to 4 concurrent Centrals).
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
    use embassy_sync::blocking_mutex::raw::NoopRawMutex;
    use embassy_sync::mutex::Mutex;
    use embassy_time::{Duration, Instant, Timer};

    let controller: ExternalController<_, 10> = ExternalController::new(connector);
    let mut resources: HostResources<_, DefaultPacketPool, CONNECTIONS_MAX, L2CAP_CHANNELS_MAX> =
        HostResources::new();
    let local_addr = static_random_addr_from_node_id(local_info.node_id);
    let stack = trouble_host::new(controller, &mut resources)
        .set_random_address(local_addr)
        .build();
    let mut runner = stack.runner();
    let adv_lock = Mutex::<NoopRawMutex, _>::new(stack.peripheral());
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
                &[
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
                &[CharacteristicProp::Read, CharacteristicProp::Notify],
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

    let adv_slice = &adv_data[..adv_len];
    let scan_slice = &scan_data[..scan_len];

    let run_slot = |slot: usize| {
        let adv_lock = &adv_lock;
        let server = &server;
        let active_mtu = &active_mtu;
        let name_str = core::str::from_utf8(adv_name).unwrap_or("KS-BLE");
        async move {
            loop {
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
                let _ =
                    BLE_EVENT_QUEUE.try_send(BleLinkEvent::Connected(slot, peer_placeholder, -45));

                let mut reasm = BleChunkReassembler::new();
                let mut rx_frame = [0u8; kestrel_core::piconet::BLE_MAX_FRAME_LEN];

                loop {
                    match conn.next().await {
                        GattConnectionEvent::Disconnected { .. } => {
                            if let Some(m) = active_mtu.get(slot) {
                                m.store(0, Ordering::Relaxed);
                            }
                            esp_println::println!(
                                "[KESTREL BLE_DRV] role=peripheral slot={} state=disconnected",
                                slot
                            );
                            let _ = BLE_EVENT_QUEUE.try_send(BleLinkEvent::Disconnected(slot));
                            break;
                        }
                        GattConnectionEvent::Gatt { event } => {
                            if let Some(m) = active_mtu.get(slot) {
                                m.store(conn.raw().att_mtu(), Ordering::Relaxed);
                            }
                            match event {
                                GattEvent::Write(wev) => {
                                    let handle = wev.handle();
                                    if handle == tx_char.handle {
                                        let now_ms = Instant::now().as_millis();
                                        let res = wev.with_data(|_off, data| {
                                            reasm.push_chunk(data, now_ms, &mut rx_frame)
                                        });
                                        if let Ok(Some(done)) = res {
                                            if done.chan == BleChannel::KestrelWire
                                                && done.len <= LORA_MAX_FRAME_LEN
                                            {
                                                let mut pkt = BleFramePkt {
                                                    slot,
                                                    buf: [0u8; LORA_MAX_FRAME_LEN],
                                                    len: done.len,
                                                    rssi: -45,
                                                };
                                                if let (Some(src), Some(dst)) = (
                                                    rx_frame.get(..done.len),
                                                    pkt.buf.get_mut(..done.len),
                                                ) {
                                                    dst.copy_from_slice(src);
                                                    let _ = BLE_RX_QUEUE.try_send(pkt);
                                                }
                                            }
                                        }
                                    }
                                    if let Ok(reply) = wev.accept() {
                                        reply.send().await;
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
                        _ => {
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
        let mut tx_seq: u8 = 0;
        let mut chunk_buf = [0u8; 244];
        loop {
            let tx_pkt = BLE_TX_QUEUE.receive().await;
            tx_seq = tx_seq.wrapping_add(1);
            // Clamp notification chunk size to the smallest active connection ATT_MTU - 3.
            let mut min_mtu: u16 = 0;
            for slot_mtu in &active_mtu {
                let m = slot_mtu.load(Ordering::Relaxed);
                if m > 0 && (min_mtu == 0 || m < min_mtu) {
                    min_mtu = m;
                }
            }
            let att_cap = if min_mtu >= 23 {
                usize::from(min_mtu).saturating_sub(3).clamp(20, 200)
            } else {
                20
            };
            if let Some(frame_slice) = tx_pkt.buf.get(..tx_pkt.len) {
                if let Ok(mut framer) =
                    BleChunkFramer::new(BleChannel::KestrelWire, tx_seq, frame_slice, att_cap)
                {
                    let mut chunk_idx: u8 = 0;
                    while let Ok(Some(clen)) = framer.next_chunk(&mut chunk_buf) {
                        if chunk_idx > 0 {
                            // Pace multi-chunk notifications across up to 4 concurrent Centrals
                            // so trouble-host's HCI ACL TX pool never overflows at MTU=23.
                            Timer::after(Duration::from_millis(30)).await;
                        }
                        if let Some(chunk) = chunk_buf.get(..clen) {
                            let _ = server.notify(&stack, rx_char.handle, chunk).await;
                        }
                        chunk_idx = chunk_idx.saturating_add(1);
                    }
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

    let slots_fut = join4(run_slot(0), run_slot(1), run_slot(2), run_slot(3));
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
    use embassy_futures::select::{select, Either};
    use embassy_sync::signal::Signal;
    use embassy_time::{Duration, Instant, Timer};

    struct PiconetScanHandler {
        found: Signal<CriticalSectionRawMutex, (Address, i8)>,
        target_svc_le: [u8; 16],
    }

    impl EventHandler for PiconetScanHandler {
        fn on_adv_reports(&self, reports: LeAdvReportsIter<'_>) {
            for r in reports.flatten() {
                let data = r.data;
                let has_name = data.windows(7).any(|w| w == b"KS-T3S3");
                let has_uuid = data.windows(16).any(|w| w == self.target_svc_le);
                if has_name || has_uuid {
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

                loop {
                    match select(sub.next(), BLE_TX_QUEUE.receive()).await {
                        Either::First(notif) => {
                            let now_ms = Instant::now().as_millis();
                            if let Ok(Some(done)) =
                                reasm.push_chunk(notif.as_ref(), now_ms, &mut rx_frame)
                            {
                                if done.chan == BleChannel::KestrelWire
                                    && done.len <= LORA_MAX_FRAME_LEN
                                {
                                    let mut pkt = BleFramePkt {
                                        slot: 0,
                                        buf: [0u8; LORA_MAX_FRAME_LEN],
                                        len: done.len,
                                        rssi: i16::from(adv_rssi),
                                    };
                                    if let (Some(src), Some(dst)) =
                                        (rx_frame.get(..done.len), pkt.buf.get_mut(..done.len))
                                    {
                                        dst.copy_from_slice(src);
                                        let _ = BLE_RX_QUEUE.try_send(pkt);
                                    }
                                }
                            }
                        }
                        Either::Second(tx_pkt) => {
                            tx_seq = tx_seq.wrapping_add(1);
                            let att_cap =
                                usize::from(conn.att_mtu()).saturating_sub(3).clamp(20, 240);
                            if let Some(frame_slice) = tx_pkt.buf.get(..tx_pkt.len) {
                                if let Ok(mut framer) = BleChunkFramer::new(
                                    BleChannel::KestrelWire,
                                    tx_seq,
                                    frame_slice,
                                    att_cap,
                                ) {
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
