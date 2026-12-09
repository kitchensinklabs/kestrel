// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Native ESP32-S3 BLE 5.0 `KS-BLE-1` Piconet Transport (`RFC-0006 §3`).
//!
//! - `--features t3s3`: BLE Piconet Peripheral / GATT Server advertising
//!   `BLE_PICONET_SERVICE_UUID` (`61006c13-f5e0-4462-a5b0-4142258f333c`) with
//!   `KS_PICONET_INFO` (40 B Read), `KS_PICONET_TX` (Write), and `KS_PICONET_RX` (Notify).
//! - `--features tdeck`: BLE Piconet Central / Scanner + GATT Client discovering
//!   Kestrel piconet peripherals, reading `KS_PICONET_INFO`, subscribing to `RX`,
//!   and exchanging `KS-BLE-1` chunks carrying full encrypted Kestrel wire frames.

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use esp_radio::ble::controller::BleConnector;
use kestrel_core::piconet::{
    BleChannel, BleChunkFramer, BleChunkReassembler, PiconetInfoRecord, BLE_PICONET_INFO_UUID,
    BLE_PICONET_RX_UUID, BLE_PICONET_SERVICE_UUID, BLE_PICONET_TX_UUID, PICONET_INFO_LEN,
};
use kestrel_core::wire::LORA_MAX_FRAME_LEN;
use trouble_host::prelude::*;

#[cfg(feature = "t3s3")]
const CONNECTIONS_MAX: usize = 2;
#[cfg(feature = "t3s3")]
const L2CAP_CHANNELS_MAX: usize = 5;

#[cfg(not(feature = "t3s3"))]
const CONNECTIONS_MAX: usize = 1;
#[cfg(not(feature = "t3s3"))]
const L2CAP_CHANNELS_MAX: usize = 3;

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

/// Run the native ESP32-S3 BLE 5.0 piconet peripheral GATT server (`T3-S3`, 2 concurrent Centrals).
#[cfg(feature = "t3s3")]
pub async fn run_ble_piconet(connector: BleConnector<'_>, local_info: PiconetInfoRecord) {
    use embassy_futures::join::join4;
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

    let mut info_raw = [0u8; PICONET_INFO_LEN];
    let _ = local_info.encode(&mut info_raw);
    let mut tx_store = [0u8; 244];
    let mut rx_store = [0u8; 244];

    let mut table: AttributeTable<'_, NoopRawMutex, 16> = AttributeTable::new();
    {
        let mut gap = table.add_service(Service::new(0x1800u16));
        let _ = gap.add_characteristic_ro(0x2a00u16, b"KS-T3S3");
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

    let mut adv_data = [0u8; 31];
    let adv_len = AdStructure::encode_slice(
        &[
            AdStructure::Flags(LE_GENERAL_DISCOVERABLE | BR_EDR_NOT_SUPPORTED),
            AdStructure::CompleteLocalName(b"KS-T3S3"),
        ],
        &mut adv_data[..],
    )
    .unwrap_or(0);

    let svc_le = u128::from_be_bytes(BLE_PICONET_SERVICE_UUID).to_le_bytes();
    let mut scan_data = [0u8; 31];
    let scan_len = AdStructure::encode_slice(
        &[AdStructure::CompleteServiceUuids128(&[svc_le])],
        &mut scan_data[..],
    )
    .unwrap_or(0);

    let adv_slice = &adv_data[..adv_len];
    let scan_slice = &scan_data[..scan_len];

    let run_slot = |slot: usize| {
        let adv_lock = &adv_lock;
        let server = &server;
        async move {
            loop {
                let raw_conn = {
                    let mut peripheral = adv_lock.lock().await;
                    esp_println::println!(
                        "[KESTREL BLE_DRV] role=peripheral slot={} state=advertising name=KS-T3S3",
                        slot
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
                esp_println::println!(
                    "[KESTREL BLE_DRV] role=peripheral slot={} state=connected",
                    slot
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
                            esp_println::println!(
                                "[KESTREL BLE_DRV] role=peripheral slot={} state=disconnected",
                                slot
                            );
                            let _ = BLE_EVENT_QUEUE.try_send(BleLinkEvent::Disconnected(slot));
                            break;
                        }
                        GattConnectionEvent::Gatt { event } => match event {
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
                        },
                        _ => {}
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
            if let Some(frame_slice) = tx_pkt.buf.get(..tx_pkt.len) {
                // Use 200-byte ATT payload chunks (safely below MTU 247 on all BLE 5.0 centrals).
                if let Ok(mut framer) =
                    BleChunkFramer::new(BleChannel::KestrelWire, tx_seq, frame_slice, 200)
                {
                    while let Ok(Some(clen)) = framer.next_chunk(&mut chunk_buf) {
                        if let Some(chunk) = chunk_buf.get(..clen) {
                            let _ = server.notify(&stack, rx_char.handle, chunk).await;
                        }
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

    join4(runner_fut, tx_fut, run_slot(0), run_slot(1)).await;
}

/// Run the native ESP32-S3 BLE 5.0 piconet central scanner + GATT client (`T-Deck`, `XIAO-S3`, `T5-S3 Pro`).
#[cfg(not(feature = "t3s3"))]
pub async fn run_ble_piconet(connector: BleConnector<'_>, local_info: PiconetInfoRecord) {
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
            let conn = match central_ref.connect(&conn_cfg).await {
                Ok(c) => c,
                Err(_) => {
                    scanner = Scanner::new(central_ref);
                    Timer::after(Duration::from_millis(500)).await;
                    continue;
                }
            };

            let Ok(client) = GattClient::<_, DefaultPacketPool, 10>::new(&stack, &conn).await
            else {
                scanner = Scanner::new(central_ref);
                Timer::after(Duration::from_millis(500)).await;
                continue;
            };

            let io_fut = async {
                let Ok(svcs) = client.services_by_uuid(&svc_uuid()).await else {
                    return;
                };
                let Some(service) = svcs.first().cloned() else {
                    return;
                };
                let Ok(info_c) = client
                    .characteristic_by_uuid::<[u8; PICONET_INFO_LEN]>(&service, &info_uuid())
                    .await
                else {
                    return;
                };
                let Ok(tx_c) = client
                    .characteristic_by_uuid::<[u8]>(&service, &tx_uuid())
                    .await
                else {
                    return;
                };
                let Ok(rx_c) = client
                    .characteristic_by_uuid::<[u8]>(&service, &rx_uuid())
                    .await
                else {
                    return;
                };

                let mut info_raw = [0u8; PICONET_INFO_LEN];
                let peer_info = match client.read_characteristic(&info_c, &mut info_raw).await {
                    Ok(_) => PiconetInfoRecord::decode(&info_raw).unwrap_or(PiconetInfoRecord {
                        proto_ver: kestrel_core::piconet::KS_BLE_PROTO_VERSION,
                        node_id: [0u8; 8],
                        role_flags: 0,
                        gw_family_mask: 0,
                        max_frame_len: 255,
                    }),
                    Err(_) => return,
                };

                let Ok(mut sub) = client.subscribe(&rx_c, false).await else {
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
