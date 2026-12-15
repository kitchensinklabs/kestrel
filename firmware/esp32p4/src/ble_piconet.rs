// SPDX-License-Identifier: Apache-2.0 OR MIT

//! ESP32-P4 BLE 5.0 `KS-BLE-1` Piconet Central (`RFC-0006 §2.3`, `§3`) running `trouble-host 0.7`
//! directly on the ESP32-P4 RISC-V CPU over the untrusted ESP32-C6 SDIO HCI co-processor.
//!
//! All Kestrel `Noise_IK`, Mode A Ed25519/ChaCha20-Poly1305, and `GatewayEnvelope` operations stay
//! exclusively on the ESP32-P4; the ESP32-C6 only sees encrypted Kestrel wire frames (Axiom G2).

use core::task::Waker;

use embassy_futures::join::join;
use embassy_futures::select::{select, select3, Either, Either3};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use embassy_sync::signal::Signal;
use embassy_time::{Duration, Instant, Timer};
use kestrel_core::piconet::{
    is_ble_auth_frame, BleChannel, BleChunkFramer, BleChunkReassembler, BleLinkAuthMsg,
    PiconetInfoRecord, BLE_AUTH_MAX_FRAME_LEN, BLE_PICONET_INFO_UUID, BLE_PICONET_RX_UUID,
    BLE_PICONET_SERVICE_UUID, BLE_PICONET_TX_UUID, PICONET_INFO_LEN,
};
use kestrel_core::wire::LORA_MAX_FRAME_LEN;
use trouble_host::prelude::*;

use crate::c6_sdio::EspHostedHciTransport;

const CONNECTIONS_MAX: usize = 1;
const L2CAP_CHANNELS_MAX: usize = 3;

/// Monotonic 1 MHz `embassy-time-driver` backed by ESP32-P4 SYSTIMER (`esp_hal::time::Instant`).
struct P4TimeDriver;

impl embassy_time_driver::Driver for P4TimeDriver {
    fn now(&self) -> u64 {
        esp_hal::time::Instant::now()
            .duration_since_epoch()
            .as_micros()
    }

    fn schedule_wake(&self, _at: u64, _waker: &Waker) {
        // Cooperative `embassy_futures::block_on` polls all futures continuously.
    }
}

embassy_time_driver::time_driver_impl!(static P4_TIME_DRIVER: P4TimeDriver = P4TimeDriver);

/// Complete Kestrel wire frame passed between the BLE GATT task and `BenchApp`.
#[derive(Clone, Copy)]
pub struct BleFramePkt {
    /// Raw RFC-0002 Kestrel wire frame, `KSLA` link-auth, or `KSLF` authenticated envelope bytes.
    pub buf: [u8; BLE_AUTH_MAX_FRAME_LEN],
    /// Valid byte length in `buf`.
    pub len: usize,
    /// Link RSSI in dBm.
    pub rssi: i16,
}

/// BLE piconet connection lifecycle event delivered to `BenchApp` (and UART0 logger).
#[derive(Clone, Copy)]
#[allow(dead_code)]
pub enum BleLinkEvent {
    /// Driver entered scanning state.
    Scanning,
    /// Driver spotted a Kestrel peripheral and is initiating GATT connection.
    Connecting(i8),
    /// Peer connected, `KS_PICONET_INFO` read, and `RX` notifications subscribed.
    Connected(PiconetInfoRecord, i16, u16),
    /// Peer disconnected.
    Disconnected,
}

/// Inbound reassembled Kestrel wire frames from BLE -> `BenchApp`.
pub static BLE_RX_QUEUE: Channel<CriticalSectionRawMutex, BleFramePkt, 4> = Channel::new();
/// Outbound encrypted Kestrel wire frames from `BenchApp` -> BLE.
pub static BLE_TX_QUEUE: Channel<CriticalSectionRawMutex, BleFramePkt, 4> = Channel::new();
/// BLE connection state changes -> `BenchApp`.
pub static BLE_EVENT_QUEUE: Channel<CriticalSectionRawMutex, BleLinkEvent, 8> = Channel::new();
/// User-triggered BLE piconet rescan / reconnect signal from the AMOLED `BLE` header pill.
pub static BLE_RESCAN_SIGNAL: Signal<CriticalSectionRawMutex, ()> = Signal::new();
static BLE_DISCONNECT_SIGNAL: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// Request an active BLE disconnect from `BenchApp` (e.g. `KSLA` v2 timeout, half-open `Confirm`
/// stall, or policy rejection).
pub fn request_disconnect(_slot: usize) {
    BLE_DISCONNECT_SIGNAL.signal(());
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

/// Run the ESP32-P4 BLE 5.0 piconet Central scanner + GATT Client over the ESP32-C6 HCI link.
pub async fn run_ble_piconet_central(
    transport: EspHostedHciTransport<'static>,
    local_node_id: [u8; 8],
) {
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

    use static_cell::StaticCell;
    static RESOURCES: StaticCell<
        HostResources<
            ExternalController<EspHostedHciTransport<'static>, 10>,
            DefaultPacketPool,
            CONNECTIONS_MAX,
            L2CAP_CHANNELS_MAX,
        >,
    > = StaticCell::new();
    let controller: ExternalController<_, 10> = ExternalController::new(transport);
    let resources = RESOURCES.init(HostResources::new());
    let local_addr = static_random_addr_from_node_id(local_node_id);
    let stack = trouble_host::new(controller, resources)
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
        Timer::after(Duration::from_millis(500)).await;
        loop {
            handler.found.reset();
            BLE_RESCAN_SIGNAL.reset();
            let _ = BLE_EVENT_QUEUE.try_send(BleLinkEvent::Scanning);
            esp_println::println!(
                "[KESTREL BLE_DRV] role=central transport=c6_sdio state=scanning"
            );
            let scan_cfg = ScanConfig {
                active: true,
                ..Default::default()
            };
            let found_peer = match scanner.scan(&scan_cfg).await {
                Ok(_session) => {
                    match select(handler.found.wait(), BLE_RESCAN_SIGNAL.wait()).await {
                        Either::First(peer) => peer,
                        Either::Second(()) => {
                            esp_println::println!(
                            "[KESTREL BLE_DRV] role=central transport=c6_sdio action=user_rescan"
                        );
                            continue;
                        }
                    }
                }
                Err(_) => {
                    Timer::after(Duration::from_millis(500)).await;
                    continue;
                }
            };
            let (target_addr, adv_rssi) = found_peer;
            let _ = BLE_EVENT_QUEUE.try_send(BleLinkEvent::Connecting(adv_rssi));
            esp_println::println!(
                "[KESTREL BLE_DRV] role=central transport=c6_sdio state=connecting rssi={}",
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
                select(
                    Timer::after(Duration::from_secs(10)),
                    BLE_RESCAN_SIGNAL.wait(),
                ),
            )
            .await
            {
                Either::First(Ok(c)) => c,
                Either::First(Err(_)) | Either::Second(_) => {
                    esp_println::println!(
                        "[KESTREL BLE_DRV] role=central transport=c6_sdio state=connect_retry"
                    );
                    scanner = Scanner::new(central_ref);
                    Timer::after(Duration::from_millis(400)).await;
                    continue;
                }
            };

            let client = match select(
                GattClient::<_, DefaultPacketPool, 10>::new(&stack, &conn),
                Timer::after(Duration::from_secs(6)),
            )
            .await
            {
                Either::First(Ok(c)) => c,
                _ => {
                    scanner = Scanner::new(central_ref);
                    Timer::after(Duration::from_millis(400)).await;
                    continue;
                }
            };

            let io_fut = async {
                let setup_res = select(
                    async {
                        let svcs = client.services_by_uuid(&svc_uuid()).await.ok()?;
                        let service = svcs.first().cloned()?;
                        let info_c = client
                            .characteristic_by_uuid::<[u8; PICONET_INFO_LEN]>(&service, &info_uuid())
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
                        client.read_characteristic(&info_c, &mut info_raw).await.ok()?;
                        let Ok(peer_info) = PiconetInfoRecord::decode(&info_raw) else {
                            esp_println::println!(
                                "[KESTREL BLE_DRV] role=central transport=c6_sdio state=bad_piconet_info"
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
                    esp_println::println!(
                        "[KESTREL BLE_DRV] role=central transport=c6_sdio state=gatt_setup_failed"
                    );
                    return;
                };

                esp_println::println!(
                    "[KESTREL BLE_DRV] role=central transport=c6_sdio state=ready mtu={}",
                    conn.att_mtu()
                );
                let _ = BLE_EVENT_QUEUE.try_send(BleLinkEvent::Connected(
                    peer_info,
                    i16::from(adv_rssi),
                    conn.att_mtu(),
                ));

                let mut reasm = BleChunkReassembler::new();
                let mut rx_frame = [0u8; kestrel_core::piconet::BLE_MAX_FRAME_LEN];
                let mut chunk_buf = [0u8; 244];
                BLE_DISCONNECT_SIGNAL.reset();

                loop {
                    match select3(
                        sub.next(),
                        BLE_TX_QUEUE.receive(),
                        BLE_DISCONNECT_SIGNAL.wait(),
                    )
                    .await
                    {
                        Either3::Third(()) => {
                            esp_println::println!(
                                "[KESTREL BLE_DRV] role=central transport=c6_sdio action=engine_disconnect"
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
            esp_println::println!(
                "[KESTREL BLE_DRV] role=central transport=c6_sdio state=disconnected"
            );
            let _ = BLE_EVENT_QUEUE.try_send(BleLinkEvent::Disconnected);
            scanner = Scanner::new(central_ref);
            Timer::after(Duration::from_millis(500)).await;
        }
    };

    join(runner_fut, client_fut).await;
}
