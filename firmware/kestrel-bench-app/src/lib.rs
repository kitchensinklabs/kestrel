// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Shared `#![no_std]` `#![forbid(unsafe_code)]` interactive Kestrel v1 RF bench application.
//!
//! Runs identically across Xtensa (ESP32-S3) and RISC-V (ESP32-P4) boards over
//! any [`Sx126xBus`], [`SerialConsole`], [`CryptoRng`], and [`MonotonicClock`].

#![no_std]
#![forbid(unsafe_code)]

pub mod companion_srv;
pub mod storage;

use core::fmt::{self, Write};

use kestrel_core::cbor::{CborReader, CborWriter};
use kestrel_core::crypto::{hkdf_expand_32, NodeIdentity};
use kestrel_core::gateway::{
    net_family, GatewayDir, GatewayEnvelope, GatewayPayloadKind, TrustTier,
    MAX_GATEWAY_PAYLOAD_LEN, MAX_NET_TAG_LEN, MAX_ORIGIN_ADDR_LEN, MAX_ORIGIN_LABEL_LEN,
    MAX_ORIGIN_MSG_ID_LEN,
};
use kestrel_core::group::{GroupChannel, GroupMode};
use kestrel_core::noise::NoiseHandshake;
use kestrel_core::ota::{verify_ota_manifest, MAX_OTA_MANIFEST_LEN};
use kestrel_core::piconet::PiconetInfoRecord;
use kestrel_core::routing::{NodeRole, RelaySeenRing};
use kestrel_core::wire::{FrameHeader, FrameType, HEADER_LEN, LORA_MAX_FRAME_LEN};
use kestrel_hal::{CryptoRng, LoRaConfig, MonotonicClock, PacketRadio, RadioError, StorageError};
use kestrel_node::admin::{
    encode_admin_command, AdminCommand, AdminController, AuthorizedAdminAction, APP_PORT_ADMIN,
};
use kestrel_node::bridge::{OpaqueBridge, DEFAULT_BRIDGE_MAX_HOPS};
use kestrel_node::piconet::PiconetManager;
use kestrel_node::{KestrelNode, RxEvent};
use kestrel_radio_sx126x::{Sx126xBus, Sx126xHardwareConfig, Sx126xRadio};

use crate::companion_srv::{
    decode_hex, encode_hex, CompanionReply, CompanionServer, MAX_COMPANION_BYTES, MAX_COMPANION_HEX,
};
use crate::storage::{EphemeralStorage, PersistentStorage};

const IDENTITY_STORAGE_KEY: &str = "identity.bin";
const ROLE_STORAGE_KEY: &str = "role.bin";
const COMPANION_CLIENT_STORAGE_KEY: &str = "companion_pub.bin";

/// Default US 915 MHz bench LoRa configuration (safe low bench TX power).
pub const BENCH_LORA_CONFIG: LoRaConfig = LoRaConfig {
    frequency_hz: 906_875_000,
    bandwidth_khz: 250.0,
    spreading_factor: 9,
    coding_rate_denom: 5,
    sync_word_16: 0x5464,
    preamble_syms: 16,
    tx_power_dbm: 8,
};

/// Shared 32-byte bench group identifier (Mode A: Ed25519-Signed Sender Keys).
const BENCH_GROUP_ID: [u8; 32] = *b"KESTREL-V1-HARDWARE-BENCH-GROUP1";

/// Bench-only root seed used to derive each beacon-verified member's Mode A sender chain key.
const BENCH_GROUP_MASTER: [u8; 32] = *b"KESTREL-BENCH-SENDER-CHAIN-ROOT1";

const HS_STAGE_MSG1: u8 = 0x01;
const HS_STAGE_MSG2: u8 = 0x02;

const MAX_PENDING_TX: usize = 6;
const CMD_BUF_LEN: usize = 832;
/// RFC-0004-compliant timer-driven discovery beacon interval (zero broadcast amplification).
const PERIODIC_BEACON_INTERVAL_MS: u64 = 45_000;

/// Non-blocking serial console abstraction (USB-Serial/JTAG or UART0).
pub trait SerialConsole {
    /// Write UTF-8 string bytes to the console.
    fn write_str(&mut self, s: &str);
    /// Non-blocking single-byte read from host serial.
    fn try_read_byte(&mut self) -> Option<u8>;
}

/// Board status LED / visual indicator abstraction.
pub trait StatusLed {
    /// Turn status LED on (`true`) or off (`false`).
    fn set(&mut self, on: bool);
}

/// Single compact chat/event history entry for multi-page device UIs.
#[derive(Clone, Copy)]
pub struct ChatEntry {
    /// 4-byte ASCII badge (e.g. `b"GRP "`, `b"DM  "`, `b"TX  "`, `b"SKD "`).
    pub tag: [u8; 4],
    /// 4-char uppercase hex short-ID of sender (or `b"SELF"`).
    pub src_short: [u8; 4],
    /// Message text payload (`28` ASCII bytes).
    pub text: [u8; 28],
    /// Valid byte count in `text`.
    pub text_len: usize,
}

impl ChatEntry {
    /// Empty placeholder entry.
    pub const fn empty() -> Self {
        Self {
            tag: *b"    ",
            src_short: *b"    ",
            text: [0u8; 28],
            text_len: 0,
        }
    }
}

/// Compact verified peer summary for multi-page `PEERS` screen.
#[derive(Clone, Copy)]
pub struct PeerSummary {
    /// Raw 8-byte `NodeId`.
    pub node_id: [u8; 8],
    /// 16-char lowercase hex `NodeId`.
    pub id_hex: [u8; 16],
    /// Last verified beacon boot epoch.
    pub epoch: u16,
    /// Learned 16-bit `NextHopTable` relay handle (`0` = direct/unlearned).
    pub next_hop: u16,
    /// `true` if peer is in the non-evictable `Pinned` partition.
    pub pinned: bool,
    /// `true` if a `Noise_IK` forward-secret DM session is currently established.
    pub dm_ready: bool,
    /// 6-digit `Noise_IK` SAS code for this peer when `dm_ready == true`.
    pub dm_sas: Option<u32>,
}

impl PeerSummary {
    /// Empty placeholder peer slot.
    pub const fn empty() -> Self {
        Self {
            node_id: [0u8; 8],
            id_hex: [b'0'; 16],
            epoch: 0,
            next_hop: 0,
            pinned: false,
            dm_ready: false,
            dm_sas: None,
        }
    }
}

/// Snapshot of live Kestrel node state pushed to attached OLED/TFT displays.
#[derive(Clone, Copy)]
pub struct DisplayState {
    /// Board display name (e.g. `"T3-S3"` or `"T-DECK"`).
    pub board: &'static str,
    /// Node forwarding role string (`"client"`, `"backbone"`, `"leaf"`).
    pub role: &'static str,
    /// 16-char lowercase hex NodeId.
    pub node_id_hex: [u8; 16],
    /// Monotonic persisted boot epoch (`RFC-0004 §1.1`).
    pub epoch: u16,
    /// Whether `KENC` v1 flash persistence is active.
    pub persisted: bool,
    /// Whether SX1262 initialized cleanly.
    pub radio_ok: bool,
    /// Carrier frequency in Hz.
    pub freq_hz: u32,
    /// Spreading factor.
    pub sf: u8,
    /// 16-bit Kestrel sync word.
    pub sync_word: u16,
    /// Total TX packets.
    pub tx_count: u32,
    /// Total RX packets.
    pub rx_count: u32,
    /// Total relayed frames.
    pub relay_count: u32,
    /// Total PHY CRC errors.
    pub crc_errors: u32,
    /// Last received RSSI in dBm.
    pub last_rssi: i16,
    /// Last received SNR * 10 (e.g. `112` = `+11.2 dB`).
    pub last_snr_tenths: i16,
    /// Most recent 6-digit Noise_IK SAS code (`Some(sas)` once DM established).
    pub last_sas: Option<u32>,
    /// Short single-line status headline (`32` ASCII bytes).
    pub headline: [u8; 32],
    /// Valid byte count in `headline`.
    pub headline_len: usize,
    /// Last received plaintext/event message (`48` ASCII bytes).
    pub last_msg: [u8; 48],
    /// Valid byte count in `last_msg`.
    pub last_msg_len: usize,
    /// Optional interactive compose buffer (e.g. T-Deck keyboard input, `32` ASCII bytes).
    pub compose: [u8; 32],
    /// Valid byte count in `compose`.
    pub compose_len: usize,
    /// Current display brightness percentage (`1..=100`, used by AMOLED/touch UIs).
    pub brightness_pct: u8,
    /// Active UI page (`0 = DASH`, `1 = CHAT`, `2 = PEERS`).
    pub ui_page: u8,
    /// Rolling 4-entry chat/event log (newest last).
    pub chat_log: [ChatEntry; 4],
    /// Valid entries in `chat_log` (`0..=4`).
    pub chat_count: usize,
    /// Snapshot of verified peers from `KeyStore` (`0..=6`).
    pub peer_list: [PeerSummary; 6],
    /// Valid entries in `peer_list` (`0..=6`).
    pub peer_count: usize,
    /// Active learned routes in `NextHopTable`.
    pub route_count: usize,
    /// Currently selected direct-DM target peer (`None` = Mode A Group broadcast).
    pub selected_peer: Option<[u8; 8]>,
    /// 16-char hex of `selected_peer` (valid when `selected_peer.is_some()`).
    pub selected_peer_hex: [u8; 16],
    /// Whether `selected_peer` has an established `Noise_IK` DM session.
    pub selected_peer_dm_ready: bool,
    /// 6-digit SAS code for `selected_peer` when `selected_peer_dm_ready == true`.
    pub selected_peer_sas: Option<u32>,
    /// `true` when at least one encrypted BLE piconet peer is connected (`RFC-0006`).
    pub ble_connected: bool,
    /// Total Kestrel frames received over BLE piconet (`RFC-0006`).
    pub ble_rx_count: u32,
    /// Total Kestrel frames transmitted over BLE piconet (`RFC-0006`).
    pub ble_tx_count: u32,
}

/// Optional board display sink (OLED or TFT).
pub trait DisplaySink {
    /// Render an updated Kestrel telemetry snapshot onto the screen.
    fn render(&mut self, state: &DisplayState);

    /// Optional hardware diagnostics & lossless framebuffer snapshot over serial console.
    fn dump_diagnostics(&mut self, _include_fb: bool, _emit: &mut dyn FnMut(&str)) {}
}

/// No-op display implementation for headless boards.
pub struct NoopDisplay;

impl DisplaySink for NoopDisplay {
    fn render(&mut self, _state: &DisplayState) {}
}

struct ConsoleWriter<'a, C: SerialConsole>(&'a mut C);

impl<C: SerialConsole> Write for ConsoleWriter<'_, C> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.0.write_str(s);
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct PendingTx {
    used: bool,
    send_at_ms: u64,
    len: usize,
    tag: &'static str,
    buf: [u8; LORA_MAX_FRAME_LEN],
}

impl PendingTx {
    const fn empty() -> Self {
        Self {
            used: false,
            send_at_ms: 0,
            len: 0,
            tag: "",
            buf: [0u8; LORA_MAX_FRAME_LEN],
        }
    }
}

#[derive(Clone, Copy)]
struct BlePendingTx {
    used: bool,
    len: usize,
    buf: [u8; LORA_MAX_FRAME_LEN],
}

impl BlePendingTx {
    const fn empty() -> Self {
        Self {
            used: false,
            len: 0,
            buf: [0u8; LORA_MAX_FRAME_LEN],
        }
    }
}

struct PendingHandshake {
    peer_id: [u8; 8],
    hs: NoiseHandshake,
}

/// Interactive Kestrel v1 RF hardware bench controller.
pub struct BenchApp<
    B: Sx126xBus,
    C: SerialConsole,
    G: CryptoRng,
    T: MonotonicClock,
    L: StatusLed,
    D: DisplaySink = NoopDisplay,
    S: PersistentStorage = EphemeralStorage,
> {
    board_name: &'static str,
    radio: Sx126xRadio<B>,
    console: C,
    rng: G,
    clock: T,
    led: L,
    display: D,
    storage: S,
    storage_ok: bool,
    lora_cfg: LoRaConfig,
    node: KestrelNode<16, 8, 2>,
    companion: CompanionServer,
    pending_hs: Option<PendingHandshake>,
    tx_queue: [PendingTx; MAX_PENDING_TX],
    cmd_buf: [u8; CMD_BUF_LEN],
    cmd_len: usize,
    require_relayed: bool,
    next_beacon_ms: u64,
    led_activity_until_ms: u64,
    silicon_ver: [u8; 6],
    radio_ready: bool,
    relay_count: u32,
    last_rssi: i16,
    last_snr_tenths: i16,
    last_sas: Option<u32>,
    headline: [u8; 32],
    headline_len: usize,
    last_msg: [u8; 48],
    last_msg_len: usize,
    compose: [u8; 32],
    compose_len: usize,
    brightness_pct: u8,
    ui_page: u8,
    selected_peer: Option<[u8; 8]>,
    chat_log: [ChatEntry; 4],
    chat_count: usize,
    last_hs_src: [u8; 8],
    last_hs_epoch: u16,
    last_hs_seq: u32,
    peer_chain_epochs: [([u8; 8], u16); 16],
    admin_gate: AdminController<4, 2>,
    last_admin_challenge: Option<([u8; 8], [u8; 16])>,
    bridge: OpaqueBridge<8>,
    bridge_enabled: bool,
    piconet: PiconetManager,
    ble_tx_queue: [BlePendingTx; 4],
    ble_rx_count: u32,
    ble_tx_count: u32,
    display_dirty: bool,
    last_display_ms: u64,
}

impl<B: Sx126xBus, C: SerialConsole, G: CryptoRng, T: MonotonicClock, L: StatusLed>
    BenchApp<B, C, G, T, L, NoopDisplay, EphemeralStorage>
{
    /// Initialize a headless bench application without an attached display or flash persistence.
    #[allow(clippy::too_many_arguments)]
    pub fn init(
        board_name: &'static str,
        initial_role: NodeRole,
        bus: B,
        hw_cfg: Sx126xHardwareConfig,
        console: C,
        rng: G,
        clock: T,
        led: L,
    ) -> Self {
        Self::init_persistent(
            board_name,
            initial_role,
            bus,
            hw_cfg,
            console,
            rng,
            clock,
            led,
            NoopDisplay,
            EphemeralStorage,
        )
    }
}

impl<
        B: Sx126xBus,
        C: SerialConsole,
        G: CryptoRng,
        T: MonotonicClock,
        L: StatusLed,
        D: DisplaySink,
    > BenchApp<B, C, G, T, L, D, EphemeralStorage>
{
    /// Initialize with a display sink and ephemeral (RAM-only) storage.
    #[allow(clippy::too_many_arguments)]
    pub fn init_with_display(
        board_name: &'static str,
        initial_role: NodeRole,
        bus: B,
        hw_cfg: Sx126xHardwareConfig,
        console: C,
        rng: G,
        clock: T,
        led: L,
        display: D,
    ) -> Self {
        Self::init_persistent(
            board_name,
            initial_role,
            bus,
            hw_cfg,
            console,
            rng,
            clock,
            led,
            display,
            EphemeralStorage,
        )
    }
}

impl<
        B: Sx126xBus,
        C: SerialConsole,
        G: CryptoRng,
        T: MonotonicClock,
        L: StatusLed,
        D: DisplaySink,
        S: PersistentStorage,
    > BenchApp<B, C, G, T, L, D, S>
{
    /// Initialize hardware TRNG or persisted `KENC` v1 identity, monotonic boot epoch,
    /// SX126x radio, status LED, display, and Kestrel node engine.
    #[allow(clippy::too_many_arguments)]
    pub fn init_persistent(
        board_name: &'static str,
        default_role: NodeRole,
        bus: B,
        hw_cfg: Sx126xHardwareConfig,
        mut console: C,
        mut rng: G,
        clock: T,
        mut led: L,
        display: D,
        mut storage: S,
    ) -> Self {
        let mut storage_ok = storage.is_persistent();

        // 1. Load or generate + persist Ed25519 + X25519 identity seeds inside KENC v1 storage.
        let mut id_buf = [0u8; 64];
        let (ed_seed, x_seed) = match storage.read(IDENTITY_STORAGE_KEY, &mut id_buf) {
            Ok(64) => {
                let mut ed = [0u8; 32];
                let mut xs = [0u8; 32];
                ed.copy_from_slice(&id_buf[0..32]);
                xs.copy_from_slice(&id_buf[32..64]);
                id_buf.fill(0);
                (ed, xs)
            }
            Ok(_) | Err(StorageError::Corrupt) => {
                storage_ok = false;
                let _ = writeln!(
                    ConsoleWriter(&mut console),
                    "[KESTREL STORAGE FAULT] identity.bin corrupt; falling back to ephemeral TRNG identity"
                );
                let mut ed = [0u8; 32];
                let mut xs = [0u8; 32];
                let _ = rng.fill_bytes(&mut ed);
                let _ = rng.fill_bytes(&mut xs);
                (ed, xs)
            }
            Err(StorageError::NotFound) | Err(StorageError::Io) => {
                let mut ed = [0u8; 32];
                let mut xs = [0u8; 32];
                let _ = rng.fill_bytes(&mut ed);
                let _ = rng.fill_bytes(&mut xs);
                if storage.is_persistent() {
                    id_buf[0..32].copy_from_slice(&ed);
                    id_buf[32..64].copy_from_slice(&xs);
                    if storage.write(IDENTITY_STORAGE_KEY, &id_buf).is_err() {
                        storage_ok = false;
                    }
                    id_buf.fill(0);
                }
                (ed, xs)
            }
        };

        // 2. Restore persisted role if present, else default board role.
        let mut role_buf = [0u8; 4];
        let active_role = match storage.read(ROLE_STORAGE_KEY, &mut role_buf) {
            Ok(1) => match role_buf[0] {
                0 => NodeRole::Leaf,
                1 => NodeRole::Client,
                2 => NodeRole::RouterBackbone,
                3 => NodeRole::RouterFill,
                _ => default_role,
            },
            _ => default_role,
        };

        // 3. Boot KestrelNode with monotonic epoch increment in KENC v1 storage (RFC-0004 §1.1).
        let epoch = if storage_ok {
            match KestrelNode::<16, 8, 2>::advance_boot_epoch(&mut storage) {
                Ok(ep) => ep,
                Err(_) => {
                    storage_ok = false;
                    let _ = writeln!(
                        ConsoleWriter(&mut console),
                        "[KESTREL STORAGE FAULT] epoch persistence failed; booting ephemeral epoch=1"
                    );
                    1
                }
            }
        } else {
            1
        };
        let identity = NodeIdentity::from_seeds(ed_seed, x_seed).unwrap_or_else(|_| {
            NodeIdentity::from_seeds([0x4B; 32], [0x53; 32]).unwrap_or_else(|_| unreachable!())
        });
        let mut node = KestrelNode::<16, 8, 2>::new(identity, active_role, epoch, 1000)
            .unwrap_or_else(|_| unreachable!());
        if storage_ok && node.restore_persisted_state(&mut storage).is_err() {
            storage_ok = false;
            let _ = writeln!(
                ConsoleWriter(&mut console),
                "[KESTREL STORAGE FAULT] state restore failed; continuing with clean RAM tables"
            );
        }

        // Install or preserve Mode A (Ed25519-Signed Sender Keys) bench group:
        // - If `groups.bin` restored rotated sender chains from KENC flash, preserve them intact!
        // - Fill any missing own/peer bench chains so virgin/unrekeyed boards work out-of-the-box.
        let own_id = *node.identity().node_id();
        let own_epoch = node.epoch();
        let mut restored_peers: [([u8; 8], u16); 16] = [([0u8; 8], 0u16); 16];
        let mut restored_peer_cnt = 0usize;
        for rec in node
            .keystore()
            .pinned_iter()
            .chain(node.keystore().observed_iter())
        {
            if rec.last_beacon_epoch > 0 {
                if let Some(slot) = restored_peers.get_mut(restored_peer_cnt) {
                    *slot = (rec.node_id, rec.last_beacon_epoch);
                    restored_peer_cnt += 1;
                }
            }
        }
        let peer_chain_epochs = restored_peers;
        let has_persisted_bench_grp = node
            .group(0)
            .is_some_and(|g| g.group_id() == &BENCH_GROUP_ID);
        if has_persisted_bench_grp {
            if let Some(grp) = node.group_mut(0) {
                let own_needs_refresh = match grp.sender_chain(&own_id) {
                    None => true,
                    Some(cur) => {
                        let start_ep = own_epoch.saturating_sub(32).max(1);
                        (start_ep..own_epoch)
                            .any(|ep| cur == derive_bench_sender_chain(&own_id, ep))
                    }
                };
                if own_needs_refresh {
                    let _ =
                        grp.set_sender_chain(own_id, derive_bench_sender_chain(&own_id, own_epoch));
                }
                for &(pid, ep) in restored_peers.get(..restored_peer_cnt).unwrap_or(&[]) {
                    let peer_needs_refresh = match grp.sender_chain(&pid) {
                        None => true,
                        Some(cur) => {
                            let start_ep = ep.saturating_sub(32).max(1);
                            (start_ep..ep)
                                .any(|old_ep| cur == derive_bench_sender_chain(&pid, old_ep))
                        }
                    };
                    if peer_needs_refresh {
                        let _ = grp.set_sender_chain(pid, derive_bench_sender_chain(&pid, ep));
                    }
                }
            }
        } else if let Ok(mut grp) =
            GroupChannel::<16>::new(BENCH_GROUP_ID, GroupMode::SignedSenderKeys, None)
        {
            let own_chain = derive_bench_sender_chain(&own_id, own_epoch);
            let _ = grp.set_sender_chain(own_id, own_chain);
            for &(pid, ep) in restored_peers.get(..restored_peer_cnt).unwrap_or(&[]) {
                let chain = derive_bench_sender_chain(&pid, ep);
                let _ = grp.set_sender_chain(pid, chain);
            }
            let _ = node.install_group(grp);
        }

        let mut radio = Sx126xRadio::new(bus, hw_cfg);
        let lora_cfg = BENCH_LORA_CONFIG;
        let mut silicon_ver = [b'?'; 6];
        let radio_ready = match radio.configure(&lora_cfg) {
            Ok(()) => {
                if let Ok(v) = radio.read_silicon_version() {
                    silicon_ver = v;
                }
                true
            }
            Err(_) => {
                let _ = writeln!(
                    ConsoleWriter(&mut console),
                    "[KESTREL ERROR] board={} sx1262_init_failed",
                    board_name
                );
                false
            }
        };

        let boot_ms = clock.now_ms();
        let nid = *node.identity().node_id();
        let boot_jitter = u64::from(nid[0] ^ nid[7]) * 12;
        let initial_beacon_ms = boot_ms.saturating_add(1_500 + boot_jitter);
        // Welcome boot indicator pulse: 3 crisp flashes if radio initialized cleanly.
        if radio_ready {
            for _ in 0..3 {
                led.set(true);
                radio.bus_mut().delay_ms(70);
                led.set(false);
                radio.bus_mut().delay_ms(70);
            }
        } else {
            led.set(true);
        }
        let companion_s_priv = hkdf_expand_32(&x_seed, &[b"kestrel-v1-companion-static"]);
        let mut bonded_buf = [0u8; 32];
        let bonded_client = match storage.read(COMPANION_CLIENT_STORAGE_KEY, &mut bonded_buf) {
            Ok(32) => Some(bonded_buf),
            _ => None,
        };
        let companion = CompanionServer::new(companion_s_priv, bonded_client);

        let mut admin_gate = AdminController::new(true, 0x4B53_0001, 13);
        if storage_ok {
            let _ = admin_gate.load_state(&storage);
        }
        let mut piconet = PiconetManager::new();
        if storage_ok {
            let _ = piconet.load_policy(&storage);
        }

        let mut app = Self {
            board_name,
            radio,
            console,
            rng,
            clock,
            led,
            display,
            storage,
            storage_ok,
            lora_cfg,
            node,
            companion,
            pending_hs: None,
            tx_queue: [PendingTx::empty(); MAX_PENDING_TX],
            cmd_buf: [0u8; CMD_BUF_LEN],
            cmd_len: 0,
            require_relayed: false,
            next_beacon_ms: initial_beacon_ms,
            led_activity_until_ms: boot_ms.saturating_add(400),
            silicon_ver,
            radio_ready,
            relay_count: 0,
            last_rssi: 0,
            last_snr_tenths: 0,
            last_sas: None,
            headline: [0u8; 32],
            headline_len: 0,
            last_msg: [0u8; 48],
            last_msg_len: 0,
            compose: [0u8; 32],
            compose_len: 0,
            brightness_pct: 100,
            ui_page: 0,
            selected_peer: None,
            chat_log: [ChatEntry::empty(); 4],
            chat_count: 0,
            last_hs_src: [0u8; 8],
            last_hs_epoch: 0,
            last_hs_seq: 0,
            peer_chain_epochs,
            admin_gate,
            last_admin_challenge: None,
            bridge: OpaqueBridge::new(DEFAULT_BRIDGE_MAX_HOPS, 32, 10_000),
            bridge_enabled: false,
            piconet,
            ble_tx_queue: [BlePendingTx::empty(); 4],
            ble_rx_count: 0,
            ble_tx_count: 0,
            display_dirty: true,
            last_display_ms: 0,
        };
        app.set_headline(if radio_ready {
            "SX1262 READY"
        } else {
            "RADIO FAULT"
        });
        app.set_last_msg("Listening 906.875MHz");
        app.print_boot_banner();
        app.flush_display(boot_ms);
        app
    }

    fn set_headline(&mut self, s: &str) {
        let bytes = s.as_bytes();
        let n = bytes.len().min(self.headline.len());
        if let (Some(src), Some(dst)) = (bytes.get(..n), self.headline.get_mut(..n)) {
            dst.copy_from_slice(src);
        }
        self.headline_len = n;
        self.display_dirty = true;
    }

    fn set_last_msg(&mut self, s: &str) {
        let bytes = s.as_bytes();
        let n = bytes.len().min(self.last_msg.len());
        if let (Some(src), Some(dst)) = (bytes.get(..n), self.last_msg.get_mut(..n)) {
            dst.copy_from_slice(src);
        }
        self.last_msg_len = n;
        self.display_dirty = true;
    }

    fn push_chat(&mut self, tag: [u8; 4], src_short: [u8; 4], text: &str) {
        let mut entry = ChatEntry {
            tag,
            src_short,
            text: [0u8; 28],
            text_len: 0,
        };
        let bytes = text.as_bytes();
        let n = bytes.len().min(entry.text.len());
        if let (Some(src), Some(dst)) = (bytes.get(..n), entry.text.get_mut(..n)) {
            dst.copy_from_slice(src);
        }
        entry.text_len = n;
        if self.chat_count < self.chat_log.len() {
            if let Some(slot) = self.chat_log.get_mut(self.chat_count) {
                *slot = entry;
            }
            self.chat_count += 1;
        } else {
            self.chat_log.copy_within(1.., 0);
            if let Some(last) = self.chat_log.last_mut() {
                *last = entry;
            }
        }
        self.display_dirty = true;
    }

    fn flush_display(&mut self, now: u64) {
        let mut nid_hex = [0u8; 16];
        encode_hex_8(self.node.identity().node_id(), &mut nid_hex);
        let mut peer_list = [PeerSummary::empty(); 6];
        let mut peer_count = 0usize;
        for rec in self
            .node
            .keystore()
            .pinned_iter()
            .chain(self.node.keystore().observed_iter())
        {
            if peer_count >= peer_list.len() {
                break;
            }
            let mut ph = [0u8; 16];
            encode_hex_8(&rec.node_id, &mut ph);
            let nh = self.node.next_hop_for(rec.node_id, now).unwrap_or(0);
            let dm_sas = self.node.dm_session_sas(&rec.node_id);
            if let Some(slot) = peer_list.get_mut(peer_count) {
                *slot = PeerSummary {
                    node_id: rec.node_id,
                    id_hex: ph,
                    epoch: rec.last_beacon_epoch,
                    next_hop: nh,
                    pinned: rec.pinned,
                    dm_ready: dm_sas.is_some(),
                    dm_sas,
                };
                peer_count += 1;
            }
        }
        let mut selected_peer_hex = [b'0'; 16];
        let (selected_peer_dm_ready, selected_peer_sas) = match self.selected_peer {
            Some(pid) => {
                encode_hex_8(&pid, &mut selected_peer_hex);
                let sas = self.node.dm_session_sas(&pid);
                (sas.is_some(), sas)
            }
            None => (false, None),
        };
        let state = DisplayState {
            board: self.board_name,
            role: role_name(self.node.role()),
            node_id_hex: nid_hex,
            epoch: self.node.epoch(),
            persisted: self.storage_ok,
            radio_ok: self.radio_ready,
            freq_hz: self.lora_cfg.frequency_hz,
            sf: self.lora_cfg.spreading_factor,
            sync_word: self.lora_cfg.sync_word_16,
            tx_count: self.radio.tx_count(),
            rx_count: self.radio.rx_count(),
            relay_count: self.relay_count,
            crc_errors: self.radio.rx_crc_errors(),
            last_rssi: self.last_rssi,
            last_snr_tenths: self.last_snr_tenths,
            last_sas: self.last_sas,
            headline: self.headline,
            headline_len: self.headline_len,
            last_msg: self.last_msg,
            last_msg_len: self.last_msg_len,
            compose: self.compose,
            compose_len: self.compose_len,
            brightness_pct: self.brightness_pct,
            ui_page: self.ui_page,
            chat_log: self.chat_log,
            chat_count: self.chat_count,
            peer_list,
            peer_count,
            route_count: self.node.active_route_count(now),
            selected_peer: self.selected_peer,
            selected_peer_hex,
            selected_peer_dm_ready,
            selected_peer_sas,
            ble_connected: self.piconet.connected_count() > 0,
            ble_rx_count: self.ble_rx_count,
            ble_tx_count: self.ble_tx_count,
        };
        self.display.render(&state);
        self.display_dirty = false;
        self.last_display_ms = now;
    }

    fn print_boot_banner(&mut self) {
        let nid = *self.node.identity().node_id();
        let mut hex = [0u8; 16];
        encode_hex_8(&nid, &mut hex);
        let hex_str = core::str::from_utf8(&hex).unwrap_or("0000000000000000");
        let sil_str = core::str::from_utf8(&self.silicon_ver).unwrap_or("??????");
        let role_str = role_name(self.node.role());
        let dev_err = if self.radio_ready {
            self.radio.device_errors().unwrap_or(0xFFFF)
        } else {
            0xFFFF
        };
        let grp_chains = self
            .node
            .group(0)
            .map_or(0, |g| g.sender_chains_iter().count());
        let _ = writeln!(
            ConsoleWriter(&mut self.console),
            "[KESTREL BOOT] board={} node_id={} epoch={} kenc_flash={} gen={} peers={} grps={} admins={} sec_ver={} role={} radio_ok={} silicon={} dev_err=0x{:04x} freq={} bw=250 sf={} cr=4/{} sync=0x{:04x} txpwr={}",
            self.board_name,
            hex_str,
            self.node.epoch(),
            self.storage_ok,
            self.storage.generation(),
            self.node.keystore().pinned_iter().count()
                + self.node.keystore().observed_iter().count(),
            grp_chains,
            self.admin_gate.admin_count(),
            self.admin_gate.current_security_version(),
            role_str,
            self.radio_ready,
            sil_str,
            dev_err,
            self.lora_cfg.frequency_hz,
            self.lora_cfg.spreading_factor,
            self.lora_cfg.coding_rate_denom,
            self.lora_cfg.sync_word_16,
            self.lora_cfg.tx_power_dbm
        );
    }

    /// Mutable access to the underlying radio bus (e.g. for shared I2C touch/expander polling).
    pub fn bus_mut(&mut self) -> &mut B {
        self.radio.bus_mut()
    }

    /// Mutable access to the attached board display driver.
    pub fn display_mut(&mut self) -> &mut D {
        &mut self.display
    }

    /// Trigger an immediate signed Ed25519 node beacon (e.g. from touchscreen or trackball press).
    pub fn trigger_beacon(&mut self) {
        let now = self.clock.now_ms();
        self.queue_beacon(now);
        self.set_headline("BEACON TX");
        self.set_last_msg("Signed Ed25519 beacon queued");
        self.flush_display(now);
    }

    /// Send a Mode A Ed25519-signed group text broadcast from on-device input (keyboard/touch).
    pub fn send_group_text(&mut self, msg: &str) {
        let trimmed = msg.trim();
        if trimmed.is_empty() {
            return;
        }
        let now = self.clock.now_ms();
        let mut cbor = [0u8; 160];
        if let Ok(cbor_len) = encode_text_cbor(1, trimmed, &mut cbor) {
            let mut frame = [0u8; LORA_MAX_FRAME_LEN];
            if let Ok(n) =
                self.node
                    .send_group(0, cbor.get(..cbor_len).unwrap_or(&[]), 3, false, &mut frame)
            {
                if let Some(f) = frame.get(..n) {
                    self.enqueue_tx(f, now, "GROUP_TX");
                    self.set_headline("GROUP TX");
                    self.set_last_msg(trimmed);
                    self.push_chat(*b"TX  ", *b"SELF", trimmed);
                    self.flush_display(now);
                }
            }
        }
    }

    /// Update the live on-screen compose buffer (e.g. T-Deck keyboard typing).
    pub fn set_compose_text(&mut self, text: &[u8]) {
        let n = text.len().min(self.compose.len());
        if let (Some(src), Some(dst)) = (text.get(..n), self.compose.get_mut(..n)) {
            dst.copy_from_slice(src);
        }
        self.compose_len = n;
        self.display_dirty = true;
    }

    /// Update the reported display brightness percentage and refresh the screen.
    pub fn set_brightness_pct(&mut self, pct: u8) {
        self.brightness_pct = pct.clamp(1, 100);
        self.display_dirty = true;
    }

    /// Return current active UI page (`0 = DASH`, `1 = CHAT`, `2 = PEERS`).
    #[must_use]
    pub const fn ui_page(&self) -> u8 {
        self.ui_page
    }

    /// Return the currently selected direct-DM target peer (`None` = Mode A Group broadcast).
    #[must_use]
    pub const fn selected_peer(&self) -> Option<[u8; 8]> {
        self.selected_peer
    }

    /// Cycle active UI screen page (`0 = DASH -> 1 = CHAT -> 2 = PEERS -> 0`).
    pub fn cycle_ui_page(&mut self) {
        let now = self.clock.now_ms();
        self.ui_page = (self.ui_page + 1) % 3;
        self.flush_display(now);
    }

    /// Set active UI screen page directly (`0 = DASH`, `1 = CHAT`, `2 = PEERS`).
    pub fn set_ui_page(&mut self, page: u8) {
        let now = self.clock.now_ms();
        self.ui_page = page % 3;
        self.flush_display(now);
    }

    /// Cycle active DM target peer (`GROUP -> peer[0] -> peer[1] -> ... -> GROUP`).
    pub fn cycle_target_peer(&mut self) {
        let now = self.clock.now_ms();
        let mut peers = [[0u8; 8]; 6];
        let mut count = 0usize;
        for rec in self
            .node
            .keystore()
            .pinned_iter()
            .chain(self.node.keystore().observed_iter())
        {
            if let Some(slot) = peers.get_mut(count) {
                *slot = rec.node_id;
                count += 1;
            }
        }
        if count == 0 {
            self.selected_peer = None;
        } else {
            self.selected_peer = match self.selected_peer {
                None => peers.first().copied(),
                Some(cur) => {
                    let pos = peers
                        .get(..count)
                        .and_then(|s| s.iter().position(|p| *p == cur));
                    match pos {
                        Some(i) if i + 1 < count => peers.get(i + 1).copied(),
                        _ => None,
                    }
                }
            };
        }
        self.flush_display(now);
    }

    /// Select or toggle a verified peer by its `PEERS` screen row index (`0..6`), or `None` for Group.
    pub fn select_peer_by_index(&mut self, idx: Option<usize>) {
        let now = self.clock.now_ms();
        let target = idx.and_then(|i| {
            self.node
                .keystore()
                .pinned_iter()
                .chain(self.node.keystore().observed_iter())
                .nth(i)
                .map(|r| r.node_id)
        });
        if target.is_some() && self.selected_peer == target {
            self.selected_peer = None;
        } else {
            self.selected_peer = target;
        }
        self.flush_display(now);
    }

    /// Initiate a `Noise_IK` handshake to the currently selected peer (if any).
    pub fn initiate_selected_dm(&mut self) {
        let now = self.clock.now_ms();
        if let Some(peer_id) = self.selected_peer {
            let _ = self.initiate_dm_to(peer_id, now);
            self.flush_display(now);
        }
    }

    /// Send composed text to either the Mode A Group (`selected_peer == None`) or as an
    /// authenticated reliable `Noise_IK` DM to `selected_peer` (auto-initiating handshake if needed).
    pub fn send_composed_message(&mut self, msg: &str) {
        let trimmed = msg.trim();
        let now = self.clock.now_ms();
        match self.selected_peer {
            None => self.send_group_text(trimmed),
            Some(peer_id) => {
                if !self.node.has_dm_session(&peer_id) {
                    if self.initiate_dm_to(peer_id, now) {
                        self.set_headline("DM HANDSHAKE TX");
                        self.set_last_msg("Pairing Noise_IK... retry msg");
                    }
                    self.flush_display(now);
                } else if !trimmed.is_empty() {
                    let _ = self.send_dm_to(peer_id, trimmed, now);
                    self.flush_display(now);
                }
            }
        }
    }

    /// Context-aware handheld action button (e.g. P4 button #2):
    /// - Group target: broadcasts Mode A group ping.
    /// - Selected peer without DM session: initiates `Noise_IK` handshake (`PAIR`).
    /// - Selected peer with DM session: sends directed reliable `DM_DATA` ping (`DM TX`).
    pub fn trigger_action_button(&mut self, group_ping: &str, dm_ping: &str) {
        let now = self.clock.now_ms();
        match self.selected_peer {
            None => self.send_group_text(group_ping),
            Some(peer_id) => {
                if self.node.has_dm_session(&peer_id) {
                    let _ = self.send_dm_to(peer_id, dm_ping, now);
                    self.flush_display(now);
                } else {
                    let _ = self.initiate_dm_to(peer_id, now);
                    self.flush_display(now);
                }
            }
        }
    }

    /// Single non-blocking iteration of the main event loop.
    pub fn poll(&mut self) {
        let now = self.clock.now_ms();

        // Update status LED: solid during RF TX/RX activity, gentle heartbeat when idle,
        // rapid warning blink if radio_ready == false.
        let led_on = if !self.radio_ready {
            (now % 240) < 120
        } else if now < self.led_activity_until_ms {
            true
        } else {
            (now % 1_500) < 90
        };
        self.led.set(led_on);

        // Periodic timer-driven Ed25519 discovery beacon (boot + 1.5s, then every 45s + jitter)
        // so newly booted or roaming peers automatically exchange keys with zero broadcast amplification.
        if self.radio_ready && now >= self.next_beacon_ms {
            let nid = self.node.identity().node_id();
            let jitter = u64::from(nid[0] ^ nid[7]) * 12;
            self.next_beacon_ms = now.saturating_add(PERIODIC_BEACON_INTERVAL_MS + jitter);
            self.queue_beacon(now);
        }

        // 1. Poll SX1262 RX
        if self.radio_ready {
            let mut rx_buf = [0u8; LORA_MAX_FRAME_LEN];
            match self.radio.try_receive(&mut rx_buf) {
                Ok(Some((len, meta))) => {
                    if let Some(frame) = rx_buf.get(..len) {
                        self.handle_rx_frame(frame, meta.rssi_dbm, meta.snr_db, now);
                    }
                }
                Ok(None) => {
                    if let Ok(Some(reason)) = self.radio.poll_rx_watchdog(now) {
                        let st = self.radio.rx_watchdog_stats();
                        let total = st.restarts_floor.saturating_add(st.restarts_preamble);
                        if total <= 5 || total.is_multiple_of(16) {
                            let _ = writeln!(
                                ConsoleWriter(&mut self.console),
                                "[KESTREL RX_WATCHDOG] restart={:?} floor={} preamble={} deaf_ms={}",
                                reason,
                                st.restarts_floor,
                                st.restarts_preamble,
                                st.deaf_ms
                            );
                        }
                    }
                }
                Err(e) => {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL RADIO_ERR] rx={:?}",
                        e
                    );
                    let _ = self.radio.restart_rx_via_standby();
                }
            }
        }

        // 2. Poll due reliable DM retries (RFC-0004 §2.3: 2 directed retries -> FALLBACK_FLOOD)
        if self.radio_ready {
            let mut retry_buf = [0u8; LORA_MAX_FRAME_LEN];
            if let Some(retry) = self.node.poll_reliable_dm_retry(now, &mut retry_buf) {
                if let Some(rf) = retry_buf.get(..retry.frame_len) {
                    let tag = if retry.is_fallback_flood {
                        "DM_FLOOD_RETRY"
                    } else {
                        "DM_RETRY"
                    };
                    self.enqueue_tx(rf, now, tag);
                }
            }
        }

        // 3. Drain scheduled TX queue
        self.drain_tx_queue(now);

        // 3. Poll serial console input
        while let Some(b) = self.console.try_read_byte() {
            if b == b'\r' || b == b'\n' {
                if self.cmd_len > 0 {
                    let mut line_copy = [0u8; CMD_BUF_LEN];
                    let n = self.cmd_len;
                    if let (Some(src), Some(dst)) = (self.cmd_buf.get(..n), line_copy.get_mut(..n))
                    {
                        dst.copy_from_slice(src);
                    }
                    self.cmd_len = 0;
                    if let Ok(line) = core::str::from_utf8(line_copy.get(..n).unwrap_or(&[])) {
                        self.handle_command(line.trim(), now);
                    }
                }
            } else if self.cmd_len < CMD_BUF_LEN {
                if let Some(slot) = self.cmd_buf.get_mut(self.cmd_len) {
                    *slot = b;
                    self.cmd_len += 1;
                }
            }
        }

        // 4. Refresh attached OLED/TFT display when state changes (rate-limited to 150ms)
        if self.display_dirty && now.saturating_sub(self.last_display_ms) >= 150 {
            self.flush_display(now);
        }
    }

    fn enqueue_tx(&mut self, frame: &[u8], send_at_ms: u64, tag: &'static str) {
        if frame.is_empty() || frame.len() > LORA_MAX_FRAME_LEN {
            return;
        }
        for slot in &mut self.tx_queue {
            if !slot.used {
                slot.used = true;
                slot.send_at_ms = send_at_ms;
                slot.len = frame.len();
                slot.tag = tag;
                if let Some(dst) = slot.buf.get_mut(..frame.len()) {
                    dst.copy_from_slice(frame);
                }
                return;
            }
        }
        let _ = writeln!(
            ConsoleWriter(&mut self.console),
            "[KESTREL WARN] tx_queue_full dropped={}",
            tag
        );
    }

    fn drain_tx_queue(&mut self, now: u64) {
        if !self.radio_ready {
            return;
        }
        let mut ready_idx = None;
        for (i, slot) in self.tx_queue.iter().enumerate() {
            if slot.used && now >= slot.send_at_ms {
                ready_idx = Some(i);
                break;
            }
        }
        if let Some(idx) = ready_idx {
            let mut copy = [0u8; LORA_MAX_FRAME_LEN];
            let (len, tag) = if let Some(slot) = self.tx_queue.get_mut(idx) {
                let len = slot.len;
                let tag = slot.tag;
                if let (Some(src), Some(dst)) = (slot.buf.get(..len), copy.get_mut(..len)) {
                    dst.copy_from_slice(src);
                }
                slot.used = false;
                (len, tag)
            } else {
                return;
            };
            if let Some(frame) = copy.get(..len) {
                self.led.set(true);
                match self.radio.transmit(frame) {
                    Ok(()) => {
                        self.led_activity_until_ms = self.clock.now_ms().saturating_add(220);
                        if tag == "RELAY" {
                            self.relay_count = self.relay_count.saturating_add(1);
                            self.set_headline("BLIND RELAY TX");
                        } else if tag == "RELAY_LOCAL" {
                            self.relay_count = self.relay_count.saturating_add(1);
                            self.display_dirty = true;
                        } else {
                            self.display_dirty = true;
                        }
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL TX] tag={} len={} tx_total={}",
                            tag,
                            len,
                            self.radio.tx_count()
                        );
                    }
                    Err(e) => {
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL TX_ERR] tag={} err={:?}",
                            tag,
                            e
                        );
                    }
                }
            }
        }
    }

    /// Return this node's persisted 64-bit cryptographic `NodeId`.
    #[must_use]
    pub fn node_id(&self) -> [u8; 8] {
        *self.node.identity().node_id()
    }

    /// Notify `BenchApp` that a BLE piconet peer connected on `slot` (`RFC-0006 §3`).
    pub fn set_ble_peer_connected(
        &mut self,
        slot: usize,
        info: PiconetInfoRecord,
        ble_rssi_dbm: i16,
    ) {
        let now = self.clock.now_ms();
        let _ = self.piconet.set_peer_connected(slot, info, ble_rssi_dbm, now);
        self.display_dirty = true;
        let mut ph = [0u8; 16];
        encode_hex_8(&info.node_id, &mut ph);
        let pstr = core::str::from_utf8(&ph).unwrap_or("?");
        self.set_headline("BLE PICONET UP");
        self.set_last_msg(pstr);
        self.flush_display(now);
        let _ = writeln!(
            ConsoleWriter(&mut self.console),
            "[KESTREL BLE_CONN] slot={} peer={} roles=0x{:04x} gw_mask=0x{:08x} rssi={}",
            slot,
            pstr,
            info.role_flags,
            info.gw_family_mask,
            ble_rssi_dbm
        );
    }

    /// Notify `BenchApp` that a BLE piconet peer disconnected on `slot`.
    pub fn set_ble_peer_disconnected(&mut self, slot: usize) {
        self.piconet.set_peer_disconnected(slot);
        self.display_dirty = true;
        let now = self.clock.now_ms();
        self.set_headline("BLE PICONET OFF");
        self.flush_display(now);
        let _ = writeln!(
            ConsoleWriter(&mut self.console),
            "[KESTREL BLE_DISC] slot={}",
            slot
        );
    }

    /// Deliver one reassembled Kestrel wire frame received over BLE piconet (`KS-BLE-1`).
    pub fn on_ble_rx_frame(&mut self, slot: usize, frame: &[u8], ble_rssi_dbm: i16) {
        let now = self.clock.now_ms();
        self.piconet.touch_peer(slot, ble_rssi_dbm, now);
        self.ble_rx_count = self.ble_rx_count.saturating_add(1);
        self.handle_rx_frame_inner(frame, ble_rssi_dbm, 0.0, now, true);
    }

    /// Pop the next queued outbound encrypted Kestrel wire frame for BLE GATT transmission.
    pub fn pop_ble_tx_frame(&mut self, out: &mut [u8]) -> Option<usize> {
        for slot in &mut self.ble_tx_queue {
            if slot.used && slot.len > 0 && slot.len <= out.len() {
                let len = slot.len;
                if let (Some(src), Some(dst)) = (slot.buf.get(..len), out.get_mut(..len)) {
                    dst.copy_from_slice(src);
                }
                slot.used = false;
                slot.len = 0;
                self.ble_tx_count = self.ble_tx_count.saturating_add(1);
                self.display_dirty = true;
                return Some(len);
            }
        }
        None
    }

    fn enqueue_ble_tx(&mut self, frame: &[u8], tag: &'static str) -> bool {
        if frame.is_empty() || frame.len() > LORA_MAX_FRAME_LEN {
            return false;
        }
        for slot in &mut self.ble_tx_queue {
            if !slot.used {
                if let Some(dst) = slot.buf.get_mut(..frame.len()) {
                    dst.copy_from_slice(frame);
                }
                slot.len = frame.len();
                slot.used = true;
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL BLE_TX] tag={} len={}",
                    tag,
                    frame.len()
                );
                return true;
            }
        }
        false
    }

    fn handle_rx_frame(&mut self, frame: &[u8], rssi_dbm: i16, snr_db: f32, now: u64) {
        self.handle_rx_frame_inner(frame, rssi_dbm, snr_db, now, false);
    }

    fn handle_rx_frame_inner(
        &mut self,
        frame: &[u8],
        rssi_dbm: i16,
        snr_db: f32,
        now: u64,
        via_ble: bool,
    ) {
        self.led_activity_until_ms = now.saturating_add(280);
        self.led.set(true);
        if !via_ble && rssi_dbm != 0 {
            self.last_rssi = rssi_dbm;
            self.last_snr_tenths = (snr_db * 10.0) as i16;
        }
        self.display_dirty = true;
        let Ok(hdr) = FrameHeader::decode(frame, LORA_MAX_FRAME_LEN) else {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL DROP] reason=InvalidHeader len={} rssi={} snr={:.2}",
                frame.len(),
                rssi_dbm,
                snr_db
            );
            return;
        };

        let hops_taken = hdr.hop_start.saturating_sub(hdr.hop_limit);
        let mut src_hex = [0u8; 16];
        encode_hex_8(&hdr.src_id, &mut src_hex);
        let src_str = core::str::from_utf8(&src_hex).unwrap_or("?");

        // Bench-only 2-hop relay test filter: drop direct 0-hop packets locally.
        if self.require_relayed && hops_taken == 0 {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL FILTER] ignored_direct_0hop type={:?} src={} rssi={} snr={:.2}",
                hdr.frame_type,
                src_str,
                rssi_dbm,
                snr_db
            );
            return;
        }

        // Intercept addressed Noise_IK handshake frames before general KestrelNode dispatch.
        let own_id = *self.node.identity().node_id();
        let our_tag = [own_id[0], own_id[1], own_id[2], own_id[3]];
        if hdr.frame_type == FrameType::DmHandshake && !hdr.is_broadcast && hdr.dst_tag == our_tag {
            self.handle_dm_handshake(&hdr, frame, rssi_dbm, snr_db, hops_taken, now, via_ble);
            return;
        }

        // RFC-0004 §3.1: cancel any pending queued Client relay if a distinct neighbor already relayed it.
        let our_role = self.node.role();
        for slot in &mut self.tx_queue {
            if slot.used && (slot.tag == "RELAY" || slot.tag == "RELAY_LOCAL") {
                if let Some(q_frame) = slot.buf.get(..slot.len) {
                    if RelaySeenRing::<1>::should_cancel_queued_relay(q_frame, frame, our_role) {
                        slot.used = false;
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL RELAY_CANCEL] duplicate_overheard type={:?} src={}",
                            hdr.frame_type,
                            src_str
                        );
                    }
                }
            }
        }

        let mut pt_out = [0u8; LORA_MAX_FRAME_LEN];
        let mut ack_out = [0u8; LORA_MAX_FRAME_LEN];
        let mut relay_out = [0u8; LORA_MAX_FRAME_LEN];
        let report = self.node.on_rx_frame(
            frame,
            snr_db,
            now,
            &mut pt_out,
            &mut ack_out,
            &mut relay_out,
        );

        match report.event {
            RxEvent::BeaconAccepted { src_id } => {
                // Install or refresh the verified peer's default bench Mode A sender chain ONLY
                // when first seen or when an unrekeyed peer rebooted into a higher epoch.
                // Never overwrite an active rotated/SKD chain persisted in `groups.bin`.
                let mut should_install = false;
                let mut prev_ep = 0u16;
                let mut matched = false;
                for slot in &mut self.peer_chain_epochs {
                    if slot.0 == src_id && slot.1 != 0 {
                        matched = true;
                        prev_ep = slot.1;
                        if hdr.epoch > slot.1 {
                            slot.1 = hdr.epoch;
                            should_install = true;
                        }
                        break;
                    }
                }
                if !matched {
                    for slot in &mut self.peer_chain_epochs {
                        if slot.1 == 0 {
                            *slot = (src_id, hdr.epoch);
                            should_install = true;
                            break;
                        }
                    }
                }
                if should_install {
                    if let Some(grp) = self.node.group_mut(0) {
                        let is_custom_rekeyed = prev_ep > 0
                            && grp.sender_chain(&src_id).is_some_and(|cur| {
                                cur != derive_bench_sender_chain(&src_id, prev_ep)
                            });
                        if !is_custom_rekeyed {
                            let chain = derive_bench_sender_chain(&src_id, hdr.epoch);
                            let _ = grp.set_sender_chain(src_id, chain);
                        }
                    }
                    if self.storage_ok {
                        let _ = self.node.save_keystore(&mut self.storage);
                    }
                    self.set_headline("BEACON VERIFIED");
                    self.set_last_msg(src_str);
                }
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL BEACON] peer={} hops={} rssi={} snr={:.2}",
                    src_str,
                    hops_taken,
                    rssi_dbm,
                    snr_db
                );
                if via_ble {
                    if let Some(p) = self.piconet.peer(0) {
                        if p.node_id == [0u8; 8] {
                            let mut updated = p.info;
                            updated.node_id = src_id;
                            let _ = self.piconet.set_peer_connected(0, updated, rssi_dbm, now);
                        }
                    }
                }
            }
            RxEvent::DmDelivered {
                src_id,
                plaintext_len,
            } => {
                let pt = pt_out.get(..plaintext_len).unwrap_or(&[]);
                if is_admin_cbor(pt) {
                    self.handle_admin_dm(
                        &report.event,
                        pt,
                        src_str,
                        hops_taken,
                        rssi_dbm,
                        snr_db,
                        now,
                    );
                } else if let Ok(gw_env) = GatewayEnvelope::decode_cbor(pt) {
                    self.handle_gateway_envelope_rx(&gw_env, src_str, via_ble);
                } else {
                    let text = extract_text_from_cbor(pt);
                    if let Some(chal_hex) = text.strip_prefix("ADMIN_CHAL ") {
                        let mut chal = [0u8; 16];
                        if decode_hex(chal_hex.trim(), &mut chal) == Some(16) {
                            self.last_admin_challenge = Some((src_id, chal));
                        }
                    }
                    self.set_headline(if via_ble {
                        "DM RX (BLE)"
                    } else if hops_taken > 0 {
                        "DM RX (RELAYED)"
                    } else {
                        "DM RX (DIRECT)"
                    });
                    self.set_last_msg(text);
                    let src4 = [
                        src_hex[0].to_ascii_uppercase(),
                        src_hex[1].to_ascii_uppercase(),
                        src_hex[2].to_ascii_uppercase(),
                        src_hex[3].to_ascii_uppercase(),
                    ];
                    self.push_chat(if via_ble { *b"BDM " } else { *b"DM  " }, src4, text);
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL DM_RX] transport={} from={} hops={} rssi={} snr={:.2} text={}",
                        if via_ble { "BLE" } else { "LORA" },
                        src_str,
                        hops_taken,
                        rssi_dbm,
                        snr_db,
                        text
                    );
                }
            }
            RxEvent::SenderKeyInstalled {
                group_idx,
                src_id: _,
                sender_epoch,
            } => {
                if self.storage_ok {
                    let _ = self.node.save_groups(&mut self.storage);
                }
                self.set_headline("SENDER KEY RX");
                self.set_last_msg(src_str);
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL SKD_RX] from={} grp={} sender_epoch={} hops={} rssi={} snr={:.2}",
                    src_str,
                    group_idx,
                    sender_epoch,
                    hops_taken,
                    rssi_dbm,
                    snr_db
                );
            }
            RxEvent::GroupDelivered {
                group_idx,
                src_id: _,
                plaintext_len,
                individually_signed,
            } => {
                let pt = pt_out.get(..plaintext_len).unwrap_or(&[]);
                if let Ok(gw_env) = GatewayEnvelope::decode_cbor(pt) {
                    self.handle_gateway_envelope_rx(&gw_env, src_str, via_ble);
                } else {
                    let text = extract_text_from_cbor(pt);
                    self.set_headline(if via_ble {
                        "BLE GROUP A-Ed"
                    } else {
                        "GROUP A-Ed25519"
                    });
                    self.set_last_msg(text);
                    let src4 = [
                        src_hex[0].to_ascii_uppercase(),
                        src_hex[1].to_ascii_uppercase(),
                        src_hex[2].to_ascii_uppercase(),
                        src_hex[3].to_ascii_uppercase(),
                    ];
                    self.push_chat(if via_ble { *b"BLE " } else { *b"GRP " }, src4, text);
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL GROUP_RX] transport={} from={} grp={} mode={} hops={} rssi={} snr={:.2} text={}",
                        if via_ble { "BLE" } else { "LORA" },
                        src_str,
                        group_idx,
                        if individually_signed { "A-Ed25519" } else { "B-Sym" },
                        hops_taken,
                        rssi_dbm,
                        snr_db,
                        text
                    );
                }
            }
            RxEvent::AckVerified(v_ack) => {
                self.set_headline(if hops_taken > 0 {
                    "ACK OK (RELAYED)"
                } else {
                    "ACK VERIFIED"
                });
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ACK_RX] from={} ack_epoch={} ack_seq={} hops_obs={} rx_hops={} rssi={} snr={:.2}",
                    src_str,
                    v_ack.acked_epoch,
                    v_ack.acked_seq,
                    v_ack.hops_observed,
                    hops_taken,
                    rssi_dbm,
                    snr_db
                );
            }
            RxEvent::LinkProbeAccepted {
                src_id: _,
                peer_handle,
                peer_role_byte,
            } => {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL LINK_PROBE] peer={} handle=0x{:04x} role={} rssi={} snr={:.2}",
                    src_str,
                    peer_handle,
                    peer_role_byte,
                    rssi_dbm,
                    snr_db
                );
            }
            RxEvent::OwnEcho => {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ECHO] suppressed type={:?} hops={}",
                    hdr.frame_type,
                    hops_taken
                );
            }
            RxEvent::OpaqueTransit => {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL TRANSIT] type={:?} src={} hops={} relay_len={} rssi={} snr={:.2}",
                    hdr.frame_type,
                    src_str,
                    hops_taken,
                    report.relay_len,
                    rssi_dbm,
                    snr_db
                );
            }
            RxEvent::Dropped(reason) => {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL DROP] reason={:?} type={:?} src={} hops={} rssi={} snr={:.2}",
                    reason,
                    hdr.frame_type,
                    src_str,
                    hops_taken,
                    rssi_dbm,
                    snr_db
                );
            }
        }

        if report.ack_len > 0 {
            if let Some(af) = ack_out.get(..report.ack_len) {
                if via_ble {
                    let _ = self.enqueue_ble_tx(af, "BLE_ACK");
                } else {
                    // Space ACK reply past backbone relay of a full SF9/BW250 frame (~550 ms)
                    // so direct 0-hop ACKs never collide with nearby RouterBackbone relays.
                    self.enqueue_tx(af, now.saturating_add(650), "ACK_RECEIPT");
                }
            }
        }

        if !via_ble && report.relay_len > 0 {
            let slot_ms = match report.relay_window {
                Some(w) => u64::from(w.min_slots).saturating_mul(35).saturating_add(45),
                None => 60,
            };
            let jitter = u64::from(own_id[7] & 0x0F) * 3;
            let relay_tag = if matches!(
                report.event,
                RxEvent::GroupDelivered { .. } | RxEvent::BeaconAccepted { .. }
            ) {
                "RELAY_LOCAL"
            } else {
                "RELAY"
            };
            if let Some(rf) = relay_out.get(..report.relay_len) {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL RELAY_QUEUE] type={:?} src={} new_hop_limit={} delay_ms={}",
                    hdr.frame_type,
                    src_str,
                    hdr.hop_limit.saturating_sub(1),
                    slot_ms + jitter
                );
                self.enqueue_tx(rf, now.saturating_add(slot_ms + jitter), relay_tag);
            }
        }

        // RFC-0005 §5: Offer consented frames (`ok_to_bridge == true`, not already `VIA_BRIDGE`)
        // to the zero-knowledge opaque bridge uplink without decrypting or modifying payload bytes.
        if !via_ble && self.bridge_enabled {
            self.maybe_emit_bridge_uplink(frame);
        }
    }

    fn handle_gateway_envelope_rx(
        &mut self,
        env: &GatewayEnvelope,
        gw_src_str: &str,
        via_ble: bool,
    ) {
        let tag4 = match env.trust_tier {
            TrustTier::ExternalStrongSigned => *b"GW+ ",
            TrustTier::ExternalSharedSecret => *b"GW~ ",
            TrustTier::ExternalUnauthenticated | TrustTier::NativeKestrelVerified => *b"GW! ",
        };
        let mut src4 = *b"EXT ";
        let lbl = env.origin_label_str().as_bytes();
        for (i, b) in lbl.iter().take(4).enumerate() {
            if let Some(d) = src4.get_mut(i) {
                *d = b.to_ascii_uppercase();
            }
        }
        let body = core::str::from_utf8(env.payload_bytes()).unwrap_or("<bin>");
        let mut line = FixedStr::<48>::new();
        let _ = write!(
            line,
            "[{}{}] {}: {}",
            env.src_net_tag_str(),
            env.trust_tier.badge_marker(),
            env.origin_label_str(),
            body
        );
        self.set_headline("GW RX [EXT]");
        self.set_last_msg(line.as_str());
        self.push_chat(tag4, src4, body);
        let _ = writeln!(
            ConsoleWriter(&mut self.console),
            "[KESTREL GW_RX] transport={} gw={} fam={} tag={} tier={:?} sender={} text={}",
            if via_ble { "BLE" } else { "LORA" },
            gw_src_str,
            env.src_net_family,
            env.src_net_tag_str(),
            env.trust_tier,
            env.origin_label_str(),
            body
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_dm_handshake(
        &mut self,
        hdr: &FrameHeader,
        frame: &[u8],
        rssi_dbm: i16,
        snr_db: f32,
        hops_taken: u8,
        now: u64,
        via_ble: bool,
    ) {
        let mut src_hex = [0u8; 16];
        encode_hex_8(&hdr.src_id, &mut src_hex);
        let src_str = core::str::from_utf8(&src_hex).unwrap_or("?");

        let Some(body) = frame.get(HEADER_LEN..) else {
            return;
        };
        let Some(&stage) = body.first() else {
            return;
        };
        let msg = body.get(1..).unwrap_or(&[]);

        if stage == HS_STAGE_MSG1 {
            // RFC-0003 §3.1: enforce handshake X25519 DoS rate limiter.
            if !self.node.allow_handshake(hdr.src_id, now) {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL DROP] reason=HandshakeRateLimit src={}",
                    src_str
                );
                return;
            }
            // Reject relayed/replayed duplicate DM_HS_MSG1 with identical (src, epoch, seq)
            // so a mesh relay copy cannot overwrite the newly established responder session!
            if self.last_hs_src == hdr.src_id
                && self.last_hs_epoch == hdr.epoch
                && self.last_hs_seq == hdr.seq
            {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL DROP] reason=Replay type=DmHandshake src={} hops={}",
                    src_str,
                    hops_taken
                );
                return;
            }
            let Some(peer) = self.node.keystore().get(&hdr.src_id).copied() else {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL HS_ERR] unknown_peer={} (need_beacon_first)",
                    src_str
                );
                return;
            };
            let mut e_priv = [0u8; 32];
            if self.rng.fill_bytes(&mut e_priv).is_err() {
                return;
            }
            let Ok(mut hs) = NoiseHandshake::new(
                self.node.identity(),
                peer.node_id,
                peer.ed_pub,
                peer.x_pub,
                false,
                e_priv,
                None,
            ) else {
                return;
            };
            let mut pt = [0u8; 64];
            if hs.read_msg1(msg, &mut pt).is_err() {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL HS_ERR] msg1_verify_failed peer={}",
                    src_str
                );
                return;
            }
            let mut msg2 = [0u8; 96];
            let Ok((m2_len, session)) = hs.write_msg2(&[], &mut msg2) else {
                return;
            };
            let sas = session.sas_code();
            if self.node.install_dm_session(peer.node_id, session).is_err() {
                return;
            }
            self.last_hs_src = hdr.src_id;
            self.last_hs_epoch = hdr.epoch;
            self.last_hs_seq = hdr.seq;
            self.last_sas = Some(sas);
            self.set_headline("NOISE_IK LINK UP");
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL DM_ESTABLISHED] peer={} role=responder sas={:06} hops={} rssi={} snr={:.2}",
                src_str,
                sas,
                hops_taken,
                rssi_dbm,
                snr_db
            );

            // Frame and queue Msg2 reply
            let Ok(seq) = self.node.alloc_wire_seq() else {
                return;
            };
            let reply_hdr = FrameHeader {
                hop_limit: 3,
                transit_flags: 0,
                next_hop: 0,
                relay_id: 0,
                frame_type: FrameType::DmHandshake,
                hop_start: 3,
                want_ack: false,
                ok_to_bridge: false,
                is_broadcast: false,
                qos_class: 1,
                src_id: *self.node.identity().node_id(),
                dst_tag: [
                    peer.node_id[0],
                    peer.node_id[1],
                    peer.node_id[2],
                    peer.node_id[3],
                ],
                epoch: self.node.epoch(),
                seq,
            };
            let total = HEADER_LEN + 1 + m2_len;
            let mut out = [0u8; LORA_MAX_FRAME_LEN];
            if reply_hdr.encode(&mut out).is_ok() {
                if let Some(s) = out.get_mut(HEADER_LEN) {
                    *s = HS_STAGE_MSG2;
                }
                if let (Some(src), Some(dst)) =
                    (msg2.get(..m2_len), out.get_mut(HEADER_LEN + 1..total))
                {
                    dst.copy_from_slice(src);
                }
                if let Some(f) = out.get(..total) {
                    self.node.record_outbound_frame(self.node.epoch(), seq, f);
                    if via_ble {
                        let _ = self.enqueue_ble_tx(f, "BLE_HS_MSG2");
                    } else {
                        // Space Msg2 reply past backbone relay of 123B Msg1 (~550 ms at SF9/BW250)
                        // so direct 0-hop handshakes never collide with a nearby RouterBackbone relay.
                        self.enqueue_tx(f, now.saturating_add(780), "DM_HS_MSG2");
                    }
                }
            }
        } else if stage == HS_STAGE_MSG2 {
            let Some(pending) = self.pending_hs.take() else {
                return;
            };
            if pending.peer_id != hdr.src_id {
                self.pending_hs = Some(pending);
                return;
            }
            let mut pt = [0u8; 64];
            match pending.hs.read_msg2(msg, &mut pt) {
                Ok((_, session)) => {
                    let sas = session.sas_code();
                    let _ = self.node.install_dm_session(hdr.src_id, session);
                    self.last_sas = Some(sas);
                    self.set_headline("NOISE_IK LINK UP");
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL DM_ESTABLISHED] peer={} role=initiator sas={:06} hops={} rssi={} snr={:.2}",
                        src_str,
                        sas,
                        hops_taken,
                        rssi_dbm,
                        snr_db
                    );
                }
                Err(_) => {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL HS_ERR] msg2_verify_failed peer={}",
                        src_str
                    );
                }
            }
        }
    }

    fn queue_beacon(&mut self, now: u64) {
        let mut meta = [0u8; 48];
        let meta_len = encode_text_cbor(0, self.board_name, &mut meta).unwrap_or(0);
        let mut frame = [0u8; LORA_MAX_FRAME_LEN];
        match self
            .node
            .send_beacon(meta.get(..meta_len).unwrap_or(&[]), 3, false, &mut frame)
        {
            Ok(n) => {
                if let Some(f) = frame.get(..n) {
                    self.enqueue_tx(f, now, "BEACON");
                }
            }
            Err(e) => {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ERR] beacon={:?}",
                    e
                );
            }
        }
    }

    fn handle_companion_line(&mut self, rest: &str, now: u64) {
        match self.companion.handle_line(rest, &mut self.rng) {
            CompanionReply::SendXx2 { buf, len } => {
                let mut hex = [0u8; MAX_COMPANION_HEX];
                if let Some(m2) = buf.get(..len) {
                    if let Some(hlen) = encode_hex(m2, &mut hex) {
                        if let Ok(s) = core::str::from_utf8(hex.get(..hlen).unwrap_or(&[])) {
                            let _ = writeln!(ConsoleWriter(&mut self.console), "@KS XX2 {}", s);
                        }
                    }
                }
            }
            CompanionReply::HandshakeComplete {
                sas,
                peer_static: _,
                authorized,
            } => {
                self.last_sas = Some(sas);
                self.set_headline(if authorized {
                    "COMPANION LINK UP"
                } else {
                    "VERIFY PAIR SAS"
                });
                self.set_last_msg("Noise_XX USB session");
                self.flush_display(now);
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "@KS SAS {:06} {}",
                    sas,
                    authorized
                );
            }
            CompanionReply::Authorized { peer_static } => {
                if self.storage_ok {
                    let _ = self
                        .storage
                        .write(COMPANION_CLIENT_STORAGE_KEY, &peer_static);
                }
                self.set_headline("COMPANION BONDED");
                self.flush_display(now);
                let _ = writeln!(ConsoleWriter(&mut self.console), "@KS AUTH_OK");
            }
            CompanionReply::DecryptedCommand { buf, len } => {
                let cmd_line = core::str::from_utf8(buf.get(..len).unwrap_or(&[]))
                    .unwrap_or("")
                    .trim();
                let (cmd, arg) = split_first_word(cmd_line);
                let mut reply_buf = FixedStr::<320>::new();
                match cmd {
                    "status" | "info" => {
                        let mut nid_hex = [0u8; 16];
                        encode_hex_8(self.node.identity().node_id(), &mut nid_hex);
                        let nid = core::str::from_utf8(&nid_hex).unwrap_or("?");
                        let peers = self.node.keystore().pinned_iter().count()
                            + self.node.keystore().observed_iter().count();
                        let _ = write!(
                            reply_buf,
                            "board={} id={} ep={} kenc={} peers={} rts={} role={} tx={} rx={} rly={}",
                            self.board_name,
                            nid,
                            self.node.epoch(),
                            self.storage_ok,
                            peers,
                            self.node.active_route_count(now),
                            role_name(self.node.role()),
                            self.radio.tx_count(),
                            self.radio.rx_count(),
                            self.relay_count
                        );
                    }
                    "beacon" => {
                        self.queue_beacon(now);
                        let _ = write!(reply_buf, "ok beacon_queued");
                    }
                    "peers" => {
                        let mut n_written = 0usize;
                        for rec in self
                            .node
                            .keystore()
                            .pinned_iter()
                            .chain(self.node.keystore().observed_iter())
                        {
                            if n_written > 0 {
                                let _ = write!(reply_buf, ",");
                            }
                            let mut ph = [0u8; 16];
                            encode_hex_8(&rec.node_id, &mut ph);
                            let ps = core::str::from_utf8(&ph).unwrap_or("?");
                            if let Some(sas) = self.node.dm_session_sas(&rec.node_id) {
                                let _ = write!(
                                    reply_buf,
                                    "{}:ep{}:sas{:06}",
                                    ps, rec.last_beacon_epoch, sas
                                );
                            } else {
                                let _ = write!(reply_buf, "{}:ep{}", ps, rec.last_beacon_epoch);
                            }
                            n_written += 1;
                            if n_written >= 6 {
                                break;
                            }
                        }
                        if n_written == 0 {
                            let _ = write!(reply_buf, "peers=none");
                        }
                    }
                    "tail" => {
                        if self.chat_count == 0 {
                            let _ = write!(reply_buf, "chat=empty");
                        } else {
                            for i in 0..self.chat_count {
                                if let Some(entry) = self.chat_log.get(i) {
                                    if i > 0 {
                                        let _ = write!(reply_buf, " | ");
                                    }
                                    let tag =
                                        core::str::from_utf8(&entry.tag).unwrap_or("?").trim();
                                    let src = core::str::from_utf8(&entry.src_short)
                                        .unwrap_or("?")
                                        .trim();
                                    let msg = core::str::from_utf8(
                                        entry.text.get(..entry.text_len).unwrap_or(&[]),
                                    )
                                    .unwrap_or("");
                                    let _ = write!(reply_buf, "[{}:{}] {}", tag, src, msg);
                                }
                            }
                        }
                    }
                    "dm_init" => {
                        if let Some(pid) = parse_hex_8(arg) {
                            if self.initiate_dm_to(pid, now) {
                                let _ = write!(reply_buf, "ok dm_hs_queued peer={}", arg);
                            } else {
                                let _ = write!(reply_buf, "err dm_init_failed");
                            }
                        } else {
                            let _ = write!(reply_buf, "err usage_dm_init_16hex");
                        }
                    }
                    "dm" => {
                        let (peer_hex, msg) = split_first_word(arg);
                        if let Some(pid) = parse_hex_8(peer_hex) {
                            if !msg.is_empty() && self.send_dm_to(pid, msg, now) {
                                let _ = write!(reply_buf, "ok dm_queued to={}", peer_hex);
                            } else {
                                let _ = write!(reply_buf, "err dm_tx_failed");
                            }
                        } else {
                            let _ = write!(reply_buf, "err usage_dm_16hex_text");
                        }
                    }
                    "group" if !arg.is_empty() => {
                        let mut cbor = [0u8; 160];
                        if let Ok(cbor_len) = encode_text_cbor(1, arg, &mut cbor) {
                            let mut frame = [0u8; LORA_MAX_FRAME_LEN];
                            if let Ok(n) = self.node.send_group(
                                0,
                                cbor.get(..cbor_len).unwrap_or(&[]),
                                3,
                                false,
                                &mut frame,
                            ) {
                                if let Some(f) = frame.get(..n) {
                                    self.enqueue_tx(f, now, "GROUP_TX");
                                    self.set_headline("GROUP TX");
                                    self.set_last_msg(arg);
                                    self.push_chat(*b"TX  ", *b"SELF", arg);
                                    let _ = write!(reply_buf, "ok group_queued len={}", n);
                                }
                            } else {
                                let _ = write!(reply_buf, "err group_tx_failed");
                            }
                        }
                    }
                    "ota_check" => {
                        self.handle_companion_ota_check(arg, &mut reply_buf);
                    }
                    "pin" => {
                        if let Some(pid) = parse_hex_8(arg) {
                            match self.node.keystore_mut().promote_to_pinned(pid) {
                                Ok(true) => {
                                    let saved = if self.storage_ok {
                                        self.node.save_keystore(&mut self.storage).is_ok()
                                    } else {
                                        false
                                    };
                                    self.display_dirty = true;
                                    let _ = write!(
                                        reply_buf,
                                        "ok pinned peer={} persisted={}",
                                        arg, saved
                                    );
                                }
                                Ok(false) => {
                                    let _ = write!(reply_buf, "err peer_not_found");
                                }
                                Err(e) => {
                                    let _ = write!(reply_buf, "err pin_failed={:?}", e);
                                }
                            }
                        } else {
                            let _ = write!(reply_buf, "err usage_pin_16hex");
                        }
                    }
                    _ => {
                        let _ = write!(reply_buf, "err unknown_companion_cmd");
                    }
                }
                let mut ct = [0u8; MAX_COMPANION_BYTES];
                match self
                    .companion
                    .encrypt_reply(reply_buf.as_str().as_bytes(), &mut ct)
                {
                    Ok(ct_len) => {
                        let mut hex = [0u8; MAX_COMPANION_HEX];
                        if let Some(hlen) = encode_hex(ct.get(..ct_len).unwrap_or(&[]), &mut hex) {
                            if let Ok(s) = core::str::from_utf8(hex.get(..hlen).unwrap_or(&[])) {
                                let _ = writeln!(ConsoleWriter(&mut self.console), "@KS MSG {}", s);
                            }
                        }
                    }
                    Err(e) => {
                        let _ = writeln!(ConsoleWriter(&mut self.console), "@KS ERR {}", e);
                    }
                }
            }
            CompanionReply::Error(reason) => {
                let _ = writeln!(ConsoleWriter(&mut self.console), "@KS ERR {}", reason);
            }
        }
    }

    fn handle_command(&mut self, line: &str, now: u64) {
        if line.is_empty() {
            return;
        }
        if let Some(ks_rest) = line.strip_prefix("@KS ") {
            if let Some(br_hex) = ks_rest.strip_prefix("BR_DN ") {
                self.handle_bridge_downlink(br_hex.trim(), now);
            } else {
                self.handle_companion_line(ks_rest, now);
            }
            return;
        }
        let (cmd, rest) = split_first_word(line);
        match cmd {
            "help" => {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL HELP] commands: info | beacon | role <client|backbone|leaf> | relayed <on|off> | txpwr <dbm> | dm_init <peer16hex> | dm <peer16hex> <text> | group <text> | factory_reset"
                );
            }
            "info" => {
                self.print_boot_banner();
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL STATS] tx={} rx={} crc_err={} require_relayed={} uptime_ms={}",
                    self.radio.tx_count(),
                    self.radio.rx_count(),
                    self.radio.rx_crc_errors(),
                    self.require_relayed,
                    now
                );
            }
            "beacon" => {
                self.queue_beacon(now);
            }
            "role" => {
                let new_role = match rest {
                    "client" => Some(NodeRole::Client),
                    "backbone" => Some(NodeRole::RouterBackbone),
                    "fill" => Some(NodeRole::RouterFill),
                    "leaf" => Some(NodeRole::Leaf),
                    _ => None,
                };
                if let Some(r) = new_role {
                    self.node.set_role(r);
                    if self.storage_ok {
                        let code = match r {
                            NodeRole::Leaf => 0u8,
                            NodeRole::Client => 1u8,
                            NodeRole::RouterBackbone => 2u8,
                            NodeRole::RouterFill => 3u8,
                        };
                        let _ = self.storage.write(ROLE_STORAGE_KEY, &[code]);
                    }
                    self.display_dirty = true;
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ROLE] role={} persisted={}",
                        role_name(r),
                        self.storage_ok
                    );
                } else {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] usage: role <client|backbone|leaf>"
                    );
                }
            }
            "relayed" => {
                if rest == "on" {
                    self.require_relayed = true;
                } else if rest == "off" {
                    self.require_relayed = false;
                }
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL RELAYED_ONLY] enabled={}",
                    self.require_relayed
                );
            }
            "factory_reset" => {
                let ok = self.storage.factory_reset().is_ok();
                self.storage_ok = false;
                self.set_headline("FACTORY RESET");
                self.set_last_msg("Reboot to re-provision");
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL FACTORY_RESET] wiped={} (reboot device to generate new KENC identity)",
                    ok
                );
            }
            "txpwr" => {
                if let Ok(dbm) = rest.parse::<i8>() {
                    self.lora_cfg.tx_power_dbm = dbm.clamp(-9, 14);
                    let res = self.radio.configure(&self.lora_cfg);
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL TXPWR] dbm={} ok={}",
                        self.lora_cfg.tx_power_dbm,
                        res.is_ok()
                    );
                }
            }
            "dm_init" => {
                let Some(peer_id) = parse_hex_8(rest) else {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] invalid_peer_hex"
                    );
                    return;
                };
                if !self.initiate_dm_to(peer_id, now) {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] peer_not_in_keystore (send beacon first)"
                    );
                }
            }
            "dm" => {
                let (peer_hex, msg) = split_first_word(rest);
                let Some(peer_id) = parse_hex_8(peer_hex) else {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] usage: dm <peer16hex> <text>"
                    );
                    return;
                };
                if !self.send_dm_to(peer_id, msg, now) {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] send_dm failed (establish Noise_IK via dm_init first)"
                    );
                }
            }
            "skd" => {
                let Some(peer_id) = parse_hex_8(rest) else {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] usage: skd <peer16hex>"
                    );
                    return;
                };
                let mut frame = [0u8; LORA_MAX_FRAME_LEN];
                match self
                    .node
                    .build_sender_key_dist_dm(0, peer_id, 3, true, false, now, &mut frame)
                {
                    Ok(n) => {
                        if let Some(f) = frame.get(..n) {
                            self.enqueue_tx(f, now, "SKD_DM");
                            self.set_headline("SKD TX (DM)");
                            self.set_last_msg(rest);
                        }
                    }
                    Err(e) => {
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL ERR] skd={:?}",
                            e
                        );
                    }
                }
            }
            "rekey" => {
                let mut new_key = [0u8; 32];
                if self.rng.fill_bytes(&mut new_key).is_ok()
                    && self.node.rotate_own_sender_key(0, new_key).is_ok()
                {
                    new_key.fill(0);
                    let saved = if self.storage_ok {
                        self.node.save_groups(&mut self.storage).is_ok()
                    } else {
                        false
                    };
                    self.set_headline("GROUP KEY ROTATED");
                    self.set_last_msg("Run skd <peer> to distribute");
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL REKEY] grp=0 rotated=true groups_saved={} (send 'skd <peer16hex>' over DM to distribute)",
                        saved
                    );
                }
            }
            "routes" => {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ROUTES] active_next_hops={} pending_dms={}",
                    self.node.active_route_count(now),
                    self.node.pending_reliable_dm_count()
                );
            }
            "link_probe" => {
                let mut frame = [0u8; LORA_MAX_FRAME_LEN];
                if let Ok(n) = self.node.send_link_probe(&mut frame) {
                    if let Some(f) = frame.get(..n) {
                        self.enqueue_tx(f, now, "LINK_PROBE");
                    }
                }
            }
            "save_replay" => {
                let ok = if self.storage_ok {
                    self.node.save_replay_table(&mut self.storage).is_ok()
                } else {
                    false
                };
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL REPLAY_SAVE] persisted={}",
                    ok
                );
            }
            "save_peers" => {
                let ok = if self.storage_ok {
                    self.node.save_keystore(&mut self.storage).is_ok()
                } else {
                    false
                };
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL PEERS_SAVE] persisted={}",
                    ok
                );
            }
            "save_groups" => {
                let ok = if self.storage_ok {
                    self.node.save_groups(&mut self.storage).is_ok()
                } else {
                    false
                };
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL GROUPS_SAVE] persisted={}",
                    ok
                );
            }
            "pin" => {
                let Some(pid) = parse_hex_8(rest) else {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] usage: pin <peer16hex>"
                    );
                    return;
                };
                match self.node.keystore_mut().promote_to_pinned(pid) {
                    Ok(true) => {
                        let saved = if self.storage_ok {
                            self.node.save_keystore(&mut self.storage).is_ok()
                        } else {
                            false
                        };
                        self.set_headline("PEER PINNED");
                        self.set_last_msg(rest);
                        self.flush_display(now);
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL PIN] peer={} pinned=true persisted={}",
                            rest,
                            saved
                        );
                    }
                    Ok(false) => {
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL ERR] pin peer_not_found={}",
                            rest
                        );
                    }
                    Err(e) => {
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL ERR] pin={:?}",
                            e
                        );
                    }
                }
            }
            "admin_allow" => {
                let Some(pid) = parse_hex_8(rest) else {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] usage: admin_allow <peer16hex>"
                    );
                    return;
                };
                let Some(peer) = self.node.keystore().get(&pid).copied() else {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL ERR] admin_allow peer_not_in_keystore"
                    );
                    return;
                };
                let _ = self.node.keystore_mut().promote_to_pinned(pid);
                if self.storage_ok {
                    let _ = self.node.save_keystore(&mut self.storage);
                }
                let ok = self.admin_gate.add_admin_pubkey(peer.ed_pub, false).is_ok();
                let saved = if ok && self.storage_ok {
                    self.admin_gate.save_state(&mut self.storage).is_ok()
                } else {
                    false
                };
                self.flush_display(now);
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ADMIN_ALLOW] peer={} ok={} persisted={}",
                    rest,
                    ok,
                    saved
                );
            }
            "admin_status" => {
                if let Some(pid) = parse_hex_8(rest) {
                    self.send_admin_dm_cmd(pid, AdminCommand::GetStatus, now);
                }
            }
            "admin_chal" => {
                if let Some(pid) = parse_hex_8(rest) {
                    self.send_admin_dm_cmd(pid, AdminCommand::RequestChallenge, now);
                }
            }
            "admin_role" => {
                let (peer_hex, r_str) = split_first_word(rest);
                let role = match r_str {
                    "leaf" => Some(NodeRole::Leaf),
                    "client" => Some(NodeRole::Client),
                    "backbone" => Some(NodeRole::RouterBackbone),
                    "fill" => Some(NodeRole::RouterFill),
                    _ => None,
                };
                if let (Some(pid), Some(r)) = (parse_hex_8(peer_hex), role) {
                    self.send_admin_dm_cmd(pid, AdminCommand::SetRole(r), now);
                }
            }
            "admin_rekey" => {
                if let Some(pid) = parse_hex_8(rest) {
                    let challenge = match self.last_admin_challenge {
                        Some((p, c)) if p == pid => c,
                        _ => [0u8; 16],
                    };
                    self.send_admin_dm_cmd(pid, AdminCommand::RotateKeys { challenge }, now);
                }
            }
            "bridge" => {
                let en = rest == "on" || rest == "1" || rest == "true";
                self.bridge_enabled = en;
                self.node.set_bridge_uplink_enabled(en);
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL BRIDGE] enabled={}",
                    self.bridge_enabled
                );
            }
            "group_bridge" => {
                let mut cbor = [0u8; 128];
                let Ok(cbor_len) = encode_text_cbor(1, rest, &mut cbor) else {
                    return;
                };
                let mut frame = [0u8; LORA_MAX_FRAME_LEN];
                match self.node.send_group(
                    0,
                    cbor.get(..cbor_len).unwrap_or(&[]),
                    3,
                    true, // immutable ok_to_bridge = true consent!
                    &mut frame,
                ) {
                    Ok(n) => {
                        if let Some(f) = frame.get(..n) {
                            self.enqueue_tx(f, now, "GROUP_BRIDGE");
                            if self.bridge_enabled {
                                self.maybe_emit_bridge_uplink(f);
                            }
                            self.set_headline("GROUP TX (BRIDGE)");
                            self.set_last_msg(rest);
                            self.push_chat(*b"TX  ", *b"SELF", rest);
                        }
                    }
                    Err(e) => {
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL ERR] send_group_bridge={:?}",
                            e
                        );
                    }
                }
            }
            "target" => {
                if rest.is_empty() || rest == "next" {
                    self.cycle_target_peer();
                } else if rest == "none" || rest == "group" {
                    self.selected_peer = None;
                    self.flush_display(now);
                } else if let Some(pid) = parse_hex_8(rest) {
                    self.selected_peer = Some(pid);
                    self.flush_display(now);
                }
                if let Some(pid) = self.selected_peer {
                    let mut ph = [0u8; 16];
                    encode_hex_8(&pid, &mut ph);
                    let ps = core::str::from_utf8(&ph).unwrap_or("?");
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL TARGET] mode=DM peer={} dm_ready={}",
                        ps,
                        self.node.has_dm_session(&pid)
                    );
                } else {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL TARGET] mode=GROUP"
                    );
                }
            }
            "page" => {
                if let Ok(p) = rest.parse::<u8>() {
                    self.set_ui_page(p);
                } else {
                    self.cycle_ui_page();
                }
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL PAGE] ui_page={}",
                    self.ui_page
                );
            }
            "dsi_stat" => {
                let console = &mut self.console;
                self.display
                    .dump_diagnostics(false, &mut |s| console.write_str(s));
            }
            "fb_snap" => {
                let console = &mut self.console;
                self.display
                    .dump_diagnostics(true, &mut |s| console.write_str(s));
            }
            "group" => {
                let mut cbor = [0u8; 128];
                let Ok(cbor_len) = encode_text_cbor(1, rest, &mut cbor) else {
                    return;
                };
                let mut frame = [0u8; LORA_MAX_FRAME_LEN];
                match self.node.send_group(
                    0,
                    cbor.get(..cbor_len).unwrap_or(&[]),
                    3,
                    false,
                    &mut frame,
                ) {
                    Ok(n) => {
                        if let Some(f) = frame.get(..n) {
                            self.enqueue_tx(f, now, "GROUP_DATA");
                            self.set_headline("GROUP TX");
                            self.set_last_msg(rest);
                            self.push_chat(*b"TX  ", *b"SELF", rest);
                        }
                    }
                    Err(e) => {
                        let _ = writeln!(
                            ConsoleWriter(&mut self.console),
                            "[KESTREL ERR] send_group={:?}",
                            e
                        );
                    }
                }
            }
            "ble_status" => {
                self.cmd_ble_status();
            }
            "ble_beacon" => {
                self.cmd_ble_beacon();
            }
            "ble_group" => {
                self.cmd_ble_group(rest);
            }
            "ble_pair" => {
                self.cmd_ble_pair(rest, now);
            }
            "ble_dm" => {
                self.cmd_ble_dm(rest, now);
            }
            "ble_skd" => {
                self.cmd_ble_skd(rest, now);
            }
            "ble_gw" => {
                self.cmd_ble_gw(rest);
            }
            "gw_bridge" => {
                let en = rest == "on" || rest == "1" || rest == "true";
                self.piconet.policy_mut().set_master_enabled(en);
                let saved = if self.storage_ok {
                    self.piconet.save_policy(&mut self.storage).is_ok()
                } else {
                    false
                };
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL GW_BRIDGE] master={} persisted={}",
                    self.piconet.policy().is_master_enabled(),
                    saved
                );
            }
            _ => {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ERR] unknown_cmd={} (try 'help')",
                    cmd
                );
            }
        }
    }

    fn cmd_ble_status(&mut self) {
        let conn = self.piconet.connected_count();
        let mut phex = [b'0'; 16];
        let mut roles = 0u16;
        if let Some(p) = self.piconet.peer(0) {
            encode_hex_8(&p.node_id, &mut phex);
            roles = p.info.role_flags;
        }
        let pstr = core::str::from_utf8(&phex).unwrap_or("0000000000000000");
        let _ = writeln!(
            ConsoleWriter(&mut self.console),
            "[KESTREL BLE_STATUS] connected={} peer={} roles=0x{:04x} rx={} tx={} lora_tx={} gw_master={} gw_rules={}",
            conn > 0,
            pstr,
            roles,
            self.ble_rx_count,
            self.ble_tx_count,
            self.radio.tx_count(),
            self.piconet.policy().is_master_enabled(),
            self.piconet.policy().rule_count()
        );
    }

    fn cmd_ble_beacon(&mut self) {
        let mut meta = [0u8; 48];
        let meta_len = encode_text_cbor(0, self.board_name, &mut meta).unwrap_or(0);
        let mut frame = [0u8; LORA_MAX_FRAME_LEN];
        if let Ok(n) = self
            .node
            .send_beacon(meta.get(..meta_len).unwrap_or(&[]), 1, false, &mut frame)
        {
            if let Some(f) = frame.get(..n) {
                let _ = self.enqueue_ble_tx(f, "BLE_BEACON");
            }
        }
    }

    fn cmd_ble_group(&mut self, msg: &str) {
        let mut cbor = [0u8; 128];
        let Ok(cbor_len) = encode_text_cbor(1, msg, &mut cbor) else {
            return;
        };
        let mut frame = [0u8; LORA_MAX_FRAME_LEN];
        match self
            .node
            .send_group(0, cbor.get(..cbor_len).unwrap_or(&[]), 1, false, &mut frame)
        {
            Ok(n) => {
                if let Some(f) = frame.get(..n) {
                    let _ = self.enqueue_ble_tx(f, "BLE_GROUP");
                    self.set_headline("BLE GROUP TX");
                    self.set_last_msg(msg);
                    self.push_chat(*b"BTX ", *b"SELF", msg);
                }
            }
            Err(e) => {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ERR] ble_group={:?}",
                    e
                );
            }
        }
    }

    fn resolve_ble_peer(&self, arg: &str) -> Option<[u8; 8]> {
        if let Some(pid) = parse_hex_8(arg.trim()) {
            return Some(pid);
        }
        if let Some(p) = self.piconet.peer(0) {
            return Some(p.node_id);
        }
        self.selected_peer
    }

    fn cmd_ble_pair(&mut self, rest: &str, now: u64) {
        let Some(peer_id) = self.resolve_ble_peer(rest) else {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL ERR] ble_pair no_ble_peer"
            );
            return;
        };
        let Some(peer) = self.node.keystore().get(&peer_id).copied() else {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL ERR] ble_pair peer_not_in_keystore (send ble_beacon first)"
            );
            return;
        };
        let mut e_priv = [0u8; 32];
        if self.rng.fill_bytes(&mut e_priv).is_err() {
            return;
        }
        let Ok(mut hs) = NoiseHandshake::new(
            self.node.identity(),
            peer.node_id,
            peer.ed_pub,
            peer.x_pub,
            true,
            e_priv,
            None,
        ) else {
            return;
        };
        let mut msg1 = [0u8; 160];
        let Ok(m1_len) = hs.write_msg1(&[], &mut msg1) else {
            return;
        };
        let Ok(seq) = self.node.alloc_wire_seq() else {
            return;
        };
        let hdr = FrameHeader {
            hop_limit: 1,
            transit_flags: 0,
            next_hop: 0,
            relay_id: 0,
            frame_type: FrameType::DmHandshake,
            hop_start: 1,
            want_ack: false,
            ok_to_bridge: false,
            is_broadcast: false,
            qos_class: 1,
            src_id: *self.node.identity().node_id(),
            dst_tag: [peer_id[0], peer_id[1], peer_id[2], peer_id[3]],
            epoch: self.node.epoch(),
            seq,
        };
        let total = HEADER_LEN + 1 + m1_len;
        let mut frame = [0u8; LORA_MAX_FRAME_LEN];
        if hdr.encode(&mut frame).is_err() {
            return;
        }
        if let Some(s) = frame.get_mut(HEADER_LEN) {
            *s = HS_STAGE_MSG1;
        }
        if let (Some(src), Some(dst)) = (msg1.get(..m1_len), frame.get_mut(HEADER_LEN + 1..total)) {
            dst.copy_from_slice(src);
        }
        if let Some(f) = frame.get(..total) {
            self.node.record_outbound_frame(self.node.epoch(), seq, f);
            self.pending_hs = Some(PendingHandshake { peer_id, hs });
            let _ = self.enqueue_ble_tx(f, "BLE_HS_MSG1");
            self.set_headline("BLE NOISE_IK TX");
            self.flush_display(now);
        }
    }

    fn cmd_ble_dm(&mut self, rest: &str, now: u64) {
        let Some(peer_id) = self.resolve_ble_peer("") else {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL ERR] ble_dm no_ble_peer"
            );
            return;
        };
        let mut cbor = [0u8; 160];
        let Ok(cbor_len) = encode_text_cbor(1, rest, &mut cbor) else {
            return;
        };
        let mut frame = [0u8; LORA_MAX_FRAME_LEN];
        let Ok(n) = self.node.send_dm_directed(
            peer_id,
            cbor.get(..cbor_len).unwrap_or(&[]),
            1,
            true,
            false,
            None,
            now,
            false,
            &mut frame,
        ) else {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL ERR] ble_dm no_session"
            );
            return;
        };
        if let Some(f) = frame.get(..n) {
            let _ = self.enqueue_ble_tx(f, "BLE_DM");
            self.set_headline("BLE DM TX");
            self.set_last_msg(rest);
            self.push_chat(*b"BDM>", *b"SELF", rest);
        }
    }

    fn cmd_ble_skd(&mut self, rest: &str, now: u64) {
        let Some(peer_id) = self.resolve_ble_peer(rest) else {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL ERR] ble_skd no_ble_peer"
            );
            return;
        };
        let mut frame = [0u8; LORA_MAX_FRAME_LEN];
        match self
            .node
            .build_sender_key_dist_dm(0, peer_id, 1, true, false, now, &mut frame)
        {
            Ok(n) => {
                if let Some(f) = frame.get(..n) {
                    let _ = self.enqueue_ble_tx(f, "BLE_SKD_DM");
                    self.set_headline("BLE SKD TX");
                }
            }
            Err(e) => {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ERR] ble_skd={:?}",
                    e
                );
            }
        }
    }

    fn cmd_ble_gw(&mut self, rest: &str) {
        // Syntax: `ble_gw <tag> <tier:1..3> <sender> <text>`
        let (tag_s, r1) = split_first_word(rest);
        let (tier_s, r2) = split_first_word(r1);
        let (sender_s, msg_s) = split_first_word(r2);
        let Ok(tier_num) = tier_s.parse::<u8>() else {
            return;
        };
        let Ok(tier) = TrustTier::from_u8(tier_num) else {
            return;
        };
        let mut src_tag = [0u8; MAX_NET_TAG_LEN];
        let tbytes = tag_s.as_bytes();
        let tlen = tbytes.len().min(MAX_NET_TAG_LEN);
        if let (Some(dst), Some(src)) = (src_tag.get_mut(..tlen), tbytes.get(..tlen)) {
            dst.copy_from_slice(src);
        }
        let mut dst_tag = [0u8; MAX_NET_TAG_LEN];
        if let Some(dst) = dst_tag.get_mut(..8) {
            dst.copy_from_slice(b"ks-bench");
        }
        let mut orig_addr = [0u8; MAX_ORIGIN_ADDR_LEN];
        if let Some(a) = orig_addr.get_mut(..4) {
            a.copy_from_slice(&[0xC0, 0xFE, 0xBA, 0xBE]);
        }
        let mut orig_lbl = [0u8; MAX_ORIGIN_LABEL_LEN];
        let sbytes = sender_s.as_bytes();
        let slen = sbytes.len().min(MAX_ORIGIN_LABEL_LEN);
        if let (Some(dst), Some(src)) = (orig_lbl.get_mut(..slen), sbytes.get(..slen)) {
            dst.copy_from_slice(src);
        }
        let mut mid = [0u8; MAX_ORIGIN_MSG_ID_LEN];
        let _ = self.rng.fill_bytes(mid.get_mut(..8).unwrap_or(&mut []));
        let mut payload = [0u8; MAX_GATEWAY_PAYLOAD_LEN];
        let mbytes = msg_s.as_bytes();
        let mlen = mbytes.len().min(96);
        if let (Some(dst), Some(src)) = (payload.get_mut(..mlen), mbytes.get(..mlen)) {
            dst.copy_from_slice(src);
        }
        let env = GatewayEnvelope {
            dir: GatewayDir::InboundFromExternal,
            src_net_family: net_family::EXT_LORA_PSK,
            src_net_tag: src_tag,
            src_net_tag_len: tlen as u8,
            dst_net_family: net_family::KESTREL,
            dst_net_tag: dst_tag,
            dst_net_tag_len: 8,
            trust_tier: tier,
            origin_addr: orig_addr,
            origin_addr_len: 4,
            origin_label: orig_lbl,
            origin_label_len: slen as u8,
            origin_msg_id: mid,
            origin_msg_id_len: 8,
            bridge_hops: 0,
            transit_mask: 0,
            payload_kind: GatewayPayloadKind::Text,
            payload,
            payload_len: mlen as u16,
            ext_rssi_dbm: Some(-72),
            ext_snr_tenths: Some(90),
        };
        let mut cbor = [0u8; 192];
        let Ok(cbor_len) = env.encode_cbor(&mut cbor) else {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL ERR] ble_gw invalid_envelope"
            );
            return;
        };
        let mut frame = [0u8; LORA_MAX_FRAME_LEN];
        match self
            .node
            .send_group(0, cbor.get(..cbor_len).unwrap_or(&[]), 1, false, &mut frame)
        {
            Ok(n) => {
                if let Some(f) = frame.get(..n) {
                    let _ = self.enqueue_ble_tx(f, "BLE_GW_ENV");
                }
            }
            Err(e) => {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ERR] ble_gw_send={:?}",
                    e
                );
            }
        }
    }

    fn initiate_dm_to(&mut self, peer_id: [u8; 8], now: u64) -> bool {
        let Some(peer) = self.node.keystore().get(&peer_id).copied() else {
            return false;
        };
        let mut e_priv = [0u8; 32];
        if self.rng.fill_bytes(&mut e_priv).is_err() {
            return false;
        }
        let Ok(mut hs) = NoiseHandshake::new(
            self.node.identity(),
            peer.node_id,
            peer.ed_pub,
            peer.x_pub,
            true,
            e_priv,
            None,
        ) else {
            return false;
        };
        let mut msg1 = [0u8; 160];
        let Ok(m1_len) = hs.write_msg1(&[], &mut msg1) else {
            return false;
        };
        let Ok(seq) = self.node.alloc_wire_seq() else {
            return false;
        };
        let hdr = FrameHeader {
            hop_limit: 3,
            transit_flags: 0,
            next_hop: 0,
            relay_id: 0,
            frame_type: FrameType::DmHandshake,
            hop_start: 3,
            want_ack: false,
            ok_to_bridge: false,
            is_broadcast: false,
            qos_class: 1,
            src_id: *self.node.identity().node_id(),
            dst_tag: [peer_id[0], peer_id[1], peer_id[2], peer_id[3]],
            epoch: self.node.epoch(),
            seq,
        };
        let total = HEADER_LEN + 1 + m1_len;
        let mut frame = [0u8; LORA_MAX_FRAME_LEN];
        if hdr.encode(&mut frame).is_err() {
            return false;
        }
        if let Some(s) = frame.get_mut(HEADER_LEN) {
            *s = HS_STAGE_MSG1;
        }
        if let (Some(src), Some(dst)) = (msg1.get(..m1_len), frame.get_mut(HEADER_LEN + 1..total)) {
            dst.copy_from_slice(src);
        }
        if let Some(f) = frame.get(..total) {
            self.node.record_outbound_frame(self.node.epoch(), seq, f);
            self.pending_hs = Some(PendingHandshake { peer_id, hs });
            self.enqueue_tx(f, now, "DM_HS_MSG1");
            self.set_headline("DM HANDSHAKE TX");
            let mut ph = [0u8; 16];
            encode_hex_8(&peer_id, &mut ph);
            self.set_last_msg(core::str::from_utf8(&ph).unwrap_or("?"));
            true
        } else {
            false
        }
    }

    fn send_dm_to(&mut self, peer_id: [u8; 8], msg: &str, now: u64) -> bool {
        let mut cbor = [0u8; 160];
        let Ok(cbor_len) = encode_text_cbor(1, msg, &mut cbor) else {
            return false;
        };
        let mut frame = [0u8; LORA_MAX_FRAME_LEN];
        let nh_before = self.node.next_hop_for(peer_id, now).unwrap_or(0);
        let Ok(n) = self.node.send_dm_directed(
            peer_id,
            cbor.get(..cbor_len).unwrap_or(&[]),
            3,
            true,
            false,
            None,
            now,
            false,
            &mut frame,
        ) else {
            return false;
        };
        let Some(f) = frame.get(..n) else {
            return false;
        };
        let mut ph = [0u8; 16];
        encode_hex_8(&peer_id, &mut ph);
        let peer_hex = core::str::from_utf8(&ph).unwrap_or("?");
        let _ = writeln!(
            ConsoleWriter(&mut self.console),
            "[KESTREL DM_TX] to={} next_hop=0x{:04x} len={}",
            peer_hex,
            nh_before,
            n
        );
        self.enqueue_tx(f, now, "DM_DATA");
        self.set_headline(if nh_before != 0 {
            "DM TX (DIRECTED)"
        } else {
            "DM TX (NOISE_IK)"
        });
        self.set_last_msg(msg);
        let dst4 = [
            ph[0].to_ascii_uppercase(),
            ph[1].to_ascii_uppercase(),
            ph[2].to_ascii_uppercase(),
            ph[3].to_ascii_uppercase(),
        ];
        self.push_chat(*b"DM> ", dst4, msg);
        true
    }

    fn handle_companion_ota_check(&mut self, arg: &str, reply_buf: &mut FixedStr<320>) {
        // Syntax: `ota_check <pub_hex_64> <board_id_u32> <min_sec_ver_u32> <signed_manifest_hex>`
        let (pub_hex, r1) = split_first_word(arg);
        let (board_s, r2) = split_first_word(r1);
        let (sec_s, man_hex) = split_first_word(r2);
        let mut pub_key = [0u8; 32];
        let mut man_buf = [0u8; MAX_OTA_MANIFEST_LEN + 64];
        let Some(pk_len) = decode_hex(pub_hex, &mut pub_key) else {
            let _ = write!(reply_buf, "err invalid_pub_hex");
            return;
        };
        if pk_len != 32 {
            let _ = write!(reply_buf, "err pub_must_be_32B");
            return;
        }
        let Some(board_id) = parse_u32_auto(board_s) else {
            let _ = write!(reply_buf, "err invalid_board_id");
            return;
        };
        let Some(min_sec) = parse_u32_auto(sec_s) else {
            let _ = write!(reply_buf, "err invalid_min_sec");
            return;
        };
        let Some(man_len) = decode_hex(man_hex, &mut man_buf) else {
            let _ = write!(reply_buf, "err invalid_manifest_hex");
            return;
        };
        let signed = man_buf.get(..man_len).unwrap_or(&[]);
        match verify_ota_manifest(signed, &[pub_key], board_id, min_sec) {
            Ok(m) => {
                self.set_headline("OTA MANIFEST OK");
                self.set_last_msg(m.firmware_version);
                let _ = write!(
                    reply_buf,
                    "ok ota_verified board=0x{:08x} ver={} sec_ver={} size={}",
                    m.target_board_id, m.firmware_version, m.security_version, m.image_size
                );
            }
            Err(e) => {
                self.set_headline("OTA REJECTED");
                let _ = write!(reply_buf, "err ota_rejected={:?}", e);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_admin_dm(
        &mut self,
        event: &RxEvent,
        pt: &[u8],
        src_str: &str,
        hops_taken: u8,
        rssi_dbm: i16,
        snr_db: f32,
        now: u64,
    ) {
        match self
            .admin_gate
            .authorize_rx(event, pt, self.node.keystore(), &mut self.rng, now)
        {
            Ok(AuthorizedAdminAction::GetStatus { admin_id }) => {
                let mut reply = FixedStr::<96>::new();
                let peers = self.node.keystore().pinned_iter().count()
                    + self.node.keystore().observed_iter().count();
                let _ = write!(
                    reply,
                    "ADMIN_OK {} ep={} role={} p={} tx={} rx={}",
                    self.board_name,
                    self.node.epoch(),
                    role_name(self.node.role()),
                    peers,
                    self.radio.tx_count(),
                    self.radio.rx_count()
                );
                self.send_dm_reply_delayed(
                    admin_id,
                    reply.as_str(),
                    now.saturating_add(1_600),
                    now,
                );
                self.set_headline("ADMIN STATUS RX");
                self.set_last_msg(src_str);
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ADMIN_EXEC] from={} op=GetStatus hops={} rssi={} snr={:.2}",
                    src_str,
                    hops_taken,
                    rssi_dbm,
                    snr_db
                );
            }
            Ok(AuthorizedAdminAction::ChallengeIssued {
                admin_id,
                challenge,
            }) => {
                let mut chex = [0u8; 32];
                let mut reply = FixedStr::<64>::new();
                if encode_hex(&challenge, &mut chex) == Some(32) {
                    let cs = core::str::from_utf8(&chex).unwrap_or("");
                    let _ = write!(reply, "ADMIN_CHAL {}", cs);
                    self.send_dm_reply_delayed(
                        admin_id,
                        reply.as_str(),
                        now.saturating_add(1_600),
                        now,
                    );
                }
                self.set_headline("ADMIN CHAL TX");
                self.set_last_msg(src_str);
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ADMIN_EXEC] from={} op=RequestChallenge hops={} rssi={} snr={:.2}",
                    src_str,
                    hops_taken,
                    rssi_dbm,
                    snr_db
                );
            }
            Ok(AuthorizedAdminAction::SetRole { admin_id, role }) => {
                self.node.set_role(role);
                if self.storage_ok {
                    let code = match role {
                        NodeRole::Leaf => 0u8,
                        NodeRole::Client => 1u8,
                        NodeRole::RouterBackbone => 2u8,
                        NodeRole::RouterFill => 3u8,
                    };
                    let _ = self.storage.write(ROLE_STORAGE_KEY, &[code]);
                }
                let mut reply = FixedStr::<48>::new();
                let _ = write!(reply, "ADMIN_OK role={}", role_name(role));
                self.send_dm_reply_delayed(
                    admin_id,
                    reply.as_str(),
                    now.saturating_add(1_600),
                    now,
                );
                self.set_headline("ADMIN SET_ROLE");
                self.set_last_msg(role_name(role));
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ADMIN_EXEC] from={} op=SetRole role={} hops={} rssi={} snr={:.2}",
                    src_str,
                    role_name(role),
                    hops_taken,
                    rssi_dbm,
                    snr_db
                );
            }
            Ok(AuthorizedAdminAction::RotateKeys { admin_id }) => {
                let mut new_key = [0u8; 32];
                let rotated = self.rng.fill_bytes(&mut new_key).is_ok()
                    && self.node.rotate_own_sender_key(0, new_key).is_ok();
                new_key.fill(0);
                if rotated && self.storage_ok {
                    let _ = self.node.save_groups(&mut self.storage);
                }
                let mut reply = FixedStr::<48>::new();
                let _ = write!(reply, "ADMIN_OK rotated={}", rotated);
                self.send_dm_reply_delayed(
                    admin_id,
                    reply.as_str(),
                    now.saturating_add(1_600),
                    now,
                );
                self.set_headline("ADMIN REKEY OK");
                self.set_last_msg(src_str);
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ADMIN_EXEC] from={} op=RotateKeys rotated={} hops={}",
                    src_str,
                    rotated,
                    hops_taken
                );
            }
            Ok(AuthorizedAdminAction::FactoryReset { admin_id }) => {
                self.send_dm_reply_delayed(
                    admin_id,
                    "ADMIN_OK reset_authorized",
                    now.saturating_add(1_600),
                    now,
                );
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ADMIN_EXEC] from={} op=FactoryReset",
                    src_str
                );
            }
            Ok(AuthorizedAdminAction::StageOta { admin_id, manifest }) => {
                let mut reply = FixedStr::<64>::new();
                let _ = write!(
                    reply,
                    "ADMIN_OK ota_staged ver={}",
                    manifest.firmware_version
                );
                self.send_dm_reply_delayed(
                    admin_id,
                    reply.as_str(),
                    now.saturating_add(1_600),
                    now,
                );
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ADMIN_EXEC] from={} op=StageOta ver={}",
                    src_str,
                    manifest.firmware_version
                );
            }
            Err(e) => {
                self.set_headline("ADMIN DENIED");
                self.set_last_msg(src_str);
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ADMIN_DENY] from={} err={:?} hops={}",
                    src_str,
                    e,
                    hops_taken
                );
            }
        }
    }

    fn send_admin_dm_cmd(&mut self, peer_id: [u8; 8], cmd: AdminCommand<'_>, now: u64) {
        let mut cbor = [0u8; 160];
        let Ok(cbor_len) = encode_admin_command(cmd, &mut cbor) else {
            return;
        };
        let mut frame = [0u8; LORA_MAX_FRAME_LEN];
        match self.node.send_dm_directed(
            peer_id,
            cbor.get(..cbor_len).unwrap_or(&[]),
            3,
            true,
            false,
            None,
            now,
            false,
            &mut frame,
        ) {
            Ok(n) => {
                if let Some(f) = frame.get(..n) {
                    self.enqueue_tx(f, now, "ADMIN_DM");
                    self.set_headline("ADMIN DM TX");
                }
            }
            Err(e) => {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL ERR] admin_dm={:?}",
                    e
                );
            }
        }
    }

    fn send_dm_reply_delayed(&mut self, peer_id: [u8; 8], msg: &str, send_at: u64, now: u64) {
        let mut cbor = [0u8; 160];
        let Ok(cbor_len) = encode_text_cbor(1, msg, &mut cbor) else {
            return;
        };
        let mut frame = [0u8; LORA_MAX_FRAME_LEN];
        if let Ok(n) = self.node.send_dm_directed(
            peer_id,
            cbor.get(..cbor_len).unwrap_or(&[]),
            3,
            false,
            false,
            None,
            now,
            false,
            &mut frame,
        ) {
            if let Some(f) = frame.get(..n) {
                self.enqueue_tx(f, send_at, "ADMIN_REPLY");
            }
        }
    }

    fn maybe_emit_bridge_uplink(&mut self, frame: &[u8]) {
        if self.bridge.prepare_uplink(frame).is_ok() {
            let mut hex = [0u8; LORA_MAX_FRAME_LEN * 2];
            if let Some(hlen) = encode_hex(frame, &mut hex) {
                if let Ok(s) = core::str::from_utf8(hex.get(..hlen).unwrap_or(&[])) {
                    let _ = writeln!(ConsoleWriter(&mut self.console), "@KS BR_UP {}", s);
                }
            }
        }
    }

    fn handle_bridge_downlink(&mut self, hex_str: &str, now: u64) {
        let mut raw = [0u8; LORA_MAX_FRAME_LEN];
        let Some(raw_len) = decode_hex(hex_str, &mut raw) else {
            let _ = writeln!(
                ConsoleWriter(&mut self.console),
                "[KESTREL BRIDGE_DN] ok=false err=InvalidHex"
            );
            return;
        };
        let mut dl = [0u8; LORA_MAX_FRAME_LEN];
        match self
            .bridge
            .prepare_downlink(raw.get(..raw_len).unwrap_or(&[]), now, &mut dl)
        {
            Ok(dl_len) => {
                if let Some(f) = dl.get(..dl_len) {
                    let _ = writeln!(
                        ConsoleWriter(&mut self.console),
                        "[KESTREL BRIDGE_DN] ok=true len={} hop_limit={} flags=0x{:02x}",
                        dl_len,
                        f.first().copied().unwrap_or(0),
                        f.get(1).copied().unwrap_or(0)
                    );
                    self.enqueue_tx(f, now, "BRIDGE_DN");
                    // Also process locally so this gateway verifies E2E AAD + Ed25519 signature
                    // (`TRANSIT_VIA_BRIDGE` is now set, preventing any uplink bounce!).
                    self.handle_rx_frame(f, 0, 12.0, now);
                }
            }
            Err(e) => {
                let _ = writeln!(
                    ConsoleWriter(&mut self.console),
                    "[KESTREL BRIDGE_DN] ok=false err={:?}",
                    e
                );
            }
        }
    }
}

fn is_admin_cbor(buf: &[u8]) -> bool {
    let Some(&head) = buf.first() else {
        return false;
    };
    if (head >> 5) != 5 {
        return false;
    }
    let Some(rest) = buf.get(1..) else {
        return false;
    };
    let mut r = CborReader::new(rest);
    matches!((r.read_uint(), r.read_uint()), (Ok(0), Ok(APP_PORT_ADMIN)))
}

fn parse_u32_auto(s: &str) -> Option<u32> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u32>().ok()
    }
}

fn derive_bench_sender_chain(sender_id: &[u8; 8], epoch: u16) -> [u8; 32] {
    let ep_le = epoch.to_le_bytes();
    hkdf_expand_32(&BENCH_GROUP_MASTER, &[b"bench-sender", sender_id, &ep_le])
}

fn role_name(role: NodeRole) -> &'static str {
    match role {
        NodeRole::Leaf => "leaf",
        NodeRole::Client => "client",
        NodeRole::RouterFill => "fill",
        NodeRole::RouterBackbone => "backbone",
    }
}

fn encode_text_cbor(app_port: u64, text: &str, out: &mut [u8]) -> Result<usize, RadioError> {
    let mut w = CborWriter::new(out);
    w.write_map_header(2)
        .map_err(|_| RadioError::FrameTooLarge)?;
    w.write_uint(0).map_err(|_| RadioError::FrameTooLarge)?;
    w.write_uint(app_port)
        .map_err(|_| RadioError::FrameTooLarge)?;
    w.write_uint(1).map_err(|_| RadioError::FrameTooLarge)?;
    w.write_tstr(text).map_err(|_| RadioError::FrameTooLarge)?;
    Ok(w.len())
}

fn extract_text_from_cbor(buf: &[u8]) -> &str {
    let Some(&head) = buf.first() else {
        return "<empty>";
    };
    if (head >> 5) != 5 {
        return "<cbor>";
    }
    let pairs = usize::from(head & 0x1F);
    let Some(rest) = buf.get(1..) else {
        return "<cbor>";
    };
    let mut r = CborReader::new(rest);
    for _ in 0..pairs {
        let Ok(k) = r.read_uint() else {
            return "<cbor>";
        };
        if k == 1 {
            return r.read_text().unwrap_or("<utf8>");
        }
        if r.read_uint().is_err() {
            return "<cbor>";
        }
    }
    "<empty>"
}

fn split_first_word(s: &str) -> (&str, &str) {
    let trimmed = s.trim();
    match trimmed.find(' ') {
        Some(idx) => {
            let a = trimmed.get(..idx).unwrap_or(trimmed);
            let b = trimmed.get(idx + 1..).unwrap_or("").trim();
            (a, b)
        }
        None => (trimmed, ""),
    }
}

fn encode_hex_8(bytes: &[u8; 8], out: &mut [u8; 16]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (i, &b) in bytes.iter().enumerate() {
        if let Some(hi) = out.get_mut(i * 2) {
            *hi = HEX[usize::from(b >> 4)];
        }
        if let Some(lo) = out.get_mut(i * 2 + 1) {
            *lo = HEX[usize::from(b & 0x0F)];
        }
    }
}

fn parse_hex_8(s: &str) -> Option<[u8; 8]> {
    let bytes = s.as_bytes();
    if bytes.len() != 16 {
        return None;
    }
    let mut out = [0u8; 8];
    for i in 0..8 {
        let hi = hex_nibble(*bytes.get(i * 2)?)?;
        let lo = hex_nibble(*bytes.get(i * 2 + 1)?)?;
        if let Some(dst) = out.get_mut(i) {
            *dst = (hi << 4) | lo;
        }
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

struct FixedStr<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> FixedStr<N> {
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

impl<const N: usize> Write for FixedStr<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        let rem = N.saturating_sub(self.len);
        let take = bytes.len().min(rem);
        if let (Some(src), Some(dst)) = (
            bytes.get(..take),
            self.buf.get_mut(self.len..self.len + take),
        ) {
            dst.copy_from_slice(src);
            self.len += take;
        }
        Ok(())
    }
}
